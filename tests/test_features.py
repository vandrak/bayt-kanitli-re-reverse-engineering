import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "skills/bayt-kanitli-re/scripts/verify_claims.py"
PAYLOAD = bytes(range(0x10, 0x20))


def build_elf():
    shstr = b"\0.text\0.shstrtab\0"
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9, 2, 62, 1, 0x401000, 0, 0x130, 0,
                         64, 56, 0, 64, 3, 2)
    sections = [(0,) * 10,
                (1, 1, 6, 0x401000, 0x100, len(PAYLOAD), 0, 0, 16, 0),
                (7, 3, 0, 0, 0x110, len(shstr), 0, 0, 1, 0)]
    blob = bytearray(0x130 + 3 * 64)
    blob[:64] = header
    blob[0x100:0x110] = PAYLOAD
    blob[0x110:0x110 + len(shstr)] = shstr
    for index, fields in enumerate(sections):
        blob[0x130 + index * 64:0x130 + (index + 1) * 64] = struct.pack("<IIQQQQIIQQ", *fields)
    return bytes(blob)


def build_pe():
    blob = bytearray(0x400)
    blob[:2] = b"MZ"
    blob[0x3C:0x40] = struct.pack("<I", 0x40)
    blob[0x40:0x44] = b"PE\0\0"
    blob[0x44:0x58] = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    blob[0x58:0x5A] = struct.pack("<H", 0x20B)
    blob[0x70:0x78] = struct.pack("<Q", 0x140000000)
    blob[0x148:0x170] = struct.pack("<8sIIIIIIHHI", b".text", 0x10, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    blob[0x200:0x210] = PAYLOAD
    return bytes(blob)


def build_macho():
    blob = bytearray(0x200)
    blob[:32] = struct.pack("<8I", 0xFEEDFACF, 0x1000007, 3, 2, 1, 152, 0, 0)
    blob[32:104] = struct.pack("<II16sQQQQiiII", 0x19, 152, b"__TEXT", 0x100000000, 0x1000, 0, 0x200, 7, 5, 1, 0)
    blob[104:184] = struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", 0x100000F00, len(PAYLOAD), 0x100, 4, 0, 0, 0, 0, 0, 0)
    blob[0x100:0x110] = PAYLOAD
    return bytes(blob)


class FeatureTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)

    def write(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def claims(self, target, claims, *extra):
        path = self.dir / "claims.json"
        path.write_text(json.dumps({"claims": claims}), encoding="utf-8")
        return self.cli("verify", str(target), str(path), *extra)

    def test_section_maps(self):
        cases = {"a.elf": (build_elf(), "0x401000", "0x100"), "a.exe": (build_pe(), "0x140001000", "0x200"),
                 "a.macho": (build_macho(), "0x100000f00", "0x100")}
        for name, (data, va, offset) in cases.items():
            with self.subTest(name):
                path = self.write(name, data)
                out = self.cli("addr", str(path), va)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn(f"offset {offset}", out.stdout)
                back = self.cli("addr", str(path), offset, "--offset")
                self.assertIn(f"va {va}", back.stdout)
                self.assertIn("sections", self.cli("sections", str(path)).stdout)

    def test_va_claim(self):
        path = self.write("a.exe", build_pe())
        good = self.claims(path, [{"name": "payload", "va": "0x140001000", "bytes": "10 11 12"}])
        self.assertEqual(good.returncode, 0, good.stdout)
        bad = self.claims(path, [{"name": "payload", "va": "0x140001000", "bytes": "FF"}])
        self.assertEqual(bad.returncode, 1)
        outside = self.claims(path, [{"name": "bss", "va": "0x140009000", "bytes": "00"}])
        self.assertEqual(outside.returncode, 2)

    def test_unsupported_file(self):
        path = self.write("plain.bin", b"not an executable")
        self.assertEqual(self.cli("sections", str(path)).returncode, 2)

    def test_struct_claim(self):
        data = b"HDR\x00" + struct.pack("<HI", 7, 0xCAFEBABE) + b"\x01\x02"
        path = self.write("s.bin", data)
        fields = [{"name": "magic", "ascii": "HDR"}, {"skip": 1},
                  {"name": "version", "int": "u16", "value": 7, "at": 4},
                  {"name": "cookie", "int": "u32", "value": "0xCAFEBABE", "at": "0x6"},
                  {"name": "flags", "int": "u8"}]
        good = self.claims(path, [{"name": "hdr", "offset": 0, "struct": fields, "size": 11}])
        self.assertEqual(good.returncode, 0, good.stdout)
        self.assertIn("hdr.cookie", good.stdout)
        wrong_at = [dict(fields[0]), {"skip": 1}, {"name": "version", "int": "u16", "value": 7, "at": 6}]
        self.assertEqual(self.claims(path, [{"name": "hdr", "offset": 0, "struct": wrong_at}]).returncode, 1)
        self.assertEqual(self.claims(path, [{"name": "hdr", "offset": 0, "struct": fields, "size": 12}]).returncode, 1)
        big = self.claims(path, [{"name": "hdr", "offset": 4, "endian": "be",
                                  "struct": [{"name": "version", "int": "u16", "value": 7}]}])
        self.assertEqual(big.returncode, 1)

    def test_struct_alignment(self):
        path = self.write("al.bin", b"\x01\x00\x00\x00" + struct.pack("<I", 9))
        fields = [{"name": "tag", "int": "u8", "value": 1}, {"name": "len", "int": "u32", "value": 9, "at": 4}]
        padded = self.claims(path, [{"name": "rec", "offset": 0, "align": True, "struct": fields}])
        self.assertEqual(padded.returncode, 0, padded.stdout)
        packed = self.claims(path, [{"name": "rec", "offset": 0, "struct": fields}])
        self.assertEqual(packed.returncode, 1)

    def test_checksum_claims(self):
        data = bytes(range(64))
        path = self.write("c.bin", data)
        import hashlib
        part = data[8:40]
        claims = [
            {"name": "crc", "offset": 8, "length": 32, "crc32": f"{zlib.crc32(part):08X}"},
            {"name": "adler", "offset": 8, "length": 32, "adler32": zlib.adler32(part)},
            {"name": "sha", "offset": 8, "length": 32, "sha256": hashlib.sha256(part).hexdigest()},
            {"name": "md5", "offset": 8, "length": 32, "md5": hashlib.md5(part).hexdigest()},
            {"name": "sum", "offset": 8, "length": 32, "sum8": f"{sum(part) & 255:02x}"},
        ]
        out = self.claims(path, claims)
        self.assertEqual(out.returncode, 0, out.stdout)
        xor = 0
        for byte in part:
            xor ^= byte
        self.assertEqual(self.claims(path, [{"name": "x", "offset": 8, "length": 32, "xor8": xor}]).returncode, 0)
        self.assertEqual(self.claims(path, [{"name": "bad", "offset": 8, "length": 32, "crc32": "00000000"}]).returncode, 1)
        self.assertEqual(self.claims(path, [{"name": "far", "offset": 60, "length": 32, "crc32": "0"}]).returncode, 1)
        self.assertEqual(self.claims(path, [{"name": "no length", "offset": 8, "crc32": "0"}]).returncode, 2)

    def test_crc32_known_value(self):
        path = self.write("check.bin", b"123456789")
        out = self.claims(path, [{"name": "check", "offset": 0, "length": 9, "crc32": "CBF43926"}])
        self.assertEqual(out.returncode, 0, out.stdout)

    def test_json_and_sarif_reports(self):
        path = self.write("r.bin", b"MZ\x90\x00")
        claims = [{"name": "ok", "offset": 0, "bytes": "4D 5A"}, {"name": "wrong", "offset": 2, "bytes": "FF FF"}]
        as_json = json.loads(self.claims(path, claims, "--format", "json").stdout)
        self.assertFalse(as_json["ok"])
        self.assertEqual([r["status"] for r in as_json["results"]], ["verified", "failed"])
        self.assertEqual(as_json["target"], "r.bin")
        run = self.claims(path, claims, "--format", "sarif")
        self.assertEqual(run.returncode, 1)
        sarif = json.loads(run.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        finding = sarif["runs"][0]["results"][0]
        self.assertEqual(finding["ruleId"], "claim-mismatch")
        region = finding["locations"][0]["physicalLocation"]["region"]
        self.assertEqual((region["byteOffset"], region["byteLength"]), (2, 2))
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)

    def test_version_flag(self):
        self.assertIn("1.0.0", self.cli("--version").stdout)


if __name__ == "__main__":
    unittest.main()
