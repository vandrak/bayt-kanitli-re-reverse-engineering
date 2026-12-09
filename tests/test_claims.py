import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "skills/bayt-kanitli-re/scripts"))
from verify_claims import parse_pattern  # noqa: E402

SCRIPT = Path(__file__).parents[1] / "skills/bayt-kanitli-re/scripts/verify_claims.py"


class ClaimsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.target = self.dir / "sample.bin"
        self.target.write_bytes(b"MZ\x90\x00hello\x00MZ\x91\x00" + "ok".encode("utf-16-le"))

    def cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)

    def verify(self, claims):
        path = self.dir / "claims.json"
        path.write_text(json.dumps({"claims": claims}), encoding="utf-8")
        return self.cli("verify", str(self.target), str(path))

    def test_true_claims(self):
        result = self.verify([{"name": "magic", "offset": "0x0", "bytes": "4D 5A ?? 00"},
                              {"name": "text", "offset": 4, "ascii": "hello"},
                              {"name": "wide", "offset": 14, "utf16le": "ok"}])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_false_and_out_of_range_claims(self):
        for offset in (1, 9999, -2):
            self.assertEqual(self.verify([{"name": "x", "offset": offset, "bytes": "4D 5A"}]).returncode, 1)

    def test_bad_input(self):
        self.assertEqual(self.verify([]).returncode, 2)
        self.assertEqual(self.verify([{"name": "x", "offset": 0, "bytes": "ZZ"}]).returncode, 2)

    def test_int_claims_endian_and_sign(self):
        self.target.write_bytes(bytes.fromhex("34 12 12 34 FF FF FF FE 00 00"))
        ok = [{"name": "le", "offset": 0, "int": "u16le", "value": "0x1234"},
              {"name": "be", "offset": 2, "int": "u16be", "value": 0x1234},
              {"name": "neg", "offset": 4, "int": "i32be", "value": -2},
              {"name": "unsigned", "offset": 4, "int": "u32be", "value": 0xFFFFFFFE}]
        self.assertEqual(self.verify(ok).returncode, 0)
        self.assertEqual(self.verify([{"name": "swap", "offset": 0, "int": "u16be", "value": 0x1234}]).returncode, 1)
        self.assertEqual(self.verify([{"name": "x", "offset": 0, "int": "u8", "value": 256}]).returncode, 2)
        self.assertEqual(self.verify([{"name": "x", "offset": 0, "int": "u8", "value": -1}]).returncode, 2)

    def test_pattern_and_offset_formats(self):
        self.assertEqual(self.verify([{"name": "b", "offset": "0", "bytes": "4d5a??00"},
                                      {"name": "c", "offset": 0, "bytes": "0x4D 0x5A"},
                                      {"name": "d", "offset": 0, "bytes": "4D,5A"},
                                      {"name": "e", "offset": "0004", "ascii": "hello"},
                                      {"name": "f", "offset": "0014", "bytes": "0x6F"}]).returncode, 0)

    def test_backslash_x_pattern(self):
        bs = chr(92)
        self.assertEqual(parse_pattern(f"{bs}x4D{bs}x5A??"), [0x4D, 0x5A, None])
        self.assertEqual(parse_pattern("4D5A?"), [0x4D, 0x5A, None])

    def test_malformed_claim_files(self):
        path = self.dir / "c.json"
        for text in ("[]", '{"claims": [{"name": "x"}]}', '{"claims": [{"offset": 0, "bytes": "4D"}], "sha256": "abc"}'):
            path.write_text(text, encoding="utf-8")
            self.assertEqual(self.cli("verify", str(self.target), str(path)).returncode, 2, text)

    def test_sha256_pin(self):
        import hashlib
        good = hashlib.sha256(self.target.read_bytes()).hexdigest()
        claim = [{"name": "m", "offset": 0, "bytes": "4D 5A"}]
        path = self.dir / "c.json"
        for digest, code in ((good.upper(), 0), ("0" * 64, 1)):
            path.write_text(json.dumps({"sha256": digest, "claims": claim}), encoding="utf-8")
            self.assertEqual(self.cli("verify", str(self.target), str(path)).returncode, code)

    def test_empty_file_and_limit(self):
        empty = self.dir / "empty.bin"
        empty.write_bytes(b"")
        self.assertEqual(self.cli("find", str(empty), "4D").returncode, 1)
        big = self.dir / "big.bin"
        big.write_bytes(b"AB" * 5000)
        self.assertEqual(len(self.cli("find", str(big), "41 ??", "--limit", "7").stdout.split()), 7)
        self.assertEqual(len(self.cli("find", str(big), "41 42", "--limit", "0").stdout.split()), 5000)

    def test_patch_flow(self):
        original = self.target.read_bytes()
        out = self.dir / "patched.bin"
        spec = self.dir / "p.json"

        def patch(entries, *extra, **top):
            spec.write_text(json.dumps({"patches": entries, **top}), encoding="utf-8")
            return self.cli("patch", str(self.target), str(spec), "--out", str(out), *extra)

        good = [{"name": "flip", "offset": 2, "expect": "90 00", "write": "EB FE"}]
        result = patch(good)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(out.read_bytes(), original[:2] + bytes([0xEB, 0xFE]) + original[4:])
        self.assertEqual(self.target.read_bytes(), original)  # target untouched
        self.assertEqual(patch(good).returncode, 2)  # exists, no overwrite
        self.assertEqual(patch(good, "--overwrite").returncode, 0)
        out.unlink()
        self.assertEqual(patch([{"offset": 2, "expect": "AA BB", "write": "EB FE"}]).returncode, 1)  # wrong evidence
        self.assertFalse(out.exists())
        self.assertEqual(patch(good, sha256_before="0" * 64).returncode, 1)  # pin mismatch
        self.assertEqual(patch([{"offset": 9990, "expect": "00", "write": "01"}]).returncode, 2)  # outside file
        self.assertEqual(patch([{"offset": 0, "expect": "4D 5A", "write": "00"}]).returncode, 2)  # length mismatch
        self.assertEqual(patch([{"offset": 0, "expect": "4D 5A", "write": "?? 00"}]).returncode, 2)  # wildcard write
        overlap = [{"offset": 0, "expect": "4D 5A", "write": "00 00"}, {"offset": 1, "expect": "5A 90", "write": "00 00"}]
        self.assertEqual(patch(overlap).returncode, 2)
        self.assertEqual(sorted(p.name for p in self.dir.glob("*.tmp")), [])  # no leftovers
        self.assertEqual(self.cli("patch", str(self.target), str(spec), "--out", str(self.target)).returncode, 2)

    def test_find(self):
        self.assertEqual(self.cli("find", str(self.target), "4D 5A ??").stdout.split(), ["0x0", "0xa"])


if __name__ == "__main__":
    unittest.main()
