import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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

    def test_find(self):
        self.assertEqual(self.cli("find", str(self.target), "4D 5A ??").stdout.split(), ["0x0", "0xa"])


if __name__ == "__main__":
    unittest.main()
