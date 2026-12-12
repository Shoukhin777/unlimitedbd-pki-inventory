# Created and owned by Shoukhin.
import unittest,json,copy,tempfile
from pathlib import Path
from unittest.mock import patch,MagicMock
from core import run
E=json.loads(Path(__file__).with_name("example.json").read_text())
class Tests(unittest.TestCase):
    def test_warn(self):
        self.assertEqual(run(E)["certificates"][0]["state"],"warning")
    def test_days(self):
        self.assertEqual(run(E)["certificates"][0]["days_remaining"],14)
    def test_expired(self):
        self.assertEqual(run(dict(E,as_of="2026-01-16T00:00:00+00:00"))["certificates"][0]["state"],"expired")
    def test_valid(self):
        self.assertEqual(run(dict(E,warning_days=1))["certificates"][0]["state"],"valid_time_window")
    def test_timezone(self):
        self.assertRaises(ValueError,run,dict(E,as_of="2026-01-01"))
    def test_inspect_mock(self):
        from core import inspect
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);exe=p/"openssl";exe.touch();cert=p/"cert.pem";cert.write_text("-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n")
            with patch("core.subprocess.run",return_value=MagicMock(stdout=("notAfter=Jan 15 00:00:00 2026 GMT\nSHA256 Fingerprint="+":".join(["AA"]*32)+"\n").encode())):self.assertEqual(inspect(exe,cert)["sha256"],"aa"*32)
