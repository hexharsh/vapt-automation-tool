import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from vapt_automation.cli import main
from vapt_automation.parser import parse_nmap_xml
from vapt_automation.report import generate_markdown, save_report

FIXTURE = Path(__file__).parent / "fixtures" / "sample_nmap.xml"


class TestParser(unittest.TestCase):
    def setUp(self):
        self.result = parse_nmap_xml(FIXTURE.read_text())

    def test_hosts_and_services(self):
        self.assertEqual(len(self.result.hosts), 1)
        host = self.result.hosts[0]
        self.assertEqual(host.address, "192.0.2.10")
        self.assertEqual(host.hostname, "lab-target.example")
        self.assertEqual([s.port for s in host.services], [21, 22, 80, 445])
        http = next(s for s in host.services if s.port == 80)
        self.assertEqual(http.version_string, "Apache httpd 2.4.41 (Ubuntu)")

    def test_rejects_non_nmap(self):
        with self.assertRaises(ValueError):
            parse_nmap_xml("<html></html>")

    def test_rejects_entities(self):
        with self.assertRaises(ValueError):
            parse_nmap_xml('<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>')


class TestReport(unittest.TestCase):
    def test_markdown_and_save(self):
        result = parse_nmap_xml(FIXTURE.read_text())
        when = datetime(2026, 1, 1, tzinfo=timezone.utc)
        md = generate_markdown(result, "192.0.2.10", generated_at=when)
        self.assertIn("# Service Scan Report: 192.0.2.10", md)
        self.assertIn("| 21 | tcp | open | ftp | vsftpd 3.0.3 |", md)
        self.assertIn("Cleartext file transfer", md)
        self.assertIn("SMB exposed", md)
        with tempfile.TemporaryDirectory() as d:
            path = save_report(md, "192.0.2.10", Path(d), when=when)
            self.assertTrue(path.exists())
            self.assertEqual(path.name, "scan-192.0.2.10-20260101-000000.md")

    def test_cli_from_xml(self):
        with tempfile.TemporaryDirectory() as d:
            rc = main(["192.0.2.10", "--from-xml", str(FIXTURE), "-o", d])
            self.assertEqual(rc, 0)
            self.assertEqual(len(list(Path(d).glob("*.md"))), 1)

    def test_cli_rejects_bad_target(self):
        self.assertEqual(main(["192.0.2.0/24", "--from-xml", str(FIXTURE)]), 2)


if __name__ == "__main__":
    unittest.main()
