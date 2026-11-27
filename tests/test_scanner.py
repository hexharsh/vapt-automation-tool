import unittest

from vapt_automation.scanner import build_nmap_command


class TestBuildCommand(unittest.TestCase):
    def test_default_command_is_safe(self):
        cmd = build_nmap_command("192.0.2.10", top_ports=100)
        self.assertEqual(cmd[0], "nmap")
        self.assertIn("-sV", cmd)
        self.assertEqual(cmd[-2:], ["--", "192.0.2.10"])
        joined = " ".join(cmd)
        for forbidden in ["--script", "-T5", "-sU", "brute", "exploit"]:
            self.assertNotIn(forbidden, joined)

    def test_ports(self):
        cmd = build_nmap_command("192.0.2.10", ports="22,80,443")
        self.assertIn("-p", cmd)
        self.assertIn("22,80,443", cmd)

    def test_rejects_bad_ports(self):
        with self.assertRaises(ValueError):
            build_nmap_command("192.0.2.10", ports="80 --script vuln")

    def test_rejects_aggressive_timing(self):
        with self.assertRaises(ValueError):
            build_nmap_command("192.0.2.10", timing=5)


if __name__ == "__main__":
    unittest.main()
