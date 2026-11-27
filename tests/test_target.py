import unittest

from vapt_automation.target import InvalidTargetError, validate_target


class TestValidateTarget(unittest.TestCase):
    def test_valid_ipv4(self):
        self.assertEqual(validate_target("192.0.2.10"), "192.0.2.10")

    def test_valid_ipv6(self):
        self.assertEqual(validate_target("2001:db8::1"), "2001:db8::1")

    def test_valid_hostname(self):
        self.assertEqual(validate_target("Lab-Target.example"), "lab-target.example")

    def test_rejects_cidr_and_injection(self):
        for bad in ["192.0.2.0/24", "192.0.2.1; rm -rf /", "-oN out", "a b", "", "999.1.1.1", "host,other", "$(id)"]:
            with self.subTest(bad=bad):
                with self.assertRaises(InvalidTargetError):
                    validate_target(bad)


if __name__ == "__main__":
    unittest.main()
