import unittest

from abac import ACTION, evaluate, parse_minute


class ABACTests(unittest.TestCase):
    def check(self, time, expected):
        self.assertEqual(evaluate("Publisher", ACTION, parse_minute(time)).allowed, expected)

    def test_publisher_0759_denied(self):
        self.check("07:59", False)

    def test_publisher_0800_allowed(self):
        self.check("08:00", True)

    def test_publisher_1200_allowed(self):
        self.check("12:00", True)

    def test_publisher_1800_allowed(self):
        self.check("18:00", True)

    def test_publisher_1801_denied(self):
        self.check("18:01", False)

    def test_subscriber_denied(self):
        self.assertFalse(evaluate("Subscriber", ACTION, parse_minute("12:00")).allowed)

    def test_unknown_role_denied(self):
        self.assertFalse(evaluate("Administrator", ACTION, parse_minute("12:00")).allowed)

    def test_unknown_action_denied(self):
        self.assertFalse(evaluate("Publisher", "delete", parse_minute("12:00")).allowed)

    def test_missing_attributes_deny(self):
        for args in ((None, ACTION, 720), ("Publisher", None, 720), ("Publisher", ACTION, None)):
            with self.subTest(args=args):
                self.assertFalse(evaluate(*args).allowed)

    def test_only_group_resource_allowed(self):
        for resource in (None, "", "file"):
            with self.subTest(resource=resource):
                result = evaluate("Publisher", ACTION, 720, resource=resource)
                self.assertFalse(result.allowed)
                self.assertEqual(result.reason, "unsupported_resource")

    def test_invalid_time_rejected(self):
        for value in ("24:00", "18:60", "8:00", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_minute(value)
