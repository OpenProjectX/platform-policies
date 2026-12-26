import unittest
from check import REQUIRED, violations

class PolicyTest(unittest.TestCase):
    def evaluate(self, kind, actions, **after):
        resource = dict(mode="managed", type=kind, change=dict(actions=actions, after=after))
        return {item.split()[0] for item in violations(dict(format_version="1.2", resource_changes=[resource]), "prod")}

    def test_forbidden(self):
        self.assertIn("SEC-010", self.evaluate("aws_iam_role", ["update"]))
        self.assertIn("COST-005", self.evaluate("aws_nat_gateway", ["create"]))
        self.assertIn("TF-007", self.evaluate("aws_s3_bucket", ["delete","create"]))

    def test_database(self):
        self.assertEqual(self.evaluate("aws_db_instance", ["update"], publicly_accessible=True),
                         {"COST-001", "SEC-009", "SEC-008", "TF-010"})
        tags = dict.fromkeys(REQUIRED, "test")
        tags["Environment"] = "prod"
        self.assertFalse(self.evaluate("aws_db_instance", ["update"], tags=tags,
                         storage_encrypted=True, publicly_accessible=False, deletion_protection=True))
        tags["Environment"] = "dev"
        self.assertIn("COST-001", self.evaluate("aws_s3_bucket", ["update"], tags=tags))

    def test_invalid(self):
        for plan in [{}, {"format_version":"1.0"}, {"format_version":"1.0","errored":True}]:
            with self.assertRaises(ValueError):
                list(violations(plan, "dev"))
