import unittest
from flask import Flask, g
from services.policy_manager import PolicyManager
from database import get_db_connection

class TestPolicyManager(unittest.TestCase):

    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        g.db = get_db_connection()
        self.policy_manager = PolicyManager()

    def tearDown(self):
        # Optionally, reset the policy to default values here if needed.
        g.db.close()
        self.app_context.pop()

    def test_get_policy(self):
        policy = self.policy_manager.get_policy()
        self.assertIsNotNone(policy, "Policy should not be None.")

    def test_update_policy(self):
        result = self.policy_manager.update_policy(min_length=12, require_uppercase=True)
        self.assertEqual(result, "Password policy updated successfully.")
        # Verify that the policy was updated.
        policy = self.policy_manager.get_policy()
        self.assertEqual(policy.get("min_length"), 12)
        self.assertTrue(policy.get("require_uppercase"))

if __name__ == "__main__":
    unittest.main()
