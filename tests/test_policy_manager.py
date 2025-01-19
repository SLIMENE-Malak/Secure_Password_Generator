import unittest
from services.policy_manager import PolicyManager
from flask import g , Flask
from database import get_db_connection

class TestPolicyManager(unittest.TestCase):

    def setUp(self):
        # Set up Flask app and DB connection for each test
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        g.db = get_db_connection()  # Initialize database connection
        self.policy_manager = PolicyManager()

    def tearDown(self):
        # Close database connection after each test
        g.db.close()
        self.app_context.pop()

    def test_get_policy(self):
        # Test the get_policy method
        policy = self.policy_manager.get_policy()
        self.assertIsNotNone(policy, "Policy should not be None.")

    def test_update_policy(self):
        # Test updating the password policy
        result = self.policy_manager.update_policy(min_length=12, require_uppercase=True)
        self.assertEqual(result, "Password policy updated successfully.")

if __name__ == "__main__":
    unittest.main()
