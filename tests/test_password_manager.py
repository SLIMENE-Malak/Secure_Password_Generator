import unittest
from flask import Flask, g
from unittest.mock import patch
from services.password_manager import PasswordManager
from services.policy_manager import PolicyManager
from database import get_db_connection

class TestPasswordManager(unittest.TestCase):
    def setUp(self):
        # Set up a Flask application context for tests.
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        g.db = get_db_connection()

        self.password_manager = PasswordManager()
        self.policy_manager = PolicyManager()
        # Patch the HIBP check to always return 0 (i.e. password is not pwned).
        self.hibp_patch = patch.object(self.password_manager.hibp_client, 'check_password', return_value=0)
        self.hibp_patch.start()

    def tearDown(self):
        self.hibp_patch.stop()
        g.db.close()
        self.app_context.pop()

    def test_generate_password(self):
        policy = self.policy_manager.get_policy()
        password = self.password_manager.generate_password()

        # Check that the generated password meets the policy.
        self.assertGreaterEqual(len(password), policy["min_length"])
        if policy.get("require_uppercase"):
            self.assertTrue(any(c.isupper() for c in password))
        if policy.get("require_lowercase"):
            self.assertTrue(any(c.islower() for c in password))
        if policy.get("require_numbers"):
            self.assertTrue(any(c.isdigit() for c in password))
        if policy.get("require_special"):
            self.assertTrue(any(c in policy["special_characters"] for c in password))

    def test_validate_password(self):
        policy = self.policy_manager.get_policy()

        # Valid password case.
        valid_password = "Wxcvbn123456*"
        is_valid, message = self.password_manager.validate_password(valid_password)
        self.assertTrue(is_valid)
        self.assertEqual(message, "Password is valid")

        # Too short.
        short_password = "Sh1!"
        is_valid, message = self.password_manager.validate_password(short_password)
        self.assertFalse(is_valid)
        self.assertIn("Password must be at least", message)

        # Missing uppercase.
        if policy.get("require_uppercase"):
            no_uppercase = "valid1234567!"
            is_valid, message = self.password_manager.validate_password(no_uppercase)
            self.assertFalse(is_valid)
            self.assertIn("uppercase", message)

        # Missing lowercase.
        if policy.get("require_lowercase"):
            no_lowercase = "VALID123456789!"
            is_valid, message = self.password_manager.validate_password(no_lowercase)
            self.assertFalse(is_valid)
            self.assertIn("lowercase", message)

        # Missing numbers.
        if policy.get("require_numbers"):
            no_numbers = "ValidPassword!!!!"
            is_valid, message = self.password_manager.validate_password(no_numbers)
            self.assertFalse(is_valid)
            self.assertIn("number", message)

        # Missing special characters.
        if policy.get("require_special"):
            no_special = "Valid123456789"
            is_valid, message = self.password_manager.validate_password(no_special)
            self.assertFalse(is_valid)
            self.assertIn("special", message)

if __name__ == "__main__":
    unittest.main()
