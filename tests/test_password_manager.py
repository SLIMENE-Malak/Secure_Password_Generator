import unittest
from flask import Flask , g
from services.password_manager import PasswordManager
from services.policy_manager import PolicyManager
from database import get_db_connection

class TestPasswordManager(unittest.TestCase):
    def setUp(self):
        # Create a Flask app instance
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True

        # Push an application context to allow usage of `g`
        self.app_context = self.app.app_context()
        self.app_context.push()

        # Initialize database connection in `g`
        g.db = get_db_connection()

        # Create the PasswordManager and PolicyManager objects
        self.password_manager = PasswordManager()
        self.policy_manager = PolicyManager()

    def tearDown(self):
        # Close database connection and pop the Flask app context
        g.db.close()
        self.app_context.pop()

    def test_generate_password(self):
        # Retrieve the updated policy
        policy = self.policy_manager.get_policy()

        # Generate password using PasswordManager
        password = self.password_manager.generate_password()

        # Ensure password meets the policy requirements
        self.assertGreaterEqual(len(password), policy["min_length"])  # Min length check
        self.assertTrue(any(char.isupper() for char in password) if policy["require_uppercase"] else True)  # Uppercase check
        self.assertTrue(any(char.islower() for char in password) if policy["require_lowercase"] else True)  # Lowercase check
        self.assertTrue(any(char.isdigit() for char in password) if policy["require_numbers"] else True)  # Number check
        self.assertTrue(any(char in policy["special_characters"] for char in password) if policy["require_special"] else True)  # Special character check
    def test_validate_password(self):
        # Retrieve the updated policy
        policy = self.policy_manager.get_policy()

        # Valid password
        valid_password = "Wxcvbn123456*"
        is_valid, message = self.password_manager.validate_password(valid_password)
        self.assertTrue(is_valid, "Expected valid password to pass validation")
        self.assertEqual(message, "Password is valid")

        # Too short
        short_password = "Sh1!"
        is_valid, message = self.password_manager.validate_password(short_password)
        self.assertFalse(is_valid, "Expected too short password to fail validation")
        self.assertIn("Password must be at least", message)

        # Missing uppercase
        if policy["require_uppercase"]:
            no_uppercase = "valid1234567!"
            is_valid, message = self.password_manager.validate_password(no_uppercase)
            self.assertFalse(is_valid, "Expected password missing uppercase to fail validation")
            self.assertIn("must contain at least one uppercase letter", message)

        # Missing lowercase
        if policy["require_lowercase"]:
            no_lowercase = "VALID123456789!"
            is_valid, message = self.password_manager.validate_password(no_lowercase)
            self.assertFalse(is_valid, "Expected password missing lowercase to fail validation")
            self.assertIn("must contain at least one lowercase letter", message)

        # Missing numbers
        if policy["require_numbers"]:
            no_numbers = "ValidPassword!!!!"
            is_valid, message = self.password_manager.validate_password(no_numbers)
            self.assertFalse(is_valid, "Expected password missing numbers to fail validation")
            self.assertIn("must contain at least one number", message)

        # Missing special characters
        if policy["require_special"]:
            no_special = "Valid123456789"
            is_valid, message = self.password_manager.validate_password(no_special)
            self.assertFalse(is_valid, "Expected password missing special characters to fail validation")
            self.assertIn("must contain at least one special character", message)

if __name__ == "__main__":
    unittest.main()



