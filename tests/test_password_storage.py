import unittest
from flask import Flask, g
from services.password_manager import PasswordManager
from database import get_db_connection

class TestPasswordStorage(unittest.TestCase):
    def setUp(self):
        # Create a Flask app instance
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True

        # Push an application context to allow usage of `g`
        self.app_context = self.app.app_context()
        self.app_context.push()

        # Initialize database connection in `g`
        g.db = get_db_connection()

        # Initialize PasswordManager
        self.password_manager = PasswordManager()

    def tearDown(self):
        # Close database connection and pop the Flask app context
        g.db.close()
        self.app_context.pop()

    def test_store_password(self):
        username = "test_user"
        password = "Wxcvbn123456*"

        # Call hash_and_store_password to hash the password and store it in the database
        self.password_manager.hash_and_store_password(password)

        # Retrieve the password hash from the database
        cursor = g.db.cursor()
        cursor.execute("SELECT password_hash FROM passwords WHERE username = ?", (username,))
        result = cursor.fetchone()

        self.assertIsNotNone(result, "Password was not stored in the database.")
        stored_hash = result[0]

        # Ensure the stored password is hashed and not plaintext
        self.assertNotEqual(password, stored_hash, "Password should not be stored in plaintext.")

        # Verify that the stored hash matches the original password using the hash utility
        self.assertTrue(self.password_manager.hash_utils.verify_password(stored_hash, password),
                        "Stored hash does not match the original password.")

if __name__ == "__main__":
    unittest.main()
