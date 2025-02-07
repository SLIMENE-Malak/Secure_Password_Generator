import unittest
from flask import Flask, g
from unittest.mock import patch
from services.password_manager import PasswordManager
from database import get_db_connection

class TestPasswordStorage(unittest.TestCase):
    def setUp(self):
        # Set up the Flask app and context.
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        g.db = get_db_connection()

        self.password_manager = PasswordManager()
        # Patch the HIBP check to avoid external calls.
        self.hibp_patch = patch.object(self.password_manager.hibp_client, 'check_password', return_value=0)
        self.hibp_patch.start()

    def tearDown(self):
        self.hibp_patch.stop()
        g.db.close()
        self.app_context.pop()

    def test_store_password(self):
        password = "Wxcvbn123456*"
        hashed_password = self.password_manager.hash_and_store_password(password)

        cursor = g.db.cursor()
        # Retrieve the last inserted record.
        cursor.execute("SELECT username, password_hash FROM passwords ORDER BY id DESC LIMIT 1")
        result = cursor.fetchone()

        self.assertIsNotNone(result, "Password was not stored in the database.")
        username, stored_hash = result

        self.assertNotEqual(password, stored_hash, "Password should not be stored in plaintext.")
        self.assertTrue(self.password_manager.hash_utils.verify_password(stored_hash, password),
                        "Stored hash does not match the original password.")

if __name__ == "__main__":
    unittest.main()
