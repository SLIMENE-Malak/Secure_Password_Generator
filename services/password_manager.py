import random
import string
from utils.hash_utils import HashUtils
from services.policy_manager import PolicyManager
from services.hibp_client import HIBPClient
from flask import g


class PasswordManager:
    def __init__(self):
        self.hash_utils = HashUtils()
        self.policy_manager = PolicyManager()
        self.hibp_client = HIBPClient()

    def generate_password(self):
        """
        Generate a password based on the current policy and check against HIBP.
        Save the generated password hash in the database.
        """
        # Fetch the current policy from the database
        policy = self.policy_manager.get_policy()

        # Create a pool of allowed characters based on the policy
        all_chars = (
            (string.ascii_uppercase if policy["require_uppercase"] else "") +
            (string.ascii_lowercase if policy["require_lowercase"] else "") +
            (string.digits if policy["require_numbers"] else "") +
            (policy["special_characters"] if policy["require_special"] else "")
        )

        # If no characters are allowed in the policy, raise an error
        if len(all_chars) == 0:
            raise ValueError("Password policy allows no characters")

        # Ensure the password has at least one of each required character type
        password = []
        if policy["require_uppercase"]:
            password.append(random.choice(string.ascii_uppercase))
        if policy["require_lowercase"]:
            password.append(random.choice(string.ascii_lowercase))
        if policy["require_numbers"]:
            password.append(random.choice(string.digits))
        if policy["require_special"]:
            password.append(random.choice(policy["special_characters"]))

        # Generate the remaining password characters (if necessary) randomly
        remaining_length = max(policy["min_length"], len(password)) - len(password)
        password.extend(random.choice(all_chars) for _ in range(remaining_length))

        # Shuffle the generated password to randomize the placement of the mandatory characters
        random.shuffle(password)

        # Convert the list of characters back to a string
        password = ''.join(password)

        # Check against HIBP to ensure the password is not compromised
        while self.hibp_client.check_password(password) > 0:
            # Retry if the password is found in the HaveIBeenPwned database
            password = self.generate_password()

        # Hash and store the password
        hashed_password = self.hash_utils.hash_password(password)
        self.store_password("generated_user", hashed_password)

        return password

    def validate_password(self, password):
        """
        Validate a password against the policy and check if it is compromised.
        """
        is_valid, message = self.policy_manager.validate(password)
        if not is_valid:
            return False, f"Policy validation failed: {message}"

        # Check against HIBP
        pwned_count = self.hibp_client.check_password(password)
        if pwned_count > 0:
            return False, f"Password is pwned and appears in {pwned_count} breaches."

        return True, "Password is valid"

    def hash_and_store_password(self, password):
        """
        Validate, check against HIBP, hash, and store a password.
        """
        is_valid, message = self.validate_password(password)
        if not is_valid:
            raise ValueError(f"Invalid password: {message}")
        
        hashed_password = self.hash_utils.hash_password(password)
        self.store_password("user", hashed_password)
        return hashed_password

    def validate_stored_password(self, stored_hash, password):
        """
        Verify a password against a stored hash.
        """
        return self.hash_utils.verify_password(stored_hash, password)

    def store_password(self, username=None, password_hash=None):
        """
        Store a hashed password in the database with an auto-incremented username.
        If no username is provided, generate one automatically (e.g., user1, user2).
        """
        try:
            db_connection = g.db  # Use the connection from `g`
            cursor = db_connection.cursor()

            # If no username is provided, generate the next available username
            if not username:
                cursor.execute("SELECT username FROM passwords WHERE username LIKE 'user%' ORDER BY id DESC LIMIT 1")
                last_username = cursor.fetchone()

                if last_username and last_username[0].startswith("user"):
                    # Extract the numeric part and increment
                    last_number = int(last_username[0][4:])  # Extract number after "user"
                    username = f"user{last_number + 1}"
                else:
                    # Default to "user1" if no previous user exists
                    username = "user1"

            # Insert the generated or provided username and password hash into the database
            cursor.execute(
                "INSERT INTO passwords (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
            db_connection.commit()
            return username  # Return the username for reference

        except Exception as e:
            # Handle database errors and log them
            raise RuntimeError("Failed to store password in the database") from e

