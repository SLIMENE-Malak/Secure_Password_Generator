import random
import string
import logging
from utils.hash_utils import HashUtils
from services.policy_manager import PolicyManager
from services.hibp_client import HIBPClient
from flask import g

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)

class PasswordManager:
    def __init__(self):
        self.hash_utils = HashUtils()
        self.policy_manager = PolicyManager()
        self.hibp_client = HIBPClient()

    def _generate_candidate_password(self, policy):
        """
        Generate a candidate password based on the given policy.
        This method does not check against HIBP or store the password.
        
        Args:
            policy (dict): The password policy settings.
        
        Returns:
            str: A candidate password string.
        
        Raises:
            ValueError: If the policy does not allow any characters.
        """
        allowed_chars = (
            (string.ascii_uppercase if policy.get("require_uppercase") else "") +
            (string.ascii_lowercase if policy.get("require_lowercase") else "") +
            (string.digits if policy.get("require_numbers") else "") +
            (policy.get("special_characters", "") if policy.get("require_special") else "")
        )
        if not allowed_chars:
            raise ValueError("Password policy allows no characters.")

        password_chars = []
        if policy.get("require_uppercase"):
            password_chars.append(random.choice(string.ascii_uppercase))
        if policy.get("require_lowercase"):
            password_chars.append(random.choice(string.ascii_lowercase))
        if policy.get("require_numbers"):
            password_chars.append(random.choice(string.digits))
        if policy.get("require_special"):
            special_chars = policy.get("special_characters", "")
            if not special_chars:
                raise ValueError("No special characters defined in the policy.")
            password_chars.append(random.choice(special_chars))

        min_length = policy.get("min_length", len(password_chars))
        remaining_length = max(min_length, len(password_chars)) - len(password_chars)

        password_chars.extend(random.choice(allowed_chars) for _ in range(remaining_length))

        random.shuffle(password_chars)
        return ''.join(password_chars)

    def generate_password(self):
        """
        Generate a password that adheres to the current policy and is not pwned.
        The generated password is hashed and stored in the database.
        
        Returns:
            str: The generated secure password.
        
        Raises:
            RuntimeError: If a secure password cannot be generated after several attempts.
        """
        policy = self.policy_manager.get_policy()
        max_attempts = 10 
        attempts = 0
        candidate = None

        while attempts < max_attempts:
            candidate = self._generate_candidate_password(policy)
            pwned_count = self.hibp_client.check_password(candidate)
            if pwned_count == 0:
                break
            else:
                logger.info("Candidate password found in HIBP (count: %s), regenerating.", pwned_count)
            attempts += 1

        if attempts == max_attempts:
            raise RuntimeError("Failed to generate a secure password that is not pwned after several attempts.")

        hashed_password = self.hash_utils.hash_password(candidate)
        
        self.store_password(username=None, password_hash=hashed_password)
        return candidate

    def validate_password(self, password):
        """
        Validate a password against the current policy and HIBP database.
        
        Args:
            password (str): The password to validate.
        
        Returns:
            tuple: (bool, message) where bool indicates validity.
        """
        is_valid, message = self.policy_manager.validate(password)
        if not is_valid:
            return False, f"Policy validation failed: {message}"

        pwned_count = self.hibp_client.check_password(password)
        if pwned_count > 0:
            return False, f"Password is pwned and appears in {pwned_count} breaches."

        return True, "Password is valid"

    def hash_and_store_password(self, password):
        """
        Validate, check against HIBP, hash, and store a password.
        
        Args:
            password (str): The password to hash and store.
        
        Returns:
            str: The hashed password.
        
        Raises:
            ValueError: If the password fails validation.
        """
        is_valid, message = self.validate_password(password)
        if not is_valid:
            raise ValueError(f"Invalid password: {message}")

        hashed_password = self.hash_utils.hash_password(password)
        self.store_password(username=None, password_hash=hashed_password)
        return hashed_password

    def validate_stored_password(self, stored_hash, password):
        """
        Verify a password against a stored hash.
        
        Args:
            stored_hash (str): The stored password hash.
            password (str): The plaintext password to verify.
        
        Returns:
            bool: True if the password matches the stored hash, else False.
        """
        return self.hash_utils.verify_password(stored_hash, password)

    def store_password(self, username=None, password_hash=None):
        """
        Store a hashed password in the database, auto-generating a username if necessary.
        
        Args:
            username (str, optional): The username. If None, one is auto-generated.
            password_hash (str): The hashed password.
        
        Returns:
            str: The username associated with the stored password.
        
        Raises:
            RuntimeError: If storing the password fails.
        """
        try:
            db_connection = g.db  
            cursor = db_connection.cursor()
            if not username:
                # Retrieve the last auto-generated username.
                cursor.execute("SELECT username FROM passwords WHERE username LIKE 'user%' ORDER BY id DESC LIMIT 1")
                row = cursor.fetchone()
                if row and row[0].startswith("user"):
                    suffix = row[0][4:]
                    # If the suffix is not numeric or empty, default to 0.
                    if suffix.isdigit():
                        last_number = int(suffix)
                    else:
                        last_number = 0
                    username = f"user{last_number + 1}"
                else:
                    username = "user1"
            cursor.execute(
                "INSERT INTO passwords (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
            db_connection.commit()
            return username  
        except Exception as e:
            logger.error("Failed to store password in the database: %s", e)
            raise RuntimeError("Failed to store password in the database") from e
