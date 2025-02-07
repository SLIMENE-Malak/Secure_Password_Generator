from flask import g
import logging

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)

class PolicyManager:
    def __init__(self):
        self.allowed_policy_keys = {
            "min_length": int,
            "require_uppercase": bool,
            "require_lowercase": bool,
            "require_numbers": bool,
            "require_special": bool,
            "special_characters": str
        }

    def get_policy(self):
        """
        Retrieve the password policy from the database.

        Returns:
            dict: A dictionary containing the password policy.

        Raises:
            ValueError: If the policy is not found.
        """
        db_connection = g.db 
        cursor = db_connection.cursor()
        cursor.execute("SELECT * FROM policy WHERE id = 1")
        policy = cursor.fetchone()
        if not policy:
            logger.error("Password policy not found in the database.")
            raise ValueError("Password policy not found in the database.")
        
        policy_dict = dict(policy)
        logger.info("Retrieved policy: %s", policy_dict)
        return policy_dict

    def validate(self, password):
        """
        Validate a password against the current policy.

        Args:
            password (str): The password to validate.

        Returns:
            tuple: (bool, message) where the boolean indicates validity.
        """
        policy = self.get_policy()
        min_length = policy.get("min_length", 0)
        if len(password) < min_length:
            return False, f"Password must be at least {min_length} characters long."
        if policy.get("require_uppercase") and not any(c.isupper() for c in password):
            return False, "Password must contain at least one uppercase letter."
        if policy.get("require_lowercase") and not any(c.islower() for c in password):
            return False, "Password must contain at least one lowercase letter."
        if policy.get("require_numbers") and not any(c.isdigit() for c in password):
            return False, "Password must contain at least one number."
        if policy.get("require_special"):
            special_chars = policy.get("special_characters", "")
            if not special_chars:
                return False, "Password policy requires special characters but none are defined."
            if not any(c in special_chars for c in password):
                return False, f"Password must contain at least one special character: {special_chars}."
        return True, "Password is valid."

    def update_policy(self, **kwargs):
        """
        Update the password policy in the database.
        Only the allowed fields will be updated.
        
        Allowed keys: min_length, require_uppercase, require_lowercase, require_numbers,
                      require_special, special_characters.

        Args:
            **kwargs: Keyword arguments representing policy fields to update.

        Returns:
            str: A success message.

        Raises:
            ValueError: If no valid policy parameters are provided or if type conversion fails.
            RuntimeError: If the database update fails.
        """
        db_connection = g.db  
        cursor = db_connection.cursor()

        updates = {}
        for key, expected_type in self.allowed_policy_keys.items():
            if key in kwargs and kwargs[key] is not None:
                value = kwargs[key]
                try:
                    # boolean types: if the value is not already a bool -> convert from string/int.
                    if expected_type == bool and not isinstance(value, bool):
                        if isinstance(value, str):
                            if value.lower() in ['true', '1']:
                                value = True
                            elif value.lower() in ['false', '0']:
                                value = False
                            else:
                                raise ValueError(f"Invalid boolean value for {key}: {value}")
                        else:
                            value = bool(value)
                    else:
                        value = expected_type(value)
                except (ValueError, TypeError) as e:
                    logger.error("Invalid type for %s: %s", key, e)
                    raise ValueError(f"Invalid value for {key}: {value}") from e

                updates[key] = value

        if not updates:
            raise ValueError("No valid policy parameters were provided to update.")

        set_clause = ", ".join([f"{key} = ?" for key in updates.keys()])
        values = list(updates.values())

        try:
            cursor.execute(f"UPDATE policy SET {set_clause} WHERE id = 1", values)
            db_connection.commit()
            logger.info("Password policy updated successfully with changes: %s", updates)
        except Exception as e:
            logger.error("Failed to update password policy: %s", e)
            raise RuntimeError("Failed to update password policy") from e

        return "Password policy updated successfully."
