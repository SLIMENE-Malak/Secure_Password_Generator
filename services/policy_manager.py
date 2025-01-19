from flask import g

class PolicyManager:
    def __init__(self):
        pass

    def get_policy(self):
        """
        Retrieve the password policy from the database.
        """
        db_connection = g.db  # Get the connection from Flask's `g`
        cursor = db_connection.cursor()
        cursor.execute("SELECT * FROM policy WHERE id = 1")
        policy = cursor.fetchone()
        if not policy:
            raise ValueError("Password policy not found in the database.")
        return dict(policy)

    def validate(self, password):
        """
        Validate a password against the current policy.
        """
        policy = self.get_policy()
        if len(password) < policy["min_length"]:
            return False, f"Password must be at least {policy['min_length']} characters long."
        if policy["require_uppercase"] and not any(c.isupper() for c in password):
            return False, "Password must contain at least one uppercase letter."
        if policy["require_lowercase"] and not any(c.islower() for c in password):
            return False, "Password must contain at least one lowercase letter."
        if policy["require_numbers"] and not any(c.isdigit() for c in password):
            return False, "Password must contain at least one number."
        if policy["require_special"] and not any(c in policy["special_characters"] for c in password):
            return False, f"Password must contain at least one special character: {policy['special_characters']}."
        return True, "Password is valid."

    def update_policy(self, min_length=None, require_uppercase=None, require_lowercase=None,
                      require_numbers=None, require_special=None, special_characters=None):
        """
        Update the password policy in the database.
        Only the fields that are passed as arguments will be updated.
        """
        db_connection = g.db  # Get the connection from Flask's `g`
        cursor = db_connection.cursor()

        # Create a dictionary to hold the values to be updated
        updates = {}

        if min_length is not None:
            updates["min_length"] = min_length
        if require_uppercase is not None:
            updates["require_uppercase"] = require_uppercase
        if require_lowercase is not None:
            updates["require_lowercase"] = require_lowercase
        if require_numbers is not None:
            updates["require_numbers"] = require_numbers
        if require_special is not None:
            updates["require_special"] = require_special
        if special_characters is not None:
            updates["special_characters"] = special_characters

        if not updates:
            raise ValueError("No policy parameters were provided to update.")

        # Construct the SQL query dynamically based on which fields are being updated
        set_clause = ", ".join([f"{key} = ?" for key in updates.keys()])
        values = list(updates.values())

        # Execute the update query
        cursor.execute(f"UPDATE policy SET {set_clause} WHERE id = 1", values)
        db_connection.commit()

        return "Password policy updated successfully."
