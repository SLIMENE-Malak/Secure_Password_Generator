"""
import hashlib
import os
import binascii

class HashUtils:
    def __init__(self):
        # No need for PasswordHasher as we are using SHA-1
        pass

    def hash_password(self, password):
        # Generate a random salt (16 bytes)
        salt = os.urandom(16)
        # Hash the password with the salt using SHA-1
        password_hash = hashlib.sha1(salt + password.encode('utf-8')).hexdigest()
        # Combine salt and hash for storage
        salt_hex = binascii.hexlify(salt).decode('utf-8')
        return f"{salt_hex}${password_hash}"

    def verify_password(self, hashed_password, password):
        # Split the stored hash into salt and hash components
        salt_hex, stored_hash = hashed_password.split('$')
        salt = binascii.unhexlify(salt_hex)
        # Hash the provided password with the same salt
        password_hash = hashlib.sha1(salt + password.encode('utf-8')).hexdigest()
        # Compare the hashed password with the stored hash
        return password_hash == stored_hash
"""
from argon2 import PasswordHasher, exceptions

class HashUtils:
    def __init__(self):
        self.ph = PasswordHasher()

    def hash_password(self, password):
        return self.ph.hash(password)

    def verify_password(self, hashed_password, password):
        try:
            return self.ph.verify(hashed_password, password)
        except exceptions.VerifyMismatchError:
            return False
