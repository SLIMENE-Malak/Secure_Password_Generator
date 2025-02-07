import logging
from argon2 import PasswordHasher, exceptions

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)

class HashUtils:
    def __init__(
        self,
        time_cost: int = 2,
        memory_cost: int = 102400,
        parallelism: int = 8,
        hash_len: int = 16,
        salt_len: int = 16
    ):
        """
        Initialize the PasswordHasher with configurable parameters.
        
        Args:
            time_cost (int): The time cost factor.
            memory_cost (int): The memory cost in kibibytes.
            parallelism (int): The number of parallel threads.
            hash_len (int): The length of the produced hash.
            salt_len (int): The length of the salt.
        """
        self.ph = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len
        )

    def hash_password(self, password: str) -> str:
        """
        Hash the provided password using Argon2.
        
        Args:
            password (str): The plain-text password.
        
        Returns:
            str: The resulting hashed password.
            
        Raises:
            Exception: Propagates any error encountered during hashing.
        """
        try:
            hashed = self.ph.hash(password)
            logger.info("Password hashed successfully.")
            return hashed
        except Exception as e:
            logger.error("Error while hashing password: %s", e)
            raise

    def verify_password(self, hashed_password: str, password: str) -> bool:
        """
        Verify a plain-text password against the stored hash.
        
        Args:
            hashed_password (str): The stored password hash.
            password (str): The plain-text password to verify.
        
        Returns:
            bool: True if the password matches the hash; otherwise False.
        """
        try:
            result = self.ph.verify(hashed_password, password)
            # Optionally, check if the hash is outdated.
            if self.ph.check_needs_rehash(hashed_password):
                logger.info("Password hash is outdated and should be rehashed.")
            return result
        except exceptions.VerifyMismatchError:
            logger.warning("Password verification failed: mismatch.")
            return False
        except Exception as e:
            logger.error("Error during password verification: %s", e)
            return False
