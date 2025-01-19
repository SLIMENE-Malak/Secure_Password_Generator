import hashlib
import requests

class HIBPClient:
    def __init__(self):
        self.api_url = "https://api.pwnedpasswords.com/range/"

    def check_password(self, password):
        """
        Check if a password is pwned using the HIBP API.
        """
        # Hash the password using SHA-1
        sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix = sha1_hash[:5]  # First 5 characters of the hash
        suffix = sha1_hash[5:]  # Remaining characters of the hash

        # Query the HIBP API
        response = requests.get(f"{self.api_url}{prefix}")
        if response.status_code != 200:
            raise Exception(f"HIBP API Error: {response.status_code}")

        # Check if the suffix is in the response
        hashes = response.text.splitlines()
        for line in hashes:
            hash_suffix, count = line.split(":")
            if hash_suffix == suffix:
                return int(count)  # Password is pwned

        return 0  # Password is not pwned
