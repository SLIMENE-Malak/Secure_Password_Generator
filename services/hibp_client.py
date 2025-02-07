import hashlib
import requests
import logging
from requests.exceptions import RequestException
from functools import lru_cache

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)

class HIBPClient:
    def __init__(self, api_url="https://api.pwnedpasswords.com/range/", timeout=5):
        """
        Initialize the HIBP client with the API URL and a request timeout.
        """
        self.api_url = api_url
        self.timeout = timeout

    def check_password(self, password):
        """
        Check if a password is pwned using the HIBP API.
        
        Args:
            password (str): The password to check.
        
        Returns:
            int: The number of times the password was found in breaches (0 if not found).
        
        Raises:
            Exception: If the API call fails.
        """
       
        sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]

        response_text = self._get_prefix_data(prefix)
        return self._parse_response(response_text, suffix)

    @lru_cache(maxsize=128)
    def _get_prefix_data(self, prefix):
        """
        Retrieve raw data for a given hash prefix from the HIBP API.
        The result is cached to avoid repeated API calls for the same prefix.
        
        Args:
            prefix (str): The first 5 characters of the SHA-1 hash.
        
        Returns:
            str: The API response text.
        
        Raises:
            Exception: If the API call fails or returns an error status.
        """
        url = f"{self.api_url}{prefix}"
        try:
            response = requests.get(url, timeout=self.timeout)
        except RequestException as e:
            logger.error("Error fetching data from HIBP for prefix %s: %s", prefix, e)
            raise Exception("HIBP API request failed") from e

        if response.status_code != 200:
            logger.error("HIBP API returned status code %s for prefix %s", response.status_code, prefix)
            raise Exception(f"HIBP API Error: {response.status_code}")

        return response.text

    def _parse_response(self, response_text, target_suffix):
        """
        Parse the HIBP API response text to find if the target suffix is present.
        
        Args:
            response_text (str): The raw response text from the API.
            target_suffix (str): The SHA-1 hash suffix to look for.
        
        Returns:
            int: The breach count if found, otherwise 0.
        """
        for line in response_text.splitlines():
            if not line.strip():
                continue

            # Each line should be of the format: "<hash_suffix>:<count>"
            parts = line.split(":", 1)
            if len(parts) != 2:
                logger.warning("Unexpected line format in HIBP response: %s", line)
                continue

            hash_suffix, count_str = parts
            if hash_suffix.strip() == target_suffix:
                try:
                    return int(count_str.strip())
                except ValueError:
                    logger.warning("Non-integer breach count in HIBP response: %s", count_str)
                    return 0
        return 0
