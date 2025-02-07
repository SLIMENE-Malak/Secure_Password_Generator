import unittest
import hashlib
from unittest.mock import patch
from services.hibp_client import HIBPClient

class TestHIBPIntegration(unittest.TestCase):

    def setUp(self):
        self.hibp_client = HIBPClient()

    @patch('services.hibp_client.requests.get')
    def test_check_password_compromised(self, mock_get):
        compromised_password = "12345"
        # Compute the SHA-1 hash parts for the given password.
        sha1_hash = hashlib.sha1(compromised_password.encode('utf-8')).hexdigest().upper()
        suffix = sha1_hash[5:]
        # Create a mock response that includes the matching hash suffix.
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = f"{suffix}:12345\nABCDEF:67890\n"

        pwned_count = self.hibp_client.check_password(compromised_password)
        self.assertEqual(pwned_count, 12345)

    @patch('services.hibp_client.requests.get')
    def test_check_password_not_compromised(self, mock_get):
        non_compromised_password = "Wxcvbn@123456*"
        # Return some data that does not contain the expected hash suffix.
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = "ABCDEF:100\n123456:200\n"

        pwned_count = self.hibp_client.check_password(non_compromised_password)
        self.assertEqual(pwned_count, 0)

if __name__ == "__main__":
    unittest.main()
