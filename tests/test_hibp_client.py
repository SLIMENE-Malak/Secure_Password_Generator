import unittest
from services.hibp_client import HIBPClient
from unittest.mock import patch

class TestHIBPIntegration(unittest.TestCase):

    def setUp(self):
        # Initialize HIBPClient
        self.hibp_client = HIBPClient()

    @patch('services.hibp_client.requests.get')
    def test_check_password_compromised(self, mock_get):
        # Simulate a compromised password using mock
        compromised_password = "12345"

        # Mock the response from the HIBP API to simulate a compromised password
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = "123456:12345\n123457:67890\n"  # Simulate the HIBP response with the hash suffix matching

        # Call the method and check if it returns the correct pwned count
        pwned_count = self.hibp_client.check_password(compromised_password)

        # Assert that the password is compromised (appears in the response)
        self.assertEqual(pwned_count, 12345)

    @patch('services.hibp_client.requests.get')
    def test_check_password_not_compromised(self, mock_get):
        # Simulate a non-compromised password using mock
        non_compromised_password = "SecurePassword123!"

        # Mock the response from the HIBP API to simulate a non-compromised password
        mock_get.return_value.status_code = 200
        mock_get.return_value.text = ""  # No compromised passwords in response

        # Call the method and check if it returns the correct pwned count
        pwned_count = self.hibp_client.check_password(non_compromised_password)

        # Assert that the password is not compromised
        self.assertEqual(pwned_count, 0)

if __name__ == "__main__":
    unittest.main()
