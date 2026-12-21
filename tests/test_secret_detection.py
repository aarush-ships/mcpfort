import unittest

from mcpfort.config_wrap import SECRET_KEY_RE


class SecretKeyNameTests(unittest.TestCase):
    def test_secret_names_are_detected(self) -> None:
        for name in (
            "API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "GITHUB_PAT", "AWS_SECRET_ACCESS_KEY",
            "DB_PASSWORD", "DATABASE_URL", "SENTRY_DSN", "AUTH", "GOOGLE_CREDENTIALS",
            "APIKEY", "apiKey", "authToken", "clientSecret", "SECRET_KEY_2", "x-api-key",
        ):
            with self.subTest(name=name):
                self.assertTrue(SECRET_KEY_RE.search(name))

    def test_ordinary_names_are_not_secrets(self) -> None:
        for name in (
            "PATH", "NODE_PATH", "PYTHONPATH", "API_BASE_URL", "API_VERSION", "LOG_LEVEL",
            "AUTHOR", "KEYBOARD_LAYOUT", "MONKEY_MODE", "HOME", "PATHEXT", "PATTERN",
        ):
            with self.subTest(name=name):
                self.assertFalse(SECRET_KEY_RE.search(name))


if __name__ == "__main__":
    unittest.main()
