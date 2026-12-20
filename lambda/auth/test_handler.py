import json
import os
import sys
import unittest
from types import ModuleType
from unittest.mock import Mock, patch

import handler


SIGNING_KEY = "test-signing-key-for-simplejwt-compatibility"


def make_event(path, method="POST", body=None, headers=None):
    return {
        "rawPath": path,
        "requestContext": {"http": {"method": method}},
        "headers": headers or {"content-type": "application/json"},
        "body": json.dumps(body) if body is not None else "",
        "isBase64Encoded": False,
    }


def response_body(response):
    return json.loads(response["body"]) if response["body"] else None


class AuthenticationHandlerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        handler._configure_django(SIGNING_KEY)

    def setUp(self):
        from django.contrib.auth.hashers import make_password

        self.user = {
            "id": 41,
            "password": make_password("senha-correta"),
            "is_active": True,
        }
        self.secret_patch = patch.object(
            handler,
            "_load_secret",
            return_value=SIGNING_KEY,
        )
        self.secret_patch.start()
        self.addCleanup(self.secret_patch.stop)
        self.environment_patch = patch.dict(
            os.environ,
            {"JWT_SECRET_ARN": "arn:aws:secretsmanager:local:jwt"},
        )
        self.environment_patch.start()
        self.addCleanup(self.environment_patch.stop)

    def test_health_is_public(self):
        response = handler.lambda_handler(make_event("/api/health/", "GET"), None)

        self.assertEqual(response["statusCode"], 200)
        self.assertEqual(response_body(response), {"status": "ok"})

    def test_database_host_comes_from_environment(self):
        cursor = Mock()
        cursor.fetchone.return_value = None
        cursor_context = Mock()
        cursor_context.__enter__ = Mock(return_value=cursor)
        cursor_context.__exit__ = Mock(return_value=False)
        connection = Mock()
        connection.cursor.return_value = cursor_context
        psycopg2 = ModuleType("psycopg2")
        psycopg2.Error = RuntimeError
        psycopg2.connect = Mock(return_value=connection)

        with patch.dict(
            os.environ,
            {
                "DATABASE_NAME": "postech",
                "DATABASE_HOST": "db.example.internal",
                "DATABASE_SECRET_ARN": "arn:aws:secretsmanager:local:database",
            },
        ):
            with patch.dict(sys.modules, {"psycopg2": psycopg2}):
                with patch.object(
                    handler,
                    "_load_secret",
                    return_value=json.dumps(
                        {"username": "db-user", "password": "db-password"},
                    ),
                ):
                    result = handler._find_user("atendente")

        self.assertIsNone(result)
        psycopg2.connect.assert_called_once_with(
            dbname="postech",
            user="db-user",
            password="db-password",
            host="db.example.internal",
            port=5432,
            sslmode="require",
            connect_timeout=5,
        )

    @patch.object(handler, "_find_user")
    def test_login_returns_simplejwt_compatible_access_and_refresh(self, find_user):
        from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

        find_user.return_value = self.user
        response = handler.lambda_handler(
            make_event(
                "/api/token/",
                body={"username": "atendente", "password": "senha-correta"},
            ),
            None,
        )

        self.assertEqual(response["statusCode"], 200)
        payload = response_body(response)
        self.assertEqual(set(payload), {"access", "refresh"})
        self.assertEqual(str(AccessToken(payload["access"])["user_id"]), "41")
        self.assertEqual(str(RefreshToken(payload["refresh"])["user_id"]), "41")

    @patch.object(handler, "_find_user")
    def test_login_preserves_password_whitespace(self, find_user):
        from django.contrib.auth.hashers import make_password

        user = {**self.user, "password": make_password(" senha-correta ")}
        find_user.return_value = user
        response = handler.lambda_handler(
            make_event(
                "/api/token/",
                body={"username": "atendente", "password": " senha-correta "},
            ),
            None,
        )

        self.assertEqual(response["statusCode"], 200)

    @patch.object(handler, "_find_user")
    def test_login_rejects_bad_password_and_inactive_user(self, find_user):
        find_user.return_value = self.user
        wrong_password = handler.lambda_handler(
            make_event(
                "/api/token",
                body={"username": "atendente", "password": "incorreta"},
            ),
            None,
        )
        self.assertEqual(wrong_password["statusCode"], 401)

        find_user.return_value = {**self.user, "is_active": False}
        inactive_user = handler.lambda_handler(
            make_event(
                "/api/token",
                body={"username": "atendente", "password": "senha-correta"},
            ),
            None,
        )
        self.assertEqual(inactive_user["statusCode"], 401)
        self.assertEqual(
            response_body(inactive_user)["code"],
            "no_active_account",
        )

    @patch.object(handler, "_find_user")
    def test_refresh_rotates_refresh_token_and_returns_access(self, find_user):
        from rest_framework_simplejwt.tokens import AccessToken

        find_user.return_value = self.user
        login = response_body(
            handler.lambda_handler(
                make_event(
                    "/api/token/",
                    body={"username": "atendente", "password": "senha-correta"},
                ),
                None,
            ),
        )

        response = handler.lambda_handler(
            make_event(
                "/api/token/refresh/",
                body={"refresh": login["refresh"]},
            ),
            None,
        )

        self.assertEqual(response["statusCode"], 200)
        payload = response_body(response)
        self.assertEqual(set(payload), {"access", "refresh"})
        self.assertEqual(str(AccessToken(payload["access"])["user_id"]), "41")
        self.assertNotEqual(payload["refresh"], login["refresh"])

    def test_refresh_rejects_invalid_token(self):
        response = handler.lambda_handler(
            make_event(
                "/api/token/refresh/",
                body={"refresh": "not-a-jwt"},
            ),
            None,
        )

        self.assertEqual(response["statusCode"], 401)
        self.assertEqual(
            response_body(response)["code"],
            "token_not_valid",
        )

    def test_required_login_fields_are_reported(self):
        response = handler.lambda_handler(
            make_event("/api/token/", body={"username": "atendente"}),
            None,
        )

        self.assertEqual(response["statusCode"], 400)
        self.assertIn("password", response_body(response))

    def test_form_encoded_login_is_supported(self):
        from urllib.parse import urlencode

        from rest_framework_simplejwt.tokens import RefreshToken

        with patch.object(handler, "_find_user", return_value=self.user):
            response = handler.lambda_handler(
                {
                    **make_event("/api/token/"),
                    "headers": {"content-type": "application/x-www-form-urlencoded"},
                    "body": urlencode(
                        {"username": "atendente", "password": "senha-correta"},
                    ),
                },
                None,
            )

        self.assertEqual(response["statusCode"], 200)
        self.assertIsInstance(
            RefreshToken(response_body(response)["refresh"]),
            RefreshToken,
        )

    def test_oversized_request_body_is_rejected(self):
        response = handler.lambda_handler(
            make_event(
                "/api/token/",
                body={"username": "a", "password": "x" * (16 * 1024)},
            ),
            None,
        )

        self.assertEqual(response["statusCode"], 413)


if __name__ == "__main__":
    unittest.main()
