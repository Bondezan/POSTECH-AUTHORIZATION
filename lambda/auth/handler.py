from __future__ import annotations

import base64
import binascii
import json
import logging
import os
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs

from django.conf import settings


logger = logging.getLogger()
logger.setLevel(logging.INFO)

_MAX_BODY_BYTES = 16 * 1024
_DUMMY_PASSWORD_HASH = None
_CONFIGURED_SIGNING_KEY = None


@dataclass(frozen=True)
class AuthUser:
    id: int
    is_active: bool

    @property
    def pk(self) -> int:
        return self.id


class InvalidCredentials(Exception):
    pass


class InvalidRefreshToken(Exception):
    pass


class ServiceUnavailable(Exception):
    pass


def _response(
    status_code: int,
    payload: Optional[dict] = None,
    headers: Optional[dict] = None,
) -> dict:
    response_headers = {
        "Access-Control-Allow-Headers": "content-type",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        "Access-Control-Allow-Origin": "*",
        "Cache-Control": "no-store",
        "Content-Type": "application/json",
    }
    if headers:
        response_headers.update(headers)
    return {
        "statusCode": status_code,
        "headers": response_headers,
        "body": "" if payload is None else json.dumps(payload),
    }


def _request_data(event: dict) -> dict:
    body = event.get("body") or ""
    if not isinstance(body, str):
        raise ValueError("Request body must be text.")

    if event.get("isBase64Encoded"):
        try:
            body_bytes = base64.b64decode(body, validate=True)
            body = body_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError) as error:
            raise ValueError("Request body is not valid base64 UTF-8.") from error

    if len(body.encode("utf-8")) > _MAX_BODY_BYTES:
        raise OverflowError("Request body is too large.")

    headers = event.get("headers") or {}
    content_type = next(
        (value for key, value in headers.items() if key.lower() == "content-type"),
        "application/json",
    )
    media_type = content_type.split(";", maxsplit=1)[0].strip().lower()
    if media_type == "application/json":
        try:
            value = json.loads(body or "{}")
        except json.JSONDecodeError as error:
            raise ValueError("Request body is not valid JSON.") from error
        if not isinstance(value, dict):
            raise ValueError("Request body must be a JSON object.")
        return value

    if media_type == "application/x-www-form-urlencoded":
        return {
            key: values[-1]
            for key, values in parse_qs(body, keep_blank_values=True).items()
        }

    raise TypeError("Unsupported content type.")


def _configure_django(signing_key: str) -> None:
    global _CONFIGURED_SIGNING_KEY
    if settings.configured:
        if signing_key != _CONFIGURED_SIGNING_KEY:
            raise ServiceUnavailable(
                "JWT signing key changed while the Lambda container was warm."
            )
        return

    from datetime import timedelta

    settings.configure(
        INSTALLED_APPS=[
            "django.contrib.auth",
            "django.contrib.contenttypes",
        ],
        PASSWORD_HASHERS=[
            "django.contrib.auth.hashers.PBKDF2PasswordHasher",
            "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
            "django.contrib.auth.hashers.ScryptPasswordHasher",
            "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
            "django.contrib.auth.hashers.Argon2PasswordHasher",
        ],
        SECRET_KEY=signing_key,
        SIMPLE_JWT={
            "ACCESS_TOKEN_LIFETIME": timedelta(minutes=60),
            "REFRESH_TOKEN_LIFETIME": timedelta(days=1),
            "ROTATE_REFRESH_TOKENS": True,
            "BLACKLIST_AFTER_ROTATION": True,
            "ALGORITHM": "HS256",
            "SIGNING_KEY": signing_key,
            "USER_ID_FIELD": "id",
            "USER_ID_CLAIM": "user_id",
        },
        USE_TZ=True,
    )

    import django

    django.setup()
    _CONFIGURED_SIGNING_KEY = signing_key


def _load_secret(secret_arn: str) -> str:
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as error:
        logger.exception("AWS SDK is unavailable in the Lambda runtime.")
        raise ServiceUnavailable from error

    try:
        result = boto3.client("secretsmanager").get_secret_value(SecretId=secret_arn)
    except (BotoCoreError, ClientError) as error:
        logger.exception("Unable to retrieve an authentication secret.")
        raise ServiceUnavailable from error

    secret = result.get("SecretString")
    if not isinstance(secret, str) or not secret:
        logger.error("Authentication secret is empty or binary.")
        raise ServiceUnavailable
    return secret


def _find_user(username: str) -> Optional[dict]:
    try:
        import psycopg2
    except ImportError as error:
        logger.exception("PostgreSQL driver is unavailable in the Lambda runtime.")
        raise ServiceUnavailable from error

    try:
        secret_arn = os.environ["DATABASE_SECRET_ARN"]
        credentials = json.loads(_load_secret(secret_arn))
        if not isinstance(credentials, dict):
            raise ValueError("Database secret must contain a JSON object.")
        connection = psycopg2.connect(
            dbname=os.environ.get("DATABASE_NAME", "postech"),
            user=credentials["username"],
            password=credentials["password"],
            host=os.environ["DATABASE_HOST"],
            port=credentials.get("port", 5432),
            sslmode="require",
            connect_timeout=5,
        )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError, psycopg2.Error) as error:
        logger.exception("Unable to connect to the authentication database.")
        raise ServiceUnavailable from error

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, password, is_active
                FROM accounts_usermodel
                WHERE username = %s
                """,
                (username,),
            )
            row = cursor.fetchone()
    except psycopg2.Error as error:
        logger.exception("Unable to read the authentication user.")
        raise ServiceUnavailable from error
    finally:
        connection.close()

    if row is None:
        return None
    return {"id": row[0], "password": row[1], "is_active": row[2]}


def _dummy_password_hash() -> str:
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        from django.contrib.auth.hashers import make_password

        _DUMMY_PASSWORD_HASH = make_password("postech-invalid-login")
    return _DUMMY_PASSWORD_HASH


def _obtain_tokens(username: str, password: str) -> dict:
    from django.contrib.auth.hashers import check_password
    from rest_framework_simplejwt.tokens import RefreshToken

    user = _find_user(username)
    password_matches = check_password(
        password,
        user["password"] if user else _dummy_password_hash(),
    )
    if user is None or not password_matches or not user["is_active"]:
        raise InvalidCredentials

    refresh = RefreshToken.for_user(AuthUser(id=user["id"], is_active=True))
    return {"access": str(refresh.access_token), "refresh": str(refresh)}


def _refresh_tokens(encoded_refresh: str) -> dict:
    from rest_framework_simplejwt.exceptions import TokenError
    from rest_framework_simplejwt.settings import api_settings
    from rest_framework_simplejwt.tokens import RefreshToken

    try:
        refresh = RefreshToken(encoded_refresh)
        response = {"access": str(refresh.access_token)}
        if api_settings.ROTATE_REFRESH_TOKENS:
            if api_settings.BLACKLIST_AFTER_ROTATION:
                try:
                    refresh.blacklist()
                except AttributeError:
                    pass
            refresh.set_jti()
            refresh.set_exp()
            refresh.set_iat()
            response["refresh"] = str(refresh)
        return response
    except TokenError as error:
        raise InvalidRefreshToken from error


def _required_text(
    data: dict,
    field: str,
    trim_whitespace: bool = True,
) -> tuple[Optional[str], Optional[dict]]:
    if field not in data:
        return None, {field: ["This field is required."]}
    value = data[field]
    if not isinstance(value, str):
        return None, {field: ["Not a valid string."]}
    if trim_whitespace:
        value = value.strip()
    if not value:
        return None, {field: ["This field may not be blank."]}
    return value, None


def lambda_handler(event: dict, context: object) -> dict:
    path = event.get("rawPath", "")
    method = (
        event.get("requestContext", {})
        .get("http", {})
        .get("method", "")
        .upper()
    )
    normalized_path = path.rstrip("/") or "/"

    if normalized_path == "/api/health":
        if method == "GET":
            return _response(200, {"status": "ok"})
        return _response(
            405,
            {"detail": "Method not allowed."},
            {"Allow": "GET,OPTIONS"},
        )
    if method == "OPTIONS":
        return _response(204)

    if normalized_path not in {"/api/token", "/api/token/refresh"}:
        return _response(404, {"detail": "Not found."})
    if method != "POST":
        return _response(
            405,
            {"detail": "Method not allowed."},
            {"Allow": "POST,OPTIONS"},
        )

    try:
        data = _request_data(event)
    except OverflowError:
        return _response(413, {"detail": "Request body is too large."})
    except TypeError:
        return _response(415, {"detail": "Unsupported content type."})
    except ValueError:
        return _response(400, {"detail": "Invalid request body."})

    try:
        signing_key_arn = os.environ["JWT_SECRET_ARN"]
        signing_key = _load_secret(signing_key_arn)
        _configure_django(signing_key)

        if normalized_path == "/api/token":
            username, error = _required_text(data, "username")
            if error:
                return _response(400, error)
            password, error = _required_text(
                data,
                "password",
                trim_whitespace=False,
            )
            if error:
                return _response(400, error)
            return _response(200, _obtain_tokens(username, password))

        refresh, error = _required_text(data, "refresh")
        if error:
            return _response(400, error)
        return _response(200, _refresh_tokens(refresh))
    except InvalidCredentials:
        return _response(
            401,
            {
                "detail": "No active account found with the given credentials",
                "code": "no_active_account",
            },
        )
    except InvalidRefreshToken:
        return _response(
            401,
            {"detail": "Token is invalid or expired", "code": "token_not_valid"},
        )
    except KeyError:
        logger.exception("Required authentication configuration is missing.")
        return _response(503, {"detail": "Authentication service unavailable."})
    except ServiceUnavailable:
        return _response(503, {"detail": "Authentication service unavailable."})
