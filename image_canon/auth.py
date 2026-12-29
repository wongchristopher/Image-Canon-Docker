"""Private storage and coordinated renewal of the Canon session."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

from .filesystem import atomic_write, directory, file_lock, read_file

DEFAULT_REGION = "eu-west-1"
USER_COOKIE = "ihub.user.v0"
BUCKET_COOKIE = "ihub.iHubBucketInfo.v0"


class AuthError(RuntimeError):
    """Interactive login is required or the local credential file is unsafe."""


@dataclass
class Auth:
    path: Path
    user: dict = field(repr=False)
    cookies: list = field(default_factory=list, repr=False)
    bucket: dict = field(
        default_factory=lambda: {"region_code": DEFAULT_REGION}, repr=False
    )
    saved_at: str | None = None
    generation: str | None = None

    def _save(self, fd):
        user = normalize_user(self.user)
        payload = {
            "version": 2,
            "saved_at": _now_iso(),
            "user": user,
            "cookies": normalize_cookies(self.cookies),
            "bucket": self.bucket,
            "generation": secrets.token_hex(12),
        }
        atomic_write(
            fd, self.path.name, json.dumps(payload, separators=(",", ":")).encode()
        )
        self.saved_at = payload["saved_at"]
        self.generation = payload["generation"]

    def save(self):
        try:
            with directory(self.path.parent, create=True) as fd:
                with file_lock(fd, self.path.name + ".lock", blocking=True):
                    self._save(fd)
        except (OSError, ValueError):
            raise AuthError("Could not safely save the credential file") from None


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def jwt_payload(id_token):
    """Read expiry for scheduling. Canon and AWS validate the token."""
    try:
        _, payload, _ = id_token.split(".")
        decoded = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
        if not isinstance(decoded, dict):
            raise ValueError
        return decoded
    except (AttributeError, TypeError, ValueError, OverflowError):
        raise AuthError("Invalid ID token. Run interactive login") from None


def id_token_expiry_ms(id_token):
    try:
        return int(jwt_payload(id_token).get("exp", 0) * 1000)
    except (TypeError, ValueError, OverflowError):
        raise AuthError("Invalid token expiry") from None


def needs_refresh(auth, skew_ms=5 * 60 * 1000):
    expiry = id_token_expiry_ms(auth.user["idToken"]) or auth.user.get(
        "token_timeStamp", 0
    )
    expiration = auth.user.get("Credentials", {}).get("Expiration")
    if expiration:
        try:
            sts_expiry = int(
                datetime.fromisoformat(expiration.replace("Z", "+00:00")).timestamp()
                * 1000
            )
            expiry = min(expiry, sts_expiry)
        except (ValueError, OverflowError, OSError):
            return True
    return time.time() * 1000 + skew_ms >= expiry


def _cookie_json(cookies, name):
    for cookie in cookies:
        if cookie["name"] != name:
            continue
        try:
            value = json.loads(unquote(cookie["value"]))
            if isinstance(value, dict):
                return value
        except ValueError:
            continue
    return None


def normalize_cookies(cookies):
    if not isinstance(cookies, list):
        # v1 omitted scoping attributes. Do not infer a network cookie scope.
        return []
    result = []
    for cookie in cookies:
        if not isinstance(cookie, dict) or cookie.get("name") != USER_COOKIE:
            continue
        if cookie.get("domain") not in (
            "ihub.image.canon",
            "prd-fe-api.ihub.image.canon",
            ".ihub.image.canon",
            ".image.canon",
        ):
            continue
        if not all(isinstance(cookie.get(key), str) for key in ("value", "path")):
            continue
        if not isinstance(cookie.get("expires"), (int, float)):
            continue
        result.append(
            {
                key: cookie[key]
                for key in (
                    "name",
                    "value",
                    "domain",
                    "path",
                    "expires",
                    "secure",
                    "httpOnly",
                    "sameSite",
                    "partitionKey",
                )
                if key in cookie
            }
        )
    return result


def refresh_cookie_header(auth):
    host = "prd-fe-api.ihub.image.canon"
    request_path = "/refreshTokenWeb"
    matches = []
    for cookie in normalize_cookies(auth.cookies):
        domain = cookie["domain"]
        path = cookie["path"]
        if domain != host and not (domain.startswith(".") and host.endswith(domain)):
            continue
        if not path.startswith("/") or not (
            request_path == path or request_path.startswith(path.rstrip("/") + "/")
        ):
            continue
        expires = cookie["expires"]
        if not (expires == -1 or expires > time.time()) or cookie.get("partitionKey"):
            continue
        if re.fullmatch(
            r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+", cookie["value"]
        ):
            matches.append((path, cookie["value"]))
    return "; ".join(
        f"{USER_COOKIE}={value}"
        for _, value in sorted(matches, key=lambda pair: -len(pair[0]))
    )


def normalize_user(user):
    if not isinstance(user, dict) or not isinstance(user.get("idToken"), str):
        raise AuthError("Credential file is missing an ID token")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32768}", user["idToken"]):
        raise AuthError("Invalid ID token")
    credentials = user.get("Credentials")
    required = ("AccessKeyId", "SecretAccessKey", "SessionToken")
    if not isinstance(credentials, dict) or any(
        not isinstance(credentials.get(key), str)
        or not re.fullmatch(r"[\x21-\x7e]{1,32768}", credentials[key])
        for key in required
    ):
        raise AuthError("Missing or invalid temporary AWS credentials")
    result = {
        "idToken": user["idToken"],
        "Credentials": {key: credentials[key] for key in required},
    }
    if isinstance(credentials.get("Expiration"), str):
        result["Credentials"]["Expiration"] = credentials["Expiration"]
    if type(user.get("token_timeStamp")) is int:
        result["token_timeStamp"] = user["token_timeStamp"]
    return result


def _from_payload(raw, path):
    if not isinstance(raw, dict) or raw.get("version", 1) not in (1, 2):
        raise AuthError("Unsupported credential file format")
    bucket = raw.get("bucket")
    return Auth(
        path,
        normalize_user(raw.get("user")),
        normalize_cookies(raw.get("cookies")),
        bucket if isinstance(bucket, dict) else {},
        raw.get("saved_at"),
        raw.get("generation"),
    )


def _load(fd, path):
    return _from_payload(json.loads(read_file(fd, path.name, private=True)), path)


def load_auth(path, *, migrate_env=True):
    try:
        with directory(path.parent) as fd:
            return _load(fd, path)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        raise AuthError(
            "Cannot read credential file. Verify ownership, mode 0600 and directory safety"
        ) from None

    if not migrate_env:
        raise AuthError("Credential file missing. Run interactive login")
    try:
        env = os.environ.get("AUTH_JSON") or os.environ.get("IMAGE_CANON_AUTH_JSON")
        encoded = os.environ.get("AUTH_JSON_B64") or os.environ.get(
            "IMAGE_CANON_AUTH_JSON_B64"
        )
        if env or encoded:
            raw = env if env else base64.b64decode(encoded, validate=True)
            with directory(path.parent, create=True) as fd:
                with file_lock(fd, path.name + ".lock", blocking=True):
                    try:
                        return _load(fd, path)
                    except FileNotFoundError:
                        auth = _from_payload(json.loads(raw), path)
                        auth._save(fd)
                        return auth
    except (OSError, ValueError):
        raise AuthError("Could not securely import legacy credentials") from None
    raise AuthError("Credential file missing. Run interactive login")


def refresh_session(
    auth, api, *, rejected_token=None, rejected_generation=None, only_if_needed=False
):
    from .api import ApiError
    from .network import NetworkError

    observed = rejected_token or auth.user["idToken"]
    generation = auth.generation if rejected_token is None else rejected_generation
    try:
        with directory(auth.path.parent, create=True) as fd:
            with file_lock(fd, auth.path.name + ".lock", blocking=True):
                _refresh_locked(auth, api, fd, observed, generation, only_if_needed)
    except (ApiError, AuthError, NetworkError):
        raise
    except OSError:
        raise AuthError("Could not safely renew credential file") from None
    except Exception:
        raise AuthError("Credential renewal failed") from None


def _refresh_locked(auth, api, fd, observed, generation, only_if_needed):
    try:
        current = _load(fd, auth.path)
    except FileNotFoundError:
        current = auth
    if (
        current.user["idToken"] != observed
        or current.generation != generation
        or only_if_needed
        and not needs_refresh(current)
    ):
        auth.user, auth.cookies = current.user, current.cookies
        auth.saved_at, auth.generation = current.saved_at, current.generation
        return

    refreshed = api.refresh_token(current.user["idToken"], secrets.token_hex(16))
    token = refreshed.get("idToken")
    user = normalize_user(
        {
            "idToken": token,
            "Credentials": api.sts_credentials(token) if token else {},
            "token_timeStamp": id_token_expiry_ms(token),
        }
    )
    cookies = normalize_cookies(current.cookies)
    for cookie in cookies:
        old = _cookie_json([cookie], USER_COOKIE)
        if old is not None:
            updated = json.dumps({**old, **user}, separators=(",", ":"))
            if not cookie["value"].startswith("{"):
                from urllib.parse import quote

                updated = quote(updated, safe="")
            cookie["value"] = updated
    replacement = Auth(auth.path, user, cookies, auth.bucket)
    replacement._save(fd)
    auth.user, auth.cookies = user, cookies
    auth.saved_at, auth.generation = replacement.saved_at, replacement.generation
