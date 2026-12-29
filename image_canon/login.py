"""Interactive Canon ID login on a trusted workstation."""

from __future__ import annotations

import argparse
import os
import resource
import sys
import time
from pathlib import Path

from .auth import (
    BUCKET_COOKIE,
    USER_COOKIE,
    Auth,
    AuthError,
    _cookie_json,
    id_token_expiry_ms,
    normalize_cookies,
    normalize_user,
)
from .network import API_HOST, APP_HOST, NetworkError, parse_url

APP_URL = f"https://{APP_HOST}/"
DEFAULT_AUTH = Path(
    os.environ.get("IMAGE_CANON_AUTH_FILE") or "~/.config/image-canon-docker/auth.json"
).expanduser()


def _browser_auth(context, auth_path):
    # Playwright applies the app URL's domain/path matching. Export only the
    # Canon app session established after its own callback handling.
    browser_cookies = context.cookies([APP_URL])
    user = _cookie_json(normalize_cookies(browser_cookies), USER_COOKIE)
    if user is None:
        return None
    user = normalize_user(user)
    if id_token_expiry_ms(user["idToken"]) <= time.time() * 1000:
        return None

    bucket_cookies = [
        cookie
        for cookie in browser_cookies
        if cookie["name"] == BUCKET_COOKIE
        and cookie["domain"] in (APP_HOST, ".ihub.image.canon", ".image.canon")
    ]
    bucket = _cookie_json(bucket_cookies, BUCKET_COOKIE) or {}
    network_cookies = normalize_cookies(
        context.cookies([f"https://{API_HOST}/refreshTokenWeb"])
    )
    return Auth(auth_path, user, network_cookies, bucket)


def login(auth_path: Path, timeout: int = 300) -> Auth:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise AuthError("Install the locked workstation login dependencies") from None

    if sys.platform.startswith("linux") and not (
        os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")
    ):
        raise AuthError("Run interactive login on a workstation with a desktop session")

    # Suppress optional Playwright protocol logs and key logging inherited from
    # a developer workstation. They can contain callback URLs and cookies.
    for name in ("DEBUG", "DEBUG_FILE", "PWDEBUG", "SSLKEYLOGFILE"):
        os.environ.pop(name, None)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=False, chromium_sandbox=True)
            try:
                context = browser.new_context(
                    ignore_https_errors=False, accept_downloads=False
                )
                page = context.new_page()
                print(
                    "Complete Canon ID sign-in in the browser window, including any MFA."
                )
                page.goto(APP_URL, wait_until="domcontentloaded", timeout=60_000)
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    try:
                        current = parse_url(page.url.split("#", 1)[0])
                    except NetworkError:
                        current = None
                    if (
                        current
                        and current.scheme == "https"
                        and current.hostname == APP_HOST
                        and current.port in (None, 443)
                    ):
                        auth = _browser_auth(context, auth_path)
                        if auth is not None:
                            auth.save()
                            return auth
                    page.wait_for_timeout(500)
            finally:
                browser.close()
    except Exception:
        raise AuthError(
            "Login could not complete. Check Chromium sandbox support and credential directory permissions"
        ) from None
    raise AuthError(
        "Timed out waiting for the Canon application to establish a session"
    )


def main(argv: list[str] | None = None) -> int:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(
        description="Log in to image.canon on this workstation"
    )
    parser.add_argument(
        "--auth-file", type=Path, default=Path(os.getenv("AUTH_FILE", DEFAULT_AUTH))
    )
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        login(args.auth_file, args.timeout)
    except AuthError as exc:
        print(f"Login failed: {exc}", file=sys.stderr)
        return 1
    print("Saved the Canon session. Keep the credential file private.")
    return 0
