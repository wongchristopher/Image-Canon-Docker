import json
from urllib.parse import quote

from mock_server import _jwt

from image_canon import login
from image_canon.auth import USER_COOKIE


def test_only_first_party_session_is_exported(tmp_path):
    user = {
        "idToken": _jwt(3600),
        "Credentials": {
            "AccessKeyId": "test",
            "SecretAccessKey": "test-secret",
            "SessionToken": "test-session",
        },
        "email": "synthetic@example.invalid",
    }
    cookie = {
        "name": USER_COOKIE,
        "domain": "ihub.image.canon",
        "path": "/",
        "expires": -1,
        "secure": True,
        "httpOnly": False,
        "sameSite": "Strict",
        "value": quote(
            json.dumps({key: user[key] for key in ("idToken", "Credentials")}), safe=""
        ),
    }

    class Context:
        def cookies(self, urls):
            if urls == ["https://prd-fe-api.ihub.image.canon/refreshTokenWeb"]:
                return []
            assert urls == ["https://ihub.image.canon/"]
            return [
                cookie,
                {**cookie, "domain": "canon.example.invalid"},
                {**cookie, "name": "unrelated-sso"},
            ]

    auth = login._browser_auth(Context(), tmp_path / "auth.json")
    assert auth.cookies == []
    assert "email" not in auth.user


def test_login_launches_sandboxed_and_rejects_foreign_callback(tmp_path, monkeypatch):
    import sys
    from contextlib import nullcontext
    from types import SimpleNamespace

    import pytest

    from image_canon.auth import AuthError

    monkeypatch.setenv("DISPLAY", ":0")
    clock = iter([0, 0, 10, 10])
    monkeypatch.setattr(login.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(
        login, "_browser_auth", lambda *_: pytest.fail("foreign origin")
    )
    page = SimpleNamespace(
        url="https://foreign.example.invalid/logincallback?idToken=synthetic",
        goto=lambda *_args, **_kwargs: None,
        wait_for_timeout=lambda _ms: None,
    )

    def launch(*, headless, chromium_sandbox):
        assert headless is False and chromium_sandbox is True
        return SimpleNamespace(
            new_context=lambda **options: SimpleNamespace(new_page=lambda: page),
            close=lambda: None,
        )

    playwright = SimpleNamespace(chromium=SimpleNamespace(launch=launch))
    sync_api = SimpleNamespace(sync_playwright=lambda: nullcontext(playwright))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)
    path = tmp_path / "auth.json"
    with pytest.raises(AuthError, match="Timed out") as caught:
        login.login(path, timeout=1)
    assert "synthetic" not in str(caught.value)
    assert not path.exists()
