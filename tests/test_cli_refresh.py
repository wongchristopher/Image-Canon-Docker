from __future__ import annotations

import json
import time
import urllib.parse
from pathlib import Path

from mock_server import _jwt

from image_canon.auth import Auth, _cookie_json, id_token_expiry_ms, refresh_session


def _auth(path: Path) -> Auth:
    return Auth(
        path=path,
        user={
            "token_timeStamp": int(time.time()) + 3600,
            "idToken": _jwt(3600),
            "Credentials": {
                "AccessKeyId": "dummy-access",
                "SecretAccessKey": "dummy-secret",
                "SessionToken": "dummy-session",
            },
        },
        cookies={},
        bucket={"region_code": "eu-west-1"},
    )


def test_refresh_if_needed_refreshes_expired_token(tmp_path: Path):
    auth = _auth(tmp_path / "auth.json")
    new_token = _jwt(3600)

    class FakeApi:
        def refresh_token(self, id_token, nonce):
            assert id_token == old_token
            assert nonce
            return {"idToken": new_token, "state": ""}

        def sts_credentials(self, id_token):
            assert id_token == new_token
            return {
                "AccessKeyId": "new-access",
                "SecretAccessKey": "new-secret",
                "SessionToken": "new-session",
            }

    auth.user["idToken"] = _jwt(-60)
    old_token = auth.user["idToken"]
    auth.cookies = [{
        "name": "ihub.user.v0", "domain": ".ihub.image.canon",
        "path": "/", "expires": -1, "secure": True, "httpOnly": True,
        "sameSite": "Strict", "value": urllib.parse.quote(
            json.dumps({"idToken": old_token, "Credentials": auth.user["Credentials"]}),
            safe="",
        ),
    }]
    refresh_session(auth, FakeApi(), only_if_needed=True)

    cookie = _cookie_json(auth.cookies, "ihub.user.v0")
    assert cookie is not None
    assert cookie["idToken"] == new_token

    assert id_token_expiry_ms(auth.user["idToken"]) > time.time() * 1000
    assert auth.user["Credentials"]["AccessKeyId"] == "new-access"