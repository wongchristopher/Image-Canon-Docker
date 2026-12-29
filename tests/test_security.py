import logging
import socket
import traceback
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from mock_server import _jwt
from test_sync import _auth

from image_canon import cli, network
from image_canon.api import ApiError, ImageCanonClient
from image_canon.auth import (
    USER_COOKIE,
    AuthError,
    load_auth,
    refresh_cookie_header,
    refresh_session,
)
from image_canon.network import NetworkError, Transport, public_addresses

SECRET = "synthetic-secret-should-never-appear"


def test_credentials_created_privately_and_symlinks_do_not_escape(tmp_path):
    safe = tmp_path / "safe"
    safe.mkdir()
    outside = tmp_path / "outside"
    outside.write_text(SECRET)
    path = safe / "auth.json"
    path.symlink_to(outside)
    with pytest.raises(AuthError):
        load_auth(path)
    _auth(path).save()
    assert not path.is_symlink()
    assert path.stat().st_mode & 0o777 == 0o600
    assert outside.read_text() == SECRET
    alias = tmp_path / "alias"
    alias.symlink_to(safe, target_is_directory=True)
    with pytest.raises(AuthError):
        _auth(alias / "other.json").save()
    assert not (safe / "other.json").exists()


def test_public_credential_file_is_rejected(tmp_path):
    auth = _auth(tmp_path / "auth.json")
    auth.save()
    auth.path.chmod(0o644)
    with pytest.raises(AuthError):
        load_auth(auth.path)


def test_cookie_scope_and_attributes(tmp_path):
    cookie = {
        "name": USER_COOKIE,
        "value": "fixture",
        "domain": ".ihub.image.canon",
        "path": "/refreshTokenWeb",
        "expires": -1,
        "secure": True,
        "httpOnly": True,
        "sameSite": "Strict",
    }
    auth = _auth(tmp_path / "auth.json")
    auth.cookies = [
        cookie,
        {**cookie, "domain": "ihub.image.canon", "value": "host-only"},
        {**cookie, "path": "/refresh", "value": "wrong-path"},
        {**cookie, "expires": 1, "value": "expired"},
        {**cookie, "partitionKey": "https://image.canon", "value": "partitioned"},
        {**cookie, "name": "unrelated", "value": "private"},
        {**cookie, "domain": ".canon.example.invalid", "value": "unmatched"},
    ]
    auth.save()
    loaded = load_auth(auth.path)
    assert loaded.cookies[0] == cookie
    assert refresh_cookie_header(loaded) == f"{USER_COOKIE}=fixture"


@pytest.mark.parametrize(
    "url",
    [
        "http://bucket-example.s3.amazonaws.com/a",
        "https://bucket-example.s3.amazonaws.com.evil.invalid/a",
        "https://bucket-example.s3.amazonaws.com:444/a",
        "https://bucket-example.s3.amazonaws.com@169.254.169.254/",
        "https://127.0.0.1/a",
        "https://2130706433/a",
        "https://[::ffff:127.0.0.1]/a",
        "https://169.254.169.254/latest/meta-data",
        "https://other-bucket.s3.amazonaws.com/a",
        "https://s3.amazonaws.com/other-bucket/a",
        "https://bucket-example.s3.amazonaws.com/a#fragment",
        "https://bucket-example.s3.amazonaws.com\\@evil.invalid/a",
        "https://bucket-example.s3.amazonaws.com/a\n",
    ],
)
def test_invalid_storage_urls(url):
    with pytest.raises(NetworkError):
        Transport().validate(url, "storage", ("bucket-example",))


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "::1",
        "fc00::1",
        "ff02::1",
        "100.64.0.1",
    ],
)
def test_public_dns_rejects_mixed_results(monkeypatch, ip):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (0, 0, 0, "", ("8.8.8.8", 443)),
            (0, 0, 0, "", (ip, 443)),
        ],
    )
    with pytest.raises(NetworkError):
        public_addresses(network.API_HOST)


def test_connection_uses_checked_ip_and_canon_tls_identity(monkeypatch):
    calls = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (0, 0, 0, "", ("8.8.8.8", 443)),
        ],
    )

    class Pool:
        def __init__(self, host, port, **kwargs):
            calls.append((host, port, kwargs))

        def urlopen(self, *args, **kwargs):
            assert kwargs["headers"]["Host"] == network.API_HOST
            assert kwargs["redirect"] is kwargs["retries"] is False
            raise network.urllib3.exceptions.SSLError(SECRET)

        def close(self):
            pass

    monkeypatch.setattr(network.urllib3, "HTTPSConnectionPool", Pool)
    with pytest.raises(NetworkError) as caught:
        with Transport().request("GET", f"https://{network.API_HOST}/demo", "api"):
            pytest.fail("failed TLS must not yield a response")
    assert SECRET not in "".join(traceback.format_exception(caught.value))
    host, port, config = calls[0]
    assert (host, port) == ("8.8.8.8", 443)
    assert config["assert_hostname"] == config["server_hostname"] == network.API_HOST
    assert config["cert_reqs"] == "CERT_REQUIRED"


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirect_never_sends_sensitive_headers_or_body(server, tmp_path, status):
    def redirect(handler):
        handler.send_response(status)
        handler.send_header("Location", server.base_url + "/unexpected?" + SECRET)
        handler.end_headers()

    server.overrides["/refreshTokenWeb"] = redirect
    api = ImageCanonClient(_auth(tmp_path / "auth.json"), mock_origin=server.base_url)
    with pytest.raises(NetworkError) as caught:
        api.refresh_token(SECRET, "synthetic-nonce")
    assert SECRET not in "".join(traceback.format_exception(caught.value))
    assert len(server.requests) == 1


def test_api_response_and_cli_logs_do_not_echo_secrets(server, tmp_path, caplog):
    def reject(handler):
        handler._send_json(
            400, {"token": SECRET, "url": "https://example.invalid/?" + SECRET}
        )

    server.overrides["/getBucketInfo"] = reject
    auth = _auth(tmp_path / "auth.json")
    auth.save()
    api = ImageCanonClient(auth, mock_origin=server.base_url)
    with pytest.raises(ApiError) as caught:
        api.get_bucket_info()
    assert SECRET not in "".join(traceback.format_exception(caught.value))
    with caplog.at_level(logging.DEBUG):
        assert (
            cli.main(
                [
                    "sync",
                    "--once",
                    "--verbose",
                    "--auth-file",
                    str(auth.path),
                    "--test-mock-origin",
                    server.base_url,
                    "--download-dir",
                    str(tmp_path / "dl"),
                ]
            )
            == 2
        )
    assert SECRET not in caplog.text and auth.user["idToken"] not in caplog.text
    assert "sync_failed" in caplog.text


def test_only_explicit_loopback_mock_is_allowed(monkeypatch, tmp_path):
    monkeypatch.setenv("IMAGE_CANON_API_BASE", "http://127.0.0.1:12345")
    api = ImageCanonClient(_auth(tmp_path / "auth.json"))
    assert api.api_base == f"https://{network.API_HOST}"
    with pytest.raises(NetworkError):
        Transport("http://canon.mock.invalid:12345")
    with pytest.raises(NetworkError):
        Transport("http://127.0.0.1:12345").validate(
            "http://127.0.0.1:12346/file", "storage"
        )


def test_concurrent_refreshes_use_one_rotation(tmp_path):
    initial = _auth(tmp_path / "auth.json", exp_in_seconds=-1)
    initial.save()
    instances = [load_auth(initial.path), load_auth(initial.path)]
    barrier = Barrier(2)
    calls = []

    class API:
        def refresh_token(self, token, nonce):
            calls.append(token)
            return {"idToken": _jwt(3600)}

        def sts_credentials(self, token):
            return initial.user["Credentials"]

    def renew(auth):
        barrier.wait(timeout=5)
        refresh_session(auth, API(), only_if_needed=True)
        return auth.user["idToken"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        tokens = list(pool.map(renew, instances))
    assert tokens[0] == tokens[1] != initial.user["idToken"]
    assert calls == [initial.user["idToken"]]


def test_sts_form_sends_token_to_exact_origin_and_redacts_rejection(monkeypatch):
    from image_canon.api import sts_credentials

    def reply(self, method, url, purpose, **options):
        assert method == "POST"
        assert url == f"https://{network.STS_HOST}/"
        assert purpose == "sts"
        assert f"WebIdentityToken={SECRET}" in options["body"]
        return 400, f"<Token>{SECRET}</Token>".encode()

    monkeypatch.setattr(Transport, "response_bytes", reply)
    with pytest.raises(AuthError) as caught:
        sts_credentials(SECRET)
    assert SECRET not in "".join(traceback.format_exception(caught.value))


def test_container_cli_rejects_accidental_root(monkeypatch, capsys):
    monkeypatch.setenv("IMAGE_CANON_REQUIRE_NONROOT", "1")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["status"]) == 1
    assert "non-root" in capsys.readouterr().err
