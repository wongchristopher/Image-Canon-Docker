"""Purpose-scoped HTTP with DNS validation at the connection boundary."""

from __future__ import annotations

import ipaddress
import logging
import re
import secrets
import socket
import ssl
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import certifi
import urllib3

log = logging.getLogger(__name__)

API_HOST = "prd-fe-api.ihub.image.canon"
STS_HOST = "sts.eu-west-1.amazonaws.com"
APP_HOST = "ihub.image.canon"
_BUCKET = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d+"
_S3 = re.compile(
    rf"(?:(?P<bucket>{_BUCKET})\.)?s3(?:[.-]{_REGION}|\.dualstack\.{_REGION})?\.amazonaws\.com"
)
RETRYABLE = {429, 500, 502, 503, 504}
_IPV6_TRANSITION = tuple(
    ipaddress.ip_network(prefix)
    for prefix in (
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2001::/32",
        "2002::/16",
    )
)


class NetworkError(RuntimeError):
    pass


class ConnectionFailed(NetworkError):
    pass


class RateLimited(NetworkError):
    def __init__(self, delay: float):
        super().__init__("Remote rate limit")
        self.delay = delay


def parse_url(url):
    if (
        not isinstance(url, str)
        or len(url) > 32768
        or re.search(r"[^\x21-\x7e]|\\", url)
    ):
        raise NetworkError("Invalid destination URL")
    try:
        parsed = urlsplit(url)
        if not parsed.hostname or parsed.username is not None or "#" in url:
            raise ValueError
        port = parsed.port
    except ValueError:
        raise NetworkError("Invalid destination authority") from None
    if parsed.netloc not in (parsed.hostname, f"{parsed.hostname}:{port}"):
        raise NetworkError("Invalid destination authority")
    return parsed


def public_addresses(host):
    try:
        addresses = list(
            dict.fromkeys(
                ipaddress.ip_address(answer[4][0])
                for answer in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            )
        )
    except (OSError, ValueError):
        raise NetworkError("Destination resolution failed") from None
    if not addresses or any(
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or any(address in block for block in _IPV6_TRANSITION)
        for address in addresses
    ):
        raise NetworkError("Destination resolved outside the public Internet")
    return addresses


def retry_delay(attempt, headers=None):
    retry_after = (headers or {}).get("Retry-After", "")
    try:
        delay = int(retry_after)
    except ValueError:
        try:
            delay = (
                parsedate_to_datetime(retry_after) - datetime.now(timezone.utc)
            ).total_seconds()
        except (ValueError, TypeError, OverflowError):
            delay = 0
    return max(
        min(delay, 10**12),
        (0.5 + secrets.randbelow(501) / 1000) * min(30, 2 ** min(attempt, 6)),
    )


class Transport:
    def __init__(self, mock_origin=None):
        self.mock_origin = None
        if mock_origin is not None:
            parsed = parse_url(mock_origin)
            if (
                parsed.scheme != "http"
                or parsed.hostname != "127.0.0.1"
                or not parsed.port
                or parsed.path
                or parsed.query
            ):
                raise NetworkError(
                    "Mock origin must be an explicit IPv4 loopback HTTP port"
                )
            self.mock_origin = (parsed.scheme, parsed.netloc)

    def validate(self, url, purpose, buckets=()):
        parsed = parse_url(url)
        if self.mock_origin is not None:
            if (
                purpose in ("api", "storage")
                and (parsed.scheme, parsed.netloc) == self.mock_origin
            ):
                return parsed
            raise NetworkError("Mock mode permits only its configured origin")
        if parsed.scheme != "https" or parsed.port not in (None, 443):
            raise NetworkError("Destination must use HTTPS on port 443")
        host = parsed.hostname
        if (
            purpose == "api"
            and host == API_HOST
            or purpose == "sts"
            and host == STS_HOST
        ):
            return parsed
        if purpose == "storage":
            match = _S3.fullmatch(host)
            if match:
                bucket = match["bucket"] or parsed.path.split("/")[1:2]
                if isinstance(bucket, list):
                    bucket = bucket[0] if bucket else ""
                if bucket in buckets:
                    return parsed
        raise NetworkError("Destination is outside the service allowlist")

    @contextmanager
    def request(
        self, method, url, purpose, *, headers=None, body=None, buckets=(), timeout=30
    ):
        parsed = self.validate(url, purpose, buckets)
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        request_headers = {
            "Accept-Encoding": "identity",
            **(headers or {}),
            "Host": parsed.netloc,
        }
        if self.mock_origin:
            pool = urllib3.HTTPConnectionPool(parsed.hostname, parsed.port)
        else:
            addresses = public_addresses(parsed.hostname)
            # urllib3 connects to this literal address. Preserve the original DNS
            # name independently for both SNI and certificate identity checking.
            address = secrets.choice(addresses)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_verify_locations(certifi.where())
            pool = urllib3.HTTPSConnectionPool(
                str(address),
                443,
                server_hostname=parsed.hostname,
                assert_hostname=parsed.hostname,
                cert_reqs="CERT_REQUIRED",
                ssl_context=context,
            )
        try:
            try:
                response = pool.urlopen(
                    method,
                    target,
                    body=body,
                    headers=request_headers,
                    retries=False,
                    redirect=False,
                    preload_content=False,
                    decode_content=False,
                    timeout=urllib3.Timeout(connect=min(10, timeout), read=timeout),
                )
            except (urllib3.exceptions.HTTPError, OSError, ValueError):
                raise ConnectionFailed("HTTP connection failed") from None
            with response:
                log.debug(
                    "event=http_result purpose=%s status=%d", purpose, response.status
                )
                if 300 <= response.status < 400:
                    raise NetworkError("HTTP redirect refused")
                yield response
        finally:
            pool.close()

    def response_bytes(self, method, url, purpose, *, timeout=30, **kwargs):
        for attempt in range(4):
            try:
                with self.request(
                    method, url, purpose, timeout=timeout, **kwargs
                ) as response:
                    status = response.status
                    if status not in RETRYABLE:
                        data = response.read(16 * 1024 * 1024 + 1)
                        if len(data) > 16 * 1024 * 1024:
                            raise NetworkError("API response exceeded size limit")
                        return status, data
                    delay = retry_delay(attempt, response.headers)
            except (ConnectionFailed, urllib3.exceptions.HTTPError):
                if attempt == 3:
                    raise NetworkError("API transport failed") from None
                time.sleep(retry_delay(attempt))
                continue
            if delay > 30 or status == 429 and attempt == 3:
                raise RateLimited(delay)
            if attempt == 3:
                raise NetworkError("Remote service unavailable")
            time.sleep(delay)
