"""Client for the unofficial image.canon web API.

The web application talks to an API Gateway endpoint. Requests are signed with
temporary AWS credentials from STS AssumeRoleWithWebIdentity; the Canon ID ID
token is sent in the ``userid`` header. Listings may contain direct links or
flat items; this client builds S3 keys from the listing and presigns downloads
with the temporary credentials.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

import boto3
from botocore.config import Config
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from .auth import Auth, AuthError, refresh_cookie_header, refresh_session
from .network import API_HOST, STS_HOST, Transport

API_BASE = f"https://{API_HOST}"
STS_REGION = "eu-west-1"
STS_ROLE_ARN = "arn:aws:iam::059254622703:role/ihub-prd-role-frontend-client"
IHC_CLIENT = "web_2.2"
DEFAULT_REGION = "eu-west-1"


def sts_credentials(id_token: str, timeout: int = 30) -> Dict[str, Any]:
    """Assume the frontend role using a Canon ID ID token as web identity."""

    params = {
        "Action": "AssumeRoleWithWebIdentity",
        "Version": "2011-06-15",
        "DurationSeconds": "43200",
        "RoleSessionName": "CanonID",
        "RoleArn": STS_ROLE_ARN,
        "WebIdentityToken": id_token,
    }
    status, raw = Transport().response_bytes(
        "POST",
        f"https://{STS_HOST}/",
        "sts",
        timeout=timeout,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=urllib.parse.urlencode(params),
    )
    if status in (400, 401, 403):
        raise AuthError("AWS rejected the Canon session. Run interactive login")
    if status != 200:
        raise ApiError(f"STS returned HTTP {status}")
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, DefusedXmlException):
        raise ApiError("Invalid STS response") from None

    ns = {"s": "https://sts.amazonaws.com/doc/2011-06-15/"}
    credentials = root.find(".//s:Credentials", ns)
    if credentials is None:
        raise AuthError("STS response did not contain credentials")

    access_key = credentials.findtext("s:AccessKeyId", default="", namespaces=ns)
    secret_key = credentials.findtext("s:SecretAccessKey", default="", namespaces=ns)
    session_token = credentials.findtext("s:SessionToken", default="", namespaces=ns)
    expiration = credentials.findtext("s:Expiration", default="", namespaces=ns)

    if not access_key or not secret_key:
        raise AuthError("STS response was missing access key/secret")

    return {
        "AccessKeyId": access_key,
        "SecretAccessKey": secret_key,
        "SessionToken": session_token,
        "Expiration": expiration,
    }


class ApiError(RuntimeError):
    pass


class ImageCanonClient:
    def __init__(
        self,
        auth: Auth,
        *,
        mock_origin: str | None = None,
        timeout: int = 30,
    ) -> None:
        self.auth = auth
        self.api_base = mock_origin or API_BASE
        self.transport = Transport(mock_origin)
        if mock_origin and not auth.user["Credentials"]["AccessKeyId"].startswith(
            "dummy-"
        ):
            raise AuthError("Mock mode requires synthetic credentials")
        self.timeout = timeout
        self.region_code: Optional[str] = None
        self.bucket_region: Optional[str] = (auth.bucket or {}).get("region")

    def refresh_token(self, id_token: str, nonce: str) -> Dict[str, Any]:
        body = json_dumps({"idToken": id_token, "nonce": nonce, "callFrom": "web"})
        headers = {
            "ihubclient": IHC_CLIENT,
            "Content-Type": "application/json",
            "userid": id_token,
        }
        cookie = refresh_cookie_header(self.auth)
        if cookie and not self.transport.mock_origin:
            headers["Cookie"] = cookie
        return self._json_request("POST", "refreshTokenWeb", headers, body)

    def sts_credentials(self, id_token: str) -> Dict[str, Any]:
        if self.transport.mock_origin:
            return self.auth.user["Credentials"].copy()
        return sts_credentials(id_token)

    def ensure_fresh(self, rejected_token=None, rejected_generation=None) -> None:
        refresh_session(
            self.auth,
            self,
            rejected_token=rejected_token,
            rejected_generation=rejected_generation,
            only_if_needed=rejected_token is None,
        )

    def _json_request(self, method, path, headers, body=None):
        status, raw = self.transport.response_bytes(
            method,
            f"{self.api_base}/{path}",
            "api",
            headers=headers,
            body=body,
            timeout=self.timeout,
        )
        if status in (401, 403, 423):
            raise AuthError(f"Service rejected the session (HTTP {status})")
        if status != 200:
            raise ApiError(f"API request failed (HTTP {status})")
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            raise ApiError("API returned invalid JSON") from None
        if not isinstance(data, dict):
            raise ApiError("API returned an unexpected response")
        return data

    def storage_buckets(self):
        for zone in ("original", "expand_original", "extra_large"):
            info = self.auth.bucket.get(zone)
            if isinstance(info, dict) and isinstance(info.get("bucket"), str):
                yield info["bucket"]

    # --------------------------------------------------------------- signing
    def _signed_request(
        self,
        method: str,
        path: str,
        body: Any = None,
    ) -> Dict[str, Any]:
        from .sigv4 import sign_request

        credentials = self.auth.user.get("Credentials") or {}
        access_key = credentials.get("AccessKeyId")
        secret_key = credentials.get("SecretAccessKey")
        session_token = credentials.get("SessionToken")
        if not access_key or not secret_key:
            raise AuthError("Missing temporary AWS credentials; please log in again")

        url = f"{self.api_base}/{path}"
        raw_body = "" if body is None else json_dumps(body)
        # The API Gateway is in eu-west-1; the bucket region code is a
        # separate header (the web app sends "" for getBucketInfo and the
        # bucket's code, e.g. "2", for object calls).
        headers = {
            "ihubclient": IHC_CLIENT,
            "Content-Type": "application/json",
            "userid": self.auth.user["idToken"],
            "X-Ihub-User-Region": self.region_code or "",
        }
        # The web app signs only content-type/host/x-amz-date/x-amz-security-token;
        # userid and X-Ihub-User-Region are sent unsigned.  Match that exactly.
        signed_headers = ["content-type", "host", "x-amz-date"]
        if session_token:
            signed_headers.append("x-amz-security-token")
        headers = sign_request(
            method=method,
            url=url,
            headers=headers,
            body=raw_body,
            access_key=access_key,
            secret_key=secret_key,
            session_token=session_token,
            region=DEFAULT_REGION,
            service="execute-api",
            signed_headers=signed_headers,
        )

        return self._json_request(
            method, path, headers, raw_body if body is not None else None
        )

    # ---------------------------------------------------------------- calls
    def get_bucket_info(self) -> Dict[str, Any]:
        data = self._signed_request("GET", "getBucketInfo")
        nested = data.get("bucketInfo")
        if isinstance(nested, dict):
            data = {**nested, **data}
        region = data.get("region_code")
        if not isinstance(region, (str, int)) or not re.fullmatch(
            r"[a-zA-Z0-9-]{1,32}", str(region)
        ):
            raise ApiError("Could not determine bucket region")
        self.region_code = str(region)
        self.bucket_region = data.get("region") or self.bucket_region
        if isinstance(self.auth.bucket, dict):
            self.auth.bucket = {**self.auth.bucket, **data}
        return data

    def ensure_bucket(self) -> None:
        if self.region_code is None:
            self.get_bucket_info()

    def _s3_client(self):
        credentials = self.auth.user.get("Credentials") or {}
        access_key = credentials.get("AccessKeyId")
        secret_key = credentials.get("SecretAccessKey")
        session_token = credentials.get("SessionToken")
        if not access_key or not secret_key:
            raise AuthError("Missing temporary AWS credentials; please log in again")
        region = self.bucket_region or "us-east-1"
        if not isinstance(region, str) or not re.fullmatch(
            r"[a-z]{2}(?:-[a-z]+)+-\d+", region
        ):
            raise ApiError("Unsupported storage region")
        return boto3.client(
            "s3",
            region_name=region,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            aws_session_token=session_token,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "virtual"},
                ignore_configured_endpoint_urls=True,
            ),
        )

    def _download_zone(self, info: Dict[str, Any]) -> str:
        status = str(info.get("analysisStatus") or "").lower()
        if status == "analyzed":
            return "expand_original"
        if status == "none":
            return "original"
        return "extra_large"

    def get_download_url(
        self,
        item: Dict[str, Any],
        source: str = "original",
        expires: int = 43200,
    ) -> Tuple[str, str]:
        """Return a presigned S3 URL and bucket zone for an item.

        The real getFileList items are flat and contain only imageId/extName;
        the web app builds S3 keys from the bucket info and temporary AWS
        credentials.  Mirror that here.
        """
        info = item.get("imgInfo") or item
        image_id = str(info.get("imageId") or "").strip()
        source_device = str(info.get("sourceDevice") or "").strip()
        date_path = str(info.get("datePath") or "").strip()
        key_id = str(info.get("s3KeyId") or "").strip()
        if not key_id:
            # The web app builds the S3 key as sourceDevice/datePath/imageId;
            # the raw getFileList item only exposes imageId/datePath/sourceDevice.
            key_id = (
                f"{source_device}/{date_path}/{image_id}"
                if source_device and date_path
                else image_id
            )
        ext_name = str(info.get("extName") or "").strip()
        if not key_id or not ext_name:
            raise ApiError("Cannot presign item without key and extension")
        zone = self._download_zone(info) if source == "original" else source
        # The web app uses the original extension for original/expand_original,
        # but the large preview key always uses its own "jpg" extension.
        key_ext = "jpg" if zone == "extra_large" else ext_name
        bucket_info = (self.auth.bucket or {}).get(zone) or {}
        bucket = bucket_info.get("bucket")
        keybase = bucket_info.get("keybase")
        if (
            not isinstance(bucket, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
            or not keybase
        ):
            raise ApiError("Storage zone is missing from bucket information")
        key = f"{str(keybase).strip('/')}/{key_id}.{key_ext}"
        try:
            client = self._s3_client()
            url = client.generate_presigned_url(
                "get_object",
                Params={"Bucket": bucket, "Key": key},
                ExpiresIn=expires,
            )
        except Exception:
            raise ApiError("Could not sign storage URL") from None
        return url, zone

    def get_file_list(
        self,
        cursor: Optional[Any] = None,
        limit: int = 100,
        operation: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[Any]]:
        body: Dict[str, Any] = {
            "filterName1": "all",
            "filterValue1": "all",
            "filterName2": "",
            "filterValue2": "",
            "limit": max(1, min(int(limit), 200)),
        }
        if cursor is not None and cursor != {} and cursor != "":
            body["LastEvaluatedKey"] = cursor
        if operation:
            body["operation"] = operation

        self.ensure_bucket()
        data = self._signed_request("POST", "getFileList", body)
        if not isinstance(data, dict):
            raise ApiError("Unexpected listing response")
        items = data.get("Items")
        if items is None:
            items = data.get("items") or []
        if not isinstance(items, list):
            raise ApiError("getFileList Items is not a list")

        next_cursor = data.get("LastEvaluatedKey")
        if next_cursor in ("", {}, None):
            next_cursor = None
        return items, next_cursor


def json_dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
