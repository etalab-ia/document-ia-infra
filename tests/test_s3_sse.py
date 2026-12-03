from __future__ import annotations

import base64
import email.message
import hashlib
import hmac
import io
import re
import urllib.error
import urllib.request
import urllib.response
from typing import Any
from unittest.mock import patch

import pytest

from infra_lib import S3BucketServerSideEncryption, S3BucketSseProvider
from pulumi_mocks import DocumentIAMocks, resolve_output, run_with_pulumi_mocks

# Identifiants synthétiques construits dynamiquement (zéro motif littéral Gitleaks)
_FAKE_ACCESS_KEY = "SCW" + "TESTSSEKEY0000001"
_FAKE_SECRET_KEY = "11111111-2222-4333-9444-555555555599"

_EXPECTED_SSE_XML = (
    b'<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    b"<Rule><ApplyServerSideEncryptionByDefault>"
    b"<SSEAlgorithm>AES256</SSEAlgorithm>"
    b"</ApplyServerSideEncryptionByDefault></Rule>"
    b"</ServerSideEncryptionConfiguration>"
)


class _FakeHttpResponse:
    def __init__(self, status: int = 200, body: bytes = b"") -> None:
        self._status = status
        self._body = body

    def getcode(self) -> int:
        return self._status

    def read(self, _amt: int | None = None) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def _compute_expected_sigv4(
    *,
    method: str,
    bucket_name: str,
    region: str,
    amz_date: str,
    access_key: str,
    secret_key: str,
    body: bytes,
) -> str:
    date_stamp = amz_date[:8]
    host = f"s3.{region}.scw.cloud"
    payload_hash = hashlib.sha256(body).hexdigest()

    headers: list[tuple[str, str]] = [
        ("host", host),
        ("x-amz-content-sha256", payload_hash),
        ("x-amz-date", amz_date),
    ]
    if body:
        content_md5 = base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode(
            "ascii"
        )
        headers.append(("content-md5", content_md5))
    headers.sort(key=lambda pair: pair[0])

    canonical_headers = "".join(f"{k}:{v}\n" for k, v in headers)
    signed_headers = ";".join(k for k, _ in headers)
    canonical_request = (
        f"{method}\n/{bucket_name}\nencryption=\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )
    k_date = hmac.new(
        f"AWS4{secret_key}".encode(),
        date_stamp.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, b"s3", hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )


def _header_map(req: urllib.request.Request) -> dict[str, str]:
    return {k.lower(): v for k, v in req.header_items()}


# ===========================================================================
# 1. Signature AWS SigV4 & requête HTTP PUT ?encryption=
# ===========================================================================


def test_create_sends_valid_sigv4_put_without_crc32_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    captured_requests: list[urllib.request.Request] = []

    def _fake_open(
        req: urllib.request.Request,
        *,
        timeout: float = 0,
    ) -> _FakeHttpResponse:
        assert timeout == 15
        captured_requests.append(req)
        return _FakeHttpResponse(status=200)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with patch.object(urllib.request.OpenerDirector, "open", side_effect=_fake_open):
        result = provider.create(
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": "AES256",
            }
        )

    assert result.id == "s3-sse:fr-par/documents-documentia-staging"
    assert result.outs == {
        "bucket_name": "documents-documentia-staging",
        "region": "fr-par",
        "sse_algorithm": "AES256",
    }
    assert _FAKE_ACCESS_KEY not in str(result.outs)
    assert _FAKE_SECRET_KEY not in str(result.outs)

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.get_method() == "PUT"
    assert req.full_url == "https://s3.fr-par.scw.cloud/documents-documentia-staging?encryption="
    assert req.data == _EXPECTED_SSE_XML

    headers = _header_map(req)
    assert headers["host"] == "s3.fr-par.scw.cloud"
    assert headers["content-md5"] == base64.b64encode(
        hashlib.md5(_EXPECTED_SSE_XML, usedforsecurity=False).digest()
    ).decode("ascii")
    assert headers["x-amz-content-sha256"] == hashlib.sha256(_EXPECTED_SSE_XML).hexdigest()
    assert re.fullmatch(r"^\d{8}T\d{6}Z$", headers["x-amz-date"])
    assert "x-amz-checksum-crc32" not in headers
    assert not any(k.startswith("x-amz-checksum-") for k in headers)

    expected_auth = _compute_expected_sigv4(
        method="PUT",
        bucket_name="documents-documentia-staging",
        region="fr-par",
        amz_date=headers["x-amz-date"],
        access_key=_FAKE_ACCESS_KEY,
        secret_key=_FAKE_SECRET_KEY,
        body=_EXPECTED_SSE_XML,
    )
    assert headers["authorization"] == expected_auth


# ===========================================================================
# 2. Validation stricte plan-time & runtime
# ===========================================================================


@pytest.mark.parametrize(
    "bad_bucket",
    [
        "",
        "ab",
        "UPPERCASE-BUCKET",
        "bad_underscore",
        "-leading-dash",
        "trailing-dash-",
        "a" * 64,
        "bucket/with/slash",
        "bucket?query=1",
        " documents-documentia-staging ",
    ],
)
def test_rejects_invalid_bucket_name(
    monkeypatch: pytest.MonkeyPatch,
    bad_bucket: str,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with pytest.raises(ValueError, match="Nom de bucket S3 invalide"):
        provider.create({"bucket_name": bad_bucket, "region": "fr-par", "sse_algorithm": "AES256"})

    with pytest.raises(ValueError, match="Nom de bucket S3 invalide"):
        S3BucketServerSideEncryption(
            "bad-sse",
            bucket_name=bad_bucket,
            region="fr-par",
            sse_algorithm="AES256",
        )


@pytest.mark.parametrize(
    "bad_region",
    [
        "",
        "FR-PAR",
        "fr-par-1",
        "fr_par",
        "fr-par/evil",
        "invalid",
        " fr-par ",
    ],
)
def test_rejects_invalid_region(
    monkeypatch: pytest.MonkeyPatch,
    bad_region: str,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with pytest.raises(ValueError, match="Région Scaleway S3 invalide"):
        provider.create(
            {
                "bucket_name": "documents-documentia-staging",
                "region": bad_region,
                "sse_algorithm": "AES256",
            }
        )

    with pytest.raises(ValueError, match="Région Scaleway S3 invalide"):
        S3BucketServerSideEncryption(
            "bad-sse",
            bucket_name="documents-documentia-staging",
            region=bad_region,
            sse_algorithm="AES256",
        )


@pytest.mark.parametrize("bad_algo", ["", "aws:kms", "aes256", "NONE", "AES128"])
def test_rejects_invalid_sse_algorithm(
    monkeypatch: pytest.MonkeyPatch,
    bad_algo: str,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with pytest.raises(ValueError, match="Algorithme SSE S3 invalide"):
        provider.create(
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": bad_algo,
            }
        )

    with pytest.raises(ValueError, match="Algorithme SSE S3 invalide"):
        S3BucketServerSideEncryption(
            "bad-sse",
            bucket_name="documents-documentia-staging",
            region="fr-par",
            sse_algorithm=bad_algo,
        )


# ===========================================================================
# 3. Erreurs, retries, blocage redirections & zéro fuite de credentials
# ===========================================================================


@pytest.mark.parametrize(
    ("access_key", "secret_key"),
    [
        ("", _FAKE_SECRET_KEY),
        (_FAKE_ACCESS_KEY, ""),
        ("", ""),
    ],
)
def test_missing_credentials_raises_without_leaking(
    monkeypatch: pytest.MonkeyPatch,
    access_key: str,
    secret_key: str,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", access_key)
    monkeypatch.setenv("SCW_SECRET_KEY", secret_key)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with pytest.raises(RuntimeError, match="Identifiants Scaleway manquants") as exc_info:
        provider.create(
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": "AES256",
            }
        )
    msg = str(exc_info.value)
    assert _FAKE_ACCESS_KEY not in msg
    assert _FAKE_SECRET_KEY not in msg


@pytest.mark.parametrize("status_code", [403, 500])
def test_http_error_redacts_credentials_and_authorization(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    captured_auth: list[str] = []

    def _failing_open(
        req: urllib.request.Request,
        *,
        timeout: float = 0,
    ) -> _FakeHttpResponse:
        del timeout
        auth = _header_map(req)["authorization"]
        captured_auth.append(auth)
        leaking_body = (
            f"<Error><Code>AccessDenied</Code><Message>Denied for {_FAKE_ACCESS_KEY} "
            f"secret={_FAKE_SECRET_KEY} auth={auth}</Message></Error>"
        ).encode()
        raise urllib.error.HTTPError(
            req.full_url,
            status_code,
            "Error",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(leaking_body),
        )

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with (
        patch.object(urllib.request.OpenerDirector, "open", side_effect=_failing_open),
        pytest.raises(RuntimeError, match=f"HTTP {status_code}") as exc_info,
    ):
        provider.create(
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": "AES256",
            }
        )

    msg = str(exc_info.value)
    assert _FAKE_ACCESS_KEY not in msg
    assert _FAKE_SECRET_KEY not in msg
    assert all(auth not in msg for auth in captured_auth)
    assert "[REDACTED]" in msg


def test_transient_503_and_urlerror_retry_then_succeed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    attempts = 0

    def _flaky_open(
        req: urllib.request.Request,
        *,
        timeout: float = 0,
    ) -> _FakeHttpResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        if attempts == 1:
            raise urllib.error.HTTPError(
                req.full_url,
                503,
                "Service Unavailable",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(b"SlowDown"),
            )
        if attempts == 2:
            raise urllib.error.URLError("temporary dns failure")
        return _FakeHttpResponse(status=200)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with patch.object(urllib.request.OpenerDirector, "open", side_effect=_flaky_open):
        result = provider.create(
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": "AES256",
            }
        )

    assert attempts == 3
    assert result.id == "s3-sse:fr-par/documents-documentia-staging"


@pytest.mark.parametrize("redirect_code", [301, 307])
def test_s3_request_rejects_http_redirect(
    monkeypatch: pytest.MonkeyPatch,
    redirect_code: int,
) -> None:
    """`_NoRedirectHandler` rejette les redirections 301/307 sans les suivre ni fuiter de secret."""
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    called_urls: list[str] = []

    class _RedirectResponse(urllib.response.addinfourl):
        msg: str

    def _fake_https_open(
        _self: urllib.request.HTTPSHandler,
        req: urllib.request.Request,
    ) -> _RedirectResponse:
        called_urls.append(req.full_url)
        headers = email.message.Message()
        headers["Location"] = "https://evil.example.com/steal-sigv4"
        resp = _RedirectResponse(
            io.BytesIO(b""),
            headers,
            req.full_url,
            code=redirect_code,
        )
        resp.msg = "Moved Permanently" if redirect_code == 301 else "Temporary Redirect"
        return resp

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with (
        patch.object(urllib.request.HTTPSHandler, "https_open", _fake_https_open),
        pytest.raises(RuntimeError, match=f"HTTP {redirect_code}") as exc_info,
    ):
        provider.create(
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": "AES256",
            }
        )

    msg = str(exc_info.value)
    assert len(called_urls) == 1
    assert "Redirects are disabled" in msg
    assert "evil.example.com" not in msg
    assert _FAKE_ACCESS_KEY not in msg
    assert _FAKE_SECRET_KEY not in msg


# ===========================================================================
# 4. CRUD : diff, update & delete
# ===========================================================================


def test_diff_replaces_on_bucket_or_region_change() -> None:
    provider = S3BucketSseProvider(retry_base_delay=0.0)
    olds = {
        "bucket_name": "documents-documentia-staging",
        "region": "fr-par",
        "sse_algorithm": "AES256",
    }

    no_change = provider.diff("s3-sse:fr-par/documents-documentia-staging", olds, dict(olds))
    assert no_change.changes is False
    assert no_change.replaces == []

    bucket_change = provider.diff(
        "s3-sse:fr-par/documents-documentia-staging",
        olds,
        {**olds, "bucket_name": "documents-documentia-prod"},
    )
    assert bucket_change.changes is True
    assert bucket_change.replaces == ["bucket_name"]

    region_change = provider.diff(
        "s3-sse:fr-par/documents-documentia-staging",
        olds,
        {**olds, "region": "nl-ams"},
    )
    assert region_change.changes is True
    assert region_change.replaces == ["region"]

    algo_change = provider.diff(
        "s3-sse:fr-par/documents-documentia-staging",
        {**olds, "sse_algorithm": "LEGACY"},
        dict(olds),
    )
    assert algo_change.changes is True
    assert algo_change.replaces == []


def test_update_calls_put_encryption(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    methods: list[str] = []

    def _fake_open(
        req: urllib.request.Request,
        *,
        timeout: float = 0,
    ) -> _FakeHttpResponse:
        del timeout
        methods.append(req.get_method())
        return _FakeHttpResponse(status=200)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    props: dict[str, Any] = {
        "bucket_name": "documents-documentia-staging",
        "region": "fr-par",
        "sse_algorithm": "AES256",
    }
    with patch.object(urllib.request.OpenerDirector, "open", side_effect=_fake_open):
        res = provider.update("s3-sse:fr-par/documents-documentia-staging", props, props)

    assert methods == ["PUT"]
    assert res.outs == props


@pytest.mark.parametrize("response_code", [204, 404])
def test_delete_sends_signed_delete_and_tolerates_404(
    monkeypatch: pytest.MonkeyPatch,
    response_code: int,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    captured_requests: list[urllib.request.Request] = []

    def _fake_open(
        req: urllib.request.Request,
        *,
        timeout: float = 0,
    ) -> _FakeHttpResponse:
        del timeout
        captured_requests.append(req)
        if response_code >= 400:
            raise urllib.error.HTTPError(
                req.full_url,
                response_code,
                "Not Found",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(b"<Error><Code>NoSuchBucket</Code></Error>"),
            )
        return _FakeHttpResponse(status=response_code)

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with patch.object(urllib.request.OpenerDirector, "open", side_effect=_fake_open):
        provider.delete(
            "s3-sse:fr-par/documents-documentia-staging",
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": "AES256",
            },
        )

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.get_method() == "DELETE"
    assert req.full_url == "https://s3.fr-par.scw.cloud/documents-documentia-staging?encryption="
    assert req.data is None

    headers = _header_map(req)
    expected_auth = _compute_expected_sigv4(
        method="DELETE",
        bucket_name="documents-documentia-staging",
        region="fr-par",
        amz_date=headers["x-amz-date"],
        access_key=_FAKE_ACCESS_KEY,
        secret_key=_FAKE_SECRET_KEY,
        body=b"",
    )
    assert headers["authorization"] == expected_auth
    assert "x-amz-checksum-crc32" not in headers


def test_delete_raises_on_403_access_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCW_ACCESS_KEY", _FAKE_ACCESS_KEY)
    monkeypatch.setenv("SCW_SECRET_KEY", _FAKE_SECRET_KEY)

    captured_auth: list[str] = []

    def _forbidden_open(
        req: urllib.request.Request,
        *,
        timeout: float = 0,
    ) -> _FakeHttpResponse:
        del timeout
        auth = _header_map(req)["authorization"]
        captured_auth.append(auth)
        leaking_body = (
            f"<Error><Code>AccessDenied</Code><Message>Denied for {_FAKE_ACCESS_KEY} "
            f"secret={_FAKE_SECRET_KEY} auth={auth}</Message></Error>"
        ).encode()
        raise urllib.error.HTTPError(
            req.full_url,
            403,
            "Forbidden",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(leaking_body),
        )

    provider = S3BucketSseProvider(retry_base_delay=0.0)
    with (
        patch.object(urllib.request.OpenerDirector, "open", side_effect=_forbidden_open),
        pytest.raises(RuntimeError, match="HTTP 403") as exc_info,
    ):
        provider.delete(
            "s3-sse:fr-par/documents-documentia-staging",
            {
                "bucket_name": "documents-documentia-staging",
                "region": "fr-par",
                "sse_algorithm": "AES256",
            },
        )

    msg = str(exc_info.value)
    assert _FAKE_ACCESS_KEY not in msg
    assert _FAKE_SECRET_KEY not in msg
    assert all(auth not in msg for auth in captured_auth)
    assert "[REDACTED]" in msg


# ===========================================================================
# 5. Intégration Pulumi Mocks (`S3BucketServerSideEncryption`)
# ===========================================================================


def test_dynamic_resource_with_pulumi_mocks() -> None:
    mocks = DocumentIAMocks()

    async def _run() -> None:
        res = S3BucketServerSideEncryption(
            "documents-sse-documentia-staging",
            bucket_name="documents-documentia-staging",
            region="fr-par",
            sse_algorithm="AES256",
        )
        assert await resolve_output(res.id) == "s3-sse:fr-par/documents-documentia-staging"
        assert await resolve_output(res.bucket_name) == "documents-documentia-staging"
        assert await resolve_output(res.region) == "fr-par"
        assert await resolve_output(res.sse_algorithm) == "AES256"

    run_with_pulumi_mocks(mocks, _run, project="data", stack="staging")
