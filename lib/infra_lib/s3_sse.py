from __future__ import annotations

from typing import Any

import pulumi
import pulumi.dynamic


class S3BucketSseProvider(pulumi.dynamic.ResourceProvider):
    """Provider dynamique autonome Pulumi activant SSE-ONE / SSE-S3 (`AES256`) sur Scaleway S3.

    Contourne le bug `SignatureDoesNotMatch` (`aws-sdk-go-v2` checksum CRC32) de
    `pulumiverse-scaleway@1.62.1` en signant directement `PutBucketEncryption` /
    `DeleteBucketEncryption` en AWS SigV4 (100 % stdlib Python, sans en-tête CRC32).

    Toutes les méthodes importent leurs dépendances localement pour rester 100 % compatibles
    avec la sérialisation `dill` / `cloudpickle` sur Python 3.14.
    """

    def __init__(self, *, retry_base_delay: float = 1.0) -> None:
        super().__init__()
        self._retry_base_delay = float(retry_base_delay)

    @staticmethod
    def _validate_bucket_name(bucket_name: object) -> str:
        import re

        if (
            not isinstance(bucket_name, str)
            or bucket_name != bucket_name.strip()
            or not re.fullmatch(r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$", bucket_name)
        ):
            raise ValueError(
                f"Nom de bucket S3 invalide : {bucket_name!r} "
                "(attendu : DNS-1123 strict ^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$)."
            )
        return bucket_name

    @staticmethod
    def _validate_region(region: object) -> str:
        import re

        if (
            not isinstance(region, str)
            or region != region.strip()
            or not re.fullmatch(r"^[a-z]{2}-[a-z]{2,10}$", region)
        ):
            raise ValueError(
                f"Région Scaleway S3 invalide : {region!r} (attendu : ^[a-z]{{2}}-[a-z]{{2,10}}$)."
            )
        return region

    @staticmethod
    def _validate_sse_algorithm(sse_algorithm: object) -> str:
        if not isinstance(sse_algorithm, str) or sse_algorithm != "AES256":
            raise ValueError(
                f"Algorithme SSE S3 invalide : {sse_algorithm!r} (strictement 'AES256' requis)."
            )
        return sse_algorithm

    @staticmethod
    def _read_scw_credentials() -> tuple[str, str]:
        import os

        access_key = os.environ.get("SCW_ACCESS_KEY", "").strip()
        secret_key = os.environ.get("SCW_SECRET_KEY", "").strip()
        if not access_key or not secret_key:
            raise RuntimeError(
                "Identifiants Scaleway manquants pour l'appel S3 SSE : les variables "
                "d'environnement SCW_ACCESS_KEY et SCW_SECRET_KEY doivent être définies."
            )
        return access_key, secret_key

    @staticmethod
    def _build_sse_xml(sse_algorithm: str) -> bytes:
        xml = (
            '<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<Rule><ApplyServerSideEncryptionByDefault>"
            f"<SSEAlgorithm>{sse_algorithm}</SSEAlgorithm>"
            "</ApplyServerSideEncryptionByDefault></Rule>"
            "</ServerSideEncryptionConfiguration>"
        )
        return xml.encode("utf-8")

    @staticmethod
    def _sign_s3_request(
        *,
        method: str,
        bucket_name: str,
        region: str,
        access_key: str,
        secret_key: str,
        body: bytes = b"",
    ) -> tuple[str, dict[str, str], str]:
        import base64
        import hashlib
        import hmac
        from datetime import UTC, datetime

        service = "s3"
        host = f"s3.{region}.scw.cloud"
        canonical_uri = f"/{bucket_name}"
        canonical_querystring = "encryption="
        url = f"https://{host}{canonical_uri}?{canonical_querystring}"

        now = datetime.now(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        payload_hash = hashlib.sha256(body).hexdigest()

        headers_to_sign: list[tuple[str, str]] = [
            ("host", host),
            ("x-amz-content-sha256", payload_hash),
            ("x-amz-date", amz_date),
        ]
        content_md5: str | None = None
        if body:
            content_md5 = base64.b64encode(
                hashlib.md5(body, usedforsecurity=False).digest()
            ).decode("ascii")
            headers_to_sign.append(("content-md5", content_md5))

        headers_to_sign.sort(key=lambda pair: pair[0])

        canonical_headers = "".join(f"{name}:{value}\n" for name, value in headers_to_sign)
        signed_headers = ";".join(name for name, _ in headers_to_sign)

        canonical_request = (
            f"{method}\n"
            f"{canonical_uri}\n"
            f"{canonical_querystring}\n"
            f"{canonical_headers}\n"
            f"{signed_headers}\n"
            f"{payload_hash}"
        )

        algorithm = "AWS4-HMAC-SHA256"
        credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = (
            f"{algorithm}\n"
            f"{amz_date}\n"
            f"{credential_scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )

        k_date = hmac.new(
            f"AWS4{secret_key}".encode(),
            date_stamp.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
        k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
        k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
        signature = hmac.new(
            k_signing,
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        authorization = (
            f"{algorithm} "
            f"Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, "
            f"Signature={signature}"
        )

        request_headers: dict[str, str] = {
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": authorization,
        }
        if content_md5 is not None:
            request_headers["Content-MD5"] = content_md5
            request_headers["Content-Type"] = "application/xml"

        return url, request_headers, signature

    def _s3_request(
        self,
        *,
        method: str,
        bucket_name: str,
        region: str,
        body: bytes = b"",
        allow_statuses: tuple[int, ...] = (),
    ) -> int:
        import http.client
        import re
        import ssl
        import time
        import urllib.error
        import urllib.request
        from contextlib import suppress

        access_key, secret_key = self._read_scw_credentials()
        ssl_context = ssl.create_default_context()

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(
                self,
                req: Any,
                fp: Any,
                code: int,
                msg: str,
                headers: Any,
                newurl: str,
            ) -> None:
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    "Redirects are disabled for Scaleway S3 SSE requests",
                    headers,
                    fp,
                )

        def _redact(text: str, auth_header: str, signature: str) -> str:
            sanitized = text
            for secret in (secret_key, access_key, auth_header, signature):
                if secret:
                    sanitized = sanitized.replace(secret, "[REDACTED]")
            sanitized = re.sub(
                r"AWS4-HMAC-SHA256\s+[^\r\n\"'<>]+",
                "AWS4-HMAC-SHA256 [REDACTED]",
                sanitized,
            )
            sanitized = re.sub(r"[\x00-\x1f\x7f]+", " ", sanitized)
            return sanitized[:512]

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl_context),
            _NoRedirectHandler(),
        )

        max_attempts = 3
        last_error: Exception | None = None
        for attempt in range(1, max_attempts + 1):
            url, headers, signature = self._sign_s3_request(
                method=method,
                bucket_name=bucket_name,
                region=region,
                access_key=access_key,
                secret_key=secret_key,
                body=body,
            )
            auth_header = headers["Authorization"]
            data: bytes | None = body if body else None
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=15) as response:
                    return int(response.getcode() or 200)
            except urllib.error.HTTPError as exc:
                try:
                    if exc.code in allow_statuses:
                        return int(exc.code)
                    err_body = ""
                    try:
                        err_body = exc.read(4096).decode("utf-8", errors="replace")
                    except Exception:
                        err_body = ""
                finally:
                    with suppress(Exception):
                        exc.close()
                safe_err = _redact(err_body or str(exc.reason), auth_header, signature)
                if exc.code in (429, 500, 502, 503, 504) and attempt < max_attempts:
                    last_error = RuntimeError(
                        f"Scaleway S3 SSE ({method} {url}) HTTP {exc.code}: {safe_err}"
                    )
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * (2 ** (attempt - 1)))
                    continue
                raise RuntimeError(
                    f"Scaleway S3 SSE ({method} {url}) HTTP {exc.code}: {safe_err}"
                ) from None
            except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
                safe_reason = _redact(str(exc), auth_header, signature)
                last_error = RuntimeError(
                    f"Scaleway S3 SSE ({method} {url}) erreur réseau: {safe_reason}"
                )
                if attempt < max_attempts:
                    if self._retry_base_delay > 0:
                        time.sleep(self._retry_base_delay * (2 ** (attempt - 1)))
                    continue
                raise last_error from None

        assert last_error is not None
        raise last_error

    def create(self, props: dict[str, Any]) -> pulumi.dynamic.CreateResult:
        bucket_name = self._validate_bucket_name(props.get("bucket_name"))
        region = self._validate_region(props.get("region"))
        sse_algorithm = self._validate_sse_algorithm(props.get("sse_algorithm", "AES256"))

        xml_body = self._build_sse_xml(sse_algorithm)
        self._s3_request(
            method="PUT",
            bucket_name=bucket_name,
            region=region,
            body=xml_body,
        )

        outs: dict[str, Any] = {
            "bucket_name": bucket_name,
            "region": region,
            "sse_algorithm": sse_algorithm,
        }
        return pulumi.dynamic.CreateResult(
            id_=f"s3-sse:{region}/{bucket_name}",
            outs=outs,
        )

    def diff(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.DiffResult:
        unknown = "04da6b54-80e4-46f7-96ec-b56ff0331ba9"

        raw_bucket_name = _news.get("bucket_name")
        raw_region = _news.get("region")
        raw_sse_algorithm = _news.get("sse_algorithm", "AES256")

        replaces: list[str] = []
        if raw_bucket_name == unknown:
            replaces.append("bucket_name")
        else:
            new_bucket_name = self._validate_bucket_name(raw_bucket_name)
            if _olds.get("bucket_name") != new_bucket_name:
                replaces.append("bucket_name")

        if raw_region == unknown:
            replaces.append("region")
        else:
            new_region = self._validate_region(raw_region)
            if _olds.get("region") != new_region:
                replaces.append("region")

        if raw_sse_algorithm == unknown:
            changed = True
        else:
            new_sse_algorithm = self._validate_sse_algorithm(raw_sse_algorithm)
            changed = bool(replaces) or _olds.get("sse_algorithm") != new_sse_algorithm

        return pulumi.dynamic.DiffResult(changes=changed, replaces=replaces)

    def update(
        self,
        _id: str,
        _olds: dict[str, Any],
        _news: dict[str, Any],
    ) -> pulumi.dynamic.UpdateResult:
        bucket_name = self._validate_bucket_name(_news.get("bucket_name"))
        region = self._validate_region(_news.get("region"))
        sse_algorithm = self._validate_sse_algorithm(_news.get("sse_algorithm", "AES256"))

        xml_body = self._build_sse_xml(sse_algorithm)
        self._s3_request(
            method="PUT",
            bucket_name=bucket_name,
            region=region,
            body=xml_body,
        )

        outs: dict[str, Any] = {
            "bucket_name": bucket_name,
            "region": region,
            "sse_algorithm": sse_algorithm,
        }
        return pulumi.dynamic.UpdateResult(outs=outs)

    def delete(self, _id: str, _props: dict[str, Any]) -> None:
        bucket_name = self._validate_bucket_name(_props.get("bucket_name"))
        region = self._validate_region(_props.get("region"))

        self._s3_request(
            method="DELETE",
            bucket_name=bucket_name,
            region=region,
            allow_statuses=(404,),
        )


class S3BucketServerSideEncryption(pulumi.dynamic.Resource):
    """Ressource dynamique Pulumi configurant le chiffrement SSE-ONE / SSE-S3 (`AES256`)."""

    bucket_name: pulumi.Output[str]
    region: pulumi.Output[str]
    sse_algorithm: pulumi.Output[str]

    def __init__(
        self,
        name: str,
        *,
        bucket_name: pulumi.Input[str],
        region: pulumi.Input[str],
        sse_algorithm: pulumi.Input[str] = "AES256",
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        if isinstance(bucket_name, str):
            S3BucketSseProvider._validate_bucket_name(bucket_name)
        if isinstance(region, str):
            S3BucketSseProvider._validate_region(region)
        if isinstance(sse_algorithm, str):
            S3BucketSseProvider._validate_sse_algorithm(sse_algorithm)

        props: dict[str, Any] = {
            "bucket_name": bucket_name,
            "region": region,
            "sse_algorithm": sse_algorithm,
        }
        super().__init__(S3BucketSseProvider(), name, props, opts)
