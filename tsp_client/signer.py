import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import ClassVar

import requests
from cryptography import x509
from cryptography.hazmat import asn1

from . import asn1 as tsp
from .algorithms import _DEFAULT_DIGEST_ALGORITHMS, DigestAlgorithm
from .exceptions import InvalidInput, InvalidTimeStampToken, TSPClientNetworkError, TSPClientSigningError
from .verifier import TSPVerifier, VerifyResult


@dataclass(frozen=True)
class SigningSettings:
    """Request a specific TSA policy by dotted OID and optionally supply a verifier for private CA trust.

    The default HTTP client uses ``connect_timeout`` and ``read_timeout`` in seconds.
    The read timeout limits inactivity between reads. Redirects and compressed responses
    are rejected. ``max_response_size`` limits the timestamp response in bytes.

    Both signing methods raise ``TSPClientNetworkError`` for Requests exceptions,
    ``ConnectionError`` and ``TimeoutError``, including those raised by a custom
    request callback. Other callback exceptions propagate unchanged.
    """

    tsp_server: str = "https://timestamp.sigstore.dev/api/v1/timestamp"
    digest_algorithm: DigestAlgorithm = DigestAlgorithm.SHA512
    transport: Callable[..., requests.Response] = requests.post
    policy: str | None = None
    verifier: TSPVerifier | None = None
    connect_timeout: float = 5.0
    read_timeout: float = 30.0
    max_response_size: int = 1024 * 1024

    def __post_init__(self) -> None:
        for timeout in (self.connect_timeout, self.read_timeout):
            if type(timeout) not in (int, float) or not 0 < timeout < float("inf"):
                raise InvalidInput("Connection and read timeouts must be positive and finite")
        if type(self.max_response_size) is not int or self.max_response_size <= 0:
            raise InvalidInput("max_response_size must be a positive number of bytes")


_DEFAULT_SIGNING_SETTINGS = SigningSettings()


def _reject_redirect(response: requests.Response, **kwargs: object) -> None:
    # Requests reads redirect bodies to prepare the next request even with allow_redirects=False.
    if response.is_redirect:
        response.close()
        raise TSPClientSigningError("Timestamp server returned a redirect")


class TSPSigner:
    headers: ClassVar[dict[str, str]] = {
        "Content-Type": "application/timestamp-query",
        "Accept": "application/timestamp-reply",
    }
    max_clock_drift = timedelta(minutes=1)

    def _request_timestamp(self, request: tsp.TimeStampReq, settings: SigningSettings) -> bytes:
        data = asn1.encode_der(request)
        limit = settings.max_response_size
        if settings.transport is not SigningSettings.transport:
            response = settings.transport(settings.tsp_server, headers=self.headers, data=data)
            response.raise_for_status()
            content = response.content
            if len(content) > limit:
                raise TSPClientSigningError(f"Timestamp response exceeds {limit} bytes")
            return content

        with requests.post(
            settings.tsp_server,
            headers={**self.headers, "Accept-Encoding": "identity"},
            data=data,
            timeout=(settings.connect_timeout, settings.read_timeout),
            stream=True,
            allow_redirects=False,
            hooks={"response": _reject_redirect},
        ) as response:
            response.raise_for_status()
            # Microsoft's TSA labels uncompressed DER responses as binary.
            if response.headers.get("Content-Encoding", "identity").lower() not in ("identity", "binary"):
                raise TSPClientSigningError("Expected an uncompressed timestamp response")
            body = bytearray()
            for chunk in response.iter_content(chunk_size=min(8192, limit + 1)):
                if len(body) + len(chunk) > limit:
                    raise TSPClientSigningError(f"Timestamp response exceeds {limit} bytes")
                body.extend(chunk)
            return bytes(body)

    def _check_clock_drift(self, verify_result: VerifyResult) -> None:
        now = datetime.now(tz=timezone.utc)
        gen_time = verify_result.gen_time
        if gen_time < now - self.max_clock_drift:
            raise TSPClientSigningError("Timestamp returned by server is too far in the past")
        if gen_time > now + self.max_clock_drift:
            raise TSPClientSigningError("Timestamp returned by server is too far in the future")

    def sign(
        self,
        message: bytes | None = None,
        *,
        message_digest: bytes | None = None,
        signing_settings: SigningSettings = _DEFAULT_SIGNING_SETTINGS,
    ) -> bytes:
        """Return the verified timestamp token as DER bytes."""
        token, _ = self.sign_with_result(message, message_digest=message_digest, signing_settings=signing_settings)
        return token

    def sign_with_result(
        self,
        message: bytes | None = None,
        *,
        message_digest: bytes | None = None,
        signing_settings: SigningSettings = _DEFAULT_SIGNING_SETTINGS,
    ) -> tuple[bytes, VerifyResult]:
        """Return the DER timestamp token and its verification result from the same request."""
        if message is None and message_digest is None:
            raise InvalidInput("Expected at least one of message or message_digest to be set")
        if message is not None and message_digest is not None:
            raise InvalidInput("Expected only one of message and message_digest to be set")
        digest_algorithm = signing_settings.digest_algorithm
        if digest_algorithm not in _DEFAULT_DIGEST_ALGORITHMS:
            raise InvalidInput(f"Unsupported digest algorithm for signing: {digest_algorithm}")

        hasher = digest_algorithm.implementation()

        if message is not None:
            hasher.update(message)
            message_digest = hasher.digest()
        elif len(message_digest) != hasher.digest_size:  # type: ignore[arg-type]
            raise InvalidInput(f"Expected a {hasher.digest_size}-byte digest for {digest_algorithm.name}")

        try:
            policy = x509.ObjectIdentifier(signing_settings.policy) if signing_settings.policy is not None else None
        except (TypeError, ValueError) as exc:
            raise InvalidInput("Expected a valid timestamp policy OID") from exc

        nonce = secrets.randbits(256)
        tsp_request = tsp.TimeStampReq(
            version=1,
            message_imprint=tsp.MessageImprint(
                hash_algorithm=tsp.AlgorithmIdentifier(algorithm=digest_algorithm.oid),
                hashed_message=message_digest,  # type: ignore[arg-type]
            ),
            req_policy=policy,
            cert_req=True,
            nonce=nonce,
        )
        try:
            response_data = self._request_timestamp(tsp_request, signing_settings)
        except (requests.RequestException, ConnectionError, TimeoutError) as exc:
            # Request exceptions can include URLs with credentials.
            detail = type(exc).__name__
            if isinstance(exc, requests.HTTPError) and exc.response is not None:
                detail = f"HTTP {exc.response.status_code}"
            raise TSPClientNetworkError(f"Timestamp request failed ({detail})") from exc

        try:
            response = asn1.decode_der(tsp.TimeStampResp, response_data)
        except ValueError as exc:
            raise TSPClientSigningError("Invalid timestamp response") from exc
        status = response.status
        if status.status != 0 or response.time_stamp_token is None:
            detail = " ".join(status.status_string or [])
            if status.fail_info is not None:
                detail += f" (failInfo {status.fail_info.as_bytes().hex()})"
            raise TSPClientSigningError(f"No timestamp granted (status {status.status}) {detail}".rstrip())
        tst = asn1.encode_der(response.time_stamp_token)
        verifier = signing_settings.verifier if signing_settings.verifier is not None else TSPVerifier()
        verify_result = verifier.verify(tst, nonce=nonce, message_digest=message_digest)
        if verify_result.digest_algorithm != digest_algorithm:
            raise InvalidTimeStampToken("Timestamp digest algorithm differs from the requested algorithm")
        if policy is not None and verify_result.tst_info.policy != policy:
            raise InvalidTimeStampToken("Timestamp policy differs from the requested policy")
        self._check_clock_drift(verify_result)
        return tst, verify_result
