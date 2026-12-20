import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

import requests
from cryptography.hazmat import asn1

from . import asn1 as tsp
from .algorithms import _DEFAULT_DIGEST_ALGORITHMS, DigestAlgorithm
from .exceptions import InvalidInput, TSPClientSigningError
from .verifier import TSPVerifier, VerifyResult


@dataclass(frozen=True)
class SigningSettings:
    tsp_server: str = "http://timestamp.digicert.com"
    digest_algorithm: DigestAlgorithm = DigestAlgorithm.SHA512
    transport: Callable = requests.post
    policy: Optional[str] = None


class TSPSigner:
    headers = {"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"}
    max_clock_drift = timedelta(minutes=1)

    def __init__(self) -> None:
        self._verifier = TSPVerifier()

    def _check_clock_drift(self, verify_result: VerifyResult):
        now = datetime.now(tz=timezone.utc)
        gen_time = verify_result.tst_info.gen_time.as_datetime()
        if gen_time < now - self.max_clock_drift:
            raise TSPClientSigningError("Timestamp returned by server is too far in the past")
        if gen_time > now + self.max_clock_drift:
            raise TSPClientSigningError("Timestamp returned by server is too far in the future")

    def sign(
        self, message=None, *, message_digest=None, signing_settings: SigningSettings = SigningSettings()
    ) -> bytes:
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
        elif len(message_digest) != hasher.digest_size:
            raise InvalidInput(f"Expected a {hasher.digest_size}-byte digest for {digest_algorithm.name}")

        nonce = secrets.randbits(256)
        tsp_request = tsp.TimeStampReq(
            version=1,
            message_imprint=tsp.MessageImprint(
                hash_algorithm=tsp.AlgorithmIdentifier(algorithm=digest_algorithm.oid),
                hashed_message=message_digest,
            ),
            cert_req=True,
            nonce=nonce,
        )
        res = signing_settings.transport(
            signing_settings.tsp_server, headers=self.headers, data=asn1.encode_der(tsp_request)
        )
        res.raise_for_status()
        try:
            response = asn1.decode_der(tsp.TimeStampResp, res.content)
        except ValueError as exc:
            raise TSPClientSigningError("Invalid timestamp response") from exc
        status = response.status
        if status.status != 0 or response.time_stamp_token is None:
            detail = " ".join(status.status_string or [])
            if status.fail_info is not None:
                detail += f" (failInfo {status.fail_info.as_bytes().hex()})"
            raise TSPClientSigningError(f"No timestamp granted (status {status.status}) {detail}".rstrip())
        tst = asn1.encode_der(response.time_stamp_token)
        verify_result = self._verifier.verify(tst, nonce=nonce, message_digest=message_digest)
        self._check_clock_drift(verify_result)
        return tst
