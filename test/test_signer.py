import hashlib
import unittest
from dataclasses import replace
from io import BytesIO
from unittest.mock import Mock, patch

import requests
from cryptography import x509
from cryptography.hazmat import asn1
from requests.adapters import HTTPAdapter

from tsp_client import (
    DigestAlgorithm,
    InvalidInput,
    InvalidTimeStampToken,
    NonceMismatchError,
    SignatureMethod,
    SigningSettings,
    TSPClientError,
    TSPClientNetworkError,
    TSPClientSigningError,
    TSPClientVerifyingError,
    TSPSigner,
    VerifyResult,
)
from tsp_client import asn1 as tsp
from tsp_client.testing import MockTSA


def _http_response(body, status=200):
    response = requests.Response()
    response.status_code = status
    response.raw = BytesIO(body)
    return response


class TestTSPSigner(unittest.TestCase):
    def setUp(self):
        self.tsa = MockTSA()
        self.signer = TSPSigner()

    def test_sign_with_result(self):
        settings = replace(self.tsa.signing_settings, digest_algorithm=DigestAlgorithm.SHA384, policy="1.2.3.42")
        token, result = self.signer.sign_with_result(b"abc", signing_settings=settings)
        self.assertIsInstance(token, bytes)
        self.assertIsInstance(result, VerifyResult)
        self.assertEqual(result.policy, settings.policy)
        self.assertEqual(result.digest_algorithm, DigestAlgorithm.SHA384)
        self.assertEqual(result.signature_method, SignatureMethod.ECDSA_SHA256)
        self.assertEqual(result.gen_time, result.tst_info.gen_time.as_datetime())
        verified = self.tsa.verifier.verify(token, message=b"abc")
        self.assertEqual(result.certificate_chain, verified.certificate_chain)
        self.assertEqual(result.signing_certificate, verified.signing_certificate)
        self.assertEqual(asn1.encode_der(result.tst_info), asn1.encode_der(verified.tst_info))

    def test_sign_precomputed_digest(self):
        digest = hashlib.sha512(b"abc").digest()
        token = self.signer.sign(message_digest=digest, signing_settings=self.tsa.signing_settings)
        self.assertIsInstance(token, bytes)
        self.tsa.verifier.verify(token, message=b"abc")

    def test_signer_uses_configured_verifier(self):
        other = MockTSA()
        settings = replace(self.tsa.signing_settings, verifier=other.verifier)
        with self.assertRaises(TSPClientVerifyingError) as caught:
            self.signer.sign(b"abc", signing_settings=settings)
        self.assertIsInstance(caught.exception, InvalidTimeStampToken)

    def test_invalid_settings_before_request(self):
        post = Mock()
        for options in (
            {"policy": "bad-oid"},
            {"digest_algorithm": DigestAlgorithm.SHA1},
            {"connect_timeout": 0},
            {"connect_timeout": True},
            {"connect_timeout": float("inf")},
            {"read_timeout": -1},
            {"read_timeout": float("nan")},
            {"max_response_size": 0},
            {"max_response_size": True},
        ):
            with self.subTest(options=options), self.assertRaises(InvalidInput):
                settings = replace(self.tsa.signing_settings, transport=post, **options)
                self.signer.sign_with_result(b"abc", signing_settings=settings)
        post.assert_not_called()

    @patch.object(HTTPAdapter, "send")
    def test_http_request(self, send):
        def respond(request, **kwargs):
            self.assertEqual(request.url, "https://timestamp.sigstore.dev/api/v1/timestamp")
            self.assertTrue(kwargs["stream"])
            self.assertEqual(kwargs["timeout"], (1.5, 2.5))
            self.assertEqual(request.headers["Accept-Encoding"], "identity")
            reply = self.tsa.post(request.url, headers=request.headers, data=request.body)
            response = _http_response(reply.content)
            if encoding is not None:
                response.headers["Content-Encoding"] = encoding
            return response

        send.side_effect = respond
        settings = SigningSettings(connect_timeout=1.5, read_timeout=2.5, verifier=self.tsa.verifier)
        for encoding in (None, "identity", "binary", "Binary"):
            with self.subTest(encoding=encoding):
                token = self.signer.sign(b"abc", signing_settings=settings)
                self.tsa.verifier.verify(token, message=b"abc")

    @patch.object(HTTPAdapter, "send")
    def test_http_response_size(self, send):
        status = tsp.PKIStatusInfo(status=2, status_string=["Request rejected"])
        body = asn1.encode_der(tsp.TimeStampResp(status=status))
        settings = SigningSettings(max_response_size=len(body))
        send.return_value = _http_response(body)
        with self.assertRaisesRegex(TSPClientSigningError, "Request rejected"):
            self.signer.sign(b"abc", signing_settings=settings)

        response = send.return_value = _http_response(b"")
        response.headers["Content-Encoding"] = "binary"
        response.raw.read = Mock(side_effect=[body, b"!", AssertionError("Read past limit")])
        with self.assertRaisesRegex(TSPClientSigningError, "exceeds"):
            self.signer.sign(b"abc", signing_settings=settings)
        self.assertTrue(response.raw.closed)

    def test_http_rejections_close_without_reading(self):
        for status, headers, error in (
            (302, {"Location": "https://tsa.invalid/"}, TSPClientSigningError),
            (200, {"Content-Encoding": "gzip"}, TSPClientSigningError),
            (503, {}, TSPClientNetworkError),
        ):
            response = _http_response(b"", status)
            response.headers.update(headers)
            response.raw.read = Mock(side_effect=AssertionError("Unexpected body read"))
            with self.subTest(status=status), patch.object(HTTPAdapter, "send", return_value=response) as send:
                with self.assertRaises(error) as caught:
                    self.signer.sign(b"abc")
                send.assert_called_once()
                self.assertTrue(response.raw.closed)
                if status == 503:
                    self.assertIsInstance(caught.exception.__cause__, requests.HTTPError)
                    self.assertIn("503", str(caught.exception))

    @patch.object(HTTPAdapter, "send")
    def test_network_error(self, send):
        failure = requests.Timeout("sensitive request details")
        send.side_effect = failure
        with self.assertRaises(TSPClientError) as caught:
            self.signer.sign(b"abc")
        self.assertIsInstance(caught.exception, TSPClientSigningError)
        self.assertIsInstance(caught.exception, TSPClientNetworkError)
        self.assertIs(caught.exception.__cause__, failure)
        self.assertNotIn(str(failure), str(caught.exception))

    @patch.object(HTTPAdapter, "send")
    def test_network_error_reading_response(self, send):
        response = send.return_value = _http_response(b"")
        failure = requests.ConnectionError("Connection lost")
        response.raw.read = Mock(side_effect=failure)
        with self.assertRaises(TSPClientNetworkError) as caught:
            self.signer.sign_with_result(b"abc")
        self.assertIs(caught.exception.__cause__, failure)
        self.assertTrue(response.raw.closed)

    def test_custom_request_errors(self):
        for failure in (requests.Timeout(), TimeoutError(), ConnectionError()):
            settings = SigningSettings(transport=Mock(side_effect=failure))
            with self.subTest(failure=failure), self.assertRaises(TSPClientNetworkError) as caught:
                self.signer.sign(b"abc", signing_settings=settings)
            self.assertIs(caught.exception.__cause__, failure)

        settings = SigningSettings(transport=Mock(side_effect=ValueError("Callback error")))
        with self.assertRaisesRegex(ValueError, "Callback error"):
            self.signer.sign(b"abc", signing_settings=settings)

    def test_custom_response_size(self):
        settings = replace(self.tsa.signing_settings, max_response_size=1)
        with self.assertRaisesRegex(TSPClientSigningError, "exceeds"):
            self.signer.sign(b"abc", signing_settings=settings)

    def test_policy_mismatch(self):
        def respond(url, *, headers, data):
            request = asn1.decode_der(tsp.TimeStampReq, data)
            self.assertEqual(request.req_policy, x509.ObjectIdentifier("1.2.3.42"))
            request.req_policy = policy
            return self.tsa.post(url, headers=headers, data=asn1.encode_der(request))

        settings = replace(self.tsa.signing_settings, policy="1.2.3.42", transport=respond)
        for policy in (None, x509.ObjectIdentifier("1.2.3.43")):
            with self.subTest(policy=policy), self.assertRaisesRegex(InvalidTimeStampToken, "policy"):
                self.signer.sign(b"abc", signing_settings=settings)

    def test_missing_nonce(self):
        def respond(url, *, headers, data):
            request = asn1.decode_der(tsp.TimeStampReq, data)
            request.nonce = None
            return self.tsa.post(url, headers=headers, data=asn1.encode_der(request))

        settings = replace(self.tsa.signing_settings, transport=respond)
        with self.assertRaises(NonceMismatchError):
            self.signer.sign_with_result(b"abc", signing_settings=settings)

    def test_digest_algorithm_mismatch(self):
        def respond(url, *, headers, data):
            request = asn1.decode_der(tsp.TimeStampReq, data)
            self.assertEqual(request.message_imprint.hash_algorithm.algorithm, DigestAlgorithm.SHA256.oid)
            request.message_imprint.hash_algorithm.algorithm = DigestAlgorithm.SHA3_256.oid
            return self.tsa.post(url, headers=headers, data=asn1.encode_der(request))

        settings = replace(self.tsa.signing_settings, digest_algorithm=DigestAlgorithm.SHA256, transport=respond)
        with self.assertRaisesRegex(InvalidTimeStampToken, "digest algorithm"):
            self.signer.sign_with_result(message_digest=hashlib.sha256(b"abc").digest(), signing_settings=settings)

    def test_trailing_response_data(self):
        def respond(url, *, headers, data):
            response = self.tsa.post(url, headers=headers, data=data)
            return Mock(content=response.content + b"extra")

        settings = replace(self.tsa.signing_settings, transport=respond)
        with self.assertRaises(TSPClientSigningError):
            self.signer.sign(b"abc", signing_settings=settings)
