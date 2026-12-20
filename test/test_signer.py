import hashlib
import unittest
from dataclasses import replace
from unittest.mock import Mock

from cryptography import x509
from cryptography.hazmat import asn1

from tsp_client import DigestAlgorithm, InvalidInput, InvalidTimeStampToken, NonceMismatchError, TSPSigner, VerifyResult
from tsp_client import asn1 as tsp
from tsp_client.exceptions import TSPClientSigningError
from tsp_client.testing import MockTSA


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
        self.assertEqual(result.gen_time, result.tst_info.gen_time.as_datetime())
        verified = self.tsa.verifier.verify(token, message=b"abc")
        self.assertEqual(asn1.encode_der(result.tst_info), asn1.encode_der(verified.tst_info))

    def test_sign_precomputed_digest(self):
        digest = hashlib.sha512(b"abc").digest()
        token = self.signer.sign(message_digest=digest, signing_settings=self.tsa.signing_settings)
        self.assertIsInstance(token, bytes)
        self.tsa.verifier.verify(token, message=b"abc")

    def test_signer_uses_configured_verifier(self):
        other = MockTSA()
        settings = replace(self.tsa.signing_settings, verifier=other.verifier)
        with self.assertRaises(InvalidTimeStampToken):
            self.signer.sign(b"abc", signing_settings=settings)

    def test_invalid_settings_before_request(self):
        post = Mock()
        for options in ({"policy": "bad-oid"}, {"digest_algorithm": DigestAlgorithm.SHA1}):
            with self.subTest(options=options), self.assertRaises(InvalidInput):
                settings = replace(self.tsa.signing_settings, transport=post, **options)
                self.signer.sign_with_result(b"abc", signing_settings=settings)
        post.assert_not_called()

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
