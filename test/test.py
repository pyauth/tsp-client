#!/usr/bin/env python

import hashlib
import unittest
from unittest.mock import Mock

from tsp_client import (
    DigestAlgorithm,
    DigestMismatchError,
    InvalidInput,
    InvalidTimeStampToken,
    NonceMismatchError,
    SigningSettings,
    TSPSigner,
    TSPVerifier,
)
from tsp_client import asn1 as tsp


class TestTSPClient(unittest.TestCase):
    tsp_servers = [
        "http://timestamp.digicert.com",
        "http://rfc3161timestamp.globalsign.com/advanced",  # throttling or high RTT
    ]

    def setUp(self):
        self.signer = TSPSigner()
        self.verifier = TSPVerifier()

    def test_signer_rejects_sha1_before_request(self):
        post = Mock()
        settings = SigningSettings(digest_algorithm=DigestAlgorithm.SHA1, transport=post)
        digest = hashlib.sha1(b"abc").digest()
        for inputs in ({"message": b"abc"}, {"message_digest": digest}):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(InvalidInput, "SHA1"):
                self.signer.sign(**inputs, signing_settings=settings)
        with self.assertRaises(InvalidInput):
            self.signer.sign(message_digest=digest, signing_settings=SigningSettings(transport=post))
        post.assert_not_called()

    def check_results(self, verified, signed, message, digest):
        self.assertEqual(verified.tst_info.message_imprint.hashed_message, digest)
        self.assertIn(tsp.MESSAGE_DIGEST, {attr.type for attr in verified.signed_attrs.as_list()})

        with self.assertRaises(DigestMismatchError):
            self.verifier.verify(signed, message=message + b"def")

        with self.assertRaises(DigestMismatchError):
            self.verifier.verify(signed, message=b"")

        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(signed, message_digest=reversed(digest))

        with self.assertRaises(NonceMismatchError):
            self.verifier.verify(signed, message_digest=digest, nonce=123)

    def test_basic_tsp_client_operations(self):
        message = b"abc"
        digest = hashlib.sha512(message).digest()

        # sign and verify by message
        signed = self.signer.sign(message)
        verified_by_message = self.verifier.verify(signed, message=message)
        self.check_results(verified_by_message, signed, message, digest)

        # verify by digest
        verified_by_digest = self.verifier.verify(signed, message_digest=digest)
        self.check_results(verified_by_digest, signed, message, digest)

        # sign and verify by digest only
        signed_by_digest = self.signer.sign(message_digest=digest)
        verified_by_digest = self.verifier.verify(signed_by_digest, message_digest=digest)
        self.check_results(verified_by_digest, signed_by_digest, message, digest)

    def test_set_custom_tsa(self):
        message = b"abc"
        for tsp_server in self.tsp_servers:
            signing_settings = SigningSettings(tsp_server=tsp_server)
            signed = self.signer.sign(message, signing_settings=signing_settings)
            self.verifier.verify(signed, message=message)


if __name__ == "__main__":
    unittest.main()
