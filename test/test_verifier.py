import hashlib
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from asn1crypto import cms, tsp
from asn1crypto.x509 import Certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID

from tsp_client import (
    DigestAlgorithm,
    DigestMismatchError,
    InvalidInput,
    InvalidTimeStampToken,
    SignatureConfiguration,
    SignatureMethod,
    SigningSettings,
    TSPSigner,
    TSPVerifier,
)

_SHA1_DIGEST_CONFIG = SignatureConfiguration(
    digest_algorithms=frozenset({DigestAlgorithm.SHA1, DigestAlgorithm.SHA256})
)


def _certificate(name, *, ca, issuer=None, eku=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    issuer_name, issuer_key = (issuer[0].subject, issuer[1]) if issuer else (subject, key)
    now = datetime.now(timezone.utc)
    usage = x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=True)
    return builder.sign(issuer_key, hashes.SHA256()), key


class TestTSPVerifier(unittest.TestCase):
    def setUp(self):
        self.root = _certificate("Test root", ca=True)
        self.intermediate = _certificate("Test CA", ca=True, issuer=self.root, eku=ExtendedKeyUsageOID.TIME_STAMPING)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.ca_file = Path(directory.name) / "2faabc7f.0"  # OpenSSL subject hash for CN=Test root
        self.ca_file.write_bytes(self.root[0].public_bytes(Encoding.PEM))
        self.verifier = TSPVerifier(ca_pem_file=str(self.ca_file))

    def _token(
        self,
        *,
        eku=ExtendedKeyUsageOID.TIME_STAMPING,
        cert_hash=hashes.SHA256(),
        legacy_cert_id=False,
        imprint_hash=hashes.SHA256(),
        signer_hash=hashes.SHA256(),
        nonce=None,
    ):
        leaf, key = _certificate("Test TSA", ca=False, issuer=self.intermediate, eku=eku)
        chain = [
            Certificate.load(cert.public_bytes(Encoding.DER)) for cert in (leaf, self.intermediate[0], self.root[0])
        ]
        info = tsp.TSTInfo(
            {
                "version": "v1",
                "policy": "1.2.3.4",
                "message_imprint": {
                    "hash_algorithm": {"algorithm": imprint_hash.name},
                    "hashed_message": hashlib.new(imprint_hash.name, b"abc").digest(),
                },
                "serial_number": 1,
                "gen_time": datetime.now(timezone.utc),
                "nonce": nonce,
            }
        )
        if legacy_cert_id:
            signing_cert = {"type": "signing_certificate", "values": [{"certs": [{"cert_hash": chain[0].sha1}]}]}
        else:
            cert_id = {"hash_algorithm": {"algorithm": cert_hash.name}, "cert_hash": leaf.fingerprint(cert_hash)}
            signing_cert = {"type": "signing_certificate_v2", "values": [{"certs": [cert_id]}]}
        attrs = cms.CMSAttributes(
            [
                {"type": "content_type", "values": ["tst_info"]},
                {"type": "message_digest", "values": [hashlib.new(signer_hash.name, info.dump()).digest()]},
                signing_cert,
            ]
        )
        signer = cms.SignerInfo(
            {
                "version": "v1",
                "sid": {"issuer_and_serial_number": {"issuer": chain[0].issuer, "serial_number": leaf.serial_number}},
                "digest_algorithm": {"algorithm": signer_hash.name},
                "signed_attrs": attrs,
                "signature_algorithm": {"algorithm": f"{signer_hash.name}_ecdsa"},
                "signature": key.sign(attrs.dump(), ec.ECDSA(signer_hash)),
            }
        )
        signed = cms.SignedData(
            {
                "version": "v3",
                "digest_algorithms": [{"algorithm": signer_hash.name}],
                "encap_content_info": {"content_type": "tst_info", "content": info},
                "certificates": chain,
                "signer_infos": [signer],
            }
        )
        return cms.ContentInfo({"content_type": "signed_data", "content": signed})

    def test_trusted_timestamp(self):
        token = self._token().dump()
        for verifier in (self.verifier, TSPVerifier(ca_path=str(self.ca_file.parent))):
            result = verifier.verify(token, message=b"abc")
            self.assertEqual(result.tst_info["serial_number"], 1)

    def test_untrusted_embedded_root(self):
        other_root, _ = _certificate("Other root", ca=True)
        other_file = self.ca_file.with_name("other.pem")
        other_file.write_bytes(other_root.public_bytes(Encoding.PEM))
        token = self._token().dump()
        with self.assertRaises(InvalidTimeStampToken):
            TSPVerifier(ca_pem_file=str(other_file)).verify(token, message=b"abc")
        TSPVerifier(ca_pem_file=str(other_file), ca_path=str(self.ca_file.parent)).verify(token, message=b"abc")

    def test_invalid_ca_bundle(self):
        self.ca_file.write_bytes(b"not a certificate")
        with self.assertRaises(InvalidInput):
            self.verifier.verify(self._token().dump(), message=b"abc")

    def test_signing_certificate_hash(self):
        legacy = self._token(legacy_cert_id=True).dump()
        for token in (legacy, self._token(cert_hash=hashes.SHA1()).dump()):
            with self.assertRaises(InvalidTimeStampToken):
                self.verifier.verify(token, message=b"abc")
            self.verifier.verify(token, message=b"abc", expect_config=_SHA1_DIGEST_CONFIG)
        self.verifier.require_ess_cert_id_v2 = True
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(legacy, message=b"abc", expect_config=_SHA1_DIGEST_CONFIG)
        self.verifier.verify(self._token(cert_hash=hashes.SHA384()).dump(), message=b"abc")

    def test_sha1_message_imprint(self):
        token = self._token(imprint_hash=hashes.SHA1()).dump()
        for inputs in ({}, {"message": b"abc"}, {"message_digest": hashlib.sha1(b"abc").digest()}):
            with self.subTest(inputs=inputs):
                with self.assertRaises(InvalidTimeStampToken):
                    self.verifier.verify(token, **inputs)
                self.verifier.verify(token, expect_config=_SHA1_DIGEST_CONFIG, **inputs)

    def test_mislabeled_message_imprint(self):
        token = self._token(imprint_hash=hashes.SHA1())
        content = token["content"]["encap_content_info"]
        info = content["content"].parsed
        info["message_imprint"]["hash_algorithm"] = {"algorithm": "sha256"}
        content["content"] = info
        with self.assertRaisesRegex(InvalidTimeStampToken, "imprint length"):
            self.verifier.verify(token.dump(), message_digest=hashlib.sha1(b"abc").digest())

    def test_declared_digest_algorithms(self):
        token = self._token()
        token["content"]["digest_algorithms"].append({"algorithm": "sha1"})
        with self.assertRaisesRegex(InvalidTimeStampToken, "SHA1"):
            self.verifier.verify(token.dump())
        self.verifier.verify(token.dump(), expect_config=_SHA1_DIGEST_CONFIG)

    def test_signer_digest_checked_independently(self):
        token = self._token(signer_hash=hashes.SHA1())
        token["content"]["digest_algorithms"] = []
        config = SignatureConfiguration(signature_methods=frozenset({SignatureMethod.ECDSA_SHA1}))
        with self.assertRaisesRegex(InvalidTimeStampToken, "Digest algorithm SHA1"):
            self.verifier.verify(token.dump(), expect_config=config)

    def test_sha1_signature_requires_both_algorithms(self):
        token = self._token(signer_hash=hashes.SHA1())
        methods = frozenset({SignatureMethod.ECDSA_SHA1})
        allowed = replace(_SHA1_DIGEST_CONFIG, signature_methods=methods)
        for algorithm in ("sha1_ecdsa", "ecdsa"):
            token["content"]["signer_infos"][0]["signature_algorithm"] = {"algorithm": algorithm}
            data = token.dump()
            with self.subTest(algorithm=algorithm):
                for config in (_SHA1_DIGEST_CONFIG, SignatureConfiguration(signature_methods=methods)):
                    with self.assertRaises(InvalidTimeStampToken):
                        self.verifier.verify(data, expect_config=config)
                self.verifier.verify(data, expect_config=allowed)
                with self.assertRaises(InvalidTimeStampToken):
                    self.verifier.verify(data)

    def test_signer_rejects_sha1_response(self):
        signer = TSPSigner()
        signer._verifier = self.verifier

        def respond(url, *, headers, data):
            nonce = tsp.TimeStampReq.load(data)["nonce"].native
            token = self._token(nonce=nonce, imprint_hash=hashes.SHA512(), **options)
            response = tsp.TimeStampResp({"status": {"status": "granted"}, "time_stamp_token": token})
            return Mock(content=response.dump())

        for options in ({"signer_hash": hashes.SHA1()}, {"legacy_cert_id": True}):
            with self.subTest(options=options), self.assertRaisesRegex(InvalidTimeStampToken, "SHA1"):
                signer.sign(b"abc", signing_settings=SigningSettings(transport=respond))

    def test_restricted_algorithms(self):
        token = self._token().dump()
        for config in (
            SignatureConfiguration(digest_algorithms=frozenset({DigestAlgorithm.SHA384})),
            SignatureConfiguration(signature_methods=frozenset({SignatureMethod.RSA_SHA256})),
            SignatureConfiguration(digest_algorithms=frozenset()),
            SignatureConfiguration(signature_methods=frozenset()),
        ):
            with self.subTest(config=config), self.assertRaises(InvalidTimeStampToken):
                self.verifier.verify(token, expect_config=config)

    def test_wrong_extended_key_usage(self):
        for eku in (None, ExtendedKeyUsageOID.CLIENT_AUTH):
            with self.subTest(eku=eku), self.assertRaises(InvalidTimeStampToken):
                self.verifier.verify(self._token(eku=eku).dump(), message=b"abc")

    def test_wrong_ca_extended_key_usage(self):
        self.intermediate = _certificate("Test CA", ca=True, issuer=self.root, eku=ExtendedKeyUsageOID.CLIENT_AUTH)
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(self._token().dump(), message=b"abc")

    def test_changed_timestamp_content(self):
        token = self._token()
        content = token["content"]["encap_content_info"]
        info = content["content"].parsed
        info["serial_number"] = 2
        content["content"] = info
        with self.assertRaises(DigestMismatchError):
            self.verifier.verify(token.dump(), message=b"abc")

    def test_invalid_signature(self):
        token = self._token()
        signer = token["content"]["signer_infos"][0]
        signature = signer["signature"].native
        signer["signature"] = signature[:-1] + bytes([signature[-1] ^ 1])
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(token.dump(), message=b"abc")

    def test_mismatched_signature_algorithm(self):
        token = self._token()
        token["content"]["signer_infos"][0]["signature_algorithm"] = {"algorithm": "sha256_rsa"}
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(token.dump(), message=b"abc")
