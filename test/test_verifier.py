import unittest
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from asn1crypto import cms, tsp
from asn1crypto.x509 import Certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID

from tsp_client import DigestMismatchError, InvalidInput, InvalidTimeStampToken, TSPVerifier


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

    def _token(self, *, eku=ExtendedKeyUsageOID.TIME_STAMPING, cert_hash=hashes.SHA256()):
        leaf, key = _certificate("Test TSA", ca=False, issuer=self.intermediate, eku=eku)
        chain = [
            Certificate.load(cert.public_bytes(Encoding.DER)) for cert in (leaf, self.intermediate[0], self.root[0])
        ]
        info = tsp.TSTInfo(
            {
                "version": "v1",
                "policy": "1.2.3.4",
                "message_imprint": {
                    "hash_algorithm": {"algorithm": "sha256"},
                    "hashed_message": sha256(b"abc").digest(),
                },
                "serial_number": 1,
                "gen_time": datetime.now(timezone.utc),
            }
        )
        if isinstance(cert_hash, hashes.SHA1):
            signing_cert = {"type": "signing_certificate", "values": [{"certs": [{"cert_hash": chain[0].sha1}]}]}
        else:
            cert_id = {"hash_algorithm": {"algorithm": cert_hash.name}, "cert_hash": leaf.fingerprint(cert_hash)}
            signing_cert = {"type": "signing_certificate_v2", "values": [{"certs": [cert_id]}]}
        attrs = cms.CMSAttributes(
            [
                {"type": "content_type", "values": ["tst_info"]},
                {"type": "message_digest", "values": [sha256(info.dump()).digest()]},
                signing_cert,
            ]
        )
        signer = cms.SignerInfo(
            {
                "version": "v1",
                "sid": {"issuer_and_serial_number": {"issuer": chain[0].issuer, "serial_number": leaf.serial_number}},
                "digest_algorithm": {"algorithm": "sha256"},
                "signed_attrs": attrs,
                "signature_algorithm": {"algorithm": "sha256_ecdsa"},
                "signature": key.sign(attrs.dump(), ec.ECDSA(hashes.SHA256())),
            }
        )
        signed = cms.SignedData(
            {
                "version": "v3",
                "digest_algorithms": [{"algorithm": "sha256"}],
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
        token = self._token(cert_hash=hashes.SHA1()).dump()
        self.verifier.verify(token, message=b"abc")
        self.verifier.require_ess_cert_id_v2 = True
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(token, message=b"abc")
        self.verifier.verify(self._token(cert_hash=hashes.SHA384()).dump(), message=b"abc")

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
