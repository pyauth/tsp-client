import hashlib
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import Store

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
from tsp_client import asn1 as tsp
from tsp_client.exceptions import TSPClientSigningError
from tsp_client.testing import _attribute, _certificate, _key_usage, _timestamp_token

_SHA256 = hashes.SHA256()
_SHA1_DIGEST_CONFIG = SignatureConfiguration(
    digest_algorithms=frozenset({DigestAlgorithm.SHA1, DigestAlgorithm.SHA256})
)


def _digest_identifier(algorithm):
    return tsp.AlgorithmIdentifier(algorithm=DigestAlgorithm(algorithm.name).oid)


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
        cert_hash=_SHA256,
        legacy_cert_id=False,
        imprint_hash=_SHA256,
        signer_hash=_SHA256,
        nonce=None,
        extra_attrs=(),
        tsa=None,
        gen_time=None,
        **leaf_options,
    ):
        leaf, key = tsa or _certificate("Test TSA", ca=False, issuer=self.intermediate, eku=eku, **leaf_options)
        info = tsp.TSTInfo(
            version=1,
            policy=x509.ObjectIdentifier("1.2.3.4"),
            message_imprint=tsp.MessageImprint(
                hash_algorithm=_digest_identifier(imprint_hash),
                hashed_message=hashlib.new(imprint_hash.name, b"abc").digest(),
            ),
            serial_number=1,
            gen_time=asn1.GeneralizedTime(gen_time or datetime.now(timezone.utc)),
            nonce=nonce,
        )
        content = asn1.encode_der(info)
        if legacy_cert_id:
            legacy_id = tsp.ESSCertID(cert_hash=leaf.fingerprint(hashes.SHA1()))
            signing_cert = _attribute(tsp.SIGNING_CERTIFICATE, tsp.SigningCertificate(certs=[legacy_id]))
        else:
            cert_id = tsp.ESSCertIDv2(
                hash_algorithm=None if isinstance(cert_hash, hashes.SHA256) else _digest_identifier(cert_hash),
                cert_hash=leaf.fingerprint(cert_hash),
            )
            signing_cert = _attribute(tsp.SIGNING_CERTIFICATE_V2, tsp.SigningCertificateV2(certs=[cert_id]))
        attrs = asn1.SetOf(
            [
                _attribute(tsp.CONTENT_TYPE, tsp.TST_INFO),
                _attribute(tsp.MESSAGE_DIGEST, hashlib.new(signer_hash.name, content).digest()),
                signing_cert,
                *extra_attrs,
            ]
        )
        digest_algorithm = DigestAlgorithm(signer_hash.name)
        return _timestamp_token(
            content,
            certificates=[leaf, self.intermediate[0], self.root[0]],
            signed_attrs=attrs,
            signature=key.sign(asn1.encode_der(attrs), ec.ECDSA(signer_hash)),
            digest_algorithm=digest_algorithm,
            signature_method=SignatureMethod[f"ECDSA_{digest_algorithm.name}"],
        )

    def test_trusted_timestamp(self):
        token = asn1.encode_der(self._token())
        for verifier in (self.verifier, TSPVerifier(ca_path=str(self.ca_file.parent))):
            result = verifier.verify(token, message=b"abc")
            self.assertIsInstance(result.tst_info, tsp.TSTInfo)
            self.assertEqual(result.tst_info.serial_number, 1)
            self.assertEqual(result.tst_info.message_imprint.hash_algorithm.algorithm, DigestAlgorithm.SHA256.oid)
            attrs = {attr.type: attr.single_value() for attr in result.signed_attrs.as_list()}
            self.assertEqual(attrs[tsp.CONTENT_TYPE].parse(x509.ObjectIdentifier), tsp.TST_INFO)
            cert_id = attrs[tsp.SIGNING_CERTIFICATE_V2].parse(tsp.SigningCertificateV2).certs[0]
            self.assertIsNone(cert_id.hash_algorithm)
            self.assertEqual(cert_id.hash_algorithm_oid, DigestAlgorithm.SHA256.oid)

    def test_default_trust_includes_certifi(self):
        token = asn1.encode_der(self._token())
        with self.assertRaisesRegex(InvalidTimeStampToken, "certificate chain"):
            TSPVerifier().verify(token, message=b"abc")
        with patch("certifi.where", return_value=str(self.ca_file)):
            TSPVerifier().verify(token, message=b"abc")

    def test_sigstore_default_trust(self):
        # Captured from Sigstore with TSPSigner().sign(b"abc").
        token = Path(__file__).with_name("sigstore.tst").read_bytes()
        TSPVerifier().verify(token, message=b"abc", verification_time="gen_time")
        for verifier in (
            self.verifier,
            TSPVerifier(ca_path=str(self.ca_file.parent)),
            TSPVerifier(ca_store=Store([self.root[0]])),
        ):
            with self.subTest(verifier=verifier), self.assertRaisesRegex(InvalidTimeStampToken, "certificate chain"):
                verifier.verify(token, message=b"abc", verification_time="gen_time")

    def test_tsa_certificate_validity_at_issuance(self):
        tsa = _certificate("Test TSA", ca=False, issuer=self.intermediate, eku=ExtendedKeyUsageOID.TIME_STAMPING)
        start, end = tsa[0].not_valid_before_utc, tsa[0].not_valid_after_utc
        for instant in (start, end):
            with self.subTest(instant=instant):
                token = asn1.encode_der(self._token(tsa=tsa, gen_time=instant))
                self.assertEqual(self.verifier.verify(token, message=b"abc").gen_time, instant)
        for instant in (start - timedelta(microseconds=1), end + timedelta(microseconds=1)):
            with self.subTest(instant=instant):
                token = asn1.encode_der(self._token(tsa=tsa, gen_time=instant))
                with self.assertRaisesRegex(InvalidTimeStampToken, "validity period"):
                    self.verifier.verify(token, message=b"abc")

    def test_archived_timestamp(self):
        issued = datetime.now(timezone.utc) - timedelta(hours=6)
        expires = issued + timedelta(hours=2)
        token = asn1.encode_der(self._token(gen_time=issued, not_valid_after=expires))
        later = (issued + timedelta(hours=1)).astimezone(timezone(timedelta(hours=4)))
        for instant in (issued, later, "gen_time"):
            with self.subTest(instant=instant):
                result = self.verifier.verify(token, message=b"abc", verification_time=instant)
                self.assertEqual(result.gen_time, issued)

        with self.assertRaisesRegex(InvalidTimeStampToken, "certificate chain"):
            self.verifier.verify(token, message=b"abc")
        with self.assertRaisesRegex(InvalidTimeStampToken, "certificate chain"):
            self.verifier.verify(token, message=b"abc", verification_time=expires + timedelta(seconds=1))
        with self.assertRaisesRegex(InvalidTimeStampToken, "after the verification time"):
            self.verifier.verify(token, message=b"abc", verification_time=issued - timedelta(microseconds=1))

    def test_archived_timestamp_with_expired_intermediate(self):
        issued = datetime.now(timezone.utc) - timedelta(hours=6)
        self.intermediate = _certificate(
            "Test CA",
            ca=True,
            issuer=self.root,
            eku=ExtendedKeyUsageOID.TIME_STAMPING,
            not_valid_after=issued + timedelta(hours=1),
        )
        token = asn1.encode_der(self._token(gen_time=issued))
        with self.assertRaisesRegex(InvalidTimeStampToken, "certificate chain"):
            self.verifier.verify(token, message=b"abc")
        self.verifier.verify(token, message=b"abc", verification_time=issued)
        result = self.verifier.verify(token, message=b"abc", verification_time="gen_time")
        self.assertEqual(result.certificate_chain[1], self.intermediate[0])

        after_expiry = self._token(gen_time=issued + timedelta(hours=2))
        with self.assertRaisesRegex(InvalidTimeStampToken, "certificate chain"):
            self.verifier.verify(asn1.encode_der(after_expiry), message=b"abc", verification_time="gen_time")

        # Reject the bad signature before using the claimed time to validate the chain.
        after_expiry.content.signer_infos.as_list()[0].signature = b"invalid"
        with self.assertRaisesRegex(InvalidTimeStampToken, "Invalid timestamp signature"):
            self.verifier.verify(asn1.encode_der(after_expiry), message=b"abc", verification_time="gen_time")

    def test_invalid_verification_time(self):
        token = asn1.encode_der(self._token())
        naive_time = datetime.now(timezone.utc).replace(tzinfo=None)
        for instant in (naive_time, "unknown"):
            with self.subTest(instant=instant), self.assertRaises(InvalidInput):
                self.verifier.verify(token, message=b"abc", verification_time=instant)

    def test_signed_attribute_values(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        unknown = x509.ObjectIdentifier("1.2.3.4")
        for time_type in (asn1.UTCTime, asn1.GeneralizedTime):
            extra = [_attribute(tsp.SIGNING_TIME, time_type(now)), _attribute(unknown, b"abc", b"def")]
            token = self._token(extra_attrs=extra)
            result = self.verifier.verify(asn1.encode_der(token))
            attrs = {attr.type: attr for attr in result.signed_attrs.as_list()}
            times = asn1.decode_der(tsp.SigningTimeAttribute, asn1.encode_der(attrs[tsp.SIGNING_TIME]))
            self.assertEqual(times.values.as_list(), [time_type(now)])
            self.assertEqual([value.parse(bytes) for value in attrs[unknown].values.as_list()], [b"abc", b"def"])

    def test_invalid_signing_time(self):
        now = asn1.UTCTime(datetime.now(timezone.utc).replace(microsecond=0))
        for values in ((), (now, now), (b"invalid",)):
            token = self._token(extra_attrs=[_attribute(tsp.SIGNING_TIME, *values)])
            with self.subTest(values=values), self.assertRaisesRegex(InvalidTimeStampToken, "Invalid signed attribute"):
                self.verifier.verify(asn1.encode_der(token))

    def test_duplicate_signed_attribute(self):
        token = self._token(extra_attrs=[_attribute(tsp.CONTENT_TYPE, tsp.TST_INFO)])
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(asn1.encode_der(token))

    def test_content_type_requires_single_value(self):
        token = self._token()
        attrs = token.content.signer_infos.as_list()[0].signed_attrs.as_list()
        content_type = next(attr for attr in attrs if attr.type == tsp.CONTENT_TYPE)
        value = content_type.single_value()
        for count in (0, 2):
            content_type.values = asn1.SetOf([value] * count)
            with self.subTest(count=count), self.assertRaisesRegex(InvalidTimeStampToken, "Invalid signed attribute"):
                self.verifier.verify(asn1.encode_der(token))

    def test_signer_count(self):
        # Relax the size constraint only when encoding malformed inputs.
        @asn1.sequence
        class UnrestrictedSignedData(tsp.SignedData):
            signer_infos: asn1.SetOf[tsp.SignerInfo]

        signed = asn1.decode_der(UnrestrictedSignedData, asn1.encode_der(self._token().content))
        signer = signed.signer_infos.as_list()[0]
        for count in (0, 2):
            signed.signer_infos = asn1.SetOf([signer] * count)
            data = asn1.encode_der(signed)
            with self.subTest(count=count), self.assertRaises(ValueError):
                asn1.decode_der(tsp.SignedData, data)

    def test_invalid_timestamp_encoding(self):
        token = asn1.encode_der(self._token())
        for data in (token[:-1], token + b"extra", b"\x30\x80\x00\x00"):
            with self.assertRaises(InvalidTimeStampToken):
                self.verifier.verify(data)

    def test_rejected_timestamp_request(self):
        status = tsp.PKIStatusInfo(status=2, status_string=["Request rejected"])
        response = Mock(content=asn1.encode_der(tsp.TimeStampResp(status=status)))
        post = Mock(return_value=response)
        with self.assertRaisesRegex(TSPClientSigningError, "Request rejected"):
            TSPSigner().sign(b"abc", signing_settings=SigningSettings(transport=post))
        request = asn1.decode_der(tsp.TimeStampReq, post.call_args.kwargs["data"])
        self.assertTrue(request.cert_req)
        self.assertIsNotNone(request.nonce)
        self.assertEqual(request.message_imprint.hash_algorithm.algorithm, DigestAlgorithm.SHA512.oid)
        self.assertEqual(request.message_imprint.hashed_message, hashlib.sha512(b"abc").digest())

    def test_untrusted_embedded_root(self):
        other_root, _ = _certificate("Other root", ca=True)
        other_file = self.ca_file.with_name("other.pem")
        other_file.write_bytes(other_root.public_bytes(Encoding.PEM))
        token = asn1.encode_der(self._token())
        with self.assertRaises(InvalidTimeStampToken):
            TSPVerifier(ca_pem_file=str(other_file)).verify(token, message=b"abc")
        TSPVerifier(ca_pem_file=str(other_file), ca_path=str(self.ca_file.parent)).verify(token, message=b"abc")

    def test_invalid_ca_bundle(self):
        self.ca_file.write_bytes(b"not a certificate")
        with self.assertRaises(InvalidInput):
            self.verifier.verify(asn1.encode_der(self._token()), message=b"abc")

    def test_ca_store_cannot_be_combined_with_ca_files(self):
        store = Store([self.root[0]])
        for source in ({"ca_pem_file": str(self.ca_file)}, {"ca_path": str(self.ca_file.parent)}):
            with self.subTest(source=source), self.assertRaises(InvalidInput):
                TSPVerifier(ca_store=store, **source)

    def test_verified_signer_and_chain(self):
        tsa = _certificate("Test TSA", ca=False, issuer=self.intermediate, eku=ExtendedKeyUsageOID.TIME_STAMPING)
        token = self._token(tsa=tsa, signer_hash=hashes.SHA384())
        unrelated, _ = _certificate("Unrelated CA", ca=True)
        # Only the local store supplies the trust anchor. The token includes an unrelated certificate.
        token.content.certificates = [unrelated, self.intermediate[0], tsa[0]]
        result = self.verifier.verify(asn1.encode_der(token), message=b"abc")
        self.assertEqual(result.signing_certificate, tsa[0])
        self.assertEqual(result.certificate_chain, (tsa[0], self.intermediate[0], self.root[0]))
        self.assertEqual(result.signature_method, SignatureMethod.ECDSA_SHA384)
        self.assertEqual(result.digest_algorithm, DigestAlgorithm.SHA256)

    def test_signing_certificate_hash(self):
        legacy = asn1.encode_der(self._token(legacy_cert_id=True))
        v2 = asn1.encode_der(self._token(cert_hash=hashes.SHA1()))
        sha256_only = SignatureConfiguration(digest_algorithms=frozenset({DigestAlgorithm.SHA256}))
        for token, oid, cert_type in (
            (legacy, tsp.SIGNING_CERTIFICATE, tsp.SigningCertificate),
            (v2, tsp.SIGNING_CERTIFICATE_V2, tsp.SigningCertificateV2),
        ):
            result = self.verifier.verify(token, message=b"abc")
            self.verifier.verify(token, message=b"abc", expect_config=sha256_only)
            cert_attr = next(attr for attr in result.signed_attrs.as_list() if attr.type == oid)
            cert_id = cert_attr.single_value().parse(cert_type).certs[0]
            self.assertEqual(cert_id.hash_algorithm_oid, DigestAlgorithm.SHA1.oid)
        self.verifier.verify(asn1.encode_der(self._token(cert_hash=hashes.SHA384())), expect_config=sha256_only)
        self.verifier.require_ess_cert_id_v2 = True
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(legacy, message=b"abc")
        self.verifier.verify(v2, message=b"abc")

    def test_invalid_signing_certificate_hash(self):
        for oid, error in (
            (DigestAlgorithm.SHA1.oid, "Unable to locate signing certificate"),
            (x509.ObjectIdentifier("1.2.3.4"), "Unsupported digest algorithm"),
        ):
            # A valid legacy identifier must not hide an invalid v2 identifier.
            cert_id = tsp.ESSCertIDv2(hash_algorithm=tsp.AlgorithmIdentifier(algorithm=oid), cert_hash=bytes(20))
            attr = _attribute(tsp.SIGNING_CERTIFICATE_V2, tsp.SigningCertificateV2(certs=[cert_id]))
            token = self._token(legacy_cert_id=True, extra_attrs=[attr])
            with self.subTest(oid=oid), self.assertRaisesRegex(InvalidTimeStampToken, error):
                self.verifier.verify(asn1.encode_der(token), message=b"abc")

    def test_sha1_message_imprint(self):
        token = asn1.encode_der(self._token(imprint_hash=hashes.SHA1()))
        for inputs in ({}, {"message": b"abc"}, {"message_digest": hashlib.sha1(b"abc").digest()}):
            with self.subTest(inputs=inputs):
                with self.assertRaises(InvalidTimeStampToken):
                    self.verifier.verify(token, **inputs)
                self.verifier.verify(token, expect_config=_SHA1_DIGEST_CONFIG, **inputs)

    def test_mislabeled_message_imprint(self):
        token = self._token(imprint_hash=hashes.SHA1())
        content = token.content.encap_content_info
        info = asn1.decode_der(tsp.TSTInfo, content.content)
        info.message_imprint.hash_algorithm.algorithm = DigestAlgorithm.SHA256.oid
        content.content = asn1.encode_der(info)
        with self.assertRaisesRegex(InvalidTimeStampToken, "imprint length"):
            self.verifier.verify(asn1.encode_der(token), message_digest=hashlib.sha1(b"abc").digest())

    def test_declared_digest_algorithms(self):
        token = self._token()
        algorithms = token.content.digest_algorithms.as_list()
        token.content.digest_algorithms = asn1.SetOf([*algorithms, _digest_identifier(hashes.SHA1())])
        data = asn1.encode_der(token)
        with self.assertRaisesRegex(InvalidTimeStampToken, "SHA1"):
            self.verifier.verify(data)
        self.verifier.verify(data, expect_config=_SHA1_DIGEST_CONFIG)

    def test_signer_digest_checked_independently(self):
        token = self._token(signer_hash=hashes.SHA1())
        token.content.digest_algorithms = asn1.SetOf([])
        config = SignatureConfiguration(signature_methods=frozenset({SignatureMethod.ECDSA_SHA1}))
        with self.assertRaisesRegex(InvalidTimeStampToken, "Digest algorithm SHA1"):
            self.verifier.verify(asn1.encode_der(token), expect_config=config)

    def test_sha1_signature_requires_both_algorithms(self):
        token = self._token(signer_hash=hashes.SHA1())
        methods = frozenset({SignatureMethod.ECDSA_SHA1})
        allowed = replace(_SHA1_DIGEST_CONFIG, signature_methods=methods)
        signer = token.content.signer_infos.as_list()[0]
        for algorithm in (x509.SignatureAlgorithmOID.ECDSA_WITH_SHA1, x509.ObjectIdentifier("1.2.840.10045.4")):
            signer.signature_algorithm.algorithm = algorithm
            data = asn1.encode_der(token)
            with self.subTest(algorithm=algorithm):
                for config in (_SHA1_DIGEST_CONFIG, SignatureConfiguration(signature_methods=methods)):
                    with self.assertRaises(InvalidTimeStampToken):
                        self.verifier.verify(data, expect_config=config)
                result = self.verifier.verify(data, expect_config=allowed)
                self.assertEqual(result.signature_method, SignatureMethod.ECDSA_SHA1)
                with self.assertRaises(InvalidTimeStampToken):
                    self.verifier.verify(data)

    def test_signer_allows_sha1_only_for_certificate_identifiers(self):
        signer = TSPSigner()

        def sign(**options):
            def respond(url, *, headers, data):
                nonce = asn1.decode_der(tsp.TimeStampReq, data).nonce
                token = self._token(nonce=nonce, imprint_hash=hashes.SHA512(), **options)
                response = tsp.TimeStampResp(status=tsp.PKIStatusInfo(status=0), time_stamp_token=token)
                return Mock(content=asn1.encode_der(response))

            signer.sign(b"abc", signing_settings=SigningSettings(transport=respond, verifier=self.verifier))

        sign(legacy_cert_id=True)
        sign(cert_hash=hashes.SHA1())
        with self.assertRaisesRegex(InvalidTimeStampToken, "SHA1"):
            sign(signer_hash=hashes.SHA1())

    def test_restricted_algorithms(self):
        token = asn1.encode_der(self._token())
        for config in (
            SignatureConfiguration(digest_algorithms=frozenset({DigestAlgorithm.SHA384})),
            SignatureConfiguration(signature_methods=frozenset({SignatureMethod.RSA_SHA256})),
            SignatureConfiguration(digest_algorithms=frozenset()),
            SignatureConfiguration(signature_methods=frozenset()),
        ):
            with self.subTest(config=config), self.assertRaises(InvalidTimeStampToken):
                self.verifier.verify(token, expect_config=config)

    def test_wrong_extended_key_usage(self):
        multiple = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING, ExtendedKeyUsageOID.CLIENT_AUTH])
        for eku in (None, ExtendedKeyUsageOID.CLIENT_AUTH, multiple):
            with self.subTest(eku=eku), self.assertRaises(InvalidTimeStampToken):
                self.verifier.verify(asn1.encode_der(self._token(eku=eku)), message=b"abc")

    def test_noncritical_timestamping_eku(self):
        token = self._token(eku_critical=False)
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(asn1.encode_der(token), message=b"abc")

    def test_key_usage_excludes_signing(self):
        token = self._token(leaf_key_usage=_key_usage(key_agreement=True))
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(asn1.encode_der(token), message=b"abc")

    def test_allowed_signing_key_usages(self):
        for usage in (
            None,
            _key_usage(content_commitment=True),
            _key_usage(digital_signature=True, content_commitment=True),
        ):
            with self.subTest(usage=usage):
                self.verifier.verify(asn1.encode_der(self._token(leaf_key_usage=usage)), message=b"abc")

    def test_wrong_ca_extended_key_usage(self):
        self.intermediate = _certificate("Test CA", ca=True, issuer=self.root, eku=ExtendedKeyUsageOID.CLIENT_AUTH)
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(asn1.encode_der(self._token()), message=b"abc")

    def test_changed_timestamp_content(self):
        token = self._token()
        content = token.content.encap_content_info
        info = asn1.decode_der(tsp.TSTInfo, content.content)
        info.serial_number = 2
        content.content = asn1.encode_der(info)
        with self.assertRaises(DigestMismatchError):
            self.verifier.verify(asn1.encode_der(token), message=b"abc")

    def test_invalid_signature(self):
        token = self._token()
        signer = token.content.signer_infos.as_list()[0]
        signature = signer.signature
        signer.signature = signature[:-1] + bytes([signature[-1] ^ 1])
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(asn1.encode_der(token), message=b"abc")

    def test_mismatched_signature_algorithm(self):
        token = self._token()
        token.content.signer_infos.as_list()[
            0
        ].signature_algorithm.algorithm = x509.SignatureAlgorithmOID.RSA_WITH_SHA256
        with self.assertRaises(InvalidTimeStampToken):
            self.verifier.verify(asn1.encode_der(token), message=b"abc")
