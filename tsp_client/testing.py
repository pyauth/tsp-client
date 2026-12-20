"""Offline RFC 3161 timestamp authority for tests."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import Store
from requests import Response

from . import asn1 as tsp
from .algorithms import DigestAlgorithm, SignatureMethod
from .signer import SigningSettings
from .verifier import TSPVerifier


def _key_usage(
    *, ca: bool = False, digital_signature: bool = False, content_commitment: bool = False, key_agreement: bool = False
) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=content_commitment,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=key_agreement,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )


_DEFAULT_LEAF_KEY_USAGE = _key_usage(digital_signature=True)


def _certificate(
    name: str,
    *,
    ca: bool,
    issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None = None,
    eku: x509.ObjectIdentifier | x509.ExtendedKeyUsage | None = None,
    eku_critical: bool = True,
    leaf_key_usage: x509.KeyUsage | None = _DEFAULT_LEAF_KEY_USAGE,
    not_valid_after: datetime | None = None,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    issuer_name, issuer_key = (issuer[0].subject, issuer[1]) if issuer else (subject, key)
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(not_valid_after or now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    usage = _key_usage(ca=True) if ca else leaf_key_usage
    if usage is not None:
        builder = builder.add_extension(usage, critical=True)
    if isinstance(eku, x509.ObjectIdentifier):
        eku = x509.ExtendedKeyUsage([eku])
    if eku is not None:
        builder = builder.add_extension(eku, critical=eku_critical)
    return builder.sign(issuer_key, hashes.SHA256()), key


def _attribute(oid: x509.ObjectIdentifier, *values: object) -> tsp.Attribute:
    encoded = [asn1.decode_der(asn1.TLV, asn1.encode_der(value)) for value in values]
    return tsp.Attribute(type=oid, values=asn1.SetOf(encoded))


def _timestamp_token(
    content: bytes,
    *,
    certificates: list[x509.Certificate],
    signed_attrs: asn1.SetOf[tsp.Attribute],
    signature: bytes,
    digest_algorithm: DigestAlgorithm,
    signature_method: SignatureMethod,
) -> tsp.ContentInfo:
    leaf = certificates[0]
    signer = tsp.SignerInfo(
        version=1,
        sid=tsp.IssuerAndSerialNumber(
            issuer=asn1.decode_der(asn1.TLV, leaf.issuer.public_bytes()), serial_number=leaf.serial_number
        ),
        digest_algorithm=tsp.AlgorithmIdentifier(algorithm=digest_algorithm.oid),
        signed_attrs=signed_attrs,
        signature_algorithm=tsp.AlgorithmIdentifier(algorithm=signature_method.oid),
        signature=signature,
    )
    signed = tsp.SignedData(
        version=3,
        digest_algorithms=asn1.SetOf([signer.digest_algorithm]),
        encap_content_info=tsp.EncapsulatedContentInfo(content_type=tsp.TST_INFO, content=content),
        certificates=certificates,
        signer_infos=asn1.SetOf([signer]),
    )
    return tsp.ContentInfo(content_type=tsp.SIGNED_DATA, content=signed)


class MockTSA:
    """Issue signed timestamps in memory using a private test CA.

    Use ``signing_settings`` to sign offline and ``verifier`` to verify tokens from this instance.
    """

    def __init__(self) -> None:
        root = _certificate("Test root", ca=True)
        self._cert, self._key = _certificate("Test TSA", ca=False, issuer=root, eku=ExtendedKeyUsageOID.TIME_STAMPING)
        self.verifier = TSPVerifier(ca_store=Store([root[0]]))
        self.signing_settings = SigningSettings(
            tsp_server="https://tsa.invalid", transport=self.post, verifier=self.verifier
        )

    def post(self, url: str, *, headers: dict[str, str], data: bytes) -> Response:
        """Answer a timestamp request locally, preserving the imprint, policy and nonce."""
        request = asn1.decode_der(tsp.TimeStampReq, data)
        info = tsp.TSTInfo(
            version=1,
            policy=request.req_policy or x509.ObjectIdentifier("1.2.3.4"),
            message_imprint=request.message_imprint,
            serial_number=x509.random_serial_number(),
            gen_time=asn1.GeneralizedTime(datetime.now(timezone.utc)),
            nonce=request.nonce,
        )
        content = asn1.encode_der(info)
        cert_id = tsp.ESSCertIDv2(cert_hash=self._cert.fingerprint(hashes.SHA256()))
        attrs = asn1.SetOf(
            [
                _attribute(tsp.CONTENT_TYPE, tsp.TST_INFO),
                _attribute(tsp.MESSAGE_DIGEST, sha256(content).digest()),
                _attribute(tsp.SIGNING_CERTIFICATE_V2, tsp.SigningCertificateV2(certs=[cert_id])),
            ]
        )
        token = _timestamp_token(
            content,
            certificates=[self._cert],
            signed_attrs=attrs,
            signature=self._key.sign(asn1.encode_der(attrs), ec.ECDSA(hashes.SHA256())),
            digest_algorithm=DigestAlgorithm.SHA256,
            signature_method=SignatureMethod.ECDSA_SHA256,
        )
        response = Response()
        response.status_code = 200
        response.headers["Content-Type"] = "application/timestamp-reply"
        response._content = asn1.encode_der(
            tsp.TimeStampResp(status=tsp.PKIStatusInfo(status=0), time_stamp_token=token)
        )
        return response
