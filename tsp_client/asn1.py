"""DER structures for RFC 3161 timestamps and the CMS fields used to verify them."""

from typing import Annotated

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.x509 import ObjectIdentifier

from .algorithms import DigestAlgorithm

SIGNED_DATA = ObjectIdentifier("1.2.840.113549.1.7.2")
TST_INFO = ObjectIdentifier("1.2.840.113549.1.9.16.1.4")
CONTENT_TYPE = ObjectIdentifier("1.2.840.113549.1.9.3")
MESSAGE_DIGEST = ObjectIdentifier("1.2.840.113549.1.9.4")
SIGNING_TIME = ObjectIdentifier("1.2.840.113549.1.9.5")
SIGNING_CERTIFICATE = ObjectIdentifier("1.2.840.113549.1.9.16.2.12")
SIGNING_CERTIFICATE_V2 = ObjectIdentifier("1.2.840.113549.1.9.16.2.47")


@asn1.sequence
class AlgorithmIdentifier:
    algorithm: ObjectIdentifier
    parameters: asn1.Null | None = None


@asn1.sequence
class MessageImprint:
    hash_algorithm: AlgorithmIdentifier
    hashed_message: bytes


@asn1.sequence
class TimeStampReq:
    version: int
    message_imprint: MessageImprint
    req_policy: ObjectIdentifier | None = None
    nonce: int | None = None
    cert_req: Annotated[bool, asn1.Default(False)] = False


@asn1.sequence
class Accuracy:
    seconds: int | None = None
    millis: Annotated[int | None, asn1.Implicit(0)] = None
    micros: Annotated[int | None, asn1.Implicit(1)] = None


@asn1.sequence
class TSAName:
    # The explicit [0] wrapper contains one GeneralName, which is only a hint.
    value: asn1.TLV


@asn1.sequence
class TSTInfo:
    version: int
    policy: ObjectIdentifier
    message_imprint: MessageImprint
    serial_number: int
    gen_time: asn1.GeneralizedTime
    accuracy: Accuracy | None = None
    ordering: Annotated[bool, asn1.Default(False)] = False
    nonce: int | None = None
    tsa: Annotated[TSAName | None, asn1.Implicit(0)] = None
    extensions: Annotated[list[asn1.TLV] | None, asn1.Implicit(1)] = None


@asn1.sequence
class IssuerSerial:
    issuer: list[asn1.TLV]
    serial_number: int


@asn1.sequence
class ESSCertID:
    cert_hash: bytes
    issuer_serial: IssuerSerial | None = None

    @property
    def hash_algorithm_oid(self) -> ObjectIdentifier:
        return DigestAlgorithm.SHA1.oid


@asn1.sequence
class ESSCertIDv2:
    hash_algorithm: AlgorithmIdentifier | None = None
    cert_hash: bytes
    issuer_serial: IssuerSerial | None = None

    @property
    def hash_algorithm_oid(self) -> ObjectIdentifier:
        return self.hash_algorithm.algorithm if self.hash_algorithm else DigestAlgorithm.SHA256.oid


@asn1.sequence
class SigningCertificate:
    certs: Annotated[list[ESSCertID], asn1.Size(min=1, max=None)]
    policies: list[asn1.TLV] | None = None


@asn1.sequence
class SigningCertificateV2:
    certs: Annotated[list[ESSCertIDv2], asn1.Size(min=1, max=None)]
    policies: list[asn1.TLV] | None = None


@asn1.sequence
class Attribute:
    type: ObjectIdentifier
    values: asn1.SetOf[asn1.TLV]

    def single_value(self) -> asn1.TLV:
        """Return the sole value or raise ValueError if the attribute has zero or multiple values."""
        (value,) = self.values.as_list()
        return value


@asn1.sequence
class SigningTimeAttribute:
    type: ObjectIdentifier
    values: Annotated[asn1.SetOf[asn1.UTCTime | asn1.GeneralizedTime], asn1.Size(1, 1)]


@asn1.sequence
class IssuerAndSerialNumber:
    issuer: asn1.TLV
    serial_number: int


@asn1.sequence
class SignerInfo:
    version: int
    sid: IssuerAndSerialNumber | Annotated[bytes, asn1.Implicit(0)]
    digest_algorithm: AlgorithmIdentifier
    signed_attrs: Annotated[asn1.SetOf[Attribute], asn1.Implicit(0)]
    signature_algorithm: AlgorithmIdentifier
    signature: bytes
    unsigned_attrs: Annotated[asn1.SetOf[Attribute] | None, asn1.Implicit(1)] = None


@asn1.sequence
class EncapsulatedContentInfo:
    content_type: ObjectIdentifier
    content: Annotated[bytes, asn1.Explicit(0)]


@asn1.sequence
class SignedData:
    version: int
    digest_algorithms: asn1.SetOf[AlgorithmIdentifier]
    encap_content_info: EncapsulatedContentInfo
    # Preserve the order supplied by the TSA in this implicitly tagged collection.
    certificates: Annotated[list[x509.Certificate], asn1.Implicit(0)]
    crls: Annotated[asn1.SetOf[asn1.TLV] | None, asn1.Implicit(1)] = None
    signer_infos: Annotated[asn1.SetOf[SignerInfo], asn1.Size(1, 1)]


@asn1.sequence
class ContentInfo:
    content_type: ObjectIdentifier
    content: Annotated[SignedData, asn1.Explicit(0)]


@asn1.sequence
class PKIStatusInfo:
    status: int
    status_string: list[str] | None = None
    fail_info: asn1.BitString | None = None


@asn1.sequence
class TimeStampResp:
    status: PKIStatusInfo
    time_stamp_token: ContentInfo | None = None
