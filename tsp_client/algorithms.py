import hashlib
from collections.abc import Callable
from enum import Enum
from typing import TYPE_CHECKING, NamedTuple

from cryptography.hazmat.primitives import hashes
from cryptography.x509 import ObjectIdentifier, SignatureAlgorithmOID

if TYPE_CHECKING:
    from _hashlib import HASH


class DigestAlgorithm(Enum):
    """
    SHA-1 is supported for certificate identifiers and opt-in verification of legacy timestamps.
    """

    SHA1 = "sha1"
    SHA224 = "sha224"
    SHA256 = "sha256"
    SHA384 = "sha384"
    SHA512 = "sha512"
    SHA3_224 = "sha3_224"
    SHA3_256 = "sha3_256"
    SHA3_384 = "sha3_384"
    SHA3_512 = "sha3_512"

    @property
    def oid(self) -> ObjectIdentifier:
        return _DIGESTS[self].oid

    @property
    def hash_algorithm(self) -> hashes.HashAlgorithm:
        return _DIGESTS[self].hash_algorithm

    @property
    def implementation(self) -> Callable[..., "HASH"]:
        """
        The hashlib callable that implements the specified algorithm.
        """
        return digest_algorithm_implementations[self]


class _Digest(NamedTuple):
    oid: ObjectIdentifier
    implementation: Callable[..., "HASH"]
    hash_algorithm: hashes.HashAlgorithm


_DIGESTS = {
    DigestAlgorithm.SHA1: _Digest(ObjectIdentifier("1.3.14.3.2.26"), hashlib.sha1, hashes.SHA1()),
    DigestAlgorithm.SHA224: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.4"), hashlib.sha224, hashes.SHA224()),
    DigestAlgorithm.SHA256: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.1"), hashlib.sha256, hashes.SHA256()),
    DigestAlgorithm.SHA384: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.2"), hashlib.sha384, hashes.SHA384()),
    DigestAlgorithm.SHA512: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.3"), hashlib.sha512, hashes.SHA512()),
    DigestAlgorithm.SHA3_224: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.7"), hashlib.sha3_224, hashes.SHA3_224()),
    DigestAlgorithm.SHA3_256: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.8"), hashlib.sha3_256, hashes.SHA3_256()),
    DigestAlgorithm.SHA3_384: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.9"), hashlib.sha3_384, hashes.SHA3_384()),
    DigestAlgorithm.SHA3_512: _Digest(ObjectIdentifier("2.16.840.1.101.3.4.2.10"), hashlib.sha3_512, hashes.SHA3_512()),
}
_DEFAULT_DIGEST_ALGORITHMS = frozenset(DigestAlgorithm).difference({DigestAlgorithm.SHA1})
_DIGEST_ALGORITHMS_BY_OID = {spec.oid: algorithm for algorithm, spec in _DIGESTS.items()}
digest_algorithm_implementations = {algorithm: spec.implementation for algorithm, spec in _DIGESTS.items()}


class SignatureMethod(Enum):
    """CMS signature methods, including the digest used with each key type."""

    RSA_SHA1 = "sha1_rsa"
    RSA_SHA224 = "sha224_rsa"
    RSA_SHA256 = "sha256_rsa"
    RSA_SHA384 = "sha384_rsa"
    RSA_SHA512 = "sha512_rsa"
    RSA_SHA3_224 = "sha3_224_rsa"
    RSA_SHA3_256 = "sha3_256_rsa"
    RSA_SHA3_384 = "sha3_384_rsa"
    RSA_SHA3_512 = "sha3_512_rsa"
    ECDSA_SHA1 = "sha1_ecdsa"
    ECDSA_SHA224 = "sha224_ecdsa"
    ECDSA_SHA256 = "sha256_ecdsa"
    ECDSA_SHA384 = "sha384_ecdsa"
    ECDSA_SHA512 = "sha512_ecdsa"
    ECDSA_SHA3_224 = "sha3_224_ecdsa"
    ECDSA_SHA3_256 = "sha3_256_ecdsa"
    ECDSA_SHA3_384 = "sha3_384_ecdsa"
    ECDSA_SHA3_512 = "sha3_512_ecdsa"
    DSA_SHA1 = "sha1_dsa"
    DSA_SHA224 = "sha224_dsa"
    DSA_SHA256 = "sha256_dsa"
    DSA_SHA384 = "sha384_dsa"
    DSA_SHA512 = "sha512_dsa"
    DSA_SHA3_224 = "sha3_224_dsa"
    DSA_SHA3_256 = "sha3_256_dsa"
    DSA_SHA3_384 = "sha3_384_dsa"
    DSA_SHA3_512 = "sha3_512_dsa"

    @property
    def oid(self) -> ObjectIdentifier:
        return _SIGNATURE_OIDS[self]


_SIGNATURE_OIDS = {
    SignatureMethod.RSA_SHA1: SignatureAlgorithmOID.RSA_WITH_SHA1,
    SignatureMethod.RSA_SHA224: SignatureAlgorithmOID.RSA_WITH_SHA224,
    SignatureMethod.RSA_SHA256: SignatureAlgorithmOID.RSA_WITH_SHA256,
    SignatureMethod.RSA_SHA384: SignatureAlgorithmOID.RSA_WITH_SHA384,
    SignatureMethod.RSA_SHA512: SignatureAlgorithmOID.RSA_WITH_SHA512,
    SignatureMethod.RSA_SHA3_224: SignatureAlgorithmOID.RSA_WITH_SHA3_224,
    SignatureMethod.RSA_SHA3_256: SignatureAlgorithmOID.RSA_WITH_SHA3_256,
    SignatureMethod.RSA_SHA3_384: SignatureAlgorithmOID.RSA_WITH_SHA3_384,
    SignatureMethod.RSA_SHA3_512: SignatureAlgorithmOID.RSA_WITH_SHA3_512,
    SignatureMethod.ECDSA_SHA1: SignatureAlgorithmOID.ECDSA_WITH_SHA1,
    SignatureMethod.ECDSA_SHA224: SignatureAlgorithmOID.ECDSA_WITH_SHA224,
    SignatureMethod.ECDSA_SHA256: SignatureAlgorithmOID.ECDSA_WITH_SHA256,
    SignatureMethod.ECDSA_SHA384: SignatureAlgorithmOID.ECDSA_WITH_SHA384,
    SignatureMethod.ECDSA_SHA512: SignatureAlgorithmOID.ECDSA_WITH_SHA512,
    SignatureMethod.ECDSA_SHA3_224: SignatureAlgorithmOID.ECDSA_WITH_SHA3_224,
    SignatureMethod.ECDSA_SHA3_256: SignatureAlgorithmOID.ECDSA_WITH_SHA3_256,
    SignatureMethod.ECDSA_SHA3_384: SignatureAlgorithmOID.ECDSA_WITH_SHA3_384,
    SignatureMethod.ECDSA_SHA3_512: SignatureAlgorithmOID.ECDSA_WITH_SHA3_512,
    SignatureMethod.DSA_SHA1: SignatureAlgorithmOID.DSA_WITH_SHA1,
    SignatureMethod.DSA_SHA224: SignatureAlgorithmOID.DSA_WITH_SHA224,
    SignatureMethod.DSA_SHA256: SignatureAlgorithmOID.DSA_WITH_SHA256,
    SignatureMethod.DSA_SHA384: SignatureAlgorithmOID.DSA_WITH_SHA384,
    SignatureMethod.DSA_SHA512: SignatureAlgorithmOID.DSA_WITH_SHA512,
    SignatureMethod.DSA_SHA3_224: ObjectIdentifier("2.16.840.1.101.3.4.3.5"),
    SignatureMethod.DSA_SHA3_256: ObjectIdentifier("2.16.840.1.101.3.4.3.6"),
    SignatureMethod.DSA_SHA3_384: ObjectIdentifier("2.16.840.1.101.3.4.3.7"),
    SignatureMethod.DSA_SHA3_512: ObjectIdentifier("2.16.840.1.101.3.4.3.8"),
}
