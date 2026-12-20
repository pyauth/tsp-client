import hashlib
from enum import Enum
from typing import Callable

from cryptography.x509 import ObjectIdentifier, SignatureAlgorithmOID


class _Algorithm(Enum):
    oid: ObjectIdentifier

    def __new__(cls, name: str, oid: ObjectIdentifier):
        member = object.__new__(cls)
        member._value_ = name
        member.oid = oid
        return member


class DigestAlgorithm(_Algorithm):
    """
    Digest algorithms supported by tsp-client. SHA-1 is for legacy verification only.
    """

    SHA1 = "sha1", ObjectIdentifier("1.3.14.3.2.26")
    SHA224 = "sha224", ObjectIdentifier("2.16.840.1.101.3.4.2.4")
    SHA256 = "sha256", ObjectIdentifier("2.16.840.1.101.3.4.2.1")
    SHA384 = "sha384", ObjectIdentifier("2.16.840.1.101.3.4.2.2")
    SHA512 = "sha512", ObjectIdentifier("2.16.840.1.101.3.4.2.3")
    SHA3_224 = "sha3_224", ObjectIdentifier("2.16.840.1.101.3.4.2.7")
    SHA3_256 = "sha3_256", ObjectIdentifier("2.16.840.1.101.3.4.2.8")
    SHA3_384 = "sha3_384", ObjectIdentifier("2.16.840.1.101.3.4.2.9")
    SHA3_512 = "sha3_512", ObjectIdentifier("2.16.840.1.101.3.4.2.10")

    @property
    def implementation(self) -> Callable:
        """
        The hashlib callable that implements the specified algorithm.
        """
        return digest_algorithm_implementations[self]  # type: ignore


_DEFAULT_DIGEST_ALGORITHMS = frozenset(DigestAlgorithm).difference({DigestAlgorithm.SHA1})
_DIGESTS_BY_OID = {digest.oid: digest for digest in DigestAlgorithm}


digest_algorithm_implementations = {
    DigestAlgorithm.SHA1: hashlib.sha1,
    DigestAlgorithm.SHA224: hashlib.sha224,
    DigestAlgorithm.SHA256: hashlib.sha256,
    DigestAlgorithm.SHA384: hashlib.sha384,
    DigestAlgorithm.SHA512: hashlib.sha512,
    DigestAlgorithm.SHA3_224: hashlib.sha3_224,
    DigestAlgorithm.SHA3_256: hashlib.sha3_256,
    DigestAlgorithm.SHA3_384: hashlib.sha3_384,
    DigestAlgorithm.SHA3_512: hashlib.sha3_512,
}


class SignatureMethod(_Algorithm):
    """CMS signature methods, including the digest used with each key type."""

    RSA_SHA1 = "sha1_rsa", SignatureAlgorithmOID.RSA_WITH_SHA1
    RSA_SHA224 = "sha224_rsa", SignatureAlgorithmOID.RSA_WITH_SHA224
    RSA_SHA256 = "sha256_rsa", SignatureAlgorithmOID.RSA_WITH_SHA256
    RSA_SHA384 = "sha384_rsa", SignatureAlgorithmOID.RSA_WITH_SHA384
    RSA_SHA512 = "sha512_rsa", SignatureAlgorithmOID.RSA_WITH_SHA512
    RSA_SHA3_224 = "sha3_224_rsa", SignatureAlgorithmOID.RSA_WITH_SHA3_224
    RSA_SHA3_256 = "sha3_256_rsa", SignatureAlgorithmOID.RSA_WITH_SHA3_256
    RSA_SHA3_384 = "sha3_384_rsa", SignatureAlgorithmOID.RSA_WITH_SHA3_384
    RSA_SHA3_512 = "sha3_512_rsa", SignatureAlgorithmOID.RSA_WITH_SHA3_512
    ECDSA_SHA1 = "sha1_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA1
    ECDSA_SHA224 = "sha224_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA224
    ECDSA_SHA256 = "sha256_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA256
    ECDSA_SHA384 = "sha384_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA384
    ECDSA_SHA512 = "sha512_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA512
    ECDSA_SHA3_224 = "sha3_224_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA3_224
    ECDSA_SHA3_256 = "sha3_256_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA3_256
    ECDSA_SHA3_384 = "sha3_384_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA3_384
    ECDSA_SHA3_512 = "sha3_512_ecdsa", SignatureAlgorithmOID.ECDSA_WITH_SHA3_512
    DSA_SHA1 = "sha1_dsa", SignatureAlgorithmOID.DSA_WITH_SHA1
    DSA_SHA224 = "sha224_dsa", SignatureAlgorithmOID.DSA_WITH_SHA224
    DSA_SHA256 = "sha256_dsa", SignatureAlgorithmOID.DSA_WITH_SHA256
    DSA_SHA384 = "sha384_dsa", SignatureAlgorithmOID.DSA_WITH_SHA384
    DSA_SHA512 = "sha512_dsa", SignatureAlgorithmOID.DSA_WITH_SHA512
    DSA_SHA3_224 = "sha3_224_dsa", ObjectIdentifier("2.16.840.1.101.3.4.3.5")
    DSA_SHA3_256 = "sha3_256_dsa", ObjectIdentifier("2.16.840.1.101.3.4.3.6")
    DSA_SHA3_384 = "sha3_384_dsa", ObjectIdentifier("2.16.840.1.101.3.4.3.7")
    DSA_SHA3_512 = "sha3_512_dsa", ObjectIdentifier("2.16.840.1.101.3.4.3.8")
