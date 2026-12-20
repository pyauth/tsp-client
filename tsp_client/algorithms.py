import hashlib
from enum import Enum
from typing import Callable

from asn1crypto.algos import DigestAlgorithmId


class DigestAlgorithm(Enum):
    """
    Digest algorithms supported by tsp-client. SHA-1 is for legacy verification only.
    """

    SHA1 = DigestAlgorithmId("1.3.14.3.2.26").native
    SHA224 = DigestAlgorithmId("2.16.840.1.101.3.4.2.4").native
    SHA256 = DigestAlgorithmId("2.16.840.1.101.3.4.2.1").native
    SHA384 = DigestAlgorithmId("2.16.840.1.101.3.4.2.2").native
    SHA512 = DigestAlgorithmId("2.16.840.1.101.3.4.2.3").native
    SHA3_224 = DigestAlgorithmId("2.16.840.1.101.3.4.2.7").native
    SHA3_256 = DigestAlgorithmId("2.16.840.1.101.3.4.2.8").native
    SHA3_384 = DigestAlgorithmId("2.16.840.1.101.3.4.2.9").native
    SHA3_512 = DigestAlgorithmId("2.16.840.1.101.3.4.2.10").native

    @property
    def implementation(self) -> Callable:
        """
        The hashlib callable that implements the specified algorithm.
        """
        return digest_algorithm_implementations[self]  # type: ignore


_DEFAULT_DIGEST_ALGORITHMS = frozenset(DigestAlgorithm).difference({DigestAlgorithm.SHA1})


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
