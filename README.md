# tsp-client: An IETF Time-Stamp Protocol (TSP) (RFC 3161) client

tsp-client is an implementation of the [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html) TSP protocol in Python.

TSP is used for point-in-time attestation and non-repudiation as part of various electronic signature and code signing
schemes, including [eIDAS](https://en.wikipedia.org/wiki/EIDAS) [XAdES](https://en.wikipedia.org/wiki/XAdES)
(tsp-client is used by [SignXML](https://github.com/XML-Security/signxml) to implement XAdES).

## Installation

```sh
pip install tsp-client
```

## Synopsis

```python
from tsp_client import TSPSigner, TSPVerifier

# Sign a message online by transmitting its digest to the timestamp authority
message = b"abc"
signer = TSPSigner()
signed = signer.sign(message)  # Returns raw bytes of the verified timestamp token.

# Verify a presented timestamp token offline using the original message
verified = TSPVerifier().verify(signed, message=message)

# Or sign and verify using the message digest (digest algorithm may vary)
import hashlib

digest = hashlib.sha512(message).digest()
signed = signer.sign(message_digest=digest)
verified = TSPVerifier().verify(signed, message_digest=digest)

# VerifyResult exposes the decoded ASN.1 objects.
print(verified.tst_info.serial_number)
print(verified.tst_info.gen_time.as_datetime())
for attribute in verified.signed_attrs.as_list():
    print(attribute.type.dotted_string)
```

Both signing methods check that the timestamp covers the requested digest and uses the requested
digest algorithm. To request a specific TSA policy, pass its dotted OID in `SigningSettings.policy`.
The signer rejects a timestamp issued under a different policy.

### Testing offline

`MockTSA` creates a temporary CA and signs timestamps in memory. Each instance has its own trust store.

```python
from tsp_client import TSPSigner
from tsp_client.testing import MockTSA

tsa = MockTSA()
token = TSPSigner().sign(b"abc", signing_settings=tsa.signing_settings)
verified = tsa.verifier.verify(token, message=b"abc")
```

### Specifying a custom TSA

To provide a timestamped signature with non-repudiation verifiable via a chain of trust, TSP requires the use of a TSA
(time-stamp authority) server when generating timestamp tokens. TSA servers can be thought of as digital notaries.
Verification of tokens can be done offline using your system's certificate authority (CA) trust store.

The default time-stamp authority (TSA) is [DigiCert].
To sign with GlobalSign, SSL.com or Certum, set `SigningSettings.tsp_server` to the provider's RFC 3161
endpoint. These three work with the default `certifi` CA bundle.

```python
from tsp_client import SigningSettings, TSPSigner

settings = SigningSettings(tsp_server="http://timestamp.globalsign.com/tsa/r45standard")
signed = TSPSigner().sign(message, signing_settings=settings)
```

For GitHub and Microsoft, configure a `TSPVerifier` with the CA file described below and pass it to
`SigningSettings` as `verifier`. You can use the same verifier to check saved tokens.

```python
from tsp_client import SigningSettings, TSPSigner, TSPVerifier

verifier = TSPVerifier(ca_pem_file="microsoft.pem")
settings = SigningSettings(tsp_server="http://timestamp.acs.microsoft.com", verifier=verifier)
signed = TSPSigner().sign(message, signing_settings=settings)
```

The signer rejects responses that rely on a legacy SHA-1 certificate identifier.

Each endpoint accepted requests without credentials in our tests. Check the provider's terms before sending
bulk requests. HTTP endpoints transmit digests and tokens unencrypted.

#### Recommended timestamp authorities

| Provider | RFC 3161 endpoint | Free use |
| --- | --- | --- |
| [DigiCert] (default) | `http://timestamp.digicert.com` | No free quota or rate limit specified for standalone requests. |
| [GlobalSign] | `http://timestamp.globalsign.com/tsa/r45standard` | Reasonable use is included for code signing subscribers. Excessive use may lead to [fees or suspension]. |
| [GitHub][github-tsa] | `https://timestamp.githubapp.com/api/v1/timestamp` | Used for artifact attestations. No free quota specified for standalone requests. |
| [Microsoft] | `http://timestamp.acs.microsoft.com` | Recommended for Artifact Signing subscribers. No separate free TSA quota specified. |
| [SSL.com] | `http://ts.ssl.com` | No free quota specified for this code signing endpoint. |
| [Certum] | `http://time.certum.pl` | No free quota specified for this non-qualified service. |

[DigiCert]: https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server
[GlobalSign]: https://support.globalsign.com/code-signing/code-signing/code-signing-windows-7-8-and-10
[fees or suspension]: https://www.globalsign.com/en/repository/GlobalSign-Subscriber-Agreement.pdf#page=6
[github-tsa]: https://docs.github.com/en/actions/concepts/security/artifact-attestations
[Microsoft]: https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management
[SSL.com]: https://www.ssl.com/how-to/using-your-code-signing-certificate/
[Certum]: https://files.certum.eu/documents/manual_en/proCertum-SmartSign-en.pdf#page=28

**GitHub** omits the intermediate CA from its tokens. From the
[GitHub TSA chain](https://timestamp.githubapp.com/api/v1/timestamp/certchain), save only the PEM block
for `TSA intermediate`, issued by `Internal Services Root`, as `github-tsa.pem`.
Check it against [GitHub's trusted roots][github-roots] before trusting it directly with
`TSPVerifier(ca_pem_file="github-tsa.pem")`.

For **Microsoft**, save the [Microsoft Identity Verification Root Certificate Authority 2020][microsoft-root]
certificate as `microsoft.crt`. Convert it to PEM with
`openssl x509 -inform DER -in microsoft.crt -out microsoft.pem` and use `TSPVerifier(ca_pem_file="microsoft.pem")`.

[github-roots]: https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline
[microsoft-root]: https://www.microsoft.com/pkiops/certs/microsoft%20identity%20verification%20root%20certificate%20authority%202020.crt

The European Union maintains a list of trusted TSAs as part of the
[eIDAS dashboard](https://esignature.ec.europa.eu/efda/tl-browser/). This list only serves as a root of trust
and does not link directly to the TSA endpoints of listed providers.

### Verifying archived timestamps

If a certificate in the TSA's chain has expired, you can check whether the chain was valid when the timestamp was issued.

```python
from tsp_client import TSPVerifier

verified = TSPVerifier().verify(archived_token, message=message, verification_time="gen_time")
```

### Verifying legacy timestamps

SHA-1 is not secure for use in digital signatures. tsp-client rejects SHA-1 based signatures and TSP certificates when signing.
Verification excludes SHA-1 by default. To verify an old token, pass the algorithms
you expect for that call. For example, a token with a SHA-256 message imprint, an RSA-SHA256 signature and a
legacy SHA-1 signing certificate identifier can be verified with the following settings.

```python
from tsp_client import DigestAlgorithm, SignatureConfiguration, SignatureMethod, TSPVerifier

config = SignatureConfiguration(
    signature_methods=frozenset({SignatureMethod.RSA_SHA256}),
    digest_algorithms=frozenset({DigestAlgorithm.SHA256, DigestAlgorithm.SHA1}),
)
verified = TSPVerifier().verify(legacy_token, message=message, expect_config=config)
```

Each set replaces its default. The digest set covers the message imprint, the signed content and the signing
certificate identifier. A SHA-1 signature also requires its signature method, such as `SignatureMethod.RSA_SHA1`,
in `signature_methods`.

## Authors

- Andrey Kislyuk

## Links

- [Project home page (GitHub)](https://github.com/pyauth/tsp-client)
- [Documentation](https://pyauth.github.io/tsp-client/)
- [Package distribution (PyPI)](https://pypi.python.org/pypi/tsp-client)
- [Change log](https://github.com/pyauth/tsp-client/blob/main/Changes.rst)
- [IETF RFC 3161: Time-Stamp Protocol (TSP)](https://www.rfc-editor.org/rfc/rfc3161.html)

### Bugs

Please report bugs, issues, feature requests, etc. on [GitHub](https://github.com/pyauth/tsp-client/issues).

## License

Copyright 2022-2023, Andrey Kislyuk and tsp-client contributors. Licensed under the terms of the
[Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0). Distribution of the LICENSE and NOTICE
files with source copies of this package and derivative works is **REQUIRED** as specified by the Apache License.
