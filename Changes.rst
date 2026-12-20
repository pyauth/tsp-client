Changes for v1.3.0 (2026-12-20)
===============================

-  Wrap timestamp request failures and export the exception hierarchy
   (#25)

-  Expose the verified signer, certificate chain and signature method
   (#24)

-  Use Sigstore over HTTPS as the default TSA (#23)

Changes for v1.2.0 (2026-12-20)
===============================

-  Document qualified TSAs (#22)

-  Support offline verification of archived timestamps (#20)

-  Require Requests 2.33.0 or later (#18)

-  Bound timestamp requests and response sizes (#17)

-  Check the TSA certificate validity period at issuance (#16)

-  Require a critical timestamping-only EKU and compatible signing key
   usage (#15)

Changes for v1.1.0 (2026-12-20)
===============================

-  Expose verified timestamps

-  Add a mock TSA class for testing

-  Document timestamp providers, usage limits and trust settings

-  Return typed timestamp data

-  Use cryptography for timestamp and CMS encoding and decoding; remove
   asn1crypto

-  Reject SHA-1 when signing and require explicit opt-in for
   verification

Changes for v1.0.0 (2026-12-20)
===============================

-  Replace pyOpenSSL with cryptography for timestamp verification

-  Update packaging, CI and PyPI releases for Python 3.10–3.15

Changes for v0.2.1 (2024-12-01)
===============================

-  Restrict pyOpenSSL version range to compatible versions

-  Update CI configuration

Changes for v0.2.0 (2024-03-18)
===============================

-  Allow signing via digest (#5)

Changes for v0.1.4 (2023-03-17)
===============================

-  Require pyopenssl 20. Fixes #2

-  Use gh to manage releases

Changes for v0.1.3 (2023-01-01)
===============================

-  Add py.typed marker

-  Test and documentation improvements

Changes for v0.1.2 (2022-12-31)
===============================

-  Documentation improvements

Changes for v0.1.1 (2022-12-31)
===============================

-  Begin documentation; allow parsing of v1 structs

Changes for v0.1.0 (2022-12-30)
===============================

Initial functional release

Changes for v0.0.1 (2022-11-24)
===============================

-  Begin tsp-client

