tsp-client: An IETF Time-Stamp Protocol (TSP) (RFC 3161) client
===============================================================
tsp-client is an implementation of the `RFC 3161 <https://www.rfc-editor.org/rfc/rfc3161.html>`_ TSP protocol in Python.

TSP is used for point-in-time attestation and non-repudiation as part of various electronic signature and code signing
schemes, including `eIDAS <https://en.wikipedia.org/wiki/EIDAS>`_ `XAdES <https://en.wikipedia.org/wiki/XAdES>`_
(tsp-client is used by `SignXML <https://github.com/XML-Security/signxml>`_ to implement XAdES).

Installation
------------
::

    pip install tsp-client

Synopsis
--------

.. code-block:: python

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

Both signing methods check that the timestamp covers the requested digest and uses the requested
digest algorithm. To request a specific TSA policy, pass its dotted OID in ``SigningSettings.policy``.
The signer rejects a timestamp issued under a different policy.

Verifying archived timestamps
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
If a certificate in the TSA's chain has expired, you can check whether the chain was valid when the timestamp was issued.

.. code-block:: python

    from tsp_client import TSPVerifier

    verified = TSPVerifier().verify(archived_token, message=message, verification_time="gen_time")

Specifying a custom TSA
~~~~~~~~~~~~~~~~~~~~~~~
To provide a timestamped signature with non-repudiation verifiable via a chain of trust, TSP requires the use of a TSA
(time-stamp authority) server when generating timestamp tokens. TSA servers can be thought of as digital notaries.
Verification of tokens can be done offline using your system's certificate authority (CA) trust store.

The default time-stamp authority (TSA) is `DigiCert
<https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server>`_.
To sign with GlobalSign, SSL.com or Certum, set ``SigningSettings.tsp_server`` to the provider's RFC 3161
endpoint. These three work with the default ``certifi`` CA bundle.

.. code-block:: python

    from tsp_client import SigningSettings, TSPSigner

    settings = SigningSettings(tsp_server="http://timestamp.globalsign.com/tsa/r45standard")
    signed = TSPSigner().sign(message, signing_settings=settings)

For GitHub, Microsoft and the qualified TSAs below, follow the provider's footnote to prepare a PEM file.
Pass the file to ``TSPVerifier`` and use the same verifier for signing and checking saved tokens.

.. code-block:: python

    from tsp_client import SigningSettings, TSPSigner, TSPVerifier

    verifier = TSPVerifier(ca_pem_file="aped.pem")
    settings = SigningSettings(tsp_server="https://timestamp.aped.gov.gr/qtss", verifier=verifier)
    signed = TSPSigner().sign(message, signing_settings=settings)

The signer rejects responses that rely on a legacy SHA-1 certificate identifier.

Each endpoint accepted requests without credentials in our tests. Check the provider's terms before sending
bulk requests. HTTP endpoints transmit digests and tokens unencrypted.

The eIDAS column applies to the service at each URL. To confirm qualification, check the timestamp signer
or its issuing CA against the `EU/EEA trusted lists <https://eidas.ec.europa.eu/efda/trust-services/browse/eidas/tls/>`_
at the time of issuance. tsp-client verifies tokens against your trust store but does not check eIDAS
qualification or certificate revocation.

.. list-table:: Recommended timestamp authorities
   :header-rows: 1

   * - Provider
     - RFC 3161 endpoint
     - eIDAS qualified
     - Free use
   * - DigiCert_ (default)
     - ``http://timestamp.digicert.com``
     - No
     - No free quota or rate limit specified for standalone requests.
   * - GlobalSign_
     - ``http://timestamp.globalsign.com/tsa/r45standard``
     - No
     - Reasonable use is included for code signing subscribers. Excessive use may lead to
       `fees or suspension <https://www.globalsign.com/en/repository/GlobalSign-Subscriber-Agreement.pdf#page=6>`_.
   * - `GitHub <https://docs.github.com/en/actions/concepts/security/artifact-attestations>`__ [#github-ca]_
     - ``https://timestamp.githubapp.com/api/v1/timestamp``
     - No
     - Used for artifact attestations. No free quota specified for standalone requests.
   * - Microsoft_ [#microsoft-ca]_
     - ``http://timestamp.acs.microsoft.com``
     - No
     - Recommended for Artifact Signing subscribers. No separate free TSA quota specified.
   * - SSL.com_
     - ``http://ts.ssl.com``
     - No
     - No free quota specified.
   * - Certum_
     - ``http://time.certum.pl``
     - No
     - No free quota specified.
   * - BalTstamp_ [#baltstamp-ca]_
     - ``http://tsa2.baltstamp.lt``
     - Yes
     - Up to 100 requests per UTC calendar month without registration. Limit of 5 requests per second.
   * - APED_ [#aped-ca]_
     - ``https://timestamp.aped.gov.gr/qtss``
     - Yes
     - No free quota specified. APED allows `standalone use`_ but defines subscribers as individuals
       with qualified signing certificates.
   * - Izenpe_ [#izenpe-ca]_
     - ``http://tsa.izenpe.com``
     - Yes
     - For digital documents only. Fees apply above an unspecified monthly limit.
   * - BOSA_ [#bosa-ca]_
     - ``http://tsa.belgium.be/connect``
     - Yes
     - Free for noncommercial use, subject to volume limits.

.. [#github-ca] GitHub omits the intermediate CA from its tokens. From the
   `GitHub TSA chain <https://timestamp.githubapp.com/api/v1/timestamp/certchain>`_, save only the PEM block
   for ``TSA intermediate``, issued by ``Internal Services Root``, as ``github-tsa.pem``.
   Check it against `GitHub's trusted roots
   <https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline>`_
   before trusting it directly with ``TSPVerifier(ca_pem_file="github-tsa.pem")``.

.. [#microsoft-ca] Save the `Microsoft Identity Verification Root Certificate Authority 2020`_ certificate
   as ``microsoft.crt``. Convert it to PEM with ``openssl x509 -inform DER -in microsoft.crt -out microsoft.pem``
   and use ``TSPVerifier(ca_pem_file="microsoft.pem")``.

.. [#baltstamp-ca] Download `Certificates 2026`_ from `BalTstamp's repository`_. In the extracted directory,
   run ``cat tsa01.crt tsa02.crt > baltstamp.pem`` to trust both signing certificates. Update this file
   when BalTstamp rotates its signing certificates.

.. [#aped-ca] Download the `APED Qualified Timestamping Issuing CA`_ certificate as ``APEDTSA.crt``.
   Run ``openssl x509 -inform DER -in APEDTSA.crt -out aped.pem``.

.. [#izenpe-ca] Download `SUBCA_QC_TSA.crt`_ and `TSA2025.crt`_.
   Combine both timestamping CA certificates in one PEM file.

   .. code-block:: sh

       openssl x509 -inform DER -in SUBCA_QC_TSA.crt -out izenpe.pem
       openssl x509 -inform DER -in TSA2025.crt >> izenpe.pem

.. [#bosa-ca] Download Belgium's `Timestamp CA`_ certificate as ``tsca202101.crt``.
   Run ``openssl x509 -inform DER -in tsca202101.crt -out bosa.pem``.

.. _Microsoft Identity Verification Root Certificate Authority 2020:
   https://www.microsoft.com/pkiops/certs/microsoft%20identity%20verification%20root%20certificate%20authority%202020.crt
.. _GlobalSign: https://support.globalsign.com/code-signing/code-signing/code-signing-windows-7-8-and-10
.. _Microsoft: https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management
.. _SSL.com: https://www.ssl.com/how-to/using-your-code-signing-certificate/
.. _Certum: https://files.certum.eu/documents/manual_en/proCertum-SmartSign-en.pdf#page=28
.. _BalTstamp: https://baltstamp.lt/wp-content/uploads/BalTstamp_TSA_disclosure_statement_2026-03-03.pdf#page=1
.. _APED: https://pki.aped.gov.gr/repository/downloads/CP-CPS_APED_en_v1.1.pdf#page=60
.. _standalone use: https://pki.aped.gov.gr/repository/downloads/pdstsa-en-v1.1.pdf#page=3
.. _Izenpe:
   https://www.izenpe.eus/contenidos/informacion/dpc_particulares_izenpe/es_def/adjuntos/IZNP_DPCP_TSA_v1.3.pdf#page=21
.. _BOSA: https://repository.eid.belgium.be/downloads/timestamp/en/timestamping.pdf
.. _Certificates 2026: https://baltstamp.lt/wp-content/uploads/baltstamp-certs-202603.zip
.. _BalTstamp's repository: https://baltstamp.lt/en/documentation/
.. _APED Qualified Timestamping Issuing CA: https://pki.aped.gov.gr/ca/APEDTSA.crt
.. _SUBCA_QC_TSA.crt: https://www.izenpe.eus/contenidos/informacion/cas_izenpe/es_cas/adjuntos/SUBCA_QC_TSA.crt
.. _TSA2025.crt: https://www.izenpe.eus/contenidos/informacion/cas_izenpe/es_cas/adjuntos/TSA2025.crt
.. _Timestamp CA: https://crt.eidpki.belgium.be/ts/tsca202101.crt

Testing offline
~~~~~~~~~~~~~~~
``MockTSA`` creates a temporary CA and signs timestamps in memory. Each instance has its own trust store.

.. code-block:: python

    from tsp_client import TSPSigner
    from tsp_client.testing import MockTSA

    tsa = MockTSA()
    token = TSPSigner().sign(b"abc", signing_settings=tsa.signing_settings)
    verified = tsa.verifier.verify(token, message=b"abc")

Verifying legacy timestamps
~~~~~~~~~~~~~~~~~~~~~~~~~~~
SHA-1 is not secure for use in digital signatures. tsp-client rejects SHA-1 based signatures and TSP certificates when signing.
Verification excludes SHA-1 by default. To verify an old token, pass the algorithms
you expect for that call. For example, a token with a SHA-256 message imprint, an RSA-SHA256 signature and a
legacy SHA-1 signing certificate identifier can be verified with the following settings.

.. code-block:: python

    from tsp_client import DigestAlgorithm, SignatureConfiguration, SignatureMethod, TSPVerifier

    config = SignatureConfiguration(
        signature_methods=frozenset({SignatureMethod.RSA_SHA256}),
        digest_algorithms=frozenset({DigestAlgorithm.SHA256, DigestAlgorithm.SHA1}),
    )
    verified = TSPVerifier().verify(legacy_token, message=message, expect_config=config)

Each set replaces its default. The digest set covers the message imprint, the signed content and the signing
certificate identifier. A SHA-1 signature also requires its signature method, such as ``SignatureMethod.RSA_SHA1``,
in ``signature_methods``.

Authors
-------
* Andrey Kislyuk

Links
-----
* `Project home page (GitHub) <https://github.com/pyauth/tsp-client>`_
* `Documentation <https://pyauth.github.io/tsp-client/>`_
* `Package distribution (PyPI) <https://pypi.python.org/pypi/tsp-client>`_
* `Change log <https://github.com/pyauth/tsp-client/blob/master/Changes.rst>`_
* `IETF RFC 3161: Time-Stamp Protocol (TSP) <https://www.rfc-editor.org/rfc/rfc3161.html>`_

Bugs
~~~~
Please report bugs, issues, feature requests, etc. on `GitHub <https://github.com/pyauth/tsp-client/issues>`_.

License
-------
Copyright 2022-2023, Andrey Kislyuk and tsp-client contributors. Licensed under the terms of the
`Apache License, Version 2.0 <http://www.apache.org/licenses/LICENSE-2.0>`_. Distribution of the LICENSE and NOTICE
files with source copies of this package and derivative works is **REQUIRED** as specified by the Apache License.
