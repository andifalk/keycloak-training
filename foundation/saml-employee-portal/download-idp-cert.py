#!/usr/bin/env python3
"""Download a Keycloak SAML signing certificate using only Python's standard library."""

import argparse
import base64
import binascii
from pathlib import Path
import ssl
import sys
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import urlopen
import xml.etree.ElementTree as ET


def signing_certificates(metadata):
    namespaces = {
        "md": "urn:oasis:names:tc:SAML:2.0:metadata",
        "ds": "http://www.w3.org/2000/09/xmldsig#",
    }
    root = ET.fromstring(metadata)
    certificates = []
    for descriptor in root.findall(".//md:IDPSSODescriptor/md:KeyDescriptor", namespaces):
        if descriptor.get("use") not in (None, "signing"):
            continue
        for element in descriptor.findall("./ds:KeyInfo/ds:X509Data/ds:X509Certificate", namespaces):
            encoded = "".join("".join(element.itertext()).split())
            der = base64.b64decode(encoded, validate=True)
            if not der:
                raise ValueError("Empty signing certificate in metadata")
            pem = ssl.DER_cert_to_PEM_cert(der)
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem)
            if pem not in certificates:
                certificates.append(pem)
    return certificates


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata-url", default="http://localhost:8080/realms/training/protocol/saml/descriptor")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent.parent / "certs/idp-signing.pem")
    parser.add_argument("--certificate-index", type=int, help="Select a signing certificate (1-based) if metadata contains multiple certificates")
    args = parser.parse_args()
    try:
        if urlparse(args.metadata_url).scheme not in ("http", "https"):
            raise ValueError("Metadata URL must use HTTP or HTTPS")
        with urlopen(args.metadata_url, timeout=30) as response:
            certificates = signing_certificates(response.read())
        if not certificates:
            raise ValueError("No IdP signing certificate found in SAML metadata")
        if len(certificates) > 1 and args.certificate_index is None:
            raise ValueError(f"Found {len(certificates)} signing certificates; select one with --certificate-index (1-based)")
        index = args.certificate_index if args.certificate_index is not None else 1
        if not 1 <= index <= len(certificates):
            raise ValueError(f"Certificate index must be between 1 and {len(certificates)}")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(certificates[index - 1], encoding="ascii")
    except (OSError, URLError, ValueError, binascii.Error, ET.ParseError) as error:
        print(f"Cannot download IdP signing certificate: {error}", file=sys.stderr)
        return 1
    print(f"Saved IdP signing certificate to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
