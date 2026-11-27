# Employee Portal — Keycloak SAML 2.0 Lab

Minimal Node.js/Express Service Provider with `@node-saml/passport-saml`.

## Configuration

- `SP_BASE_URL`: browser-reachable URL of the portal, e.g. `http://localhost:8083`
- `SP_ENTITY_ID`: optional; defaults to `<SP_BASE_URL>/saml/metadata`
- `IDP_SSO_URL`: browser-reachable Keycloak SAML endpoint, e.g. `http://localhost:8080/realms/training/protocol/saml`
- `IDP_CERT`: path to a UTF-8 PEM file containing the **Keycloak realm SAML signing certificate** (container default: `/app/certs/idp-signing.pem`). The file is read and checked when the application starts. Retrieve the certificate from the realm SAML descriptor at `/realms/training/protocol/saml/descriptor` (the `KeyDescriptor use="signing"` X509Certificate). Do not use the TLS/HTTPS certificate.
- `SESSION_SECRET`: random secret, minimum 32 characters
- `COOKIE_SECURE`: `true` behind HTTPS; `false` for local HTTP lab
- `TRUST_PROXY`: `true` only when behind a trusted reverse proxy

Merge `compose.example.yml` into your Compose file in `foundation/`, or use both files from that directory:

```sh
docker compose -f docker-compose.yml -f saml-employee-portal/compose.example.yml up --build -d employee-portal
```

At every container start, the example downloads the signing certificate from `http://keycloak:8080/realms/foundation-training/protocol/saml/descriptor` into `/app/certs/idp-signing.pem` before starting Node.js. No host certificate file is needed. Failed downloads are retried up to 30 times with a five-second pause (each request has a 30-second timeout). If downloading or parsing fails, the portal does not start with an old certificate; the restart policy retries the startup sequence.

Set `SAML_SESSION_SECRET` (at least 32 characters) in your local `.env` (do not commit secrets). Optionally set `SAML_IDP_METADATA_URL` to another container-reachable metadata URL. Keep `IDP_SSO_URL` browser-reachable and use the same realm for both URLs. The example uses `foundation-training`. Only use trusted metadata endpoints; use HTTPS outside the local training network. Certificates are refreshed at startup, not while the portal is running: restart the portal after a Keycloak signing-key rotation.

The download helper deliberately rejects metadata with multiple signing certificates rather than selecting an arbitrary key. In that case, explicitly add `--certificate-index N` to the download command after checking the intended key (1-based metadata order).

## Download the signing certificate

With Keycloak running, execute from the repository root (requires Python 3, no additional packages):

```sh
python3 foundation/saml-employee-portal/download-idp-cert.py
```

This optional manual alternative downloads the IdP signing certificate from the `training` realm's SAML metadata and writes `foundation/certs/idp-signing.pem`. An existing output file is overwritten only after downloading and validating the certificate. To use a manually managed certificate, remove the Compose startup command and mount the PEM file read-only at `IDP_CERT`.

For another Keycloak endpoint or output file:

```sh
python3 foundation/saml-employee-portal/download-idp-cert.py \
  --metadata-url https://keycloak.example.com/realms/my-realm/protocol/saml/descriptor \
  --output foundation/certs/idp-signing.pem
```

HTTPS uses the system's trusted certificates. Encryption-only certificates are ignored. If the metadata contains multiple signing certificates, select the intended certificate with `--certificate-index 1` (1-based metadata order). Restart the portal after updating the PEM file.

## Keycloak client

1. Create a **SAML** client in realm `foundation-training` (matching the Compose example).
2. Client ID / Entity ID: `http://localhost:8083/saml/metadata` (or your `SP_ENTITY_ID`).
3. Valid redirect URI / ACS: `http://localhost:8083/saml/acs`.
4. Configure **POST binding** for responses; require signed assertions (Keycloak `Sign Assertions` ON), and use RSA-SHA256.
5. For this introductory lab, do **not** require signed AuthnRequests (SP does not sign requests).
6. Configure NameID and SAML attribute mappers as needed.
7. Start with `docker compose up --build -d employee-portal` and visit `http://localhost:8083`.
8. Metadata: `http://localhost:8083/saml/metadata`.

## Important boundaries

- **SP-initiated SSO only**. `validateInResponseTo: always` intentionally rejects unsolicited IdP-initiated responses.
- **Local logout only**; SAML Single Logout (SLO) is not implemented.
- The profile view shows parsed, validated SAML claims, not raw XML.
- Express MemoryStore is **only suitable for a single-instance training lab**; use a persistent session store in production.
- For multi-instance deployments, a shared cache for outstanding SAML request IDs is also necessary.
- In the local example, `localhost:8080` refers to Keycloak **from the participant's browser**. The startup download instead uses `keycloak:8080` inside the Compose network.
- For public HTTPS deployment, set `SP_BASE_URL` to the public URL, `COOKIE_SECURE=true`, and configure a trusted reverse proxy.
