# jwt-oidc-claims-cli

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js (ESM) CLI for offline JWT and OIDC token decoding and claims hygiene auditing. Explicitly decode-only (never fetches remote JWKS or claims cryptographic signature verification), checking `alg: "none"`, missing `iss`/`aud`/`sub`/`exp`/`iat`, expiration and TTL policy, unverified OIDC emails, and embedded PII keys.

- **Interactive Browser Tool (`$0.00 USD`):** [JWT / OIDC / SAML Token Inspector](https://tools.universomaoai.com/tools/jwt-oidc-inspector/)

## Quickstart

```bash
git clone https://github.com/maicolortz/jwt-oidc-claims-cli.git
cd jwt-oidc-claims-cli
node --test

# Inspect bundled synthetic unsigned JWT
node bin/cli.mjs --demo

# JSON report output
node bin/cli.mjs --demo --json

# Inspect sample token fixture file
node bin/cli.mjs --in examples/sample-tokens.json
```

## Worked Output (`node bin/cli.mjs --demo`)

| Check | Result | Details |
| :--- | ---: | :--- |
| Verdict | `CRITICAL` | Decode-only offline check (`NOT_PERFORMED_OFFLINE_DECODE_ONLY`) |
| Algorithm | `none` | Signature masked: `unsi... (len=13)` |
| Expiration / TTL | `EXPIRED / 169200s` | Expired `3600s` before reference time; exceeds `86400s` policy |
| Findings raised | `6` | `JWT_ALG_NONE`, `JWT_MISSING_AUD`, `JWT_EXPIRED`, `JWT_EXCESSIVE_TTL`, `OIDC_EMAIL_UNVERIFIED`, `JWT_EMBEDDED_PII` |

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | Offline base64url decode, claims hygiene, TTL check, PII key masking |
| **Local Browser Tool** | `$0.00 USD` | Zero-upload browser JWT/OIDC/SAML claim inspector |
| **JWT Inspector Offline Pack** | `$19.00 USD` | Standalone HTML token inspector, OIDC audit checklist, and error playbook |

- Open the browser tool or review the Offline Pack: [https://tools.universomaoai.com/tools/jwt-oidc-inspector/](https://tools.universomaoai.com/tools/jwt-oidc-inspector/)

## License

MIT License. See [LICENSE](./LICENSE).
