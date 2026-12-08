# Final Identity Plan v1 - Core Specification

Website: [finalidentityplan.org](https://finalidentityplan.org)

Repository: https://github.com/finalidentityplan/v1-core-spec

This repository contains the normative core specification of the Final
Identity Plan, the public API manual, and the core test vectors.

## Documents

| Document | Content |
|---|---|
| [01-overview.md](en/01-overview.md) | Architecture, components, trust model |
| [02-core.md](en/02-core.md) | Root secret, mnemonic, KDF, four variants, certificate, signatures, challenge |
| [03-api.md](en/03-api.md) | Public API, objects, errors, lifetime |
| [04-vectors.md](en/04-vectors.md) | K=0 vectors: mnemonic, PK set, certificate, H, package hashes |
| [vectors/fip1-vectors.json](vectors/fip1-vectors.json) | **normative** machine-readable test vector (source for 04-vectors.md) |

Chinese counterparts:

- [01-overview.md](zh/01-overview.md)
- [02-core.md](zh/02-core.md)
- [03-api.md](zh/03-api.md)
- [04-vectors.md](zh/04-vectors.md)

The Chinese and English documents are maintained in parallel. Report any
divergence rather than assuming one silently overrides the other.

## Scope

The repository defines core byte formats and algorithms only:

- 35-byte root secret and 44-word mnemonic;
- four-slot key derivation;
- four SLH-DSA variants;
- public-key certificate and H;
- active signatures;
- challenge-response.

## License

Copyright 2026 Final Identity Plan contributors.

Licensed under the Creative Commons Attribution 4.0 International License
(CC BY 4.0). See [LICENSE](LICENSE).

You may share and adapt the material for any purpose, provided you give
appropriate credit and indicate if changes were made.
