# Final Identity Plan v1: Core Protocol Overview

Website: [finalidentityplan.org](https://finalidentityplan.org)

This document describes the architecture and composition of the core
protocol. Normative details are in [02-core.md](02-core.md), the public API is
in [03-api.md](03-api.md), and test vectors are in
[04-vectors.md](04-vectors.md).

## 1. Purpose

The Final Identity Plan defines a public-key identity that can be stored
offline, distributed, and verified. An identity is determined by a 35-byte
root secret. The root secret is encoded as 44 English words. Four independent
SLH-DSA-256s key pairs are derived from the root secret, and their public keys
form one 256-byte public-key set. Signing uses the AND composition: all four
signatures must verify.

The public data object is a **public-key certificate**. It contains the
public-key set, a validity period, metadata, and a 128-byte multi-hash field.
The certificate is a byte string defined by the core.

## 2. Core Scope

This document defines only:

- the root secret and 44-word mnemonic;
- four-slot key derivation;
- four SLH-DSA variants;
- the public-key certificate;
- active signatures;
- challenge-response.

All inputs and outputs are byte strings. Byte formats, lengths, orders, and
failure conditions are fixed by [02-core.md](02-core.md).

## 3. Core Components

The core has the following six components. Each component's inputs, outputs,
and failure conditions are fixed in the normative document.

| ID | Component | Main input | Main output |
|---|---|---|---|
| C1 | 44-word mnemonic encoding | 35-byte root secret | 44 BIP39 English words |
| C2 | Four-slot key derivation | Root secret, hash slots, label table | Four sets of key material |
| C3 | Four SLH-DSA variants | Message, context, secret key | Four signatures |
| C4 | Public-key certificate construction | Four public keys, validity, metadata | Certificate byte string |
| C5 | Active signature | Arbitrary data, certificate, secret key | Active signature package |
| C6 | Challenge-response | 32-byte challenge, random value, certificate, secret key | Challenge-response package |

C1 and C2 are deterministic. The randomized mode of C3 uses the operating
system random source. The random value r in C6 must be generated from the
operating system random source.

## 4. Trust Model

The trust anchor for a public identity is a **registered public-key
certificate**, or one that has been checked through an independent trusted
channel. The certificate is not self-authenticating and is not an X.509
certificate.

The 128-byte H field in the certificate is an **index of the public-key
certificate**. A verifier uses H to retrieve a certificate from its own
trusted public-key store, or uses a certificate it already holds. H is not a
signature and not an authentication tag. An attacker can compute a fully
self-consistent H for their own public-key set.

Active signatures and challenge-response only prove that the signer holds
the four private keys corresponding to the certificate. They do not prove a
real-world identity, and they do not replace registration. The validity
period, metadata, and H of a certificate do not authenticate a real-world
identity.

## 5. Rationale for Four Hash Slots

The four signature variants use four hash slots in a fixed order. Slots may
not be reordered, omitted, or replaced at runtime.

| Slot | Variant | Basis | Structural family |
|---|---|---|---|
| A | SLH-DSA-SHA2-256s | FIPS 205 standard parameter set | SHA-2 / Merkle–Damgård family |
| B | SLH-DSA-SHAKE-256s | FIPS 205 standard parameter set | Keccak sponge |
| C | SLH-DSA-BLAKE2b-256s | SHAKE-256s template with only the hash function replaced | BLAKE2b / HAIFA |
| D | SLH-DSA-Skein-256s | SHAKE-256s template with only the hash function replaced | Threefish / UBI |

C and D are not FIPS 205 standard algorithms; they are experimental
instantiations. Both are strict "hash-function-only" substitutions: the
SHAKE-256s address format, pure-mode encoding, tree structure, WOTS+, FORS,
key layout, and signature length are retained, and only the underlying hash
calls change.

BLAKE2b is chosen because the BLAKE2 family is widely deployed in industry and
BLAKE2b differs clearly in structure from SHA-2 and SHA-3. WireGuard uses
BLAKE2s; it belongs to the same BLAKE2 family as BLAKE2b, but has different
parameters and structure.

Skein is chosen because its Threefish block cipher and UBI chaining mode
differ from all other slots. It was one of the five finalists in the NIST
SHA-3 competition but did not become the SHA-3 standard. This specification
treats C and D as experimental instantiations.

## 6. Identifiers and Domain Separation

This specification uses `FIP/1` as the editorial identifier of the protocol
suite. `FIP/1` is used only for documents and version labels. It is not an
input to key derivation and not an implicit input to signature verification.

The core uses three fixed 8-byte ASCII domain strings:

| String | Purpose |
|---|---|
| `FIP01CRT` | Public-key certificate header; included in the certificate H calculation |
| `FIP01SIG` | Domain-separation prefix for active signatures |
| `FIP01CHA` | Domain-separation prefix for challenge-response |

Each string is exactly 8 bytes and contains no NUL. The certificate header
`FIP01CRT` is both the first 8 bytes of the certificate byte string and the
domain-separation input used when computing H.

## 7. Non-Goals

This specification does not define:

- registration protocols, certificate authorities, revocation, identity
  discovery, or directory services;
- binding between a real-world identity and a public-key certificate;
- proofs of protection against side channels, fault injection, memory
  forensics, or hardware security modules;
- migration after all four hash slots fail;
- a formal security proof.

These matters must not change the core byte formats or verification
semantics.

## 8. Document Map

| Document | Content |
|---|---|
| This document | Architecture, components, trust model, hash-slot rationale |
| [02-core.md](02-core.md) | Normative description of the core protocol |
| [03-api.md](03-api.md) | Core API, objects, errors, and lifetime |
| [04-vectors.md](04-vectors.md) | K=0 core test vectors and reproduction |

The Chinese counterpart is [../zh/01-overview.md](../zh/01-overview.md).
