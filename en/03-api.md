# Final Identity Plan v1: Core API Manual

Website: [finalidentityplan.org](https://finalidentityplan.org)

This document corresponds to [02-core.md](02-core.md) and
defines the core API only.

## 1. Design Rules

1. Every public identifier uses the `fip1_` prefix; constants use `FIP1_`.
2. Public objects are opaque handles:
   - `fip1_identity`: private identity;
   - `fip1_certificate`: public certificate.
3. Private key material exists only inside `fip1_identity`; certificate
   objects never contain private keys.
4. Every serialization output buffer is supplied by the caller. Opaque objects
   are allocated by the core library and released by `*_destroy`.
5. A parse failure rejects the whole input. Partial success, fallback, and
   best-effort parsing are prohibited.
6. Verification functions use `bool *valid` to distinguish a cryptographic
   failure from a format or internal error.
7. The public API does not expose the KDF, individual SLH-DSA variants, hash
   slots, or package offsets.
8. A certificate is not self-authenticating; H is an index, not an
   authentication tag.
9. This API does not manage trust stores, registration, revocation, nonce
   replay, or timestamps.

## 2. Constants

```
FIP1_ENTROPY_BYTES          35
FIP1_MNEMONIC_WORDS         44
FIP1_WORD_BYTES             16
FIP1_PK_BYTES               64
FIP1_SK_BYTES               128
FIP1_PK_SET_BYTES           256
FIP1_SIG_BYTES              29792
FIP1_SIG_SET_BYTES          119168
FIP1_MULTIHASH_BYTES        128
FIP1_METADATA_MAX           512
FIP1_CERT_BASE_BYTES        410
FIP1_CERT_MAX_BYTES         922
FIP1_ACTIVE_PACKAGE_BYTES   119432
FIP1_CHALLENGE_PACKAGE_BYTES 119368
FIP1_NONCE_BYTES            32
FIP1_R_BYTES                32
```

## 3. Error Model

```c
typedef enum {
    FIP1_OK = 0,
    FIP1_ERR_ARG,
    FIP1_ERR_FORMAT,
    FIP1_ERR_CHECKSUM,
    FIP1_ERR_HASH,
    FIP1_ERR_SIGNATURE,
    FIP1_ERR_RNG,
    FIP1_ERR_NOMEM,
    FIP1_ERR_UNSUPPORTED
} fip1_status;
```

Rules:

- `FIP1_OK`: the operation completed.
- `FIP1_ERR_ARG`: null pointer, invalid length, insufficient buffer, or
  another caller error.
- `FIP1_ERR_FORMAT`: invalid magic, length, metadata, or package structure.
- `FIP1_ERR_CHECKSUM`: mnemonic checksum failure.
- `FIP1_ERR_HASH`: recomputed certificate H does not match.
- `FIP1_ERR_SIGNATURE`: signature verification failed; this may also be
  expressed as `valid = false`.
- `FIP1_ERR_RNG`: the random source failed.
- `FIP1_ERR_NOMEM`: object allocation failed.
- `FIP1_ERR_UNSUPPORTED`: reserved.

Verification pattern:

```c
bool valid = false;
fip1_status st = fip1_certificate_verify_signature(...);
if (st != FIP1_OK) { /* format or internal error */ }
else if (!valid) { /* cryptographic failure */ }
```

## 4. Objects and Lifetime

```c
typedef struct fip1_identity fip1_identity;
typedef struct fip1_certificate fip1_certificate;
```

- `fip1_identity_create` and `fip1_identity_import_*` allocate an identity.
- `fip1_certificate_create` and `fip1_certificate_import` allocate a
  certificate.
- Every object MUST be released by its `*_destroy` function.
- `fip1_identity_destroy` MUST securely erase the root secret, all four
  secret keys, and temporary secrets.
- Certificate objects hold public data but MUST still be released.
- On failure, an output handle MUST be set to `NULL`.

## 5. Identity API

### 5.1 Create an Identity

```c
fip1_status fip1_identity_create(fip1_identity **out);
```

- Generates a 35-byte root secret.
- Derives four key sets.
- Does not create a certificate.
- The mnemonic is exported with `fip1_identity_export_mnemonic`.

### 5.2 Import/Export Raw Entropy

```c
fip1_status fip1_identity_import_entropy(
    const uint8_t entropy[FIP1_ENTROPY_BYTES],
    fip1_identity **out
);

fip1_status fip1_identity_export_entropy(
    const fip1_identity *identity,
    uint8_t entropy[FIP1_ENTROPY_BYTES]
);
```

`entropy` is `K = H || E`, 35 bytes. The export function is sensitive; the
caller MUST securely erase the output immediately.

### 5.3 Import/Export Mnemonic

```c
fip1_status fip1_identity_import_mnemonic(
    const char *const words[FIP1_MNEMONIC_WORDS],
    fip1_identity **out
);

fip1_status fip1_identity_export_mnemonic(
    const fip1_identity *identity,
    char words[FIP1_MNEMONIC_WORDS][FIP1_WORD_BYTES]
);
```

- Import accepts any word order.
- It MUST validate the word list, count, deduplication to 44 entries, range,
  and checksum.
- Export emits words in increasing word-list index order.
- The caller MUST erase the output buffer.

### 5.4 Destroy an Identity

```c
void fip1_identity_destroy(fip1_identity *identity);
```

`NULL` is allowed. The handle MUST NOT be used after destruction.

### 5.5 Active Signature

```c
fip1_status fip1_identity_sign(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t *data,
    size_t data_len,
    uint8_t *package,
    size_t package_cap,
    size_t *package_len
);
```

- `data` may be empty.
- `cert` MUST match the identity's `PK_set`.
- Output is `FIP01SIG || H || m || s`.
- On success, `*package_len == FIP1_ACTIVE_PACKAGE_BYTES`.

### 5.6 Respond to a Challenge

```c
fip1_status fip1_identity_respond(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    uint8_t *package,
    size_t package_cap,
    size_t *package_len
);
```

- A 32-byte `r` is generated internally.
- Output is `FIP01CHA || H || nonce || r || s`.
- `r` MUST NOT be reused.
- `nonce` is supplied by the verifier.
- On success, `*package_len == FIP1_CHALLENGE_PACKAGE_BYTES`.

## 6. Certificate API

### 6.1 Options and Metadata

```c
typedef struct {
    const char *prefix;   /* exactly two 'A'..'Z' */
    const char *value;    /* NUL-terminated; must not contain NUL */
} fip1_metadata_entry;

typedef struct {
    uint64_t not_before;
    uint64_t not_after;
    const fip1_metadata_entry *entries;
    size_t entry_count;
} fip1_certificate_options;
```

- `not_before <= not_after`.
- Entries are written in array order.
- Total metadata MUST NOT exceed 512 bytes.
- The core stores bytes; UTF-8 is not required.

### 6.2 Create a Certificate

```c
fip1_status fip1_certificate_create(
    const fip1_identity *identity,
    const fip1_certificate_options *options,
    fip1_certificate **out
);
```

This is the only function in the certificate family that requires a private
identity. It reads the identity's `PK_set`, assembles `Z`, computes `H`, and
creates the certificate object.

### 6.3 Import/Export Raw Bytes

```c
fip1_status fip1_certificate_import(
    const uint8_t *raw,
    size_t raw_len,
    fip1_certificate **out
);

fip1_status fip1_certificate_export(
    const fip1_certificate *cert,
    uint8_t *raw,
    size_t raw_cap,
    size_t *raw_len
);
```

Import MUST:

- check `FIP01CRT`;
- check the length range;
- parse metadata;
- recompute H;
- return `FIP1_ERR_HASH` on mismatch;
- set the output handle to `NULL` on failure.

### 6.4 Inspect Certificate Information

```c
typedef struct {
    uint8_t H[FIP1_MULTIHASH_BYTES];
    uint8_t pk_set[FIP1_PK_SET_BYTES];

    uint64_t not_before;
    uint64_t not_after;

    uint16_t metadata_len;
    uint8_t metadata[FIP1_METADATA_MAX];

    size_t raw_len;
} fip1_certificate_info;

fip1_status fip1_certificate_get_info(
    const fip1_certificate *cert,
    fip1_certificate_info *info
);
```

- Returns a fixed-size copy.
- Does not establish trust; it only presents fields.
- `raw_len` is the total certificate length.

### 6.5 Metadata Iteration

```c
fip1_status fip1_certificate_metadata_count(
    const fip1_certificate *cert,
    size_t *count
);

fip1_status fip1_certificate_metadata_at(
    const fip1_certificate *cert,
    size_t index,
    char prefix[3],
    const uint8_t **value,
    size_t *value_len
);
```

- `prefix` receives two ASCII characters plus NUL.
- `value` points into the certificate object; its lifetime is that of the
  certificate object.
- `value_len` excludes the NUL.

### 6.6 Verify an Active Signature

```c
fip1_status fip1_certificate_verify_signature(
    const fip1_certificate *cert,
    const uint8_t *data,
    size_t data_len,
    const uint8_t *package,
    size_t package_len,
    bool *valid
);
```

It MUST:

- check the package magic and exact length;
- check that the package H matches the certificate H;
- recompute `m`;
- verify the four signatures over `FIP01SIG || m`;
- set `*valid = false` on any failure.

### 6.7 Verify a Challenge Response

```c
fip1_status fip1_certificate_verify_challenge(
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t *package,
    size_t package_len,
    bool *valid
);
```

It MUST:

- check the package magic and exact length;
- check that the package nonce matches the current challenge;
- check the r length;
- check that the package H matches the certificate H;
- verify the four signatures over `FIP01CHA || nonce || r`;
- leave nonce replay management to the caller.

### 6.8 Destroy a Certificate

```c
void fip1_certificate_destroy(fip1_certificate *cert);
```

`NULL` is allowed.

## 7. Public Function Summary

| # | Function | Family | Purpose |
|---:|---|---|---|
| 1 | `fip1_identity_create` | identity | Create identity |
| 2 | `fip1_identity_import_entropy` | identity | Import raw entropy |
| 3 | `fip1_identity_export_entropy` | identity | Export raw entropy |
| 4 | `fip1_identity_import_mnemonic` | identity | Import mnemonic |
| 5 | `fip1_identity_export_mnemonic` | identity | Export mnemonic |
| 6 | `fip1_identity_destroy` | identity | Destroy identity |
| 7 | `fip1_identity_sign` | identity | Active signature |
| 8 | `fip1_identity_respond` | identity | Respond to challenge |
| 9 | `fip1_certificate_create` | certificate | Create certificate |
| 10 | `fip1_certificate_import` | certificate | Import raw certificate |
| 11 | `fip1_certificate_export` | certificate | Export raw certificate |
| 12 | `fip1_certificate_get_info` | certificate | Inspect certificate |
| 13 | `fip1_certificate_metadata_count` | certificate | Count metadata entries |
| 14 | `fip1_certificate_metadata_at` | certificate | Read metadata entry |
| 15 | `fip1_certificate_verify_signature` | certificate | Verify active signature |
| 16 | `fip1_certificate_verify_challenge` | certificate | Verify challenge response |
| 17 | `fip1_certificate_destroy` | certificate | Destroy certificate |

## 8. Non-Public Interfaces

The following exist only in internal headers or test code:

- four-slot KDF;
- per-variant key generation, signing, and verification;
- MultiHash;
- H recomputation;
- package parsing;
- internal mnemonic encoding steps;
- secure wipe and locking helpers;
- test-vector hooks.

The public API does not guarantee ABI stability for these internal symbols.

## 9. Workflows

### 9.1 Create Identity and Certificate

```text
fip1_identity_create
fip1_identity_export_mnemonic        # backup
fip1_certificate_create              # validity and metadata
fip1_certificate_export              # raw certificate bytes
```

### 9.2 Restore from Mnemonic

```text
fip1_identity_import_mnemonic
fip1_certificate_create or fip1_certificate_import
```

### 9.3 Sign and Verify

```text
fip1_identity_sign                   # FIP01SIG || H || m || s
fip1_certificate_verify_signature    # certificate, data, package
```

### 9.4 Challenge-Response

```text
verifier generates nonce
fip1_identity_respond                # FIP01CHA || H || nonce || r || s
fip1_certificate_verify_challenge    # certificate, nonce, package
```

## 10. Security and Ownership

- The identity object holds all private keys; it MUST NOT be copied,
  serialized, or logged.
- Certificate objects hold public data but MUST still be released by
  `destroy`.
- Exported raw entropy and mnemonics are the caller's responsibility to erase.
- No verification function establishes trust; the caller decides whether a
  certificate is trusted.
- H is a certificate index; an H match does not make a certificate trusted.
- Certificate validity enforcement belongs to the caller or an upper layer.
- Challenge nonce replay management belongs to the caller.
- This API provides no CA, registration, revocation, timestamp, or
  real-world identity binding.

## 11. Conformance Requirements

Conformance tests MUST cover:

- 44-word encode/decode round trips, including arbitrary word order and
  rejection of invalid input;
- `K = 0` KDF, PK-set, and certificate vectors;
- key generation, signing, and verification for all four variants;
- certificate H and length boundaries;
- metadata at 0 and 512 bytes;
- active-signature H/m tamper rejection;
- challenge nonce/r tamper rejection;
- domain-string and length checks.

These requirements do not depend on any particular implementation.

## 12. API Decisions

This API uses these decisions:

1. `fip1_identity_create` creates only the identity; the certificate is created
   separately by `fip1_certificate_create`.
2. Certificate import strictly verifies H; a damaged certificate returns
   `FIP1_ERR_HASH`.
3. `fip1_certificate_get_info` returns a fixed-size copy, not a read-only view.
4. `fip1_identity_sign` and `fip1_identity_respond` must take a certificate
   object, because the package contains H and the certificate must match the
   identity.
5. There is no one-shot `identity_create + certificate_create + export`
   convenience function; the public surface stays at 17 functions.
