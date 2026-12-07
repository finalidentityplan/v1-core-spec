# Final Identity Plan v1: Core Protocol

Website: [finalidentityplan.org](https://finalidentityplan.org)

This document corresponds to suite identifier `FIP/1`.

This document defines the core protocol only. The architecture is described in
[01-overview.md](01-overview.md), the public API in [03-api.md](03-api.md), and
test vectors in [04-vectors.md](04-vectors.md).

## 1. Scope and Normative Language

This document defines an offline-distributable public-key identity, including:

1. the 35-byte root secret and 44-word mnemonic encoding;
2. derivation of four SLH-DSA-256s key pairs from the root secret;
3. four SLH-DSA variants in a fixed order;
4. construction of a public-key certificate;
5. active signatures;
6. challenge-response.

The following normative terms are used:

- **MUST**: an absolute requirement;
- **MUST NOT**: an absolute prohibition;
- **SHOULD**: required unless a clear reason exists otherwise;
- **MAY**: a permitted implementation choice.

An implementation that does not follow the fixed byte formats, lengths,
orders, or failure conditions in this document is not a conforming
implementation.

### 1.1 Normative References

| Document | Use |
|---|---|
| FIPS 205 | SLH-DSA; complete algorithms and 256s parameter set for A/B |
| FIPS 202 | SHAKE256 |
| FIPS 180-4 | SHA-256, SHA-512 |
| RFC 7693 | BLAKE2b, including the 47-byte digest parameter |
| Skein v1.3 | Skein-512-512, Threefish, UBI |
| BIP39 | English 2048-word list and word order |
| RFC 8439 | IETF ChaCha20; used only to generate the fixed PERM table |

## 2. Conventions

### 2.1 Bytes and Concatenation

- A byte is an 8-bit octet.
- `x || y` is the byte string `x` immediately followed by `y`.
- `x[a:b]` is the slice starting at byte `a` of `x`, up to but not including
  byte `b`.
- Unless stated otherwise, every multi-byte integer is an unsigned
  little-endian integer.
- Every ASCII string is an exact byte string with no implicit NUL.

### 2.2 Fixed Strings

| Name | Byte value | Length |
|---|---|---:|
| Certificate header | `FIP01CRT` | 8 B |
| Active signature domain | `FIP01SIG` | 8 B |
| Challenge-response domain | `FIP01CHA` | 8 B |

Comparisons of these strings MUST be exact, byte-for-byte equality.

### 2.3 Lengths and Failure

- Every length field is an unsigned integer.
- A parser MUST reject the entire input if any field is truncated, has
  trailing bytes, is out of range, has an invalid prefix or length, or
  contains duplicates.
- Silent truncation, fallback, guessing, and best-effort parsing are
  prohibited.
- If any one of the four signatures or any one field of a challenge response
  fails, the whole operation fails. Partial success MUST NOT be reported.

### 2.4 Terms

- **Certificate**: the public-key certificate defined here. It is not an
  X.509 certificate.
- **PK_set**: the fixed-order concatenation of four 64-byte public keys,
  256 B total.
- **H**: the 128-byte multi-hash field inside a certificate, used as a
  certificate index.
- **m**: the 128-byte multi-hash of the data to be signed in an active
  signature.
- **s**: the four SLH-DSA signatures concatenated in the order A, B, C, D,
  119,168 B total.
- **MultiHash**: the concatenation of the four 32-byte digests computed in
  the order A, B, C, D, 128 B total.

## 3. Root Secret and 44-Word Mnemonic

### 3.1 Root Secret

```
K = H || E
H = K[0:33]      33 B, 264 bit
E = K[33:35]      2 B,  16 bit
```

`K` is a 35-byte, 280-bit root secret. Generation of `K` MUST use the
cryptographic random source provided by the operating system. Time, counters,
passwords, and hash chains MUST NOT be used as the random source.

`K = 0` is permitted only for test vectors and MUST NOT be used for a real
identity.

### 3.2 Checksum and 37-Byte Message

```
C_check = BLAKE2s-256(H || E)[0:2]
M = H || E || C_check
```

- `BLAKE2s-256` MUST produce the full 32-byte digest, and the first 2 bytes
  are then taken.
- `BLAKE2s` with `digest_size = 2` MUST NOT be used. The output length is part
  of the BLAKE2s parameter block, so the two functions are different.
- `M` is exactly 37 bytes, 296 bits.
- The 16-bit checksum is for error detection only. It is not a MAC, provides
  no authentication, and adds no entropy.

### 3.3 296-Bit Permutation

Let `M` be the 37-byte message. Define bit indices `i = 0..295`, where bit `i`
is bit `i & 7` of byte `i >> 3`, with the least significant bit first.

For encoding:

```
for i in 0..295:
    bit = (M[i >> 3] >> (i & 7)) & 1
    M_perm[PERM[i] >> 3] |= bit << (PERM[i] & 7)
```

`M_perm` is initialized to 37 zero bytes. `PERM` is the fixed table in
Appendix A.

For decoding:

```
INV[PERM[i]] = i

for i in 0..295:
    bit = (M_perm[i >> 3] >> (i & 7)) & 1
    M[INV[i] >> 3] |= bit << (INV[i] & 7)
```

`PERM` MUST be a bijection over 0..295. An implementation MUST reject any
table that is not such a bijection.

### 3.4 Combinadic Encoding

Let `N` be the integer obtained by interpreting `M_perm` as a big-endian
integer:

```
N = big_endian_integer(M_perm)
```

The following is required:

```
0 <= N < 2^296
```

`N >= 2^296` MUST be rejected. A valid encoding always has `N < 2^296`
because `M_perm` is only 37 bytes.

`N` is converted to 44 strictly increasing indices by combinadic unranking:

```
idx = combinadic_unrank(N, 44, 2048)
```

where `C(n,k) = 0` when `n < k`. Unranking iterates from `j = 44` down to
`1`, chooses the largest `c` satisfying `C(c,j) <= N`, sets `idx[j-1] = c`,
and replaces `N` with `N - C(c,j)`. The result MUST contain 44 distinct
indices in the range `0..2047`, in increasing order.

The 44-word combination space has size about `2^302.5`, but this protocol
uses only the subset with `N < 2^296`. The larger combination space is not
additional entropy.

### 3.5 Word Mapping

```
words[i] = BIP39_English[idx[i]]
```

- The word list is the fixed 2048-word BIP39 English list.
- Its verification digest is:
  `sha256(UTF-8 words joined by LF, with trailing LF) =
  2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.
- `idx` is strictly increasing, so the 44 words are emitted in word-list
  index order.
- Word order carries no additional meaning.

### 3.6 Decoding

Decoding MUST proceed as follows:

1. Map each word to an index in 0..2047. Reject unknown words.
2. There MUST be exactly 44 indices.
3. Sort and deduplicate. If fewer than 44 distinct indices remain, reject.
4. Compute `N = sum_{j=1..44} C(idx[j], j)`.
5. If `N >= 2^296`, reject.
6. Serialize `N` as 37 big-endian bytes `M_perm`.
7. Apply the inverse permutation of Section 3.3 to obtain `M`.
8. Split `H = M[0:33]`, `E = M[33:35]`, `C_check = M[35:37]`.
9. Recompute `BLAKE2s-256(H || E)[0:2]` and require exact equality with
   `C_check`.
10. Output `K = H || E`.

Input word order does not affect the result. An implementation MUST sort
before decoding and MUST NOT require a particular word order.

### 3.7 Security Accounting

| Item | Value |
|---|---:|
| Root-secret entropy | 280 bit |
| Mnemonic payload | 296 bit |
| Checksum | 16 bit (adds no entropy) |
| 296-bit permutation contribution | 0 bit |
| 44-word combination space | about 302.5 bit |
| Valid codewords used | 2^280 of a 2^296 subset |
| Candidate space when checksum is known | about 2^264 |

Entropy accounting:

- the unconditional entropy of `K` is 280 bits;
- `H` is 264 bits and `E` is 16 bits;
- `C_check` is a 16-bit checksum computed from `H || E`;
- the checksum adds no entropy;
- if the checksum is known or leaked, it constrains `K` to about `2^264`
  candidates;
- therefore `H(K | C_check) ≈ 264 bits`, still above 256 bits.

The checksum is part of the mnemonic payload; the complete phrase still
determines `K` directly.

The mnemonic phrase is the master secret. Leaking the phrase is equivalent to
leaking all four private keys. The checksum is not authentication and MUST
NOT be used to prove that a phrase belongs to an identity.

## 4. Four-Slot Key Derivation

### 4.1 Hash Functions

Four fixed hash slots are used at both levels. Slot order MUST NOT change.

| Slot | First-level `Hash64[j]` | Second-level `Hash64[v]` |
|---|---|---|
| A | SHA-512 | SHA-512 |
| B | SHAKE256, 64 B output | SHAKE256, 64 B output |
| C | BLAKE2b-512, 64 B output | BLAKE2b-512, 64 B output |
| D | Skein-512-512, 64 B output | Skein-512-512, 64 B output |

Every first-level output is 64 bytes. Every second-level output is first
computed as 64 bytes, then truncated to its first 32 bytes.

### 4.2 Label Table

Each label consists of two bytes: a low label and a high label.

| Variant | temp a | temp b | temp c | temp d | SK_prf | SK_seed | PK_seed |
|---|---|---|---|---|---|---|---|
| A | 00/01 | 02/03 | 04/05 | 06/07 | 08/09 | 0A/0B | 0C/0D |
| B | 10/11 | 12/13 | 14/15 | 16/17 | 18/19 | 1A/1B | 1C/1D |
| C | 20/21 | 22/23 | 24/25 | 26/27 | 28/29 | 2A/2B | 2C/2D |
| D | 30/31 | 32/33 | 34/35 | 36/37 | 38/39 | 3A/3B | 3C/3D |

Labels are single-byte values written in hexadecimal. For example, `00/01`
means low label `0x00` and high label `0x01`.

### 4.3 First-Level Temps

For variant `v` and slot `j`:

```
temp[v][j] = Hash64[j]( label_lo || K || label_hi )
```

- `label_lo` is the low label from the pair;
- `label_hi` is the high label from the pair;
- the input is 37 bytes;
- the output is 64 bytes;
- `j = a,b,c,d` maps to the four slots.

### 4.4 Second-Level Outputs

```
input = label_lo || temp[v][a] || temp[v][b] || temp[v][c] || temp[v][d] || label_hi
out64 = Hash64[v](input)
```

- the input is 258 bytes;
- `out64` is 64 bytes;
- each of the three outputs takes `out64[0:32]`:

```
SK_prf[v]  = out64[0:32]
SK_seed[v] = out64[0:32]
PK_seed[v] = out64[0:32]
```

The labels differ, so the inputs differ. Reusing one `out64` directly for
multiple fields is prohibited.

### 4.5 Key Assembly

For variant `v`:

```
SK.seed = SK_seed[v]
SK.prf  = SK_prf[v]
PK.seed = PK_seed[v]
PK.root = SLH-DSA.KeyGen(SK.seed, SK.prf, PK.seed)
PK[v] = PK.seed || PK.root
SK[v] = SK.seed || SK.prf || PK.seed || PK.root
```

`PK.root` is computed by SLH-DSA key generation and is not a direct KDF
output.

`SK.seed || SK.prf || PK.seed` is the 96-byte key-generation seed. Its order
is fixed.

## 5. Four SLH-DSA Variants

### 5.1 Common Parameters

All four variants use the FIPS 205 256s parameter set:

```
n = 32, h = 64, d = 8, a = 14, k = 22, w = 16
```

Only pure SLH-DSA is used; the pre-hash variant is not used.

| Object | Length |
|---|---:|
| Public key `PK` | 64 B |
| Secret key `SK` | 128 B |
| Signature `σ` | 29,792 B |
| Context `C` | 0..255 B |
| Message `M` | arbitrary byte string, possibly empty |

The pure-mode encoding is fixed:

```
M' = 0x00 || len(C) || C || M
```

### 5.2 A and B

- A is FIPS 205 SLH-DSA-SHA2-256s.
- B is FIPS 205 SLH-DSA-SHAKE-256s.
- Both directly reference FIPS 205. Their parameters and internal hash
  instantiations MUST NOT be replaced.

### 5.3 C: BLAKE2b Variant

C uses the SHAKE-256s instantiation template of B and replaces only the
underlying hash with BLAKE2b. The address format, WOTS+, FORS, XMSS,
hypertree, pure-mode encoding, key layout, and signature layout are the same
as B.

Definitions:

```
B2b47(X) = BLAKE2b(X, digest_size = 47, no key, no salt, no personalization)
Trunc32(X) = X[0:32]
```

Six functions:

```
PRF(PK.seed, SK.seed, ADRS)
    = Trunc32(B2b47(PK.seed || ADRS || SK.seed))

F(PK.seed, ADRS, M1)
    = Trunc32(B2b47(PK.seed || ADRS || M1))

H(PK.seed, ADRS, M2)
    = Trunc32(B2b47(PK.seed || ADRS || M2))

T_l(PK.seed, ADRS, M_l)
    = Trunc32(B2b47(PK.seed || ADRS || M_l))

PRF_msg(SK.prf, opt_rand, C, M)
    = Trunc32(B2b47(SK.prf || opt_rand || M'))

H_msg(R, PK.seed, PK.root, C, M)
    = B2b47(R || PK.seed || PK.root || M')
```

The 47-byte output of `B2b47` MUST be used for `H_msg`; `Trunc32` MUST be
used for the other four functions. A 32-byte BLAKE2b parameterization followed
by truncation MUST NOT be substituted for the 47-byte parameterization.

C is experimental. It is not a FIPS 205 standard algorithm.

### 5.4 D: Skein Variant

D uses the SHAKE-256s instantiation template of B and replaces only the
underlying hash with Skein-512-512. The address format, WOTS+, FORS, XMSS,
hypertree, pure-mode encoding, key layout, and signature layout are the same
as B.

Definitions:

```
Skein512(X) = Skein-512-512(X), 64 B output
Trunc32(X) = X[0:32]
Trunc47(X) = X[0:47]
```

Six functions:

```
PRF(PK.seed, SK.seed, ADRS)
    = Trunc32(Skein512(PK.seed || ADRS || SK.seed))

F(PK.seed, ADRS, M1)
    = Trunc32(Skein512(PK.seed || ADRS || M1))

H(PK.seed, ADRS, M2)
    = Trunc32(Skein512(PK.seed || ADRS || M2))

T_l(PK.seed, ADRS, M_l)
    = Trunc32(Skein512(PK.seed || ADRS || M_l))

PRF_msg(SK.prf, opt_rand, C, M)
    = Trunc32(Skein512(SK.prf || opt_rand || M'))

H_msg(R, PK.seed, PK.root, C, M)
    = Trunc47(Skein512(R || PK.seed || PK.root || M'))
```

D is experimental and is not a standard algorithm.

### 5.5 Randomization

- In randomized mode, `opt_rand` MUST be generated by the operating-system
  random source.
- Deterministic mode is for tests and reproducibility only. Determinism MUST
  NOT be presented as additional security.
- `opt_rand` MUST NOT be reused across different `(SK, M, C)` combinations.

## 6. Public-Key Certificate

### 6.1 PK Set

```
PK_set = PK[A] || PK[B] || PK[C] || PK[D]
```

- The order is fixed as A, B, C, D.
- Each `PK` is 64 B.
- The total is 256 B.
- There is no MPK, aggregate public key, or additional fingerprint field.

### 6.2 Certificate Body Z

```
Z = PK_set
    || not_before(8 B, LE)
    || not_after(8 B, LE)
    || metadata_len(2 B, LE)
    || metadata
```

Length:

```
len(Z) = 256 + 8 + 8 + 2 + metadata_len
       = 274 + metadata_len
```

`not_before` and `not_after` are unsigned 64-bit little-endian Unix time
seconds. If `not_before > not_after`, the certificate is invalid.

Validity semantics:

- the core protocol fixes the encoding and the hash coverage;
- whether to enforce the period is defined by the verification policy;
- if enforced, the recommended interval is `not_before <= t < not_after`;
- validity does not authenticate a real-world identity.

### 6.3 Metadata

- `metadata_len` is a 2-byte unsigned little-endian integer in `0..512`.
- `metadata_len > 512` MUST be rejected.
- `metadata` is zero or more entries. Each entry ends with a NUL (`0x00`).
- Each entry begins with exactly two ASCII uppercase letters `A..Z`.
- After the two letters, at least one non-NUL content byte MUST appear before
  the terminating NUL.
- Content is stored as bytes. UTF-8 is not required by the core; the display
  layer MAY interpret it as UTF-8.
- Entry order is preserved; duplicate prefixes are allowed.
- `metadata_len = 0` means no entries.
- A missing terminating NUL, a too-short entry, an invalid prefix, or a
  length mismatch MUST be rejected.

Metadata is not a signature. It is covered by the certificate H, but H itself
is not a signature.

### 6.4 Multi-Hash and Certificate H

The four certificate hash slots are:

| Slot | Function | Output |
|---|---|---:|
| A | SHA-256 | 32 B |
| B | SHAKE256 | 32 B |
| C | BLAKE2b-47, first 32 B | 32 B |
| D | Skein-512-512, first 32 B | 32 B |

```
H = SHA-256(FIP01CRT || Z)
    || SHAKE256(FIP01CRT || Z, 32)
    || BLAKE2b-47(FIP01CRT || Z)[0:32]
    || Skein-512-512(FIP01CRT || Z)[0:32]
```

`H` is exactly 128 B.

### 6.5 Certificate

```
Certificate = FIP01CRT || H || Z
```

Length:

```
len(Certificate) = 8 + 128 + 274 + metadata_len
                 = 410 + metadata_len
```

With `metadata_len = 512`, the certificate is 922 B.

H is an internal field of the certificate. It is not a signature, not an
authentication tag, and not a trust anchor. Its purpose is to let a verifier
index the certificate in its own public-key store.

### 6.6 Certificate Verification

A verifier MUST:

1. check that the header equals `FIP01CRT`;
2. parse `H` and `Z`;
3. check `metadata_len <= 512` and parse all metadata entries completely;
4. recompute `H' = MultiHash(FIP01CRT || Z)`;
5. require `H' == H`;
6. check the certificate against its own trusted public-key store or an
   independent trusted channel;
7. treat an H match as proof of field consistency only, not as proof that the
   certificate came from a trusted source.

## 7. Active Signature

### 7.1 Data Digest

Let `d` be an arbitrary-length byte string. Define:

```
m = SHA-256(d)
    || SHAKE256(d, 32)
    || BLAKE2b-47(d)[0:32]
    || Skein-512-512(d)[0:32]
```

`m` is exactly 128 B. The four hashes are in the same order as the
certificate H.

### 7.2 Signing

```
signed_message = FIP01SIG || m
s = SignAll(signed_message)
```

`SignAll` signs the same `signed_message` with the four private keys
corresponding to the certificate, and concatenates the signatures in the
order A, B, C, D:

```
s = σ[A] || σ[B] || σ[C] || σ[D]
```

`s` is exactly 119,168 B.

### 7.3 Output Package

```
ActivePackage = FIP01SIG || H || m || s
```

Length:

```
8 + 128 + 128 + 119,168 = 119,432 B
```

- `H` is the certificate H;
- `m` is the 128-byte multi-hash of the signed data;
- `H` does not participate in signing and is used only for certificate
  matching;
- `m` participates in signing;
- `d` is not included in the package and MUST be supplied separately.

### 7.4 Verification

A verifier MUST:

1. check that the package starts with `FIP01SIG` and has the exact length;
2. check that the package `H` equals the H of the certificate it holds;
3. recompute `m'` from the original data `d` it holds;
4. require `m' == m`;
5. verify `s` against `FIP01SIG || m` with the certificate's four public keys;
6. reject the whole package if any signature fails, H does not match, or m
   does not match.

Verifying `m` without recomputing `d` does not prove that the signature covers
that data.

## 8. Challenge-Response

### 8.1 Inputs

- The verifier generates and sends a 32-byte `nonce`.
- The signer generates a 32-byte `r` from the operating-system random source.
- The signer holds the certificate and the corresponding private keys.

### 8.2 Signing

```
signed_message = FIP01CHA || nonce || r
s = SignAll(signed_message)
```

`s` is the four signatures in the order A, B, C, D, 119,168 B total.

### 8.3 Output Package

```
ChallengePackage = FIP01CHA || H || nonce || r || s
```

Length:

```
8 + 128 + 32 + 32 + 119,168 = 119,368 B
```

- `H` does not participate in signing and is used only for certificate
  matching;
- `nonce` is supplied by the verifier;
- `r` MUST be included in the signed input and MUST NOT be omitted;
- `r` MUST NOT be reused.

### 8.4 Verification

A verifier MUST:

1. check that the package starts with `FIP01CHA` and has the exact length;
2. check that `nonce` matches the current challenge;
3. check that `r` is 32 B;
4. check that the package `H` equals the H of the certificate it holds;
5. verify `s` against `FIP01CHA || nonce || r` with the certificate's four
   public keys;
6. record the `nonce` and reject replays; reject the whole package if any
   signature fails.

Challenge-response proves possession of the four private keys corresponding
to the certificate. It does not prove a real-world identity.

## 9. Failure Handling and Conformance

The whole operation MUST be rejected if:

- the certificate header, domain string, or a length does not match;
- `metadata_len > 512`, or a metadata entry is malformed;
- the recomputed `H` does not match;
- the active signature package's `H` or `m` does not match the verifier's
  data;
- the challenge's `nonce` or `r` does not match, or has the wrong length;
- `s` is not exactly 119,168 B;
- any one of the four SLH-DSA signatures fails;
- parsing encounters an unknown, duplicate, out-of-range, or trailing byte.

The following are prohibited:

- verifying only a subset of the signatures;
- falling back to another hash or parameter set after failure;
- treating the package `H` as a trust source;
- omitting the recomputation of `d` and verifying only `m`;
- reusing `r` in another challenge.

## 10. Security Considerations

### 10.1 Certificate and H

A certificate is not self-authenticating. H is an index and consistency check,
not a signature. An attacker can construct a fully self-consistent H for their
own `PK_set`. Certificate authenticity comes from registration or an
independent trusted channel.

### 10.2 Four Signatures

Verification requires all four signatures. If the four keys are independent,
an attacker must forge all four; if any one remains secure, the AND composition
remains unforgeable. The four keys originate from one root secret, so
independence depends on the derivation in Section 4. That derivation is a
custom construction and has no formal proof.

### 10.3 Mnemonic

- root entropy is 280 bit;
- the 16-bit checksum is not a MAC;
- the 296-bit permutation adds no security bits;
- the 44-word combination space is larger than the 296-bit subset actually
  used;
- leaking the phrase leaks all private keys.

### 10.4 Variant Status

A and B are FIPS 205 standard parameter sets. C and D are experimental,
non-standard instantiations with no formal analysis or third-party
interoperability proof. They MUST NOT be presented as FIPS 205 in contexts
that require standards compliance.

### 10.5 Active Signatures and Challenges

- The active signature package does not contain `d`; the verifier MUST hold
  and recompute `d`.
- Neither H participates in signing. A verifier MUST treat both as untrusted
  matching hints.
- Challenge nonces MUST be unique and r MUST be fresh.
- None of these mechanisms establishes a real-world identity binding.

### 10.6 Unproven Items

The following have no formal proof and MUST be treated as custom and
unaudited:

- pseudorandomness and independence of the four-slot key derivation;
- key independence for the AND composition;
- binding semantics of the mnemonic encoding;
- security of the C and D variants;
- registration and out-of-band verification procedures.

## 11. Conformance and Test Vectors

A conforming implementation MUST pass tests in the following categories:

1. 44-word encode/decode round trips, arbitrary word order, and rejection of
   invalid input;
2. `K = 0` KDF outputs, PK set, and SHA-256 check value;
3. key generation, signing, and verification for all four variants, plus
   rejection of single-variant tampering;
4. certificate H recomputation, metadata boundaries `0` and `512`, and
   rejection of oversized metadata;
5. active-signature package rejection when H or m is replaced;
6. challenge package rejection on nonce/r tampering or wrong lengths;
7. all domain-string and length checks.

Concrete test vectors are in [04-vectors.md](04-vectors.md). The constants,
domain strings, lengths, and orders fixed in this document are the normative
source for those vectors.

## Appendix A: 296-Bit Permutation Table

`PERM` is a bijection over 0..295. `INV` is derived by
`INV[PERM[i]] = i`.

`sha256(pack_le16(PERM))`:

```
a0e92c38b5efd08c82e94b4ecac04004dc97000a6d227e829b3d43613d3ead5f
```

where `pack_le16` encodes the 296 indices as little-endian 16-bit values in
order.

```
PERM[0..295] =
   70, 257, 206, 168, 169, 231, 126, 139, 294,  28, 281,  82,  90,   7, 106, 182,
  205,  39, 207,  25,  29, 245, 246, 177,  83, 100, 103, 249, 148, 221,  17, 173,
  239, 233, 194, 141, 240, 164, 118, 262, 178, 171,  41,  67,  78,  96, 125,  66,
  260, 288, 117, 151, 270, 211, 283,  40,  62,  92,  64,  42, 174, 269, 274, 183,
  143, 279,  95, 198, 130, 208, 204,  56, 293, 253, 247, 220, 241,  79, 138,  44,
  113, 159,  52,  20,  80, 216, 115, 121, 167, 181,  73, 243,  58, 254, 238, 162,
  145, 286, 242, 275, 119,  89, 272, 147, 267, 158, 255, 282,   4, 122, 284, 235,
   53,   2, 203, 170,  30, 112, 142,  54, 248,  50, 107,  11, 273, 230, 263,  99,
  131,  37, 163, 268, 229, 258,  19, 244,  71,  26, 124, 156,  35, 212, 289, 185,
  192,  77,  13, 251, 133, 140, 157, 218,  72,  51, 189, 214,  74, 234,  24, 146,
   47,  98, 102, 101,   8, 120, 277,  32,  94, 153,  57, 144, 199,   3, 132, 196,
  176, 134, 252, 188,  91, 127, 291, 175, 202, 222,  60,   9, 224,  75, 219, 256,
  104,  21,   5,  14,  86, 180,   1, 278,  81, 166,  59, 217, 201,  85, 136,  76,
  165, 109,  34, 261, 149,  69, 228, 161,  45,  22, 116,  38, 154, 237, 210, 232,
  264,  84, 226, 110,   6, 266, 190,  48,  43, 236,  23, 276,  68,  12,  10, 290,
  223, 259, 123, 129,  88, 227, 295, 137, 209, 250,   0,  93, 213,  33, 195, 271,
  186, 160, 172, 225, 152,  65, 111, 155, 187,  31,  36, 184,  63, 191,  18, 135,
   16, 280,  55,  49, 265,  27, 200,  97, 108,  46,  87, 287,  61, 215, 150, 285,
  105, 193, 197, 114, 179,  15, 292, 128,
```

## Appendix B: PERM Generation

The `PERM` in Appendix A is a fixed table. An implementation may use the table
directly, or regenerate it with this algorithm and compare every entry. Both
methods MUST produce the same table.

Parameters:

```
key        = 5a 41 4b 4f 5a 41 4b 4f 5a 41 4b 4f 5a 41 4b 4f
             5a 41 4b 4f 5a 41 4b 4f 5a 41 4b 4f 5a 41 4b 4f   # 32 B
nonce      = 5a 41 4b 4f 5a 41 4b 4f 5a 41 4b 4f                # 12 B
counter    = 0
stream_len = 4 * (2 * 296 + 64) = 2624 B
```

`key` is ASCII `"ZAKO"` repeated eight times; `nonce` is ASCII `"ZAKO"`
repeated three times. Only the byte values are used; these strings are fixed
generation parameters, not a product name.

Generation:

1. Generate `stream_len` bytes with IETF ChaCha20 (RFC 8439, 32-bit counter,
   96-bit nonce), with `counter = 0`.
2. Parse the stream as little-endian unsigned 32-bit words
   `words[0..655]`; there are 656 words.
3. Initialize `perm[i] = i` for `i = 0..295`.
4. Set `k = 0` and iterate `i` from `295` down to `1`:
   - `bound = i + 1`;
   - `threshold = 2^32 mod bound`;
   - repeatedly take `r = words[k++]` until `r >= threshold`;
   - `j = r mod bound`;
   - swap `perm[i]` and `perm[j]`.
5. Output `PERM = perm`, and derive `INV[PERM[i]] = i`.

The result MUST satisfy:

```
sha256(pack_le16(PERM)) =
a0e92c38b5efd08c82e94b4ecac04004dc97000a6d227e829b3d43613d3ead5f
```

`pack_le16` encodes the 296 indices as little-endian 16-bit values in order.

`PERM` MUST be a bijection over 0..295. An implementation may validate the
bijection, the inverse relation, and the digest at startup, or use the table
in Appendix A directly.
