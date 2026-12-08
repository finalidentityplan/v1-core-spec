# Final Identity Plan v1 — Core Test Vectors

Website: [finalidentityplan.org](https://finalidentityplan.org)

Repository: https://github.com/finalidentityplan/v1-core-spec

`fip1-vectors.json` is the normative machine-readable test vector for the core
protocol. The tables in [../en/04-vectors.md](../en/04-vectors.md) are a
human-readable summary of this file; if the two disagree, this JSON is
normative and the document is defective.

## Field map

| field | meaning |
|---|---|
| `entropy_hex` | 35-byte root secret `K`, all zero |
| `mnemonic` | the resulting 44-word phrase |
| `pk_set_hex` | 256-byte `PK_set` |
| `certificate_hex` | full certificate `FIP01CRT \|\| H \|\| Z` |
| `H_hex` | 128-byte certificate `H` |
| `not_before`, `not_after` | Unix seconds, little-endian in `Z` |
| `metadata` | metadata entries used by the test certificate |
| `active_package_sha256`, `active_package_len` | deterministic active signature package |
| `challenge_package_sha256`, `challenge_package_len` | deterministic challenge package |
| `nonce_hex`, `r_hex` | fixed challenge inputs, for reproducibility |
| `data_utf8` | signed data for the active package |

Package hashes are reproducible because the generator uses deterministic
signing (`opt_rand = PK.seed`) and a fixed challenge `r`. Randomized signing is
what a real implementation must use.

`K = 0` is public and must never be used for a real identity.

## Regenerating

The file is produced by the reference implementation
(https://github.com/finalidentityplan/v1-core-reference-implementation,
`tests/gen_vectors`). Regeneration is a deliberate act:

1. run `./tests/gen_vectors > vectors/fip1-vectors.json` in that repository,
2. confirm the output matches this file (the reference implementation ships a
   `make check-vectors` target that diffs the two),
3. commit here, then bump the reference implementation's submodule pin.

The vector is regression data, not a production key.
