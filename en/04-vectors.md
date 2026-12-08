# Final Identity Plan v1: Core Test Vectors

Website: [finalidentityplan.org](https://finalidentityplan.org)

This document supplements
[02-core.md](02-core.md).

The values below come from the normative data file
[`vectors/fip1-vectors.json`](../vectors/fip1-vectors.json). That JSON is the
normative source; the tables here are a readable summary, and if the two
disagree the JSON wins and this document is defective.

## 1. Inputs

```
K = 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

- `K` is 35 zero bytes; test only, never a production identity.
- Validity: `not_before = 1767225600`, `not_after = 1798761600`.
- Metadata:

| Prefix | Value |
|---|---|
| `NM` | `Alice` |
| `UR` | `https://example.com/final-identity-plan` |
| `DS` | `core reference test vector` |

The metadata length is 79 B, so the certificate length is 489 B.

## 2. 44-Word Mnemonic

```
access allow analyst angry argue armed attract blanket brain breeze bridge cargo cause ceiling champion choose clap clog collect dance daring decade december desk diet dynamic elder enhance execute eyebrow faculty forward garage gate glare glove grit harbor hedgehog height hole injury journey joy
```

## 3. PK Set

```
ccae0ac126ee415b4c43883ab11bd880875649c25e7d35d908d569d5b3b6ac67
579b8a8da4df18484bd01b179ff90e2c7598b199a402b919070d2c81b66720f5
a8a20b7fa1c1297ffdeb5366c08870c66996f326db14e01b371a12c4a3e061dc
a3b0139a5dd33bbbd797daa39b6f9b7c66f01cb8c061c2f2b3a286821f4bdd3b
038bb271748f80483a4ec85005b1d3a1b6787228c545cb77eef1f5d1de719f45
d7ba182d816a43574cd133c47c55695a12a04cd9b696041598b9c1170cce77d9
af24a99a240e487be0ce29ca3e3e58b5f46828e1825fe25bc7ce11023c7c7100
f6d4f8abafad1cfefe3d99237ab2bef3b21ee669214df1ce092c954e1411ded9
```

`PK_set = PK_A || PK_B || PK_C || PK_D`, 256 B.

## 4. Certificate

Header:

```
FIP01CRT
```

H:

```
5aaf63bd3de8c07fd36a33d61eefbfae436368f44fecf389556961e13defaae4
a939dd591a446d3e1d14020ccbc838570a3839c28c9a4b48e15d207dbcb88ec3
bbfda90c2239f03f7eccc6da15b8273a3ca92859f7071d30231b09fbf29cd851
52a7019ba3cd07baab1416efa96e90ba7696caff8061647f89d30914fb8099a6
```

Complete certificate bytes:

```
46495030314352545aaf63bd3de8c07fd36a33d61eefbfae436368f44fecf389
556961e13defaae4a939dd591a446d3e1d14020ccbc838570a3839c28c9a4b48
e15d207dbcb88ec3bbfda90c2239f03f7eccc6da15b8273a3ca92859f7071d30
231b09fbf29cd85152a7019ba3cd07baab1416efa96e90ba7696caff8061647f
89d30914fb8099a6ccae0ac126ee415b4c43883ab11bd880875649c25e7d35d9
08d569d5b3b6ac67579b8a8da4df18484bd01b179ff90e2c7598b199a402b919
070d2c81b66720f5a8a20b7fa1c1297ffdeb5366c08870c66996f326db14e01b
371a12c4a3e061dca3b0139a5dd33bbbd797daa39b6f9b7c66f01cb8c061c2f2
b3a286821f4bdd3b038bb271748f80483a4ec85005b1d3a1b6787228c545cb77
eef1f5d1de719f45d7ba182d816a43574cd133c47c55695a12a04cd9b6960415
98b9c1170cce77d9af24a99a240e487be0ce29ca3e3e58b5f46828e1825fe25b
c7ce11023c7c7100f6d4f8abafad1cfefe3d99237ab2bef3b21ee669214df1ce
092c954e1411ded900b955690000000080ec366b000000004f004e4d416c6963
6500555268747470733a2f2f6578616d706c652e636f6d2f66696e616c2d6964
656e746974792d706c616e004453636f7265207265666572656e636520746573
7420766563746f7200
```

Certificate SHA-256:

```
b0839c43d7219fbc3dc175423a57bd6a0dd289e74d976d10e3a4aad832285449
```

Certificate length:

```
8 + 128 + 274 + 79 = 489 B
```

A verifier MUST recompute the same H from the `Z` above.

## 5. Active Signature

Input data:

```
core reference test vector
```

The deterministic test signature uses:

- `slh_dsa_sign_deterministic`, i.e. `opt_rand = PK.seed`;
- four signatures in the order A, B, C, D;
- signed input `FIP01SIG || m`;
- package `FIP01SIG || H || m || s`.

Expected:

| Item | Value |
|---|---|
| Package length | 119432 B |
| Package SHA-256 | `b2a4d32d0fbbc5c1b9dd0786eefd15061579549adaddcf4119a165d051890cdd` |

This vector uses deterministic signing (`opt_rand = PK.seed`); randomized
mode produces different bytes but MUST still verify.

## 6. Challenge-Response

Inputs:

```
nonce = 42 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00

r     = 24 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

The deterministic test signature input is:

```
FIP01CHA || nonce || r
```

Expected:

| Item | Value |
|---|---|
| Package length | 119368 B |
| Package SHA-256 | `4a0075fd699ad9c8b48b5a2892b88933f77ad4de5d659020188e2a1306972e21` |

This vector fixes r for reproducibility; in the protocol, r MUST be generated
from a random source.

## 7. Verification

An implementation may use these vectors as follows:

- rebuild the 44 words, `PK_set`, certificate, and H from `K = 0`;
- compare the complete certificate bytes and H;
- compare the active package SHA-256 using deterministic signing;
- compare the challenge package SHA-256 using the fixed nonce/r.

The vectors are normative data
([`vectors/fip1-vectors.json`](../vectors/fip1-vectors.json)) and do not depend on any implementation or
repository.

## 8. Notes

- H is a certificate index, not a signature.
- Certificate H is not part of the signed input; active signatures cover
  `FIP01SIG || m`, and challenges cover `FIP01CHA || nonce || r`.
- The vectors use `K = 0` and MUST NOT be used for a real identity.
