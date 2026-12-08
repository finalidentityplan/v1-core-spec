# 最终身份计划 v1：核心测试向量

官网：[finalidentityplan.org](https://finalidentityplan.org)

本文是 [02-core.md](02-core.md) 的测试向量补充。

本文的数值来自规范性数据文件
[`vectors/fip1-vectors.json`](../vectors/fip1-vectors.json)。该 JSON 是规范来源；
本文的表格只是便于阅读的摘要，两者不一致时以 JSON 为准，并视为本文档缺陷。

## 1. 输入

```
K = 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

- `K` 是 35 字节全零；只用于测试，不是生产身份。
- 有效期：`not_before = 1767225600`，`not_after = 1798761600`。
- metadata：

| 前缀 | 内容 |
|---|---|
| `NM` | `Alice` |
| `UR` | `https://example.com/final-identity-plan` |
| `DS` | `core reference test vector` |

metadata 总长度为 79 B，因此证书长度为 489 B。

## 2. 44 词助记词

```
access allow analyst angry argue armed attract blanket brain breeze bridge cargo cause ceiling champion choose clap clog collect dance daring decade december desk diet dynamic elder enhance execute eyebrow faculty forward garage gate glare glove grit harbor hedgehog height hole injury journey joy
```

## 3. PK 集合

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

`PK_set = PK_A || PK_B || PK_C || PK_D`，共 256 B。

## 4. 证书

证书头：

```
FIP01CRT
```

H：

```
5aaf63bd3de8c07fd36a33d61eefbfae436368f44fecf389556961e13defaae4
a939dd591a446d3e1d14020ccbc838570a3839c28c9a4b48e15d207dbcb88ec3
bbfda90c2239f03f7eccc6da15b8273a3ca92859f7071d30231b09fbf29cd851
52a7019ba3cd07baab1416efa96e90ba7696caff8061647f89d30914fb8099a6
```

完整证书字节：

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

证书 SHA-256：

```
b0839c43d7219fbc3dc175423a57bd6a0dd289e74d976d10e3a4aad832285449
```

证书长度：

```
8 + 128 + 274 + 79 = 489 B
```

验证方必须能够从上述 `Z` 重算出同一 H。

## 5. 主动签名

输入数据：

```
core reference test vector
```

确定性的测试签名使用：

- `slh_dsa_sign_deterministic`，即 `opt_rand = PK.seed`；
- 四组签名顺序 A、B、C、D；
- 签名输入 `FIP01SIG || m`；
- 包结构 `FIP01SIG || H || m || s`。

期望：

| 项 | 值 |
|---|---|
| 包长度 | 119432 B |
| 包 SHA-256 | `b2a4d32d0fbbc5c1b9dd0786eefd15061579549adaddcf4119a165d051890cdd` |

该向量使用确定性签名（`opt_rand = PK.seed`）；randomized 模式会产生
不同字节，但必须验证通过。

## 6. 挑战响应

输入：

```
nonce = 42 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00

r     = 24 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

确定性的测试签名输入：

```
FIP01CHA || nonce || r
```

期望：

| 项 | 值 |
|---|---|
| 包长度 | 119368 B |
| 包 SHA-256 | `4a0075fd699ad9c8b48b5a2892b88933f77ad4de5d659020188e2a1306972e21` |

该向量固定 r 以便复现；实际协议中 r 必须由随机源生成。

## 7. 校验

实现可以按以下方式使用这些向量：

- 从 `K = 0` 重建 44 词、`PK_set`、证书和 H；
- 比较完整证书字节和 H；
- 使用确定性签名模式比较主动签名包 SHA-256；
- 使用固定 nonce/r 比较挑战包 SHA-256。

测试向量是规范性数据（[`vectors/fip1-vectors.json`](../vectors/fip1-vectors.json)），
不依赖任何特定实现或仓库。

## 8. 说明

- H 是证书索引，不是签名。
- 证书 H 不进入签名输入；主动签名和挑战签名分别覆盖
  `FIP01SIG || m` 和 `FIP01CHA || nonce || r`。
- 测试向量使用 `K = 0`，不得用于真实身份。
