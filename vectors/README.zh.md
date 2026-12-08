# 最终身份计划 v1：核心测试向量（数据文件）

官网：[finalidentityplan.org](https://finalidentityplan.org)

仓库：https://github.com/finalidentityplan/v1-core-spec

`fip1-vectors.json` 是核心协议的**规范性机器可读测试向量**。
[../zh/04-vectors.md](../zh/04-vectors.md) 中的表格是本文件的人类可读摘要；
两者不一致时，以本 JSON 为准，并把文档视为缺陷。

## 字段说明

| 字段 | 含义 |
|---|---|
| `entropy_hex` | 35 字节根秘密 `K`，全零 |
| `mnemonic` | 对应的 44 词短语 |
| `pk_set_hex` | 256 字节 `PK_set` |
| `certificate_hex` | 完整证书 `FIP01CRT \|\| H \|\| Z` |
| `H_hex` | 128 字节证书 `H` |
| `not_before`、`not_after` | Unix 秒，在 `Z` 中为小端序 |
| `metadata` | 测试证书使用的元数据条目 |
| `active_package_sha256`、`active_package_len` | 确定性主动签名包 |
| `challenge_package_sha256`、`challenge_package_len` | 确定性挑战包 |
| `nonce_hex`、`r_hex` | 固定的挑战输入，用于复现 |
| `data_utf8` | 主动签名所签的数据 |

包哈希之所以可复现，是因为生成器使用确定性签名（`opt_rand = PK.seed`）
和固定的挑战 `r`。真实实现必须使用随机化签名。

`K = 0` 是公开值，绝不能用于真实身份。

## 重新生成

本文件由参考实现生成
（https://github.com/finalidentityplan/v1-core-reference-implementation
的 `tests/gen_vectors`）。重新生成是一个需要明确确认的动作：

1. 在该仓库运行 `./tests/gen_vectors > vectors/fip1-vectors.json`；
2. 确认输出与本文件一致（参考实现提供 `make check-vectors` 用于比对）；
3. 在此提交，然后更新参考实现里的 submodule 指针。

测试向量是回归数据，不是生产密钥。
