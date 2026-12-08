# 最终身份计划 v1：核心规范

官网：[finalidentityplan.org](https://finalidentityplan.org)

仓库：https://github.com/finalidentityplan/v1-core-spec

本仓库包含最终身份计划的核心规范、公开 API 手册和核心测试向量。

## 文档

| 文档 | 内容 |
|---|---|
| [01-overview.md](zh/01-overview.md) | 架构、组件、信任模型 |
| [02-core.md](zh/02-core.md) | 根秘密、助记词、KDF、四变体、证书、签名、挑战 |
| [03-api.md](zh/03-api.md) | 公开 API、对象、错误、生命周期 |
| [04-vectors.md](zh/04-vectors.md) | K=0 向量：助记词、PK 集合、证书、H、包哈希 |
| [vectors/fip1-vectors.json](vectors/fip1-vectors.json) | **规范性**机器可读测试向量（04 文档的数据来源） |

英文对应版本：

- [01-overview.md](en/01-overview.md)
- [02-core.md](en/02-core.md)
- [03-api.md](en/03-api.md)
- [04-vectors.md](en/04-vectors.md)

中英文文档保持对应；发现不一致时应报告，而不是默认某一侧静默覆盖另一侧。

## 范围

本仓库只定义核心字节格式和算法：

- 35 字节根秘密与 44 词助记词；
- 四槽密钥派生；
- 四个 SLH-DSA 变体；
- 公钥证书与 H；
- 主动签名；
- 挑战响应。

## 许可证

Copyright 2026 Final Identity Plan contributors。

采用 Creative Commons Attribution 4.0 International（CC BY 4.0）
许可。见 [LICENSE](LICENSE)。

可以复制、分发和改编，但必须保留署名，并说明是否做了修改。
