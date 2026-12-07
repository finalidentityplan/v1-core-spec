# 最终身份计划 v1：核心 API 手册

官网：[finalidentityplan.org](https://finalidentityplan.org)

本文与 [02-core.md](02-core.md) 对应，只定义核心 API。

## 1. 设计原则

1. 所有公开标识使用 `fip1_` 前缀；常量使用 `FIP1_` 前缀。
2. 公开对象是不透明句柄：
   - `fip1_identity`：私钥身份；
   - `fip1_certificate`：公开证书。
3. 私钥材料只存在于 `fip1_identity` 内部；证书对象不包含私钥。
4. 所有序列化输出缓冲区由调用方提供；不透明对象由核心库分配，并通过 `*_destroy` 释放。
5. 解析失败必须整体失败；禁止部分成功、回退和“尽力解析”。
6. 验证函数用 `bool *valid` 区分密码学无效与格式/内部错误。
7. 公开 API 不暴露 KDF、单变体 SLH-DSA、哈希槽或包内部偏移。
8. 证书不是自认证的；H 是索引，不是认证标签。
9. 本 API 不管理信任库、注册、吊销、nonce 重放或时间戳。

## 2. 常量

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

## 3. 错误模型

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

规则：

- `FIP1_OK`：操作完成。
- `FIP1_ERR_ARG`：空指针、非法长度、缓冲区不足等调用错误。
- `FIP1_ERR_FORMAT`：magic、长度、metadata 或包结构非法。
- `FIP1_ERR_CHECKSUM`：助记词校验和错误。
- `FIP1_ERR_HASH`：证书 H 重算不一致。
- `FIP1_ERR_SIGNATURE`：签名验证失败；也可通过 `valid = false` 表达。
- `FIP1_ERR_RNG`：随机源失败。
- `FIP1_ERR_NOMEM`：对象分配失败。
- `FIP1_ERR_UNSUPPORTED`：保留。

验证函数建议：

```c
bool valid = false;
fip1_status st = fip1_certificate_verify_signature(...);
if (st != FIP1_OK) { /* 格式/内部错误 */ }
else if (!valid) { /* 密码学无效 */ }
```

## 4. 对象与生命周期

```c
typedef struct fip1_identity fip1_identity;
typedef struct fip1_certificate fip1_certificate;
```

- `fip1_identity_create`、`fip1_identity_import_*` 分配身份对象。
- `fip1_certificate_create`、`fip1_certificate_import` 分配证书对象。
- 所有对象必须由 `*_destroy` 释放。
- `fip1_identity_destroy` 必须安全擦除根秘密、四组 SK 和临时秘密。
- 证书对象是公开数据，但仍需释放。
- 对象创建失败时输出句柄必须置为 `NULL`。

## 5. 身份 API

### 5.1 创建身份

```c
fip1_status fip1_identity_create(fip1_identity **out);
```

- 生成 35 B 根秘密；
- 派生四组密钥；
- 不自动创建证书；
- 助记词通过 `fip1_identity_export_mnemonic` 导出。

### 5.2 导入/导出原始熵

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

`entropy` 就是 `K = H || E`，35 B。  
导出接口属于高危接口；调用方必须立即安全擦除输出。

### 5.3 导入/导出助记词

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

- 导入时词序任意；
- 必须校验词表、数量、去重后仍为 44、范围、校验和；
- 导出按词表索引升序输出；
- 输出缓冲区由调用方擦除。

### 5.4 销毁身份

```c
void fip1_identity_destroy(fip1_identity *identity);
```

允许传入 `NULL`。销毁后不得再使用该句柄。

### 5.5 主动签名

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

- `data` 可为空；
- `cert` 必须与身份的 `PK_set` 一致；
- 输出 `FIP01SIG || H || m || s`；
- 成功时 `*package_len == FIP1_ACTIVE_PACKAGE_BYTES`。

### 5.6 响应挑战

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

- 内部生成 32 B `r`；
- 输出 `FIP01CHA || H || nonce || r || s`；
- `r` 不复用；
- `nonce` 由验证方提供；
- 成功时 `*package_len == FIP1_CHALLENGE_PACKAGE_BYTES`。

## 6. 证书 API

### 6.1 选项与元数据

```c
typedef struct {
    const char *prefix;   /* 两个 'A'..'Z' */
    const char *value;    /* NUL 结尾；不得含 NUL */
} fip1_metadata_entry;

typedef struct {
    uint64_t not_before;
    uint64_t not_after;
    const fip1_metadata_entry *entries;
    size_t entry_count;
} fip1_certificate_options;
```

- `not_before <= not_after`；
- 条目按数组顺序写入；
- 总 metadata 长度不得超过 512 B；
- 核心只保存字节，不强制 UTF-8。

### 6.2 创建证书

```c
fip1_status fip1_certificate_create(
    const fip1_identity *identity,
    const fip1_certificate_options *options,
    fip1_certificate **out
);
```

这是证书族中唯一需要私钥的函数。  
它读取身份的 `PK_set`，组装 `Z`，计算 `H`，生成证书对象。

### 6.3 导入/导出原始字节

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

导入必须：

- 检查 `FIP01CRT`；
- 检查长度范围；
- 解析 metadata；
- 重算 H；
- H 不一致返回 `FIP1_ERR_HASH`；
- 失败时输出 `NULL`。

### 6.4 查看证书信息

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

- 返回固定大小拷贝；
- 不建立信任，只展示字段；
- `raw_len` 是证书总长度。

### 6.5 metadata 遍历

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

- `prefix` 输出两个 ASCII 字符 + NUL；
- `value` 指向证书对象内部，生命周期与证书对象一致；
- `value_len` 不含 NUL。

### 6.6 验证主动签名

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

必须：

- 检查包 magic 和精确长度；
- 检查包内 H 与证书 H 一致；
- 重算 `m`；
- 验证四组签名覆盖 `FIP01SIG || m`；
- 任意失败时 `*valid = false`。

### 6.7 验证挑战响应

```c
fip1_status fip1_certificate_verify_challenge(
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t *package,
    size_t package_len,
    bool *valid
);
```

必须：

- 检查包 magic 和精确长度；
- 检查包内 nonce 与本次挑战一致；
- 检查 r 长度；
- 检查包内 H 与证书 H 一致；
- 验证四组签名覆盖 `FIP01CHA || nonce || r`；
- 调用方负责 nonce 重放管理。

### 6.8 销毁证书

```c
void fip1_certificate_destroy(fip1_certificate *cert);
```

允许传入 `NULL`。

## 7. 公开函数总表

| # | 函数 | 族 | 作用 |
|---:|---|---|---|
| 1 | `fip1_identity_create` | identity | 创建身份 |
| 2 | `fip1_identity_import_entropy` | identity | 导入原始熵 |
| 3 | `fip1_identity_export_entropy` | identity | 导出原始熵 |
| 4 | `fip1_identity_import_mnemonic` | identity | 导入助记词 |
| 5 | `fip1_identity_export_mnemonic` | identity | 导出助记词 |
| 6 | `fip1_identity_destroy` | identity | 销毁身份 |
| 7 | `fip1_identity_sign` | identity | 主动签名 |
| 8 | `fip1_identity_respond` | identity | 响应挑战 |
| 9 | `fip1_certificate_create` | certificate | 创建证书 |
| 10 | `fip1_certificate_import` | certificate | 导入证书原始字节 |
| 11 | `fip1_certificate_export` | certificate | 导出证书原始字节 |
| 12 | `fip1_certificate_get_info` | certificate | 查看证书信息 |
| 13 | `fip1_certificate_metadata_count` | certificate | metadata 条目数 |
| 14 | `fip1_certificate_metadata_at` | certificate | 读取 metadata 条目 |
| 15 | `fip1_certificate_verify_signature` | certificate | 验证主动签名 |
| 16 | `fip1_certificate_verify_challenge` | certificate | 验证挑战响应 |
| 17 | `fip1_certificate_destroy` | certificate | 销毁证书 |

## 8. 不公开的接口

以下函数只存在于 internal header 或测试代码中：

- 四槽 KDF；
- 单变体 keygen/sign/verify；
- MultiHash；
- H 重算；
- 包解析；
- 助记词编码内部步骤；
- 安全擦除、锁定等工具；
- 测试向量钩子。

公开 API 不保证这些内部符号的 ABI 稳定性。

## 9. 工作流

### 9.1 新建身份并生成证书

```text
fip1_identity_create
fip1_identity_export_mnemonic        # 备份
fip1_certificate_create              # 传入有效期和 metadata
fip1_certificate_export              # 得到证书原始字节
```

### 9.2 从助记词恢复

```text
fip1_identity_import_mnemonic
fip1_certificate_create 或 fip1_certificate_import
```

### 9.3 签名与验证

```text
fip1_identity_sign                   # 输出 FIP01SIG || H || m || s
fip1_certificate_verify_signature    # 输入证书、原始数据、包
```

### 9.4 挑战响应

```text
验证方生成 nonce
fip1_identity_respond                # 输出 FIP01CHA || H || nonce || r || s
fip1_certificate_verify_challenge    # 输入证书、nonce、包
```

## 10. 安全与所有权

- 身份对象包含全部私钥；不得复制、序列化或记录日志。
- 证书对象是公开数据，但仍应通过 `destroy` 释放。
- 原始熵和助记词导出后由调用方负责擦除。
- 所有验证函数不建立信任；调用方必须自己决定证书是否可信。
- H 是证书索引；H 匹配不等于证书可信。
- 证书有效期检查由调用方或上层策略完成。
- 挑战 nonce 的重放管理由调用方完成。
- 本 API 不提供 CA、注册、吊销、时间戳或现实身份绑定。

## 11. 一致性要求

一致性测试应覆盖：

- 44 词编码/解码往返，包括任意词序和错误输入拒绝；
- `K = 0` 的 KDF、PK 集合和证书向量；
- 四变体 keygen/sign/verify；
- 证书 H 与长度边界；
- metadata 0/512 B；
- 主动签名 H/m 篡改拒绝；
- 挑战 nonce/r 篡改拒绝；
- 域字符串和长度检查。

这些要求不依赖任何特定实现。

## 12. API 决策

本 API 采用以下决策：

1. `fip1_identity_create` 只创建身份；证书由
   `fip1_certificate_create` 单独创建。
2. 证书导入严格校验 H，损坏证书返回 `FIP1_ERR_HASH`。
3. `fip1_certificate_get_info` 返回固定大小拷贝，不返回只读视图。
4. `fip1_identity_sign` 和 `fip1_identity_respond` 必须传证书对象，
   因为包内需要 H，并且必须检查证书与身份匹配。
5. 不提供一次性 `identity_create + certificate_create + export` 便捷函数，
   公开面保持 17 个函数。
