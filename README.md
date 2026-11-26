# 硬件证明审核

注册时声称来自硬件认证器，实际上只是把一段伪造的证明塞进字段，审核端没验链就放过了：证明必须按格式声明的类型分别校验，未知格式直接拒绝；证书链必须逐级追到受信根，链中每一级的签发关系与签名都要成立；证明必须覆盖完整的认证数据与客户端数据摘要，只覆盖部分字段不算通过；挑战摘要必须与注册时的一致，换一个摘要不能复用；自证类型必须显式允许才算通过，缺省配置不得放行；批量校验各请求独立，前一个请求的结论不得影响后一个请求。不变量：任何链不完整的证明都被拒绝；同一证明两次校验结果相同。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

## 运行方式

在仓库根目录执行，不需要安装依赖、联网或启动服务：

```powershell
python -m pytest tests -q
```

初始状态恰好有 5 条公开测试失败，且都是断言失败，不存在导入错误或语法错误。实现修好后公开测试必须全部通过。

## 证明对象

一次注册提交的证明是一个字典，包含格式标识、证明语句与认证器数据：

```python
{
    "fmt": "packed",
    "attStmt": {
        "alg": -7,
        "sig": "<sha256 十六进制>",
        "clientDataHash": "<sha256 十六进制>",
        "covered": ["attestedCredentialData", "counter", "extensions", "flags", "rpIdHash"],
        "x5c": [cert_leaf, cert_intermediate],
    },
    "authData": {
        "rpIdHash": "<sha256 十六进制>",
        "flags": {"up": True, "uv": True, "at": True},
        "counter": 0,
        "attestedCredentialData": {
            "aaguid": "00000000000000000000000000000000",
            "credentialId": "credential-1",
            "credentialPublicKey": "credential-key-1",
        },
        "extensions": {},
    },
}
```

受支持的格式标识为 packed、fido-u2f、android-key、tpm、none。packed、fido-u2f、android-key、tpm 必须携带 alg、sig、clientDataHash、covered；none 的 attStmt 必须为空字典。fido-u2f、android-key、tpm 必须携带非空 x5c，packed 可以不带 x5c 而使用自证。

证书是字典：

```python
{
    "subject": "CN=Leaf",
    "issuer": "CN=Intermediate",
    "public_key": "leaf-key",
    "serial": "03",
    "is_ca": False,
    "signature": "<sha256 十六进制>",
}
```

x5c 按叶子证书在前的顺序排列，链可以省略根证书；受信根只来自策略中的 trusted_roots。

## 摘要与签名

canonical 指按字段名排序、分隔符为逗号与冒号、不含多余空格的 JSON 序列化，编码为 UTF-8：

```python
json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
```

各摘要与签名的输入如下，输出均为小写 SHA-256 十六进制：

```text
client_data_hash = SHA256(canonical(client_data))
rp_id_hash       = SHA256(rp_id)
cert_signature   = SHA256(issuer_public_key + "." + canonical(cert_subject_issuer_public_key_serial_is_ca))
proof_signature  = SHA256(signer_public_key + "." + canonical(covered_field_map) + "." + client_data_hash)
```

根证书自签，此时 issuer_public_key 等于根证书自身的 public_key。链上每一级证书的签名都由直接签发者的 public_key 计算。证明签名由叶子证书的 public_key 计算；自证时由 attestedCredentialData 中的 credentialPublicKey 计算。

covered 列出证明签名覆盖的认证器数据字段名。一份有效的证明必须覆盖 attestedCredentialData、counter、extensions、flags、rpIdHash 全部五项，缺一不可。

## 审核策略

策略是一个字典：

```python
{
    "allowed_formats": ["packed"],
    "trusted_roots": [cert_root],
    "rp_id": "example.com",
    "allow_self_attestation": True,
}
```

allowed_formats 必须是非空集合，格式按精确字符串匹配；只要证明携带 x5c，trusted_roots 就必须非空，链必须逐级验证到其中某个根；rp_id 必须是非空字符串；allow_self_attestation 只有取值为 True 时才允许自证，缺省、False 或其他取值都视为不允许，自证即 packed 证明不带 x5c 且签名由凭证公钥计算。

## 审核结果

整体校验返回字典：

```python
{
    "ok": False,
    "fmt": "packed",
    "reasons": ["certificate chain: chain does not terminate at a trusted root"],
    "checks": {
        "format": True,
        "chain": False,
        "nonce": True,
        "rpIdHash": True,
        "selfAttestation": True,
        "signature": True,
        "roots": True,
    },
    "credential_id": "credential-1",
}
```

ok 仅在 reasons 为空时为 True。checks 逐项记录格式、证书链、挑战摘要、依赖方标识摘要、自证许可、证明签名与受信根配置的结论。任何失败路径都必须返回同样的完整结构，不能只返回部分字段。

## 接口契约

- parse_attestation(obj) -> dict：校验证明对象的形状与格式要求，返回包含 fmt、attStmt、authData 的规范化字典；不支持的格式或缺失字段抛出 ValueError。
- check_fmt(fmt, policy) -> bool：仅当策略的 allowed_formats 非空且精确包含该格式时返回 True。
- verify_chain(chain, roots) -> list[str]：返回问题列表，空列表表示链完整可追到受信根；需要检查每一级证书的 issuer 与 subject 衔接、签名、中间证书的 is_ca，以及链是否终止于受信根。
- check_nonce(attestation, client_data_hash) -> bool：证明声明的 clientDataHash 必须等于传入的摘要。
- check_rp_id_hash(attestation, rp_id) -> bool：authData 的 rpIdHash 必须等于 rp_id 的 SHA-256。
- check_self_attestation(attestation, policy) -> bool：自证仅在策略显式允许时为 True，带 x5c 的证明与非自证格式返回 True。
- verify_attestation(attestation, client_data, policy) -> dict：依次执行格式、证书链、自证许可、依赖方标识摘要、挑战摘要与证明覆盖范围校验，汇总为完整结果。
- attest_batch(requests, policy) -> dict：requests 是包含 attestation 与 client_data 的字典列表，返回 results 列表与整体 ok，各请求独立校验。

自证之外，none 格式没有证明签名，不参与挑战摘要与证明签名校验，其余校验照常执行。