# omni-receipt 中文说明

**中文说明：[README.zh-CN.md](README.zh-CN.md)** · English: [README.md](README.md) · 规范: [SPEC.md](SPEC.md) · 安全边界: [SECURITY.md](SECURITY.md)

> 本文是 [English README](README.md) 的中文导读与术语注释，不是独立规范；API、错误码和威胁模型以 `SPEC.md`、`SECURITY.md` 和源码为准。

## 一句话定位

**Agent Action Receipts（智能体动作回执）**：把「AI 智能体被授权做什么、实际做了什么」变成一份**可携带、可离线验证的双签名回执**。
签发方（Agent 宿主机/网关/工具执行器）签一份记录（动作、参数指纹、策略决定、执行结果）；审批方（人，或代表人的密钥）单独对**同一动作和参数**做审批签名。任何拿到这两把公钥的人都能离线核验；不需要联网、不需要数据库，库本身零运行时依赖。

它解决的是**"这张执行记录事后可不可信、能不能拿去给第三方看"**的问题：执行日志可以随便改，回执把授权和结果绑定在签名与规范化哈希上；再配合 guard 审计链、供应链审计、见证人、时间戳，可以拼成完整的证据包。

## 当前状态（如实）

- 包版本 **0.6.0（preview）**：**不是标准、不是 IETF/ISO/W3C 规范、没有经过第三方审计，也没有生产部署声明**。
- **收据/审批的 wire format v1 自 0.1.0 起未变**；0.6 新增的是**独立、可选**的产物：Evidence Pack **v2**（`evidenceVersion: 2`）、Guard Audit Anchor（`anchorVersion: 1`）、Evidence Witness 声明（`evidenceWitnessVersion: 1`），以及仅 v2 启用的严格 guard 事件选项。
- **Evidence Pack v1**（0.5 引入，`evidenceVersion: 1`）行为**冻结不变**：供应链审计**无签名**、guard 审计链**未认证**，只能证明三方材料在固定公钥下自洽，不能证明诚实。
- **Evidence Pack v2** 在 v1 一致性检查之上，要求：供应链审计的 **Ed25519 签名**、guard 审计链的 **ES256 签名锚**、**严格的 guard 事件**（`evt-NNNNNN` id、只允许已知字段）、**独立见证人 quorum**、可选的 RFC 3161 时间戳证据，并输出 `assurance` 摘要。v1/v2 由 `verifyEvidencePack` 自动识别；v1 仍可用。
- 当前测试：**233 个测试**（`node --test`）；一致性向量 **130/130**（receipt-v1 80 + checkpoint-v1 50，参考实现与独立 Node/OpenSSL 路径均通过）；**13 个 JSON Schema**；真实 `vectors/evidence-v2/` fixture 验证 `ok: true`。

## 专业词汇注释

| 术语 | 白话解释 | 在本项目中的精确含义 |
| --- | --- | --- |
| Receipt / 回执 | 一件事的"存根"，写清谁批准了什么、最后做了什么 | `src/receipt.ts` 定义的签名对象：issuer 签 `body`，approver 对同一动作另签 `ApprovalAttestation`；`body` 含 actor、action、paramsFingerprint、decision、outcome、auditAnchor 等 |
| Approval Attestation / 审批背书 | 人对"我批的是这一次、不是上一次"的签名确认 | `issueApprovalAttestation` 产出；绑定 actor/service/action/resource/paramsFingerprint 与 `approvalId`、`approvedAt`、`expiresAt`；不是审批单 UI |
| ES256 / ECDSA P-256 | 椭圆曲线签名，短小、适合 Web | 所有 receipt/approval/checkpoint/witness/anchor 签名用 P-256 的 ECDSA + SHA-256，签名编码为 64 字节 IEEE-P1363（`r||s`）的无填充 base64url；签名消息带域分离前缀（如 `omni-receipt-v1:guard-anchor:`） |
| JWK | JSON 形式的公钥/私钥 | `{kty, crv, x, y}`（P-256）或 `{kty:'OKP', crv:'Ed25519', x}`（供应链签名）；校验接口只接受**公钥 JWK**，带私钥 `d` 的一律拒绝；信任来自调用方固定的公钥，不来自 `keyId` |
| Canonical JSON / 规范化 JSON | 两边算同一个哈希的 JSON 写法 | 键按字典序、无多余空白、明确数字/字符串规则（`src/hash.ts`）；`sha256Hex` 对它的 UTF-8 字节求 SHA-256；收据/审批/锚/见证/证据包都按它定摘要 |
| paramsFingerprint | 参数的"指纹" | `sha256Hex(canonicalJson(params))` 的 64 位小写十六进制；回执只存指纹不存原参数，`expectedParams` 让验证方核对参数是否一致 |
| Merkle 树 / 包含证明 / 一致性证明 | 把很多回执压成一个根，再用短证明说明"某条在树里""两棵树是同一棵长大的" | RFC 6962 风格（叶 `0x00||digest`，节点 `0x01||left||right`）；`merkleRoot`、`merkleInclusionProof` / `verifyMerkleInclusion`、`merkleConsistencyProof` / `verifyMerkleConsistency`；本仓库不提供 gossip/公共日志 |
| Witness / 见证人 / quorum / 阈值见证 | 独立第三方签名说"我也看到了这个版本" | 两套：**链见证声明** `witnessVersion: 1`（`omni-receipt-v1:witness:`，针对回执链头）和 **证据见证声明** `evidenceWitnessVersion: 1`（`omni-receipt-v1:evidence-witness:`，针对证据包四个值）；quorum = ≥ `threshold` 个**不同**固定公钥的见证人签同一个头；按公钥材料、`keyId`、`witness.id` 去重；重复、未知 key、未来时间不计数，重复签名者直接拒绝 |
| Guard audit anchor / 审计锚 | guard 的审计链"头"被某个固定密钥签了个名 | `anchorVersion: 1`：`{auditRoot, chainLength, issuedAt, signer, signature}`，ES256 前缀 `omni-receipt-v1:guard-anchor:`；`verifyGuardAuditAnchor` 用固定 guard/host 公钥验签，并可核对 root、链长、signer keyId、新鲜度；**不等于审计内容诚实** |
| Evidence Pack v1 / v2 | 把「技能审计 + guard 审计 + 收据 + 见证 + 时间戳」打成一包 | v1：`{evidenceVersion: 1, evidenceId, supply, guard:{audit,root}, receipt}`，供应链**未签名**、guard 链**未认证**，7 项检查；v2：加 `supply.signature`（Ed25519）、`guard.anchor`、`witnesses`、可选 `timestamp`，13 项检查（`structure, supply, supplySignature, evidenceId, guardAudit, guardRoot, guardAnchor, guardEvent, receipt, receiptAnchor, witnessQuorum, timestamp, timestampPresent`） |
| assurance | "这包证明了哪些独立保证"的摘要 | 结果里的 `{selfConsistent, supplySigned, guardAnchored, witnessed, timestamped, witnesses?}`。v1 只有 `selfConsistent=ok`、其余 false；v2 的 `selfConsistent` 只表示底层材料自洽，**不包含**签名/锚/见证/时间戳检查，`timestamped = timestampPresent && timestamp` |
| RFC 3161 / TSA / 时间戳 | 可信时间机构给"某个哈希在某时刻已存在"盖章 | 最小 DER `TimeStampReq`/CMS SignedData + TSTInfo 解析与验签（ES256 或 RSA PKCS#1 v1.5 SHA-256）；`timestampVersion: 1` 绑定 `messageImprint = SHA-256(UTF-8(receiptDigest))`；**只固定 TSA 公钥，不校验证书链/CRL/名称/策略，不联系公共 TSA，`genTime` 由 TSA 声明**；fixture 用的是 **test-only 本地 TSA** |
| SCITT | IETF 的"供应链与透明度"参考架构（签名声明 + 透明日志/收据） | 这里是**受其思路启发的方向**，**未实现 SCITT**：没有透明日志、gossip、注册表或标准收据；不要声称 SCITT 兼容 |
| 其他 | — | **证据身份 `evidenceId`** = `sha256Hex(canonicalJson({action, paramsFingerprint, supplyDigest}))`；**`receiptDigest`** = 收据 body 的规范化哈希（见 §9）；**Ed25519** 用于供应链审计签名；**fail-closed** = 任何缺失/多余字段、未知选项、未知 key、版本不对都判失败而不是"放行"；**test-only 密钥** 是公开的固定测试密钥，绝不能用于生产或作为信任根 |

## 示例

### 1）最小可运行 TS（真实导出）

```ts
import {
  generateKeyPair, paramsFingerprint,
  issueApprovalAttestation, issueReceipt, verifyReceipt,
} from 'omni-receipt';

const issuer = await generateKeyPair();   // 签发方：Agent 宿主机 / 网关
const approver = await generateKeyPair(); // 审批方：人持有的密钥
const params = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };
const approvedAt = new Date('2026-12-16T10:00:00.000Z');

const approval = await issueApprovalAttestation({
  approver: 'human-maya', approverKeyId: approver.keyId, approverName: 'Maya',
  privateKeyJwk: approver.privateKeyJwk,
  actor: 'agent-ada', service: 'github', action: 'pr.merge', resource: 'acme/web#73',
  params, approvedAt,
});
const receipt = await issueReceipt({
  issuerKeyId: issuer.keyId, issuer: { id: 'acme-agent-host', name: 'Acme agent host' },
  privateKeyJwk: issuer.privateKeyJwk, actor: { type: 'agent', id: 'agent-ada', name: 'Ada' },
  action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' }, params,
  decision: { decision: 'approved', risk: 'high', reversibility: 'compensable', policyId: 'policy.pr.merge' },
  outcome: { status: 'succeeded', startedAt: new Date(approvedAt.getTime() + 1000), finishedAt: new Date(approvedAt.getTime() + 2000), resultSummary: 'merged PR #73' },
  approval, issuedAt: new Date(approvedAt.getTime() + 3000),
});

const verified = await verifyReceipt(receipt, {
  issuerPublicKeyJwk: issuer.publicKeyJwk,
  approverPublicKeyJwk: approver.publicKeyJwk,
  requireApproval: true,
  expectedParams: params,
  now: new Date(approvedAt.getTime() + 3000),
});
console.log(verified.ok, paramsFingerprint(params));
```

### 2）Evidence Pack v2 离线验证（库与 CLI）

```ts
import { verifyEvidencePack } from 'omni-receipt';
// 选项名必须与 SPEC §31.2 一致；未知选项名会被拒绝（fail-closed）。
const result = await verifyEvidencePack(pack, {
  issuerPublicKeyJwk, approverPublicKeyJwk,
  supplyPublicKeyJwk,              // Ed25519 OKP 公钥 {kty:'OKP', crv:'Ed25519', x}
  guardPublicKeyJwk,               // 签发 guard.anchor 的 P-256 公钥
  witnessKeys: { 'witness-1': w1Pub, 'witness-2': w2Pub, 'witness-3': w3Pub },
  witnessThreshold: 2,
  tsaPublicKeyJwk,                 // 仅当 pack.timestamp 存在时必需
  now: '2026-12-17T00:01:00.000Z',
});
console.log(result.ok, result.evidenceVersion, result.checks, result.assurance);
```

```bash
# 验证仓库中真实的 evidence-v2 fixture（完整参数见 vectors/evidence-v2/README.md）
node src/cli.ts evidence verify vectors/evidence-v2/evidence-pack.json \
  --issuer-key   vectors/evidence-v2/keys/test-evidence-v2-issuer-key.public.json \
  --approver-key vectors/evidence-v2/keys/test-evidence-v2-approver-key.public.json \
  --supply-key   vectors/evidence-v2/keys/test-supply-signing.public.jwk.json \
  --guard-key    vectors/evidence-v2/keys/test-evidence-v2-guard-anchor-key.public.json \
  --witness-key  test-evidence-v2-witness-1=vectors/evidence-v2/keys/test-evidence-v2-witness-1.public.json \
  --witness-key  test-evidence-v2-witness-2=vectors/evidence-v2/keys/test-evidence-v2-witness-2.public.json \
  --witness-key  test-evidence-v2-witness-3=vectors/evidence-v2/keys/test-evidence-v2-witness-3.public.json \
  --witness-threshold 2 \
  --tsa-key      vectors/evidence-v2/keys/test-evidence-v2-tsa-key.public.json \
  --now 2026-12-17T00:01:00.000Z --require-approval \
  --expected-params vectors/evidence-v2/demo-params.json
# 实测输出：evidence pack: OK (evidenceVersion 2) (evidenceId 74ec5a14...d5721)
#           assurance: selfConsistent=true supplySigned=true guardAnchored=true witnessed=true timestamped=true
```

### 3）白话场景

1. **读技能审计**：agent-supply 审计一个技能目录，产出 `SupplyAttestation`（含 `attestationDigest`）；v2 要求这份审计由固定的 **Ed25519 供应链密钥**签名。
2. **审批**：Agent 想让 `email.send` 发给 `bob@example.com`；guard 返回"需要审批"，人在审批时对**确切参数**签 `ApprovalAttestation`。
3. **执行**：guard 真正放行并写入审计链（`approval_requested → approval_approved → executed/success`），执行事件带上共享的 `evidenceId`；guard/host 再用自己的 P-256 密钥给审计链头签一个 **audit anchor**。
4. **收据**：omni-receipt 签发 `Receipt`，`auditAnchor` 等于 guard 根，内嵌审批；`evidenceId` 把收据动作、参数指纹和供应链摘要绑在一起。
5. **独立见证人**：3 个独立见证方各用固定密钥对 `evidenceId / supplyDigest / guardRoot / receiptDigest` 签 `EvidenceWitnessStatement`；验证方要求 ≥2 个**不同**公钥。
6. **离线验证**：任何第三方只拿公钥和这包 JSON，跑 `verifyEvidencePack`（或 CLI），核对 13 项检查、`assurance` 与错误列表；不需要联网。

## 诚实边界（请务必读）

- **v2 只是收窄了 v1 的洞，不等于"证明了诚实"**：它只证明在**调用方固定的** supply/guard/witness/issuer 公钥下，供应链摘要确实被该 Ed25519 密钥签过、guard 根和链长确实被该 guard 密钥锚过、≥ 阈值个**不同**固定见证人签过同一组值、收据/审批/链自洽。**不证明**供应链审计本身正确或诚实、不证明 guard 真的执行了、不证明参数就是"真实参数"——控制 supply 签名密钥、guard 及其锚密钥、或串谋的见证人 quorum 都能给伪造的包背书；固定密钥是否独立、是否被攻破，是验证方自己的信任前提。
- **v2 需要 pinned supply/guard key 独立且未被攻破 + 见证人 quorum 不串谋**；若这些前提不成立，v2 的"保证"就退化为自洽。
- **审批 quorum 是 m-of-n 多重签名证书，不是 FROST/BLS/MuSig 这类聚合/阈值签名**；无签名者隐私、无 DKG、无共识。
- **时间戳**：只固定 TSA 公钥，**不做 X.509 证书链、CRL、名称或策略校验**；不联系公共 TSA；`genTime` 由 TSA 声明；仓库 fixture 使用 **test-only 本地 TSA**；DER/CMS 代码未与 OpenSSL 交叉验证（构建环境未装 OpenSSL），测试只用 `node:crypto` 独立核对签名。
- **没有 gossip / 公共透明度日志 / 见证人发现 / 密钥分发 / 撤销刷新**；链见证和证据见证都没有公开公告板；quorum 只对"固定的那几把钥匙"负责。
- **不是第三方审计**：参考实现与独立 Node/OpenSSL 实现是**同一作者**的两条代码路径，只覆盖 receipt-v1 与 checkpoint-v1；Evidence Pack v1/v2、guard anchor、evidence witness 只有参考实现 + 单测 + Schema + fixture（demo 仓库里的 Python 校验器是交叉核对，不是一致性套件）。
- **所有 `vectors/*/keys` 都是 test-only 密钥**（私钥故意公开，便于复现/重签篡改）；**绝不能用于生产，也绝不能把用它们签/盖的东西当作可信**。
- **preview**：0.6.x 是早期、未经审计的提议格式；API 与格式在 1.0 前可能变化（破坏性变更走版本号与迁移说明）；不是 adopted standard，无生产部署声明。

## 相关项目（真实链接）

- [omni](https://github.com/jiangyilun666/omni) — 宿主应用；审批快照与审计日志使用同款指纹/规范化 JSON 思路。
- [omni-guard](https://github.com/jiangyilun666/omni-guard) — 工具调用信任守卫：动作目录、红线、审批、哈希链审计（0.3.0 起校验事件 id）。
- [agent-supply](https://github.com/jiangyilun666/agent-supply) — 技能供应链审计与 Ed25519 签名的 Supply Attestation（5.1.0）。
- [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo) — 三仓库端到端演示（guard + supply + receipt）与 Python 交叉校验；独立演示仓库，不是本包依赖或一致性套件。
- [omni-trust](https://github.com/jiangyilun666/omni-trust) — 策略内核、红线、URL 安全与追加式审计链。
- [agent-contract](https://github.com/jiangyilun666/agent-contract) — 面向智能体契约的有界形式化验证器。
- [omni-model-sign](https://github.com/jiangyilun666/omni-model-sign)、[omni-connector-contract](https://github.com/jiangyilun666/omni-connector-contract) — 同族的模型文件溯源与连接器契约/审批指纹。

## 延伸阅读

- [README.md](README.md)：完整英文说明、API/CLI 表、威胁模型摘要。
- [SPEC.md](SPEC.md)：规范性格式；0.6 新增 §29 guard anchor、§30 evidence witness、§31 Evidence Pack v2、§32 变更清单。
- [SECURITY.md](SECURITY.md)：逐项安全边界与 test-only 密钥警告。
- `vectors/evidence-v1/README.md`、`vectors/evidence-v2/README.md`：真实 fixture 的来源（agent-supply `87e90ff`、omni-guard `b831882`）、复现/验证命令与期望值。
