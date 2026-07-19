# VF-Print：ORRC × Privacy-Preserving Fingerprinting 融合协议设计

> 本文档基于以下两篇论文的协议级融合分析：
> - **ORRC**：*Cryptographic Commitments on Anonymizable Data*, IEEE EuroS&P 2025
> - **Fingerprinting**：*Privacy-Preserving Database Fingerprinting*, Ji et al., NDSS 2023
>
> 目标：设计新协议 **CLF（Committed LDP Fingerprinting）**，而非保留两个独立方案。

---

## 目录

1. [两方案的结构对齐](#1-两方案的结构对齐)
2. [新原语定义：CLF](#2-新原语定义clf)
3. [VF-Print 完整流程](#3-vf-print-完整流程)
4. [核心新 ZKP：ProveHiddenFP](#4-核心新-zkprovehiddenfp)
5. [可复用 vs. 需重新设计的 ZKP](#5-可复用-vs-需重新设计的-zkp)
6. [随机变量统一](#6-随机变量统一)
7. [最终协议数据流](#7-最终协议数据流)
8. [需要建立的安全定理](#8-需要建立的安全定理)
9. [硕士论文创新点定位](#9-硕士论文创新点定位)
10. [最小实现路径](#10-最小实现路径)
11. [附录](#11-附录)

---

## 1. 两方案的结构对齐

### 1.1 核心张力

> **ORRC 的 θ̂ 需要公开才能验证；Fingerprinting 的 f 必须保密才能溯源。**

融合的关键是：把 θ̂ 隐藏在对 f 的 Pedersen 承诺里，同时保留 VerOpenLDP 的可验证性。

### 1.2 变量映射表

| Fingerprinting | ORRC | 含义 |
|---|---|---|
| `r^i_{t,k}`（原始 k-th LSB） | `m ∈ {0,1}`（ℓ₂=1） | 待承诺的原始 1 bit |
| PRNG seed `Y‖PK_i‖t‖k` | `θ = (s, t_mask)` | ORRC 的承诺种子 θ |
| 选中概率 `U₁(s) mod ⌊1/(2p)⌋ == 0` | `s == ŝ` 的概率 `1/2^{ℓ₁}` | 路径分支 |
| 掩码位 `x = U₂(s) mod 2` | `t_mask ∈ {0,1}` | θ 的第二分量，已承诺 |
| 指纹位 `f[l]`，`l = U₃(s) mod L` | `t̂ ∈ {0,1}` | **关键映射：t̂ = f[l]** |
| `new_bit = old ⊕ x ⊕ f[l]` | `m̂ = t_mask ⊕ t̂`（path 1） | 扰动输出 |
| 提取：`f[l] = x ⊕ B_recovery` | 提取：`f[l] = m̂ ⊕ t_mask` | 指纹恢复 |
| ε-entry-level DP | ε-LDP（Def.3 in ORRC） | 同一隐私保证 |

### 1.3 结构差异与融合路径

```
原始 Fingerprinting path 1:  m̂ = m ⊕ x ⊕ f[l]    （依赖 m）
ORRC path 1:                  m̂ = t_mask ⊕ t̂        （不依赖 m）
```

**融合方案**：将每条属性的 K 个 LSB 打包为 ℓ₂=K 位消息，采用 ORRC 的 generalized RR。`m̂` 在 path 1 是均匀随机的 K 位串（更强的 LDP），指纹提取用 `m̂ = t_mask ⊕ t̂`（其中 `t̂` 编码指纹 K 位片段）。

---

## 2. 新原语定义：CLF

```
(pp)                   ← CLF.Setup(λ, ε, Δ, K, L)
(key, c, com_f, π*)    ← CLF.Commit(m, f, ρ)
(m̂, π̂_hidden)         ← CLF.OpenFP(key, c, com_f, f, ρ, ID_c, pos)
b                      ← CLF.VerifyFP(c, com_f, m̂, π̂_hidden, pub_indices)
f̂                      ← CLF.Extract(key_Y, {c^{i,t}}, R̄, {pos^{i,t}})
```

其中 `com_f` 是对指纹 f 的 Pedersen 向量承诺，`pub_indices = {l_{i,t,k}}` 是公开的指纹位索引（由 PRNG 确定性推导），**θ̂ 不对外公开**。

---

## 3. VF-Print 完整流程

### 3.1 Setup

```
CLF.Setup(λ, ε, Δ, K, L):
    ℓ₂ := K
    ℓ₁ := ⌈log₂((2^K + e^ε - 1) / (e^ε - 1))⌉
    pp_orrc := ORRC.Setup(λ, ℓ₁, ℓ₂)       // 完整复用 ORRC Setup
    // 追加 L 个独立生成元，用于指纹 Pedersen 向量承诺
    h[0..L-1] := [rand_element() for _ in 0..L]
    pp := (pp_orrc, {h[l]}, K, L)
    return pp
```

### 3.2 CommitEntry（数据库条目承诺）

```
CLF.CommitEntry(pp, Y, PK_i, t_attr, m):
    // 确定性推导 ORRC 种子（取代 ORRC 的随机 θ）
    raw_seed := PRNG(Y ‖ PK_i ‖ t_attr ‖ "ORRC_SEED")
    s        := raw_seed[0:ℓ₁]          // ℓ₁ 位，前缀段
    t_mask   := raw_seed[ℓ₁:ℓ₁+K]      // K 位，扰动掩码
    θ        := (s, t_mask)

    (key, c, π*) := ORRC.Commit(pp_orrc, m, θ)   // 直接复用
    return (key, c, π*, s, t_mask)
```

**核心变化**：θ 由主密钥 Y 和位置信息确定性推导，承诺值 c 与 SP 无关。

### 3.3 CommitFingerprint（per SP）

```
CLF.CommitFingerprint(pp, Y, ID_c, ε, Δ):
    K_c           := HMAC(Y, "SP_KEY" ‖ ID_c)
    ID_internal_c := DetermineInternalID(R, Y, K_c, Γ, ε, ε₂, ε₃, Δ)  // 复用 Alg.3
    f_c           := HMAC_Y(ID_internal_c)    // L 位指纹

    ρ_c       := rand_scalar()
    com_{f_c} := ρ_c · pp.g + Σ_{l=0}^{L-1} f_c[l] · pp.h[l]  // Pedersen

    return (f_c, ρ_c, com_{f_c}, ID_internal_c)
```

`com_{f_c}` **公开发布**。SP 绑定到其身份，但不知道 f_c 具体内容。

### 3.4 DeriveIndices（公开计算）

```
DeriveIndices(Y, PK_i, t_attr, K, L) → {l_k}_{k=0}^{K-1}:
    for k in 0..K:
        seed_k := PRNG(Y ‖ PK_i ‖ t_attr ‖ k ‖ "INDEX")
        l_k    := U₃(seed_k) mod L
    return {l_k}
```

`{l_k}` 依赖 Y，SP 无法自行计算，不会主动规避嵌入的指纹位。

### 3.5 OpenFP（指纹数据库生成）

```
CLF.OpenFP(pp, key, c, f_c, ρ_c, com_{f_c}, PK_i, t_attr):
    {l_k} := DeriveIndices(Y, PK_i, t_attr, K, L)

    // 构造 θ̂（保密，不发送给 SP）
    ŝ    := PRNG(Y ‖ PK_i ‖ t_attr ‖ "SHAT")
    t̂[k] := f_c[l_k]   for k in 0..K
    θ̂    := (ŝ, t̂)

    (m̂, vec_h, vec_y_p, π̂_orrc) := ORRC.OpenLDP(key, c, θ̂)  // 复用

    π̂_fp := ProveHiddenFP(
        pp, c, m̂, θ̂, com_{f_c}, f_c, ρ_c,
        {l_k}, π̂_orrc, vec_h, vec_y_p
    )
    return (m̂, π̂_fp)
```

### 3.6 VerifyFP（SP 验证）

```
CLF.VerifyFP(pp, c, m̂, com_{f_c}, {l_k}, π̂_fp) → {0,1}:
    return VerifyHiddenFP(pp, c, m̂, com_{f_c}, {l_k}, π̂_fp)
```

SP 验证三件事：① 数据来自有效承诺；② 扰动满足 ε-LDP；③ 扰动与 `com_{f_c}` 一致。**全程不知道 f_c。**

### 3.7 Extract（指纹提取）

```
CLF.Extract(Y, {c^{i,t}, t_mask^{i,t}}, R̄, {PK_i}) → f̂:
    c₀[0..L] := 0;  c₁[0..L] := 0
    for each (i, t_attr):
        {l_k} := DeriveIndices(Y, PK_i, t_attr, K, L)
        ŝ := PRNG(Y ‖ PK_i ‖ t_attr ‖ "SHAT")

        for k in 0..K:
            r̄_bit := kth-LSB of R̄[i][t_attr]
            if path was 1 (s ≠ ŝ):
                // m̂[k] = t_mask[k] ⊕ f_c[l_k]
                // 恢复：f_c[l_k] ≈ r̄_bit ⊕ t_mask[k]
                recovered_bit := r̄_bit ⊕ t_mask^{i,t}[k]
                if recovered_bit == 0: c₀[l_k] += 1
                else:                  c₁[l_k] += 1

    f̂[l] := 1 if c₁[l] > c₀[l] else 0
    return f̂
```

**与原 Algorithm 2 的关键差异**：

| 比较项 | Fingerprinting Algorithm 2 | CLF.Extract |
|---|---|---|
| 恢复公式 | `f[l] = x ⊕ (r̄ ⊕ r)`（需要原始库对比） | `f[l] = r̄ ⊕ t_mask`（只需已承诺的 t_mask） |
| 依赖原始库 | 是 | **否** |

---

## 4. 核心新 ZKP：ProveHiddenFP

这是整个融合协议中**唯一需要从头设计**的 ZKP，其余全部复用 ORRC。

### 4.1 证明语句

```
给定公开输入: (c, m̂, com_{f_c}, {l_k}_{k=0}^{K-1}, vec_h, vec_y_p, pp)

证明存在见证: (θ̂=(ŝ,t̂), f_c, ρ_c) 使得:
  (1) com_{f_c} = ρ_c·g + Σ_{l} f_c[l]·h[l]         [Pedersen 有效性]
  (2) t̂[k] = f_c[l_k]  对每个 k ∈ [0,K)             [一致性选取]
  (3) VerOpenLDP_conditions(c, m̂, θ̂, vec_h, vec_y_p) [ORRC 方程成立]
```

### 4.2 核心子证明：向量位提取（VBE）

对每个 k，证明"第 l_k 位 = t̂[k]"而不揭示 f_c 其他位：

```
ProveVBE(pp, com_{f_c}, l_k, b = t̂[k], f_c, ρ_c) → π_VBE_k:

    // 计算 "去掉 l_k 位" 后的承诺
    com_rest := com_{f_c} - b · h[l_k]
    // com_rest = ρ_c·g + Σ_{l≠l_k} f_c[l]·h[l]

    // OR-Schnorr 证明 b ∈ {0,1}
    //   分支 0: b=0 → com_rest = com_{f_c}
    //   分支 1: b=1 → com_rest = com_{f_c} - h[l_k]
    // 对知识 (ρ_c, {f_c[l]}_{l≠l_k}) 做 Schnorr 线性方程体系
    // [按 ORRC prove_pi_a 框架构造]
    return π_VBE_k
```

**VerVBE 验证方程**：
```
com_{f_c} == b·h[l_k] + (ρ_c·g + Σ_{l≠l_k} f_c[l]·h[l])
```

安全性：ZK 性归约到 Pedersen perfect hiding；soundness 归约到 DL。

### 4.3 ProveHiddenFP 总装

```
ProveHiddenFP(pp, c, m̂, θ̂=(ŝ,t̂), com_{f_c}, f_c, ρ_c,
              {l_k}, π̂_orrc, vec_h, vec_y_p):

    // Part 1: VBE × K（t̂ 与 com_{f_c} 一致性）
    proofs_VBE := [ProveVBE(pp, com_{f_c}, l_k, t̂[k], f_c, ρ_c)
                   for k in 0..K]

    // Part 2: γ 一致性（复用 prove_pi_a，换绑定输入）
    π_gamma := ProveGammaConsistent(pp_orrc, t̂,
                   γ = Σ_k pp_orrc.h_[t̂[k]][k])

    // Part 3: ŝ 一致性（复用 prove_pi_a，对 a1 已有先例）
    π_shat := ProveSelectorsConsistent(pp_orrc, ŝ,
                  α1 = Σ_j pp_orrc.g_[ŝ[j]][j])

    return (π̂_orrc, proofs_VBE, π_gamma, π_shat, vec_h, vec_y_p)
```

### 4.4 VerifyHiddenFP

```
VerifyHiddenFP(pp, c, m̂, com_{f_c}, {l_k}, π̂_fp) → bool:
    unpack: (π̂_orrc, proofs_VBE, π_gamma, π_shat, vec_h, vec_y_p) := π̂_fp

    // Step 1: Pedersen 位提取验证（每个 k）
    for k in 0..K:
        b_k := π̂_orrc 中 t̂[k] 的声明值
        if not VerVBE(pp, com_{f_c}, l_k, b_k, proofs_VBE[k]): return false

    // Step 2: γ 正确性（复用 verify_pi_a）
    γ_claimed := Σ_k h_[b_k][k]
    if not VerGammaConsistent(pp_orrc, γ_claimed, π_gamma): return false

    // Step 3: ŝ 正确性（复用 verify_pi_a）
    α1_claimed := Σ_j g_[ŝ[j]][j]
    if not VerSelectorsConsistent(pp_orrc, α1_claimed, π_shat): return false

    // Step 4: ORRC OpenLDP 主体（完整复用 verify_openldp）
    A1 := Σ c.a1[j];  A2 := Σ c.a2[k]
    α2 := Σ f_[m̂[k]][k]
    β  := sum from c.b0/b1 based on m̂
    if not verify_openldp(pp_orrc.gen, c.pk,
                          α1_claimed, A1, α2, A2, γ_claimed, β,
                          vec_h[0], vec_h[1], vec_h[2],
                          vec_y_p[0], vec_y_p[1], vec_y_p[2],
                          π̂_orrc): return false
    return true
```

---

## 5. 可复用 vs. 需重新设计的 ZKP

### 5.1 直接复用

| 子协议 | 用途 | 复用状态 |
|---|---|---|
| `prove_pi_a / verify_pi_a` | 位选择证明（承诺阶段） | 完全不变 |
| `prove_pi_b / verify_pi_b` | (b0, b1) 排列证明 | 完全不变 |
| `prove_open / verify_open` | AND-DL 证明 | 完全不变 |
| `prove_openldp / verify_openldp` | OR + inequality-DL（OpenFP 主证明体） | 作为子调用嵌入 |
| `ORRC.Commit / VerCommit` | 承诺整个 K-bit 属性值 | 完全不变（θ 改为确定性推导） |
| `Schnorr.Sign / Ver` | 对承诺签名 | 完全不变 |
| `prove_pi_a` 框架 | ProveGammaConsistent、ProveSelectorsConsistent | 换绑定输入复用 |

### 5.2 需重新设计

| 子协议 | 原因 | 工作量 |
|---|---|---|
| **VBE（向量位提取）** | 从 Pedersen 向量承诺中取出单个 bit 的 ZKP | 中等：约 2 个新 Schnorr 方程 |
| **ProveHiddenFP（总装）** | 组合 VBE + ORRC + Gamma 一致性 | 较轻：主要是组合 |
| **SVT 的 Committed 版本** | Algorithm 3 密度检查需与 com_f 绑定 | 较重：对 Γ 做承诺+ZKP |

**结论**：新设计工作量约占 20%，核心是 VBE 子协议。

---

## 6. 随机变量统一

### 6.1 统一前后对比

| 原有（两方案独立） | 融合后 | 说明 |
|---|---|---|
| ORRC 的 `θ = (s, t_mask)`（随机采样） | 确定性推导：`PRNG(Y‖PK‖t‖"SEED")` | **从随机改为确定性** |
| Fingerprinting 的 `Y`（主密钥） | 同时作为 ORRC θ 的推导源 | Y 统一承担 PRNG 入口 |
| Fingerprinting 的 `t̂`（验证者种子） | `t̂[k] = f_c[l_k]`（指纹位） | θ̂ 的 t 分量与指纹绑定 |
| Fingerprinting 的 `ŝ` | PRNG(Y‖PK‖t‖"SHAT") | 确定性推导 |
| —（无对应） | `ρ_c = rand_scalar()` | **新增**：Pedersen 盲化因子 |

### 6.2 统一后剩余随机源（仅 3 个）

| 随机源 | 生成时机 | 作用域 |
|---|---|---|
| `x = rand_scalar()` | CommitEntry 时 | per-entry（ORRC 私钥） |
| `Y`（主密钥） | Setup 时 | 全局 |
| `ρ_c = rand_scalar()` | CommitFingerprint 时 | per-SP（Pedersen 盲化） |

---

## 7. 最终协议数据流

```
┌─────────────────────────────────────────────────────────────────────┐
│  PHASE 1: GLOBAL SETUP                                               │
│  CLF.Setup → pp（ORRC 群参数 + L 个 fingerprint 生成元）              │
│  Owner: 生成 Y（主密钥），(sk_O, pk_O)（签名密钥）                      │
└─────────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────────┐
│  PHASE 2: 数据库承诺（公开，与 SP 无关）                                │
│  For each (i, t):                                                    │
│    θ^{i,t} ← PRNG(Y ‖ PK_i ‖ t ‖ "ORRC_SEED")                    │
│    (key, c, π*) ← ORRC.Commit(m^{i,t}, θ^{i,t})                   │
│    sig ← Sign(sk_O, c)                                              │
│  公开发布: {c^{i,t}, π*^{i,t}, sig^{i,t}}                            │
└─────────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────────┐
│  PHASE 3: 指纹承诺（per-SP，不揭示指纹内容）                            │
│  f_c ← HMAC_Y(ID_internal_c)                                        │
│  com_{f_c} ← ρ_c·g + Σ f_c[l]·h[l]                                │
│  Owner 持有: f_c, ρ_c（保密）                                         │
│  SP_c 收到: com_{f_c}（不知道 f_c 具体值）                              │
└─────────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────────┐
│  PHASE 4: 指纹数据库生成与分发                                          │
│  For each (i, t):                                                    │
│    {l_k} ← DeriveIndices(Y, PK_i, t)          [公开给 SP]            │
│    θ̂ ← (PRNG(Y‖...‖"SHAT"), {f_c[l_k]})       [Owner 内部保密]       │
│    (m̂, π̂) ← CLF.OpenFP(key, c, f_c, ρ_c, θ̂)                       │
│  SP_c 收到: M_c(R)={m̂}, {l_k}, {π̂}                                  │
│  SP 验证: CLF.VerifyFP(c, com_{f_c}, m̂, l_k, π̂) = 1                │
└─────────────────────────────────────────────────────────────────────┘
                         ↓（数据泄露后）
┌─────────────────────────────────────────────────────────────────────┐
│  PHASE 5: 归属与审计                                                  │
│  f̂ ← CLF.Extract(Y, {t_mask}, R̄)            [多数投票]              │
│  c* = argmax_c #{l : f̂[l] = f_c[l]}                                │
│  审计：公开 f_{c*}, ρ_{c*} 打开 com_{f_{c*}} + 验证签名链 + 指纹匹配    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 8. 需要建立的安全定理

### Theorem 1：Correctness

若 Owner 诚实执行，则 `VerCommit = 1`，`VerifyFP = 1`，`Extract` 返回 `f̂` 使 `#{f̂[l] = f_c[l]} ≥ D`（高概率）。

**证明**：归约到 ORRC Correctness + Pedersen 完备性 + 大数定律（多数投票收敛）。

---

### Theorem 2：Hiding（数据隐私）

**Entry Hiding**：`c^{i,t}` 不泄露 `m^{i,t}`，归约到 ORRC Hiding（DDH 假设）。

**Fingerprint Hiding**：`com_{f_c}` + `{m̂, π̂}` 联合不泄露 `f_c`，归约到 Pedersen hiding（DDH）+ ORRC IND-LDP-Hiding。

**新证明点**：VBE 的 ZK 性，`π_VBE` 不泄露 f_c 其余位，归约到 Pedersen perfect hiding。

---

### Theorem 3：ε-Entry-Level DP

`{m̂^{i,t}}` 满足 ε-entry-level DP。归约到 ORRC Probabilistic-LDP-Binding + Fingerprinting Theorem 1。

**新证明点**：θ̂ 由 PRNG 推导而非验证者独立选择，不破坏 LDP 保证。依赖 Y 的 PRF 安全性：`PRNG(Y,·)` 对不知 Y 的 SP 与随机 oracle 不可区分，ŝ, {l_k} 对 SP 是均匀随机的。

---

### Theorem 4：Binding

Owner 无法对同一承诺 `c` 为不同 SP 声称不同的 `m`。归约到 ORRC Binding（DL 假设）。

---

### Theorem 5：Fingerprint Binding（新，关键）

```
Fingerprint Binding Game:
  对手 A 让两个 SP c* ≠ c** 都收到有效的 (M(R), π̂)，
  A 赢当且仅当 Extract(R̄) 对两个 SP 的指纹都以高概率匹配
  （即伪造"无辜者"）
```

**证明**：若 A 能伪造，则可对 `com_{f_{c**}}` 打开出假的 f'，与 Pedersen binding（DL 假设）矛盾。

---

### Theorem 6：Attribution Soundness（无辜者保护）

若 SP c** 未泄露数据，则任意 R̄ 使 `Extract(R̄)` 匹配 `f_{c**}` 的概率 ≤ 1/C。

**证明**：归约到 Fingerprinting Theorem 5（鲁棒性）+ ZKP soundness（保证 M_c(R) 是真实 ORRC 扰动输出）。

---

### Theorem 7：Non-repudiation（不可抵赖，全新安全属性）

若审计员验证通过 `(c, sig, π̂_{c*}, R̄)`，则 SP c* 无法声称自己没有收到过 M_{c*}(R)。

**证明**：签名链 EUF-CMA + ZKP Binding。这是 CLF 比两个独立方案**多出来的全新属性**。

---

### 定理依赖关系

```
DDH ────────────────┬──► ORRC Hiding ──────────────► Theorem 2 (Hiding)
                    └──► Pedersen Hiding ────────────► Theorem 2 + 5

DL ─────────────────┬──► ORRC Binding ──────────────► Theorem 4
                    └──► ℓ-col ───────────────────────► Theorem 3 + 6

PRF(Y) ─────────────────────────────────────────────► Theorem 3 (θ̂ 安全)
EUF-CMA + ZKP Soundness ────────────────────────────► Theorem 5 + 7
```

---

## 9. 硕士论文创新点定位

### 9.1 核心创新一句话

> **在 LDP 承诺框架下，将指纹嵌入承诺的验证者种子 θ̂，通过 Pedersen 向量承诺 + VBE 子协议，实现 SP 可验证 ε-DP 保证、匿名指纹嵌入、不可抵赖归属三者并立的新安全目标。**

### 9.2 能力对比表

| 能力 | Fingerprinting alone | ORRC alone | CLF（融合） |
|---|---|---|---|
| SP 可验证 ε-DP 保证 | ✗ | ✓（需公开 θ̂） | ✓（θ̂ 隐藏） |
| 数据泄露可溯源归属 | ✓ | ✗ | ✓ |
| 不可抵赖承诺链 | ✗ | ✓（需公开 θ̂） | ✓ |
| 无辜者保护（形式化 ZKP） | ✗ | — | ✓ |
| 指纹提取不需原始库 | ✗ | — | ✓ |

### 9.3 创新点分级

| 级别 | 内容 | 新颖性 |
|---|---|---|
| **核心** | CLF 原语定义 + VBE 子协议 + Theorem 7（Non-repudiation） | 完全新 |
| **主要** | θ 确定性推导 + PRF 安全下 DP 保证 | 方案级新 |
| **支撑** | 指纹提取不需原始库（利用已承诺的 t_mask） | 工程级改进 |
| **验证** | 真实数据集上 extraction accuracy + 效率基准 | 实验验证 |

### 9.4 ℓ₂ 参数建议

- `ℓ₂ = K`（per-attribute，**推荐**）：ORRC 效率优势充分体现，证明量 `O(N·T·max(ℓ₁,K))`
- `ℓ₂ = 1`（per-bit）：更贴近原始 Fingerprinting，但每条属性需 K 个 ORRC 实例

---

## 10. 最小实现路径（PoC）

```
Step 1: 参数设置
    ℓ₂=1, K=1（单 bit），L=8（简化指纹），ε=ln3（经典 RR，ℓ₁=1）

Step 2: 在 ORRC Rust 代码库追加 VBE 模块
    VBE 只需 2 个 OR-Schnorr 分支（b=0 or b=1）
    约 6 个群元素额外 ZKP 开销 per position

Step 3: ProveHiddenFP = VBE×K + π̂_orrc（调用已有函数）

Step 4: 实现 CLF 各接口
    CommitEntry    (PRNG 替换随机 θ)
    CommitFP       (Pedersen 承诺)
    OpenFP         (包装 OpenLDP + ProveHiddenFP)
    VerifyFP       (调用 VerifyHiddenFP)
    Extract        (重写提取逻辑)

Step 5: 正确性验证
    - VerifyFP=1 on honest execution
    - extraction accuracy (对比原始 Algorithm 2)
    - fingerprint matching (L=128, C=10 SP)

Step 6: 性能基准
    参考 ORRC Table 3，记录 VBE 额外开销
    预期：约 +2~4 个标量乘 per position
```

**实现规模估计**：约 500~800 行 Rust（在 ORRC 基础上追加）。

---

## 11. 附录

### 附录 A：参与方职责

| 参与方 | 持有 | 操作 | 不知道 |
|---|---|---|---|
| **Owner** | Y, sk_O, {key, f_c, ρ_c} | Commit, CommitFP, OpenFP, Extract | — |
| **SP_c** | com_{f_c}, {l_k}, {m̂, π̂} | VerifyFP | f_c, θ̂, Y |
| **审计员** | 公开数据 + Owner 公开的 (f_{c*}, ρ_{c*}) | 验证签名链 + 指纹匹配 | 其他 SP 的指纹 |
| **公众** | {c, π*, sig} | ORRC.VerCommit | m, θ, Y, f_c |

### 附录 B：安全属性继承关系

| 安全属性 | ORRC 原有 | FP 原有 | CLF | 来源 |
|---|---|---|---|---|
| Hiding | ✓ | ✗ | ✓ | 继承 ORRC |
| Binding | ✓ | ✗ | ✓ | 继承 ORRC |
| LDP-Binding | ✓ | 隐式 | ✓ | 继承 ORRC |
| ε-Entry-Level DP | ✓ | ✓ | ✓ | 两者均继承 |
| Traceability | ✗ | ✓ | ✓ | 继承 FP |
| Attribution Soundness | ✗ | ✓（非形式化） | ✓（形式化） | 增强 FP |
| Non-repudiation | ✗ | ✗ | ✓ | **全新** |
| Fingerprint Binding | ✗ | ✗ | ✓ | **全新** |
| SP 可验证 DP | ✗ | ✗ | ✓ | **全新** |

---

*本文档整理自协议设计分析，可作为论文技术方案章节的草稿基础。*
*参考文献：ORRC_IMPLEMENTATION.md + algorithm_analysis.md*
