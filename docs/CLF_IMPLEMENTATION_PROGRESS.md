# CLF 实现进度文档（Committed LDP Fingerprinting）

> **修订优先级（2026-09-07）**：M6/M8 与 §5.4/§8 是当前有效规格；具体后端见 [CLF_HIDDEN_FP_CONSTRUCTION.md](CLF_HIDDEN_FP_CONSTRUCTION.md)。其余历史伪代码中的公开 b、固定证明拼装、性能估计和已证明安全性的表述不作为实施依据。

> 本文档记录在 `database_fingerprint/` 已有 NDSS 2023 指纹方案实现的基础上，
> 结合 `Cryptographic-Commitments-on-Anonymizable-Data/cpp_impl/` 的 ORRC C++ 实现与
> `docs/VF_Print_Protocol_Design.md` 的融合方案设计，落地 **CLF（Committed LDP
> Fingerprinting）** 协议的工程拆解与进度。
>
> 融合方案的三份核心文档：
> - `docs/algorithm_analysis.md` —— NDSS 2023 *Privacy-Preserving Database Fingerprinting* 算法分析（已实现）
> - `docs/VF_Print_Protocol_Design.md` —— 融合方案 CLF 协议设计
> - `Cryptographic-Commitments-on-Anonymizable-Data/docs/ORRC_IMPLEMENTATION.md` —— ORRC 算法规约（已实现）
>
> 原工程规划提出四条约束（M6/M8 的行数与提交预算待具体构造后重估）：**可单独 Commit / 可单独测试 / 不依赖未来代码 / 单 Milestone 新增代码 ≤ 500 行**。

---

## 1. 任务概览

### 1.1 现状基线

| 模块 | 路径 | 状态 | 备注 |
|------|------|------|------|
| NDSS 2023 Fingerprinting（Alg 1/2/3/4） | `database_fingerprint/src/{crypto,fingerprint,privacy}/` | 已实现 | OpenSSL 3，C++17，单测齐全 |
| ORRC（Setup/Commit/Open/OpenLDP + 4 个 ZKP 子协议 + Schnorr 签名） | `Cryptographic-Commitments-on-Anonymizable-Data/cpp_impl/` | 已实现 | libsodium + Ristretto255，C++17，静态库 `liborrc.a` |
| CLF 融合协议 | `schemes/clf/` | **M0–M10 已实现** | 2026-09-09：完整生成、验证、提取、攻击与指控闭环完成，173/173 测试通过 |

### 1.2 CLF 协议原语清单（来自 `VF_Print_Protocol_Design.md` §2）

```
pp                      ← CLF.Setup(λ, ε, Δ, K, L)
(key, c, π*)            ← CLF.CommitEntry(pp, Y, PK_i, t_attr, m)
(f_c, ρ_c, com_{f_c})   ← CLF.CommitFingerprint(pp, Y, ID_c, ε, Δ)
{l_k}                   ← CLF.DeriveIndices(Y, PK_i, t_attr, K, L)
(m̂, π̂_hidden)          ← CLF.OpenFP(pp, key, c, com_{f_c}, f_c, ρ_c, ID_c, pos)
b                       ← CLF.VerifyFP(pp, c, com_{f_c}, m̂, π̂_hidden, {l_k})
f̂                      ← CLF.Extract(Y, {c^{i,t}, t_mask^{i,t}}, R̄, {pos^{i,t}})
```

外加一个全新子协议（核心创新）：

```
R_select(com_f, indices; f, rho, b)  // M8 内部隐藏关系，不公开 b
```

### 1.3 拆解原则

- **底层优先**：先 vendor ORRC，再依次堆叠 Setup → 承诺层 → 推导层 → VBE → 开放与验证 → 提取。
- **每 Milestone 自包含**：每个 MS 产出一个或多个 `.h/.cpp` 配套测试文件，不引用后续 MS 的符号。
- **测试可独立运行**：每个 MS 的测试单独加入 `test_runner.cpp`，且能在只有本 MS 及以前代码时编译通过。
- **≤ 500 行/MS**：每 MS 新增代码（含头文件、实现、测试）严格控制在 500 行内。

---

## 2. Milestone 总览

| MS # | 标题 | 主要交付 | 预估行数 | 上游依赖 | 测试入口 |
|------|------|----------|----------|----------|----------|
| **M0** | Vendor ORRC + 构建系统 | `third_party/orrc/`、`CMakeLists.txt`/`Makefile` 接入 libsodium；ORRC smoke 测试 | ~200 | — | `test_orrc_smoke.cpp` |
| **M1** | CLF 类型与参数推导 | `src/clf/types.h`、`src/clf/params.{h,cpp}`；K、ℓ₁、p 公式 | ~500 | M0 | `test_clf_params.cpp` |
| **M2** | CLF.Setup | `src/clf/setup.{h,cpp}`；扩展 ORRC `Set` 加 L 个 Pedersen 生成元 | ~300 | M1 | `test_clf_setup.cpp` |
| **M3** | CLF.CommitEntry（确定性 θ） | `src/clf/commit_entry.{h,cpp}`；θ 由 Y 推导，复用 `ORRC.commit` | ~400 | M2 | `test_clf_commit_entry.cpp` |
| **M4** | CLF.CommitFingerprint（Pedersen 向量承诺） | `src/clf/commit_fingerprint.{h,cpp}`；`com_{f_c} = ρ·g + Σ f_c[l]·h_fp[l]` | ~400 | M2 | `test_clf_commit_fingerprint.cpp` |
| **M5** | CLF.DeriveIndices | `src/clf/derive_indices.{h,cpp}`；公开 `{l_k}` 推导 | ~250 | M1 | `test_clf_derive_indices.cpp` |
| **M6** | 隐藏取位关系（联合证明内部） | v1 联合证明的取位、bitness 与共享承诺约束 | ~500 | M4 | `test_clf_vbe.cpp` |
| **M7** | CLF.OpenFP（包装 ORRC.OpenLDP） | `src/clf/open_fp.{h,cpp}`；θ̂ 隐藏 + 调用 `ORRC.openldp` | ~400 | M3, M4, M5 | `test_clf_open_fp.cpp` |
| **M8** | ProveHiddenFP / VerifyHiddenFP | `src/clf/hidden_fp.{h,cpp}`；隐藏取位与 ORRC 打开关系的联合证明 | ~500 | M6, M7 | `test_clf_hidden_fp.cpp` |
| **M9** | CLF.Extract（不需原始库的指纹提取） | `src/clf/extract.{h,cpp}`；用已承诺 `t_mask` 恢复 | ~500 | M3, M5 | `test_clf_extract.cpp` |
| **M10** | 端到端集成 | `tests/test_clf_e2e.cpp`；多 SP 泄露→溯源全链路 | ~350 | M8, M9 | `test_clf_e2e.cpp` |

**原估计**：~4350 行，11 个独立提交；M6/M8 修订后不再承诺该成本，v1 已给出证明大小，代码与耗时仍待实现测量。

### 2.1 依赖关系图

```mermaid
flowchart TD
  M0[M0: Vendor ORRC]
  M1[M1: CLF Types & Params]
  M2[M2: CLF.Setup]
  M3[M3: CLF.CommitEntry]
  M4[M4: CLF.CommitFingerprint<br/>Pedersen]
  M5[M5: CLF.DeriveIndices]
  M6[M6: VBE ZKP<br/>core innovation]
  M7[M7: CLF.OpenFP]
  M8[M8: ProveHiddenFP / VerifyHiddenFP]
  M9[M9: CLF.Extract]
  M10[M10: End-to-End Integration]

  M0 --> M1
  M1 --> M2
  M2 --> M3
  M2 --> M4
  M1 --> M5
  M4 --> M6
  M3 --> M7
  M4 --> M7
  M5 --> M7
  M6 --> M8
  M7 --> M8
  M3 --> M9
  M5 --> M9
  M8 --> M10
  M9 --> M10
```

---

## 3. 各 Milestone 详细规格

### Milestone 0 — Vendor ORRC + 构建系统接入

**目标**：使 `database_fingerprint` 工程能在自己的构建中调用 ORRC C++ API，为后续 CLF 模块提供底层群运算、`Set`、`Commit`、`OpenLDP` 等基础能力。

**交付内容**：
1. 将 `Cryptographic-Commitments-on-Anonymizable-Data/cpp_impl/{include,src}` 复制（或通过子目录软链）到 `database_fingerprint/third_party/orrc/`。
2. 修改 `database_fingerprint/CMakeLists.txt`：
   - `find_package(PkgConfig)` / 手动查找 libsodium（参照 `cpp_impl/CMakeLists.txt`）。
   - 新增 `add_library(orrc STATIC third_party/orrc/src/{scalar,point,crypto,commitscheme}.cpp)`。
   - `target_include_directories(orrc PUBLIC third_party/orrc/include ${SODIUM_INCLUDE_DIRS})`。
   - `target_link_libraries(database_fingerprint PRIVATE orrc)` 及 `benchmark` 目标。
3. 同步更新 `Makefile`（增加 libsodium CFLAGS/LDFLAGS）。
4. 新增 `tests/test_orrc_smoke.cpp`：调用 `orrc::setup(2,2)` → `commit` → `ver_commit` → `openldp` → `ver_openldp`，确保 ORRC 在 `database_fingerprint` 构建上下文中可用。

**约束验证**：
- ✅ 单独 Commit：仅含 `third_party/orrc/`、构建文件、smoke 测试。
- ✅ 单独测试：`test_orrc_smoke.cpp` 独立运行；ORRC 已有 `test_orrc.cpp` 仍可独立构建。
- ✅ 不依赖未来代码：仅依赖外部 libsodium + 现有 ORRC 源码。
- ✅ ≤ 500 行：构建脚本改动 ~80 行，smoke 测试 ~120 行。

**验收测试**：
```cpp
// test_orrc_smoke.cpp 核心
orrc::Set set = orrc::setup(4, 4);
auto theta = std::vector<std::vector<uint8_t>>{orrc::rand_bitstring(4), orrc::rand_bitstring(4)};
auto m = orrc::rand_bitstring(4);
orrc::CommitResult cr = orrc::commit(set, m, theta);
ASSERT_TRUE(orrc::ver_commit(set, cr.c, cr.proof));
orrc::OpenLDPResult r = orrc::openldp(set, cr.k, cr.c, theta);
ASSERT_TRUE(orrc::ver_openldp(set, cr.c, r.hat_m, r.vec_h, r.vec_y_p, r.proof, theta));
```

---

### Milestone 1 — CLF 类型与参数推导

**目标**：定义 CLF 全部数据结构，并实现论文 / ORRC 文档要求的参数公式，作为后续模块的"公共词汇表"。

**交付内容**：

`src/clf/types.h`：
```cpp
namespace clf {

// CLF 参数（融合 ε、Δ 与 ORRC ℓ₁/ℓ₂、FP K/L）
struct CLFParams {
    double  epsilon;        // ε > 0，与 FP 一致
    int32_t sensitivity;    // Δ
    int     K;              // 指纹 LSB 数 = ⌈log₂ Δ⌉ + 1
    int     L;              // 指纹位串长度（默认 128）
    std::size_t ell1;       // ORRC 前缀段长度
    std::size_t ell2;       // ORRC 扰动段长度（= K，per VF_Print §9.4 推荐）
    double  p;              // FP 翻转概率 = 1/(exp(ε/K)+1)
    int     C;              // SP 数量上限
    int     D;              // 指控阈值（复用 FingerprintParams::compute_detection_threshold）
};

// 公共参数：ORRC Set + L 个 Pedersen 生成元
struct CLFPublicSetup {
    orrc::Set   orrc_set;            // 包含 gen, g_, f_, h_, ℓ₁, ℓ₂
    std::vector<orrc::Point> h_fp;   // 长度 L：fingerprint Pedersen 生成元
    CLFParams   params;
};

// 数据库持有者状态
struct OwnerState {
    std::vector<uint8_t> Y;     // 主密钥
    orrc::Scalar         sk_O; // 签名私钥
    orrc::Point          pk_O; // 签名公钥
};

// 单条目承诺（per (i, t)）
struct EntryCommitment {
    orrc::Commit                       c;
    orrc::ZeroKnowledgeProofCommit     pi_star;
    orrc::Signature                    sig;
    // 内部使用：θ = (s, t_mask) 由 Y 确定性推导，不对外公开
    std::vector<uint8_t>               s;        // ℓ₁ 位
    std::vector<uint8_t>               t_mask;   // ℓ₂ = K 位
};

// SP 指纹承诺
struct FingerprintCommitment {
    orrc::Point   com_f;        // com_{f_c} = ρ_c·gen + Σ f_c[l]·h_fp[l]
    orrc::Scalar  rho_c;        // Pedersen 盲化因子（owner 私有）
    Fingerprint   f_c;          // 指纹（owner 私有）
    std::string   id_internal;  // 内部 ID
};

// OpenFP / VerifyFP 输出
struct OpenFPResult {
    std::vector<uint8_t>                hat_m;        // ℓ₂ 位扰动输出
    std::vector<orrc::Point>            vec_h;        // ORRC OpenLDP 辅助点
    std::vector<orrc::Point>            vec_y_p;
    orrc::ZeroKnowledgeProofOpenLDP     pi_orrc;      // ORRC 主体证明
    std::vector<orrc::ZeroKnowledgeProofA> pi_vbe;   // VBE×K（M8 填充，M7 占位）
    // γ / ŝ 一致性证明（M8 填充）
};

} // namespace clf
```

`src/clf/params.h/.cpp`：实现 5 个纯函数：
```cpp
int       compute_K_from_delta(int32_t delta);                          // ⌈log₂ Δ⌉ + 1
double    compute_p_from_epsilon_K(double eps, int K);                  // 1/(exp(ε/K)+1)
std::size_t compute_ell1_from_eps_l2(double eps, std::size_t ell2);    // ⌈log₂((2^ℓ₂+e^ε−1)/(e^ε−1))⌉
CLFParams  clf_params_from_paper(double eps, int32_t delta, int C,
                                  int L = Fingerprint::LENGTH_BITS,
                                  std::size_t ell2_override = 0);       // 一站式构造
int       compute_detection_threshold(int L, int C);                    // 复用 FingerprintParams
```

**约束验证**：
- ✅ 单独 Commit：只新增 `src/clf/`，不修改既有源文件。
- ✅ 单独测试：`test_clf_params.cpp` 检验 `compute_K_from_delta(3)==3`、`compute_p_from_epsilon_K(ln3, 1)==0.25`、`compute_ell1_from_eps_l2(ln3, 1)==1` 等。
- ✅ 不依赖未来代码：`types.h` 引用 `orrc::` 头（M0）与 `Fingerprint`（既有）。
- ✅ ≤ 500 行：`types.h` ~150，`params.{h,cpp}` ~120，测试 ~150 ≈ 420 行。

**验收测试要点**：
- `compute_K_from_delta(15) == 5` （K = ⌈log₂ Δ⌉ + 1 = ⌈log₂ 15⌉ + 1 = 5）
- `compute_p_from_epsilon_K(ln(3), 1)` 与 `0.25` 误差 < 1e-9 （经典 Warner RR：p = 1/(e^ε + 1) = 1/4）
- `clf_params_from_paper(ln(3), 15, 10)` 输出 `K=5, p≈0.4453, ell2=5, ell1=5` （ℓ₁ = ⌈log₂((2^5+e^ε−1)/(e^ε−1))⌉ = ⌈log₂ 17⌉ = 5）
- `CLFPublicSetup`、`OwnerState` 等结构可默认构造、值拷贝

---

### Milestone 2 — CLF.Setup

**目标**：实现 `clf::setup(CLFParams) → CLFPublicSetup`，在 ORRC Setup 基础上追加 L 个独立 Pedersen 生成元。

**交付内容**：

`src/clf/setup.h`：
```cpp
namespace clf {
CLFPublicSetup setup(const CLFParams& params);
CLFPublicSetup setup_from_seed(const CLFParams& params, uint64_t seed);  // 可复现版本
}
```

`src/clf/setup.cpp`：
- 调用 `orrc::setup(params.ell1, params.ell2)` 生成 ORRC 基本参数。
- 通过 `orrc::rand_element()` 生成 L 个 `h_fp[l]`，约束 `h_fp[l] != Identity()` 且 `h_fp[l] != orrc_set.gen`。
- 可复现版本 `setup_from_seed` 使用确定性的 `orrc::Point::from_hash(SHAKE128(seed, l))` 替代 `rand_element`。

**约束验证**：
- ✅ 单独 Commit：仅 `setup.{h,cpp}`。
- ✅ 单独测试：`test_clf_setup.cpp` 检查 `h_fp.size() == L`、所有元素 `is_valid() && !is_identity()`、`orrc_set.l1 == ell1`。
- ✅ 不依赖未来代码：仅依赖 M1 类型与 M0 ORRC API。
- ✅ ≤ 500 行：头 ~30，实现 ~100，测试 ~150 ≈ 280 行。

**验收测试**：
```cpp
auto pp = clf::setup(params);
ASSERT_EQ(pp.h_fp.size(), params.L);
for (auto& h : pp.h_fp) {
  ASSERT_TRUE(h.is_valid());
  ASSERT_FALSE(h.is_identity());
}
ASSERT_EQ(pp.orrc_set.l1, params.ell1);
ASSERT_EQ(pp.orrc_set.l2, params.ell2);
// 可复现性
auto pp2 = clf::setup_from_seed(params, 42);
auto pp3 = clf::setup_from_seed(params, 42);
ASSERT_EQ(pp2.orrc_set, pp3.orrc_set);
ASSERT_EQ(pp2.h_fp, pp3.h_fp);
```

---

### Milestone 3 — CLF.CommitEntry（确定性 θ 推导）

**目标**：用 `Y || PK_i || t_attr || "ORRC_SEED"` 推导 ORRC 的 θ = (s, t_mask)，取代 ORRC 自身的随机采样，使承诺值与 SP 无关、可公开发布。

**交付内容**：

`src/clf/commit_entry.h`：
```cpp
namespace clf {

// 确定性推导 ORRC 种子
orrc::Bytes32 derive_raw_seed(const std::vector<uint8_t>& Y,
                                uint64_t pk_i, uint16_t t_attr);

// 拆分 raw_seed → (s, t_mask)，长度分别为 ℓ₁ 与 ℓ₂
std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
derive_theta(const CLFParams& params,
             const std::vector<uint8_t>& Y,
             uint64_t pk_i, uint16_t t_attr);

// 对单条目 (PK_i, t_attr, m) 执行 ORRC.Commit
EntryCommitment commit_entry(const CLFPublicSetup& pp,
                              const std::vector<uint8_t>& Y,
                              const orrc::Scalar& sk_O, const orrc::Point& pk_O,
                              uint64_t pk_i, uint16_t t_attr,
                              const std::vector<uint8_t>& m);

// 任意第三方均可验证 EntryCommitment 的承诺与签名
bool verify_entry(const CLFPublicSetup& pp, const orrc::Point& pk_O,
                  const EntryCommitment& ec);
}
```

`src/clf/commit_entry.cpp`：
- `derive_raw_seed`：`HMAC_SHA256(key=Y, msg=uint64_be(pk_i) || uint16_be(t_attr) || "ORRC_SEED")`。
- `derive_theta`：取 raw_seed 前 ℓ₁ bit 为 s（按 bit 拆分），后续 ℓ₂ bit 为 t_mask。
- `commit_entry`：构造 `theta = {s, t_mask}`，调用 `orrc::commit(pp.orrc_set, m, theta)`，再用 `orrc::sign(c, gen, pk_O, sk_O)` 生成签名。
- `verify_entry`：`orrc::ver_commit(pp.orrc_set, ec.c, ec.pi_star) && orrc::ver(ec.c, pp.orrc_set.gen, pk_O, ec.sig)`。

**约束验证**：
- ✅ 单独 Commit：仅 `commit_entry.{h,cpp}`。
- ✅ 单独测试：包含 5 个测试（确定性、VerCommit 通过、签名验证通过、不同 Y 不同 θ、不同 PK 不同 θ）。
- ✅ 不依赖未来代码：仅依赖 M0/M1/M2。
- ✅ ≤ 500 行：头 ~50，实现 ~180，测试 ~170 ≈ 400 行。

**验收测试**：
```cpp
auto theta1 = clf::derive_theta(params, Y, 1234, 5);
auto theta2 = clf::derive_theta(params, Y, 1234, 5);
ASSERT_EQ(theta1, theta2);  // 确定性

auto ec = clf::commit_entry(pp, Y, sk_O, pk_O, 1234, 5, m);
ASSERT_TRUE(clf::verify_entry(pp, pk_O, ec));

// 不同 Y → 不同 θ
auto Y2 = std::vector<uint8_t>(Y.begin(), Y.end()); Y2[0] ^= 0xff;
auto theta3 = clf::derive_theta(params, Y2, 1234, 5);
ASSERT_NE(theta1, theta3);
```

---

### Milestone 4 — CLF.CommitFingerprint（Pedersen 向量承诺）

**目标**：将 L 位指纹 `f_c` 用 Pedersen 向量承诺隐藏，对外发布 `com_{f_c}`，只有 owner 持有 `(f_c, ρ_c)`。

**交付内容**：

`src/clf/commit_fingerprint.h`：
```cpp
namespace clf {

// 复用既有 FingerprintGenerator 得到 f_c = HMAC_Y(ID_internal)
// 此处只关心 Pedersen 承诺的构造与打开
FingerprintCommitment commit_fingerprint(const CLFPublicSetup& pp,
                                            const Fingerprint& f_c,
                                            const std::string& id_internal);

// 用 rho_c 重新构造 com_f（验证等式）
bool verify_fingerprint_commitment(const CLFPublicSetup& pp,
                                     const FingerprintCommitment& com);

// 打开承诺（审计阶段公开 f_c 与 rho_c）
bool open_fingerprint_commitment(const CLFPublicSetup& pp,
                                   const orrc::Point& com_f,
                                   const Fingerprint& f_c,
                                   const orrc::Scalar& rho_c);
}
```

`src/clf/commit_fingerprint.cpp`：
- `commit_fingerprint`：
  - `rho_c = orrc::Scalar::random()`
  - `com_f = rho_c * orrc_set.gen + Σ_{l=0..L-1} f_c.get_bit(l) * h_fp[l]`
  - 返回 `{com_f, rho_c, f_c, id_internal}`
- `verify_fingerprint_commitment`：重新求和比对（owner 自检用）。
- `open_fingerprint_commitment`：第三方拿到 `(f_c, ρ_c)` 后重建 `com_f'` 与公布值比对。

**约束验证**：
- ✅ 单独 Commit：仅 `commit_fingerprint.{h,cpp}`。
- ✅ 单独测试：包含 binding（不同 f → 不同 com，w.h.p.）、hiding（com 不暴露 f）、加法同态（两指纹承诺之和等于"和指纹"承诺 + 盲化因子之和）。
- ✅ 不依赖未来代码：依赖 M0/M1/M2 + 既有 `Fingerprint`。
- ✅ ≤ 500 行：头 ~40，实现 ~160，测试 ~200 ≈ 400 行。

**验收测试**：
```cpp
Fingerprint f1; f1.set_bit(0, 1);  // 1000...0
Fingerprint f2; f2.set_bit(0, 0);  // 0000...0

auto c1 = clf::commit_fingerprint(pp, f1, "ID1");
auto c2 = clf::commit_fingerprint(pp, f2, "ID2");
ASSERT_NE(c1.com_f, c2.com_f);                  // binding
ASSERT_TRUE(clf::open_fingerprint_commitment(pp, c1.com_f, c1.f_c, c1.rho_c));

// Hiding: 随机第三方无法从 com_f 区分 f1 还是 f2
// （实现为：模拟生成 100 个随机 f，统计 com_f 在两者中均匀分布）
```

---

### Milestone 5 — CLF.DeriveIndices（公开指纹位索引推导）

**目标**：根据 `(Y, PK_i, t_attr, K, L)` 确定性地推导 K 个指纹位索引 `{l_k}_{k=0..K-1}`。SP 收到此公开索引集但无法自行计算（缺 Y）。

**交付内容**：

`src/clf/derive_indices.h`：
```cpp
namespace clf {
std::vector<int> derive_indices(const std::vector<uint8_t>& Y,
                                  uint64_t pk_i, uint16_t t_attr,
                                  int K, int L);
}
```

`src/clf/derive_indices.cpp`：
- 对 `k ∈ [0, K)`：
  - `seed_k = HMAC_SHA256(key=Y, msg=uint64_be(pk_i) || uint16_be(t_attr) || uint8(k) || "INDEX")`
  - 取 `seed_k` 前 4 字节（大端）`u3_k`
  - `l_k = u3_k mod L`
- 返回 `{l_0, ..., l_{K-1}}`。

**约束验证**：
- ✅ 单独 Commit：仅 `derive_indices.{h,cpp}`。
- ✅ 单独测试：确定性、`l_k ∈ [0, L)`、不同 (PK, t) 给出不同的索引分布、统计均匀性（对 N=1000 条位置，索引直方图趋于均匀）。
- ✅ 不依赖未来代码：仅依赖 OpenSSL（既有）+ M1。
- ✅ ≤ 500 行：头 ~20，实现 ~80，测试 ~150 ≈ 250 行。

**验收测试**：
```cpp
auto idx1 = clf::derive_indices(Y, 1234, 5, K=4, L=128);
auto idx2 = clf::derive_indices(Y, 1234, 5, K=4, L=128);
ASSERT_EQ(idx1, idx2);
ASSERT_EQ(idx1.size(), 4);
for (int l : idx1) ASSERT_GE(l, 0) && ASSERT_LT(l, 128);

// 均匀性测试
std::array<int, 128> hist{0};
for (uint64_t pk = 0; pk < 10000; ++pk)
  for (auto l : clf::derive_indices(Y, pk, 0, 4, 128)) hist[l]++;
// 检查 max/min 比率 < 2.0
```

---

### Milestone 6 — 隐藏取位关系（VBE，2026-09-07 修订）

**状态**：隐藏取位、bitness 和共享见证已在 `hidden_fp.cpp` 中实现并通过真实群测试；作为联合证明内部模块完成，不再建立独立公开 b 的 API。正式安全证明仍待补充。本节与 M8 是当前有效规格，替代原公开 `b` 的 VBE 方案；其余章节中旧类型及成本估计只作历史规划参考。

**目标**：证明选中的指纹位与指纹承诺一致，同时连选中的位也不向 SP 泄露。

```text
公开输入：pp, com_f, indices = [l_0, ..., l_(K-1)]
秘密见证：f ∈ {0,1}^L, rho ∈ Z_q, b ∈ {0,1}^K
R_select:
    com_f = rho·G + Σ_l f[l]·h_fp[l]
    对所有 k：b[k] = f[indices[k]]
```

这里的 `b` 是 M8 联合证明内部的秘密变量，不是验证接口参数，也不是可从证明中恢复的“声明值”。必须约束全部 f[l] 的 bitness，且重复索引必须引用同一 f[l]。

**实现边界**：
- VBE 是联合关系中的逻辑子关系，不预设独立 `VBEProof`、`verify_vbe(..., int b, ...)` 或 K 份可独立验证的证明。
- M6 的 b 必须与 M8 中构造 gamma 的 b 为同一见证变量。若后端拆分证明，需给出隐藏承诺及相等性证明的具体组合构造与安全论证；仅使用相同挑战哈希不等于绑定了见证。
- 不预设复用 `ZeroKnowledgeProofA`。原 ORRC 证明类型不能仅换 prehash 就自动证明新的多见证关系。
- M4 的指纹向量承诺及群运算可以保留。新增群元素、证明格式和复杂度由具体后端决定，撤回“两个分支、固定少量群元素、≤500 行即可实现”的保证。

**设计验收**：公开输入不含 b/f/rho；定义 bitness、索引范围、长度检查；明确见证如何与 M8 共享。完成这些仅表示规格完成，不表示零知识性或可靠性已证明。

**后续实现验收**：诚实关系成立；错误取位、非 bit 系数、越界索引与重复索引不一致被拒绝。恶意证明测试不能只依赖 prover 入口断言。ZK 需要针对公开 transcript 的模拟论证，不能由两份合法证明都通过推出。

---
### Milestone 7 — CLF.OpenFP（包装 ORRC.OpenLDP）

**状态（2026-09-09）**：✅ 已完成并接入 M8。`clf::open_fp` 构造隐藏的 `θ̂ = (ŝ, t̂)`，其中 `ŝ` 由 Y 通过 `SHAT` 域分隔 HMAC 推导、`t̂[k] = f_c[l_k]`；内部调用 `ORRC.openldp` 计算 `m̂` 并自检，最终输出 M8 的公开语句、联合证明和可信发布摘要。旧的 `pi_orrc + pi_vbe` 占位输出不再作为 SP 验证接口。

**交付内容**：

`src/clf/open_fp.h`：
```cpp
namespace clf {

std::vector<uint8_t> derive_s_hat(const CLFParams& params,
                                  const std::vector<uint8_t>& Y,
                                  uint64_t pk_i, uint16_t t_attr);

struct OpenFPArtifacts {
    HiddenFPStatement statement;
    HiddenFPProofV1 proof;
    HiddenFPExpectedRelease release;
};

OpenFPArtifacts open_fp(const CLFPublicSetup& pp,
                        const std::vector<uint8_t>& Y,
                        const orrc::Point& owner_pk,
                        const EntryCommitment& entry,
                        const FingerprintCommitment& fingerprint,
                        const HiddenFPContext& context);
}
```

`src/clf/open_fp.cpp`：
- 调用 `clf::derive_indices(Y, pk_i, t_attr, K, L)` 得到 `{l_k}`。
- `ŝ = derive_raw_seed(Y, pk_i, t_attr, "SHAT")` 截前 ℓ₁ bit。
- `t̂[k] = f_c.get_bit(l_k)` for `k ∈ [0, ℓ₂)`。
- 构造 `hat_theta = {ŝ_bytes, t̂_bytes}`，调用 `orrc::openldp(pp.orrc_set, key, c, hat_theta)`。
- 使用 M3 的 `entry.key` 和 `entry.c` 调用 `orrc::openldp`，并在 Owner 侧用完整 `θ̂` 自检 ORRC 输出。
- 组装不含 Y、key、ŝ、t̂、f_c、ρ_c 的 `HiddenFPStatement`，调用 `prove_hidden_fp_v1`。
- 返回 `OpenFPArtifacts{statement, proof, release}`；`release` 必须经独立认证渠道交给验证者。

**约束验证**：
- ✅ `test_clf_open_fp.cpp` 精确验证 `SHAT` 编码及 LSB-first 拆位。
- ✅ K=1/K=5 端到端生成，并由 `verify_fp` 验证联合证明和可信摘要。
- ✅ 根据 `ŝ == s` 验证直通分支 `m̂=m`，否则验证扰动分支 `m̂=t_mask XOR t̂`。
- ✅ 拒绝错误上下文派生状态、错误 ORRC key、错误指纹承诺 opening 和错误 Owner 公钥。
- ⚠️ 当前联合关系仍把 `ŝ` 当秘密见证，但不在证明内验证 `ŝ = HMAC_Y(..., "SHAT")`；这与 Y 不公开的设计边界一致，需要另行定义可验证 PRF 或可信 Owner 行为假设。

**验收测试**：
```cpp
auto ec = clf::commit_entry(pp, Y, sk_O, pk_O, 1234, 5, m);
auto fc = clf::commit_fingerprint(pp, f_c, "ID_c");
clf::HiddenFPContext ctx{1, "params-v1", "dataset-v1", "SP-c", "batch-1", 1234, 5};
auto open = clf::open_fp(pp, Y, pk_O, ec, fc, ctx);
ASSERT_TRUE(clf::verify_fp(open.release, open.statement, open.proof));
```

---

### Milestone 8 — HiddenFP 联合证明（2026-09-07 修订）

**状态**：[v1 构造](CLF_HIDDEN_FP_CONSTRUCTION.md)的真实群后端、Proof 编解码、ORRC/签名前置校验和外部可信发布摘要核对已实现，并已接入 M7 生成、M9 提取及 M10 完整测试链路；完整 C++ 测试 173/173 通过。完整安全定理与认证记录传输/存储仍未完成。

#### M8.1 输入与信任边界

```text
公开语句 X = (ctx, pp, pk_O, c, pi_star, sig, com_f, m_hat, indices)
秘密见证 W = (x, f, rho, s_hat, b)
ctx = (协议版本, 参数集标识, 数据集版本, SP 标识, 发布批次, PK_i, t_attr)
```

- `x` 是 M3 保存的 ORRC 私钥；`f/rho` 来自 M4；`s_hat` 由 Owner 的 SHAT 派生；`b[k]=f[indices[k]]`。
- SP 只接收 X 和联合证明，不接收 Y、x、s、t_mask、f、rho、s_hat、b，也不能收到包含这些字段的 Owner 内部结构。现有 `EntryCommitment` / `FingerprintCommitment` 是内部状态，不能整体序列化发送。
- SP 必须将 ctx、参数及 `com_f` 与预期发布记录核对；哈希绑定上下文不自动证明 SP 身份或收件事实。需要事先认证 `(ctx, com_f, c)` 的关联；M3 现有只对 c 的签名不足以认证该关联。
- indices 是公开标签，须校验长度 K 和范围 [0,L)。本关系不证明它们来自某个 Y。

#### M8.2 联合关系

以下使用 Ristretto255 加法记号，与 vendored ORRC 的 `ver_openldp` 聚合方式对齐。所有输入点需合法，所有形状需匹配，固定 `ell2=K`。

公开计算：

```text
G      = pp.orrc_set.gen
A1     = Σ_j c.a1[j]
A2     = Σ_k c.a2[k]
alpha2 = Σ_k pp.orrc_set.f_[m_hat[k]][k]
beta   = Σ_k (m_hat[k] == 0 ? c.b0[k] : c.b1[k])
```

秘密关系内计算（不直接公开）：

```text
alpha1 = Σ_j pp.orrc_set.g_[s_hat[j]][j]
gamma  = Σ_k pp.orrc_set.h_[b[k]][k]

R_HiddenFP(X,W):
    x ∈ Z_q 且 c.pk = x·G
    f ∈ {0,1}^L，b ∈ {0,1}^K，s_hat ∈ {0,1}^ell1
    com_f = rho·G + Σ_l f[l]·h_fp[l]
    对所有 k：b[k] = f[indices[k]]
    且以下两个分支之一成立：
      保留分支：A1 = x·alpha1 且 A2 = x·alpha2
      扰动分支：A1 ≠ x·alpha1 且 beta = x·gamma
```

`m_hat` 是公开 K-bit 串，在计算前检查 bitness。这里的同一个 x 必须贯穿公钥和分支方程，同一个 b 必须贯穿取位与 gamma。分支选择也应隐藏。不等式必须由后端可靠地约束，不能省略或用 prover 自检替代。

公开前置验证为 `ORRC.VerCommit(c, pi_star)=1`、Owner 对 c 的签名有效，以及上述上下文登记核对。联合证明把取位关系与 ORRC 的打开关系放在同一语句内，不需要从旧 `pi_orrc` 中“恢复 t_hat”。

**防泄露要求**：不能以公开 alpha1/gamma 替代公开种子；当 K 或 ell1 较小时，未盲化聚合点可能被枚举候选位串识别。若后端需要辅助承诺，必须盲化并证明其与隐藏见证一致。旧 `vec_h/vec_y_p/pi_orrc` 是否可安全复用须分析完整 transcript，不能默认发送。

#### M8.3 抽象接口与验证顺序

```text
proof ← ProveHiddenFP(X, W)
accept ← VerifyFP(expected_context, X, proof)

VerifyFP:
    检查版本、参数、长度、bitness、索引与点编码
    核对 expected_context 及认证发布记录中的承诺关联
    验证 pi_star 与 Owner 签名
    验证针对完整 X 的 R_HiddenFP 联合零知识知识证明
```

接口是语义规格，不是新后端已实现的声明。证明后端必须说明挑战/语句绑定方式；使用 Fiat–Shamir 时，域标签及完整规范编码 X 均应纳入 transcript。不能直接把现有 `verify_openldp` 当作隐藏参数验证器，也不再固定 `HiddenFPProof = pi_orrc + pi_vbe + pi_gamma + pi_shat`。

#### M8.4 证明范围与待解决安全问题

1. **本关系证明生成关系一致性，不独自证明 epsilon-LDP**。当前没有约束 Y 的采样、SHAT/索引派生或指纹 ID 筛选。即使证明 PRF 求值正确，也不证明 Owner 诚实随机选密钥且未进行筛选。
2. **第一阶段 PoC 模型**：Owner 诚实采样并按协议派生，SP 可观察公开索引并修改收到的数据；多 SP 联合观察必须另行分析共享掩码、共享分支和指纹差分。PRF 替换至多支持计算性隐私论证，不能直接宣称信息论 epsilon-LDP。
3. **完整隐私定义待补**：明确邻接关系、公开高位与主键是否视为固定信息、单次/多次发布以及全部证明和元数据的联合视图。证明 ZK 只限制证明增加的泄露，不会自动隐藏输出自身泄露的指纹信息。
4. **恶意 Owner 模型待补**：需决定独立随机贡献/可验证随机来源及筛选限制，再相应修改关系。当前不能声称防栽赃、分布不可操纵或 SP 收件不可抵赖。
5. **审计待补**：公开掩码的真实性必须关联到原承诺；事后由 Owner 对任意掩码签名不足以证明该关联。公开共享掩码对其他 SP 指纹的影响也需分析。

#### M8.5 验收与实现准入

- 先给出具体后端及对上述关系的编码，说明知识可靠性、零知识性、隐藏分支、不等式与跨子关系见证绑定。
- 测试覆盖诚实输入、篡改输出/承诺/索引/上下文、跨 SP/条目拼接、错误秘密位、非 bit 见证、错误分支及非法编码；替换产生相同语义关系的等价值不应被错误要求必然拒绝。
- SP 集成测试仅持有公开输入与证明；检查日志与序列化不含秘密字段。此检查不能替代 ZK 证明。
- 建立单条目证明大小、证明时间、验证时间基线后，再确定实现行数与性能预算。v1 格式已在构造文档固定，按实际实现新增类型，不沿用旧占位结构。

---
### Milestone 9 — CLF.Extract（不需原始库的指纹提取）

**状态（2026-09-09）**：✅ 已完成。`clf::extract` 仅依赖审计阶段打开的 `θ=(s,t_mask)`、Owner 密钥 Y 与泄露库 R̄，通过多数投票恢复 `f̂`，不需要原始 R。`t_mask` 不是公开承诺 `c` 的字段；当前实现由 Owner 提供 opening，并用 Y 对 `(PK_i,t_attr)` 重新派生 θ 进行一致性核对。

**交付内容**：

`src/clf/extract.h`：
```cpp
namespace clf {

struct ExtractEntry {
    uint64_t primary_key;
    uint16_t attribute;
    std::vector<uint8_t> s;
    std::vector<uint8_t> t_mask;
};

struct CLFExtractionResult {
    Fingerprint extracted_fp;
    std::vector<int> c0, c1;
    std::vector<int> uncovered_indices, tied_indices;
    int num_entries_processed, num_positions_processed;
};

CLFExtractionResult extract(const CLFPublicSetup& pp,
                            const std::vector<uint8_t>& Y,
                            const std::vector<ExtractEntry>& entries,
                            const RelationalDatabase& leaked_db);

// 与 FingerprintExtractor::identify_traitor 接口一致
std::pair<int, int> identify_traitor(const Fingerprint& f_hat,
                                       const std::vector<Fingerprint>& sp_fingerprints,
                                       int D);
}
```

`src/clf/extract.cpp`：
- 按显式 `(primary_key, attribute)` 将审计 opening 与泄露行匹配；拒绝重复主键与重复审计位置。
- 对每条匹配且非 NULL、允许指纹的属性：
  - 重算 `θ = derive_theta(pp.params,Y,PK_i,t_attr)` 并核对 `(s,t_mask)`。
  - 重算 `ŝ = derive_s_hat(...)`；若 `s == ŝ`，这是直通分支，不投票。
  - `idx = derive_indices(Y, PK_i, t_attr, K, L)`
  - 对每个 k：
    - `r̄_bit = (leaked_attr_value >> k) & 1`，其中 k 为 0-indexed
    - `recovered = r̄_bit ^ t_mask[k]`
    - `c0[idx[k]] += (recovered == 0)`，`c1[idx[k]] += (recovered == 1)`
- 多数投票：`f̂[l] = (c1[l] > c0[l]) ? 1 : 0`；无覆盖与平票均回退为 0，并分别记录索引。
- `identify_traitor`：复用既有 `FingerprintExtractor::identify_traitor` 的算法。

**关键差异（与 FP Algorithm 2）**：
- 不需要原始库 R —— 只用 `t_mask`（来自 `EntryCommitment`，由 owner 在审计时打开）。
- 恢复公式：`f_c[l_k] ≈ r̄_bit ⊕ t_mask[k]`（无需 `r^i_{t,k}`）。

**约束验证**：
- ✅ 无攻击时恢复 128/128 位，并验证直通分支不计票。
- ✅ 20% 位翻转和 50% subset 场景均恢复至少 120/128 位。
- ✅ 明确报告无覆盖和平票位置，确定性回退为 0。
- ✅ 拒绝错误 θ opening、重复审计位置和重复泄露主键。
- ✅ `identify_traitor` 复用现有阈值逻辑；接口不接收原始数据库。

**验收测试**：
```cpp
std::vector<clf::ExtractEntry> openings;
openings.push_back(clf::make_extract_entry(pk_i, t_attr, entry));
auto result = clf::extract(pp, Y, openings, leaked_db);
ASSERT_GE(result.extracted_fp.bit_matches(f_c), 120);
ASSERT_TRUE(result.uncovered_indices.empty());
```

---

### Milestone 10 — 端到端集成测试

**状态（2026-09-09）**：✅ 已完成。M0–M9 已串联成完整协议流水线，覆盖 Setup → CommitEntry → CommitFingerprint → OpenFP/VerifyFP → Extract → Identify。

**交付内容**：

`tests/test_clf_e2e.cpp`：单文件多场景，包括：
1. **单 SP 正常流程**：目标 SP 的 96 条记录完整执行 commit → open → verify → leak → extract → identify。
2. **多 SP 场景**：C=5 个 SP 均生成并验证独立 OpenFP 发布，目标泄露库只指控 SP-3。
3. **Subset 攻击**：泄露库仅保留 70% 行，仍正确指控。
4. **Random flipping 攻击**：确定性翻转 30% 低位，仍正确指控。
5. **Non-repudiation 检查**：验证全部 Entry 签名、θ 重派生及目标指纹承诺 opening。

`tests/test_runner.cpp`：在 main 中追加 `run_clf_e2e_tests();`。

**约束验证**：
- ✅ 96 条目标记录均生成和验证真实 HiddenFP 联合证明。
- ✅ 5 个 SP 的 `com_f` 和 OpenFP 公开语句相互隔离。
- ✅ 正常、70% subset、30% 位翻转三种泄露均超过 D 并只指控 SP-3。
- ✅ 审计阶段验证指纹承诺 opening、Entry 签名及 θ opening。
- ⚠️ `HiddenFPExpectedRelease` 的认证传输/存储仍属于应用层未交付项；测试使用可信内存对象模拟该渠道。

**验收测试**：
```cpp
void run_clf_e2e_tests() {
  run_test("CLF_E2E_single_SP", []() {
    auto pp = clf::setup(params);
    auto owner = clf::init_owner(Y_seed);
    // 提交数据库
    std::vector<clf::EntryCommitment> ecs;
    for (auto& rec : db.records)
      for (size_t t = 0; t < db.domains.size(); ++t)
        ecs.push_back(clf::commit_entry(pp, owner.Y, owner.sk_O, owner.pk_O,
                                          rec.primary_key, t, /* m = K-bit LSB of rec.attrs[t] */));
    // 提交指纹
    auto fc = clf::commit_fingerprint(pp, f_c, "ID_c");
    // 开放
    auto open = clf::open_fp(pp, /*key from ec*/, ec.c, owner.Y, pk_i, t, fc);
    // 验证
    auto idx = clf::derive_indices(owner.Y, pk_i, t, K, L);
    auto proof = clf::prove_hidden_fp(pp, ec.c, open.hat_m, /*key*/, owner.Y, pk_i, t, fc);
    ASSERT_TRUE(clf::verify_fp(pp, ec.c, fc.com_f, open.hat_m, idx, proof));
    // 泄露 → 提取 → 指认
    Fingerprint f_hat = clf::extract(pp, owner.Y, ecs, leaked_db);
    auto [sp_idx, matches] = clf::identify_traitor(f_hat, {f_c}, params.D);
    ASSERT_EQ(sp_idx, 0);
    ASSERT_GE(matches, params.D);
  });

  run_test("CLF_E2E_multi_SP", []() { /* C=5 SPs */ });
  run_test("CLF_E2E_subset_attack", []() { /* 70% subset */ });
  run_test("CLF_E2E_random_flip_attack", []() { /* 30% flip */ });
  run_test("CLF_E2E_non_repudiation", []() { /* open_fingerprint_commitment */ });
}
```

---

## 4. 实现进度跟踪表

| MS # | 标题 | 状态 | 代码行数 | 测试行数 | 提交 Hash | 完成日期 | 备注 |
|------|------|------|----------|----------|-----------|----------|------|
| M0   | Vendor ORRC + 构建系统 | ✅ 完成 | 70 / 80 | 211 / 120 | (pending commit) | 2026-07-19 | 107/107 测试通过；ORRC vendored 至 third_party/orrc/；libsodium + orrc 静态库接入 CMake & Make |
| M1   | CLF 类型与参数推导     | ✅ 完成 | 329 / 270 | 170 / 150 | (pending commit) | 2026-07-19 | 116/116 测试通过；6 个 CLF 结构 + 5 个纯函数；K/p 与 FP 现有约定一致；ℓ₁ 实现 ORRC §2.2 公式 |
| M2   | CLF.Setup              | ✅ 完成 | 235 / 130 | 240 / 150 | (pending commit) | 2026-07-26 | 124/124 测试通过；ORRC.Setup 复用 + L 个 Pedersen 生成元；SHAKE128 可复现变体 |
| M3   | CLF.CommitEntry         | ✅ 完成 | 262 / 230 | 237 / 170 | (pending commit) | 2026-07-26 | 133/133 测试通过；确定性 θ 推导（HMAC-SHA256 + LSB-first bit 拆分）+ 复用 ORRC.commit + Schnorr 签名；EntryCommitment 扩展 owner-private `key` 字段以服务 M7 OpenFP |
| M4   | CLF.CommitFingerprint   | ✅ 完成 | 169 / 200 | 274 / 200 | (pending commit) | 2026-07-26 | 141/141 测试通过；Pedersen 向量承诺 com_{f_c} = ρ_c·gen + Σ f_c[l]·h_fp[l]；3 个公共 API（commit/verify/open）+ 加法同态测试；hiding/binding 由 ρ_c 均匀随机 + Ristretto255 DL 假设保证 |
| M5   | CLF.DeriveIndices       | ✅ 完成 | 189 / 100 | 259 / 150 | (pending commit) | 2026-07-26 | 150/150 测试通过；HMAC-SHA256(Y, pk_i‖t_attr‖k‖"INDEX") 推导 K 个公开指纹位索引 l_k = u3_k mod L；4 输入参数校验（Y/K/L）；与 M3 "ORRC_SEED" 域分隔；10000 PK × K=4 → 128-bin 直方图均匀性（max/min < 2.0） |
| M6   | 隐藏取位（并入联合证明） | ✅ 完成 | 计入 M8 | 计入 M8 | (pending commit) | 2026-09-08 | 真实群取位、bitness、重复索引和共享见证测试通过 |
| M7   | CLF.OpenFP              | ✅ 完成 | 152 / 重估 | 112 / 重估 | (pending commit) | 2026-09-09 | SHAT 派生、索引取位、ORRC 自检、HiddenFP 证明与可信摘要端到端接入；164/164 测试通过 |
| M8   | ProveHiddenFP / Verify | ✅ 完成并接入 M7 | 481 / 重估 | 248 / 重估 | (pending commit) | 2026-09-09 | Proof 编解码、ORRC/签名校验、可信摘要核对及 M7 生成链路完成 |
| M9   | CLF.Extract             | ✅ 完成 | 219 / 重估 | 132 / 重估 | (pending commit) | 2026-09-09 | 仅扰动分支投票、显式位置匹配、subset/翻转、无覆盖/平票处理；169/169 测试通过 |
| M10  | 端到端集成              | ✅ 完成 | 0 / 30  | 159 / 300 | (pending commit) | 2026-09-09 | 96 条真实证明；5 SP、70% subset、30% 位翻转及审计闭环；173/173 测试通过 |
| **合计** | — | **11 / 11 完成** | **1917（表内记录）** | **2042（表内记录）** | — | — | M6 实现计入 M8，M10 仅增加集成测试与 runner 注册 |

状态图例：⬜ 运行时代码未开始 / 🟨 进行中 / ✅ 完成 / ⚠️ 阻塞。M6/M8 共享实现计入 M8 行；独立 Python 代数检查不计入 C++ 测试行数。历史测试总行数按表内记录重算为 1391（此前合计有误），加本次 248 得 1639。

### 4.1 M0 完成详情

**交付清单**：
1. `third_party/orrc/include/orrc/{scalar,point,crypto,commitscheme}.hpp` — 从 `cpp_impl/include/orrc/` 完整 vendored
2. `third_party/orrc/src/{scalar,point,crypto,commitscheme}.cpp` — 从 `cpp_impl/src/` 完整 vendored（`main.cpp` 为 benchmark 入口，已排除）
3. `CMakeLists.txt` — 增加 libsodium 检测（PkgConfig + Homebrew fallback）、`add_library(orrc STATIC ...)` 静态库目标、将 `orrc` 链接到 `database_fingerprint` 与 `benchmark` 目标、将 `test_orrc_smoke.cpp` 加入测试源列表
4. `Makefile` — 增加 `SODIUM_PREFIX`、`-Ithird_party/orrc/include -I$(SODIUM_PREFIX)/include`、`-lsodium` 链接、`ORRC_SRCS`/`ORRC_OBJS`/`ORRC_LIB=build/liborrc.a` 静态库构建规则、将 `test_orrc_smoke.cpp` 加入测试源列表
5. `tests/test_orrc_smoke.cpp` — 8 个 smoke 测试覆盖：setup 形状、commit/ver_commit 往返、open/ver_open 恢复 m、OpenLDP path 0（θ̂==θ）、OpenLDP path 1（θ̂≠θ → m̂ = t⊕t̂）、更大尺寸 (8,8) 实例、Schnorr 签名 gen/sign/ver、setup 形状稳定性
6. `tests/test_runner.cpp` — 注册 `run_orrc_smoke_tests()` 在 main 第 8 节调用

**构建验证**：
- `make` → ✅ 编译 + 静态归档 + 链接 `build/test_fingerprint`（链接 `build/liborrc.a` + libsodium）
- `make test` → ✅ 107 / 107 测试通过（既有 99 个 + 新增 8 个 ORRC smoke）
- `cmake -S . -B cmake-build-debug` → ✅ 正确检测 libsodium 并配置 `orrc` 静态库
- `cmake --build cmake-build-debug --target database_fingerprint` → ✅ 编译成功
- `cmake --build cmake-build-debug --target benchmark` → ✅ 编译成功（orrc 链接至 benchmark）

**约束自检**：
- ✅ 可单独 Commit：M0 改动仅涉及 `third_party/orrc/`、`CMakeLists.txt`、`Makefile`、`tests/test_orrc_smoke.cpp`、`tests/test_runner.cpp`，无功能性 src/ 修改
- ✅ 可单独测试：`test_orrc_smoke.cpp` 通过 `test_runner.cpp` 的 `run_orrc_smoke_tests()` 注册，可在 `make test` 下独立运行
- ✅ 不依赖未来代码：M0 仅依赖外部 libsodium + 现有 ORRC 源码（已 vendored），不引用任何 CLF 模块
- ✅ ≤ 500 行：新增 70 行构建脚本 + 211 行测试 = 281 行，远低于 500 行预算

### 4.2 M1 完成详情

**交付清单**：
1. `src/clf/types.h` (156 行) — 6 个 CLF 数据结构：`CLFParams`、`CLFPublicSetup`、`OwnerState`、`EntryCommitment`、`FingerprintCommitment`、`OpenFPResult`；每个都内联 `operator==` / `operator!=`，默认可构造可拷贝
2. `src/clf/params.h` (67 行) — 5 个纯函数声明：`compute_K_from_delta`、`compute_p_from_epsilon_K`、`compute_ell1_from_eps_l2`、`clf_params_from_paper`、`compute_detection_threshold`
3. `src/clf/params.cpp` (106 行) — 5 个纯函数实现：
   - `K = ⌈log₂(Δ)⌉ + 1`（与 FP `FingerprintParams::from_epsilon` 一致：Δ=1→K=1, Δ=4→K=3, Δ=15→K=5）
   - `p = 1 / (exp(ε/K) + 1)`（NDSS 2023 Theorem 1）
   - `ℓ₁ = ⌈log₂((2^ℓ₂ + e^ε − 1)/(e^ε − 1))⌉`（ORRC §2.2）
   - `clf_params_from_paper` 一站式构造，默认 `ℓ₂ = K`（per-attribute packing，VF_Print §9.4），支持 `ell2_override` 切换到 per-bit 模式（VF_Print §10.1 PoC）
   - `compute_detection_threshold` 委托给既有 `FingerprintParams::compute_detection_threshold`（单一真理源，避免 CLF/FP 漂移）
4. `tests/test_clf_params.cpp` (170 行) — 9 个测试覆盖：K/p 公式与 FP 一致性、ℓ₁ 公式与单调性、`clf_params_from_paper` 默认/override 模式、D 与 FP 一致性、参数一致性、参数校验、所有 CLF 结构默认可构造可拷贝
5. `tests/test_runner.cpp` — 注册 `run_clf_params_tests()` 在 main 第 9 节调用
6. `CMakeLists.txt` — 新增 `include_directories(src/clf)`、`src/clf/params.cpp` 到 `database_fingerprint` 源列表、`tests/test_clf_params.cpp` 到测试源列表
7. `Makefile` — 新增 `-Isrc/clf`、`src/clf/params.cpp` 到 `LIB_SRCS`、`tests/test_clf_params.cpp` 到 `TEST_SRCS`

**关键设计决策**：
- **K 公式与 FP 一致**：实现 `K = ⌈log₂(Δ)⌉ + 1`（NDSS 2023 Theorem 1），与既有 `FingerprintParams::from_epsilon` 完全一致。对 Δ=15 给出 K=5。这保证 CLF 与 FP 在同一 (ε, Δ) 下产生相同 K/p，避免 traitor 识别时（M9/M10）的不一致。
- **ℓ₁ 公式与 ORRC 一致**：实现 `ℓ₁ = ⌈log₂((2^ℓ₂ + e^ε − 1)/(e^ε − 1))⌉`，与 ORRC_IMPLEMENTATION.md §2.2 完全一致。例：ε=ln 3, ℓ₂=1→ℓ₁=1（Warner RR），ε=ln 3, ℓ₂=5→ℓ₁=5（⌈log₂ 17⌉）。
- **D 委托给 FP**：`compute_detection_threshold` 内部调用 `FingerprintParams::compute_detection_threshold`，避免双实现漂移。
- **`h_fp` 与 ORRC `h_` 分离**：在 `CLFPublicSetup` 中明确记录 `h_fp` 用于指纹 Pedersen 承诺，与 ORRC `h_`（用于扰动 t 承诺）分离存储，避免混淆。
- **`operator==` 内联**：所有 CLF 结构的相等比较都内联在 `types.h`，无需单独 `types.cpp`；保持 M1 仅含 1 个 .cpp 文件（`params.cpp`）。

**构建验证**：
- `make` → ✅ 编译 `src/clf/params.cpp` + 链接 `build/test_fingerprint`
- `make test` → ✅ **116 / 116 测试通过**（M0 后 107 个 + 新增 9 个 CLF 参数测试）
- `cmake --build cmake-build-debug --target database_fingerprint` → ✅ 编译成功
- `cmake --build cmake-build-debug --target benchmark` → ✅ 编译成功
- 无 linter 错误

**约束自检**：
- ✅ 可单独 Commit：M1 改动仅新增 `src/clf/{types.h, params.h, params.cpp}`、`tests/test_clf_params.cpp`，并增量更新 `CMakeLists.txt`、`Makefile`、`tests/test_runner.cpp`
- ✅ 可单独测试：`test_clf_params.cpp` 通过 `test_runner.cpp` 的 `run_clf_params_tests()` 注册，可在 `make test` 下独立运行
- ✅ 不依赖未来代码：M1 仅依赖 M0（ORRC 头文件）+ 既有 `Fingerprint` 类型 + 既有 `FingerprintParams::compute_detection_threshold`；不引用 M2+ 任何符号
- ✅ ≤ 500 行：新增 156 (types.h) + 67 (params.h) + 106 (params.cpp) + 170 (test_clf_params.cpp) = **499 行**，严格满足 500 行预算

### 4.3 M2 完成详情

**交付清单**：
1. `src/clf/setup.h` (45 行) — 2 个公共 API：`setup(CLFParams)`、`setup_from_seed(CLFParams, uint64_t)`
2. `src/clf/setup.cpp` (190 行) — 实现含：
   - `setup`：调用 `orrc::setup(ell1, ell2)` 复用 ORRC 基本参数；通过 `orrc::rand_element()` 采样 L 个 `h_fp[l]`，拒绝 identity 与 `orrc_set.gen`，保证每个 Pedersen 生成元非退化
   - `setup_from_seed`：用 OpenSSL 3 `EVP_shake128` + `EVP_DigestFinalXOF` 实现 SHAKE128 XOF；通过 `orrc::Point::from_hash` 把 64 字节 SHAKE128 输出 map-to-curve，对 identity 与 base 点做拒绝采样；ORRC `Set` 的 `g_/f_/h_` 也全部由 `seed` 确定性生成（不调用 `orrc::setup`），从而 `ASSERT_EQ(pp2.orrc_set, pp3.orrc_set)` 成立
   - 域分隔标签：`CLF_ORRC_G`、`CLF_ORRC_F`、`CLF_ORRC_H`、`CLF_FP_H` —— `h_fp` 与 ORRC `h_` 矩阵使用不同标签，避免生成元碰撞（VF_Print §5.1）
3. `tests/test_clf_setup.cpp` (240 行) — 8 个测试覆盖：
   - `clf_setup_shape_matches_params`：验收测试 1——`h_fp.size()==L`、`orrc_set.l1/l2` 匹配 params、ORRC `g_/f_/h_` 矩阵形状
   - `clf_setup_h_fp_valid_and_distinct_from_orrc`：每个 `h_fp` 有效非 identity 非 gen、两两互异、与 ORRC `h_` 矩阵不相交
   - `clf_setup_non_deterministic_across_calls`：两次 `setup` 形状相同但随机生成元不同（CSPRNG w.h.p.）
   - `clf_setup_from_seed_reproducible`：验收测试 2——`setup_from_seed(params, 42)` 两次产生 byte-for-byte 相等的 `CLFPublicSetup`（`orrc_set`、`h_fp`、`params` 全等）
   - `clf_setup_from_seed_valid_and_disjoint`：seeded 版本的 `h_fp` 同样满足有效/互异/与 ORRC `h_` 不相交
   - `clf_setup_from_seed_differs_and_interops_with_orrc`：不同 `seed` 产生不同 `Set`；seeded `Set` 可被 ORRC.commit/ver_commit/openldp/ver_openldp 完整使用（验证 `Set` 不只是结构正确、而且 ORRC 代数可用）
   - `clf_setup_from_seed_respects_params_shape`：不同 (ell1, ell2) 的 params 产生对应形状的 `Set`
   - `clf_setup_rejects_invalid_params`：`L<1`、`ell1==0`、`ell2==0` 在 `setup` 与 `setup_from_seed` 中均抛 `std::invalid_argument`
4. `tests/test_runner.cpp` — 注册 `run_clf_setup_tests()` 在 main 第 10 节调用
5. `CMakeLists.txt` — 新增 `src/clf/setup.cpp`、`src/clf/setup.h` 到 `database_fingerprint` 源列表、`tests/test_clf_setup.cpp` 到测试源列表
6. `Makefile` — 新增 `src/clf/setup.cpp` 到 `LIB_SRCS`、`tests/test_clf_setup.cpp` 到 `TEST_SRCS`

**关键设计决策**：
- **`setup_from_seed` 必须自建 ORRC `Set`**：`orrc::setup` 内部使用 `rand_element()` 是非确定性的，两次调用产生不同 `Set`。为通过 `ASSERT_EQ(pp2.orrc_set, pp3.orrc_set)`，`setup_from_seed` 不能调用 `orrc::setup`，必须用 `Point::from_hash` 自建 `g_/f_/h_`。`set.gen` 仍取 `Point::base()`（与 `orrc::setup` 一致）。
- **SHAKE128 选型**：spec 写"使用确定性的 `orrc::Point::from_hash(SHAKE128(seed, l))`"。SHAKE128 由 OpenSSL 3 `EVP_shake128()` + `EVP_DigestFinalXOF()` 提供（XOF 可变长输出，恰好生成 64 字节喂给 `Point::from_hash`）。项目已依赖 OpenSSL 3（M1 用 `EVP_md5/EVP_sha256`），无需新增依赖。
- **拒绝采样**：`Point::from_hash` 在极小概率下会映射到 identity 或 base point；用确定性计数器（counter 从 0 开始递增）作为额外输入重试，保证 (a) 同 (seed, label, index) 永远返回同一点、(b) 每个 `h_fp` 与 `orrc_set.gen`（即 `Point::base()`）独立、(c) 与 ORRC `h_` 矩阵不相交（通过域分隔标签）。
- **域分隔标签**：`CLF_ORRC_G/F/H` 用于 ORRC `Set` 的三类生成元，`CLF_FP_H` 用于指纹 Pedersen 生成元。这保证 `h_fp` 与 ORRC `h_` 在概率上不相交，符合 VF_Print §5.1 "MUST NOT be shared" 约束。
- **非确定性 `setup` 路径**：保留 `orrc::setup + rand_element` 路径用于生产环境（每次 setup 都是全新 CSPRNG-backed 参数），`setup_from_seed` 用于测试/审计回放/可复现 benchmark。

**构建验证**：
- `make` → ✅ 编译 `src/clf/setup.cpp` + 链接 `build/test_fingerprint`（链接 `build/liborrc.a` + libsodium + OpenSSL）
- `make test` → ✅ **124 / 124 测试通过**（M1 后 116 个 + 新增 8 个 CLF.Setup 测试）
- `cmake -S . -B cmake-build-debug` → ✅ 正确检测 libsodium 并配置 `orrc` 静态库
- `cmake --build cmake-build-debug --target database_fingerprint` → ✅ 编译 `setup.cpp` + `test_clf_setup.cpp` 并链接成功
- `./cmake-build-debug/database_fingerprint` → ✅ 124/124 通过
- 无 linter 错误

**约束自检**：
- ✅ 可单独 Commit：M2 改动仅新增 `src/clf/{setup.h, setup.cpp}`、`tests/test_clf_setup.cpp`，并增量更新 `CMakeLists.txt`、`Makefile`、`tests/test_runner.cpp`
- ✅ 可单独测试：`test_clf_setup.cpp` 通过 `test_runner.cpp` 的 `run_clf_setup_tests()` 注册，可在 `make test` 下独立运行
- ✅ 不依赖未来代码：M2 仅依赖 M0（ORRC API：`setup`、`rand_element`、`Point::from_hash/base/identity/is_valid`、`Set`）+ M1（`CLFParams`、`CLFPublicSetup`、`clf_params_from_paper`）+ 既有 OpenSSL 3；不引用 M3+ 任何符号
- ✅ ≤ 500 行：新增 45 (setup.h) + 190 (setup.cpp) + 240 (test_clf_setup.cpp) = **475 行**，严格满足 500 行预算

### 4.4 M3 完成详情

**交付清单**：
1. `src/clf/types.h` — 增量扩展 `EntryCommitment`：新增 owner-private 字段 `orrc::Scalar key`（ORRC 私钥 x，服务 M7 OpenFP 调用 `orrc::openldp`），同步更新 `operator==` 比较。原 M1 测试 `clf::EntryCommitment{} == clf::EntryCommitment{}` 仍通过（默认构造的 Scalar 为零标量，两边相等）
2. `src/clf/commit_entry.h` (65 行) — 4 个公共 API：
   - `Bytes32 derive_raw_seed(Y, pk_i, t_attr)`：HMAC-SHA256(Y, pk_i_be64 ‖ t_attr_be16 ‖ "ORRC_SEED")
   - `derive_theta(params, Y, pk_i, t_attr) → (s, t_mask)`：LSB-first bit 拆分 raw_seed
   - `commit_entry(pp, Y, sk_O, pk_O, pk_i, t_attr, m) → EntryCommitment`：derive θ → orrc::commit → orrc::sign
   - `verify_entry(pp, pk_O, ec) → bool`：orrc::ver_commit + orrc::ver 双重验证
3. `src/clf/commit_entry.cpp` (196 行) — 实现含：
   - `write_be64 / write_be16`：与 `src/crypto/crypto_utils.cpp` 一致的大端编码
   - `hmac_sha256_raw`：调用 OpenSSL `HMAC(EVP_sha256(), ...)`，失败抛 `std::runtime_error`
   - `bit_lsb_first`：LSB-first bit 抽取，匹配 `orrc::rand_bitstring` 的 bit 序（crypto.cpp:62–78），保证确定性 θ 与随机 θ 在边际分布上不可区分
   - `ORRC_SEED_TAG = "ORRC_SEED"`：域分隔标签，与 M5 "INDEX"、M7 "SHAT" 互斥
   - `commit_entry`：derive θ → 构造 `theta = {s, t_mask}` → `orrc::commit(pp.orrc_set, m, theta)` → `orrc::sign(cr.c, gen, pk_O, sk_O)` → 组装 `EntryCommitment{c, pi_star, sig, key, s, t_mask}`
   - `verify_entry`：`ver_commit && ver` 双重校验，第三方无需 Y / sk_O / m 即可验证
4. `tests/test_clf_commit_entry.cpp` (237 行) — 9 个测试覆盖：
   - `clf_derive_raw_seed_deterministic`：相同 (Y, pk, t) → 相同 32 字节 raw_seed
   - `clf_derive_raw_seed_input_dependent`：不同 (Y, pk, t) → 4 个互异 raw_seed
   - `clf_derive_theta_shape_and_bit_values`：`s.size()==ℓ₁`、`t_mask.size()==ℓ₂`、bits ∈ {0,1}、LSB-first 抽取与 raw_seed 逐 bit 对齐
   - `clf_derive_theta_deterministic`：spec 验收测试 #1 —— 相同输入 → 相同 (s, t_mask)
   - `clf_derive_theta_distinct_inputs_distinct_theta`：spec 验收测试 #4, #5 —— 不同 Y / pk / t → 不同 θ
   - `clf_commit_entry_produces_verifiable_commitment`：spec 验收测试 #2, #3 —— commit_entry → verify_entry 返回 true
   - `clf_commit_entry_theta_and_key_consistent`：`ec.s / ec.t_mask` 匹配 `derive_theta`；`ec.key` 非零且 `ec.key * gen == ec.c.pk`（M7 OpenFP 依赖的契约）
   - `clf_verify_entry_rejects_tampering_and_invalid_args`：篡改 c / 篡改 sig / 错误 pk_O 均拒绝；空 Y / 错误大小 m 均抛 `std::invalid_argument`
   - `clf_commit_entry_minimal_params_roundtrip`：K=1, ℓ₁=1, ℓ₂=1 最小实例 round-trip
5. `tests/test_runner.cpp` — 注册 `run_clf_commit_entry_tests()` 在 main 第 11 节调用
6. `CMakeLists.txt` — 新增 `src/clf/commit_entry.cpp`、`src/clf/commit_entry.h` 到 `database_fingerprint` 源列表、`tests/test_clf_commit_entry.cpp` 到测试源列表
7. `Makefile` — 新增 `src/clf/commit_entry.cpp` 到 `LIB_SRCS`、`tests/test_clf_commit_entry.cpp` 到 `TEST_SRCS`

**关键设计决策**：
- **`EntryCommitment` 扩展 `key` 字段**：spec 原版 `EntryCommitment` 仅含 `{c, pi_star, sig, s, t_mask}`，但 M7 OpenFP 的 `open_fp` 接受 `const orrc::Scalar& key  // 来自 commit_entry`。由于 `orrc::commit` 内部调用 `rand_scalar()` 产生 x，`commit_entry` 跨调用产生的 `key` 不可复现，必须由 Owner 保存。将 `key` 作为 owner-private 字段加入 `EntryCommitment` 是最自然的承载方式，且不破坏 M1 测试（默认构造的 Scalar 为零，两边相等）。
- **LSB-first bit 抽取**：`orrc::rand_bitstring` 在每个字节内按 LSB-first 取 bit（crypto.cpp:62–78）。`derive_theta` 沿用相同约定（`bit i = byte[i/8] >> (i%8) & 1`），使确定性 θ 与随机 θ 在 `orrc::commit` 看来统计不可区分，符合 VF_Print §6 Theorem 3 的 PRF 安全归约（"PRNG(Y,·) 对不知 Y 的 SP 与随机 oracle 不可区分"）。
- **域分隔标签 "ORRC_SEED"**：HMAC 消息末尾追加 ASCII 标签 `"ORRC_SEED"`，与 M5 `"INDEX"`、M7 `"SHAT"` 互斥，避免不同导出函数间 HMAC 输出碰撞。标签作为后缀而非前缀，避免与 `src/crypto/crypto_utils.cpp::make_seed` 的 `pk_i || t || k` 编码产生前缀歧义。
- **`verify_entry` 双重校验**：先 `orrc::ver_commit`（证明承诺良构、Owner 知道 x s.t. c.pk = x·gen 等关系但不揭示 θ），再 `orrc::ver`（证明 c 由 pk_O 持有者签名，不可抵赖）。任一失败即返回 false，第三方（SP、审计员、公众）仅需公开的 `pp` 与 `pk_O` 即可验证。
- **`commit_entry` 不返回 `key` 单独参数**：按 spec 签名返回 `EntryCommitment`，`key` 内嵌于其中；M7 `open_fp` 接受 `const orrc::Scalar& key` 作为独立参数，由调用方从 `EntryCommitment.key` 取出传入。这一解耦让公开 EntryCommitment（隐藏 key 字段）与私下 OpenFP 调用分别使用同一数据结构。

**构建验证**：
- `make` → ✅ 编译 `src/clf/commit_entry.cpp` + 链接 `build/test_fingerprint`（链接 `build/liborrc.a` + libsodium + OpenSSL）
- `make test` → ✅ **133 / 133 测试通过**（M2 后 124 个 + 新增 9 个 CLF.CommitEntry 测试）
- `cmake -S . -B cmake-build-debug` → ✅ 正确配置 orrc 静态库与 M3 源
- `cmake --build cmake-build-debug --target database_fingerprint` → ✅ 编译 `commit_entry.cpp` + `test_clf_commit_entry.cpp` 并链接成功
- `cmake --build cmake-build-debug --target benchmark` → ✅ 编译成功（M3 不影响 benchmark 目标）
- `./cmake-build-debug/database_fingerprint` → ✅ 133/133 通过
- 无 linter 错误

**约束自检**：
- ✅ 可单独 Commit：M3 改动仅新增 `src/clf/{commit_entry.h, commit_entry.cpp}`、`tests/test_clf_commit_entry.cpp`，并增量更新 `CMakeLists.txt`、`Makefile`、`tests/test_runner.cpp`、`src/clf/types.h`（仅 `EntryCommitment` 结构扩展 1 个 owner-private 字段 + 1 行 `operator==` 同步）
- ✅ 可单独测试：`test_clf_commit_entry.cpp` 通过 `test_runner.cpp` 的 `run_clf_commit_entry_tests()` 注册，可在 `make test` 下独立运行；既有 124 个测试全部仍通过
- ✅ 不依赖未来代码：M3 仅依赖 M0（ORRC API：`commit`、`ver_commit`、`sign`、`ver`、`gen`、`Set`、`Scalar`、`Point`）+ M1（`CLFParams`、`EntryCommitment`、`clf_params_from_paper`）+ M2（`CLFPublicSetup`、`setup_from_seed`）+ 既有 OpenSSL 3；不引用 M4+ 任何符号
- ✅ ≤ 500 行：新增 65 (commit_entry.h) + 196 (commit_entry.cpp) + 237 (test_clf_commit_entry.cpp) = **498 行**，严格满足 500 行预算

### 4.5 M4 完成详情

**交付清单**：
1. `src/clf/commit_fingerprint.h` (57 行) — 3 个公共 API：
   - `commit_fingerprint(pp, f_c, id_internal) → FingerprintCommitment`：构造 Pedersen 向量承诺
   - `verify_fingerprint_commitment(pp, com) → bool`：owner 自检（重建 com_f 比对）
   - `open_fingerprint_commitment(pp, com_f, f_c, rho_c) → bool`：第三方审计（重建 com_f' 与公布值比对）
2. `src/clf/commit_fingerprint.cpp` (112 行) — 实现含：
   - `rebuild_commitment`（内部辅助）：`com_f = ρ_c · orrc_set.gen + Σ_{l=0..L-1} f_c.get_bit(l) · h_fp[l]`，跳过 0 bit 以减少群加法次数
   - `commit_fingerprint`：`ρ_c = orrc::Scalar::random()`（CSPRNG 均匀标量），调用 `rebuild_commitment` 构造 `com_f`，组装 `FingerprintCommitment{com_f, rho_c, f_c, id_internal}`
   - `verify_fingerprint_commitment`：用 `com.f_c, com.rho_c` 重建 `expected = rebuild_commitment(...)`，返回 `expected == com.com_f`；对错误 `pp.h_fp` 形状返回 false（不抛异常）
   - `open_fingerprint_commitment`：用 `f_c, rho_c` 重建 `expected`，返回 `expected == com_f`；同样返回 false 而非抛异常
   - `h_fp_shape_ok`：校验 `pp.h_fp.size() == Fingerprint::LENGTH_BITS`（128），`commit_fingerprint` 在形状错误时抛 `std::invalid_argument`，`verify/open` 返回 false
3. `tests/test_clf_commit_fingerprint.cpp` (274 行) — 8 个测试覆盖：
   - `clf_commit_fingerprint_binding_distinct_fps`：spec 验收测试 #1 —— 不同 f_c（全 0 vs 全 1）→ 不同 com_f；相同 f_c 但不同 ρ_c 也产生不同 com_f（CSPRNG 随机化）
   - `clf_commit_fingerprint_open_roundtrip`：spec 验收测试 #2 —— open_fingerprint_commitment 通过诚实打开 (com_f, f_c, ρ_c)；篡改 f_c（翻 1 bit）、篡改 ρ_c（加 1）、篡改 com_f（随机点）均失败
   - `clf_commit_fingerprint_verify_self_check`：owner 自检通过；篡改 com_f / ρ_c / f_c 任一字段均失败
   - `clf_commit_fingerprint_hiding_uniform`：spec hiding 测试 —— 100 次全 0 指纹承诺 + 100 次全 1 指纹承诺，共 200 个 com_f 互不相同（w.h.p.），说明 ρ_c 均匀随机化使 com_f 不确定性等价于均匀分布，无法从 com_f 推断 f_c
   - `clf_commit_fingerprint_additive_homomorphism`：spec 验收测试 #3 —— Pedersen 线性：`commit(f1) + commit(f2) = (ρ1+ρ2)·gen + Σ (f1[l]+f2[l])·h_fp[l]`（bit 求和 ∈ {0,1,2}，逐位逐次加 h_fp[l]）
   - `clf_commit_fingerprint_rejects_invalid_pp`：`pp.h_fp` 大小不为 128 时 `commit_fingerprint` 抛 `std::invalid_argument`，`verify/open` 返回 false；空 `h_fp` 同样被拒绝
   - `clf_commit_fingerprint_minimal_params_roundtrip`：最小参数 (K=1, ℓ₁=1, ℓ₂=1, L=128) round-trip 通过
   - `clf_commit_fingerprint_bit_by_bit_reconstruction`：仅设 bit 5 / bit 0 / bit 127 时 `com_f = ρ_c·gen + h_fp[l]`（手工重建并比对）
4. `tests/test_runner.cpp` — 注册 `run_clf_commit_fingerprint_tests()` 在 main 第 12 节调用
5. `CMakeLists.txt` — 新增 `src/clf/commit_fingerprint.cpp`、`src/clf/commit_fingerprint.h` 到 `database_fingerprint` 源列表、`tests/test_clf_commit_fingerprint.cpp` 到测试源列表
6. `Makefile` — 新增 `src/clf/commit_fingerprint.cpp` 到 `LIB_SRCS`、`tests/test_clf_commit_fingerprint.cpp` 到 `TEST_SRCS`

**关键设计决策**：
- **`ρ_c` 选型**：spec 写 `ρ_c := rand_scalar()`，使用 `orrc::Scalar::random()`（libsodium CSPRNG 均匀采样于 Z_l）。Pedersen perfect hiding 归结于 ρ_c 的均匀性：对任意 f_c，`com_{f_c} = ρ_c·gen + (固定偏移)` 在 Ristretto255 群上均匀分布（均匀盲化带来信息论 hiding，无需 DDH）；binding 归结于 DL 假设：若对手能以两个不同 (f_c, ρ_c) 打开同一 com_f，则其解决了 DL 实例。Ristretto255 群阶为 2^252+...素数，DL 困难性由 curve25519 安全等级保证。
- **bit 顺序**：`Fingerprint::get_bit(l)` 采用 MSB-first within each byte（types.h §Fingerprint），与 M3 `derive_theta` 的 LSB-first 抽取不同。这里直接复用 `Fingerprint::get_bit`，避免重新实现 bit 抽取；测试 `bit_by_bit_reconstruction` 验证 bit 0 / 5 / 127 的位被正确选中。
- **`h_fp` 形状校验**：spec 要求 `pp.h_fp` 长度恰为 L=128。`commit_fingerprint` 在形状错误时抛 `std::invalid_argument`（强失败：owner 不应忽略参数错配），`verify/open` 在形状错误时返回 false（弱失败：第三方调用不应抛异常打断流程）。这与 M3 `verify_entry` 的"返回 bool 不抛异常"风格一致。
- **加法同态测试**：spec 写"两指纹承诺之和等于'和指纹'承诺 + 盲化因子之和"。直接实现"和指纹"概念会引入新结构，故测试中用 `f1[l]+f2[l] ∈ {0,1,2}`（整数和，不是 XOR）逐位逐次加 `h_fp[l]`，等价于 Pedersen 线性：`commit(f1) + commit(f2) = (ρ1+ρ2)·gen + Σ (f1[l]+f2[l])·h_fp[l]`。该测试既验证 Pedersen 代数正确，又为 M9 Extract（多数投票恢复 f̂）的加法同态应用奠定基础。
- **hiding 测试设计**：Pedersen 完美 hiding 来自均匀盲化，不依赖 DDH；有限统计测试不能证明该性质。本 milestone 采用"统计 sanity check"：对两个差异最大的指纹（全 0 vs 全 1），各采样 100 个承诺，验证 200 个 com_f 互不相同（w.h.p.）。这至少排除了 com_f 退化为 f_c 的确定性函数的可能。完整 hiding 证明仍依赖论文 §8 Theorem 2 的归约论证。
- **复用 M2 的 `h_fp`**：spec 要求 `com_{f_c} = ρ_c · pp.g + Σ f_c[l] · pp.h[l]`，其中 `pp.g` 即 ORRC `Set.gen`（`Point::base()`），`pp.h[l]` 即 M2 `CLFPublicSetup::h_fp[l]`。本 milestone 直接使用 `pp.orrc_set.gen` 与 `pp.h_fp`，不引入新生成元；与 ORRC `h_` 矩阵分离存储（M2 已用域分隔标签 `CLF_FP_H` vs `CLF_ORRC_H` 保证）。

**构建验证**：
- `make` → ✅ 编译 `src/clf/commit_fingerprint.cpp` + 链接 `build/test_fingerprint`（链接 `build/liborrc.a` + libsodium + OpenSSL）
- `make test` → ✅ **141 / 141 测试通过**（M3 后 133 个 + 新增 8 个 CLF.CommitFingerprint 测试）
- `cmake -S . -B cmake-build-debug` → ✅ 正确配置 orrc 静态库与 M4 源
- `cmake --build cmake-build-debug --target database_fingerprint` → ✅ 编译 `commit_fingerprint.cpp` + `test_clf_commit_fingerprint.cpp` 并链接成功
- `cmake --build cmake-build-debug --target benchmark` → ✅ 编译成功（M4 不影响 benchmark 目标）
- `./cmake-build-debug/database_fingerprint` → ✅ 141/141 通过
- 无 linter 错误

**约束自检**：
- ✅ 可单独 Commit：M4 改动仅新增 `src/clf/{commit_fingerprint.h, commit_fingerprint.cpp}`、`tests/test_clf_commit_fingerprint.cpp`，并增量更新 `CMakeLists.txt`、`Makefile`、`tests/test_runner.cpp`
- ✅ 可单独测试：`test_clf_commit_fingerprint.cpp` 通过 `test_runner.cpp` 的 `run_clf_commit_fingerprint_tests()` 注册，可在 `make test` 下独立运行；既有 133 个测试全部仍通过
- ✅ 不依赖未来代码：M4 仅依赖 M0（ORRC API：`Scalar::random`、`Point::operator+`、`operator*`、`to_bytes`、`Set::gen`）+ M1（`CLFPublicSetup`、`FingerprintCommitment`、`Fingerprint`）+ M2（`setup_from_seed`、`h_fp`）；不引用 M3（CommitEntry）、M5+ 任何符号
- ✅ ≤ 500 行：新增 57 (commit_fingerprint.h) + 112 (commit_fingerprint.cpp) + 274 (test_clf_commit_fingerprint.cpp) = **443 行**，严格满足 500 行预算

### 4.6 M5 完成详情

**交付清单**：
1. `src/clf/derive_indices.h` (46 行) — 1 个公共 API：
   - `derive_indices(Y, pk_i, t_attr, K, L) → std::vector<int>`：HMAC-SHA256 PRF 推导 K 个公开指纹位索引 `{l_k}_{k=0..K-1}`，每个 `l_k ∈ [0, L-1]`
2. `src/clf/derive_indices.cpp` (143 行) — 实现含：
   - `write_be64 / write_be16`：与 M3 `commit_entry.cpp` 一致的大端编码（8B pk_i + 2B t_attr）
   - `hmac_sha256_raw`：调用 OpenSSL `HMAC(EVP_sha256(), ...)`，失败抛 `std::runtime_error`；与 M3 `derive_raw_seed` 一致的 PRF 构造
   - `read_u32_be`：取 HMAC 输出前 4 字节大端解码为 uint32_t，对应原 FP 的 `U3 = int.from_bytes(stream[8:12], 'big')`（algorithm_analysis §Line 7）
   - `INDEX_TAG = "INDEX"`：域分隔标签，与 M3 `"ORRC_SEED"`、M7 `"SHAT"` 互斥；标签作为消息**后缀**（非前缀），避免与 `pk_i || t_attr || k` 固定宽度前缀编码产生歧义
   - 消息格式：`uint64_be(pk_i) ‖ uint16_be(t_attr) ‖ uint8(k) ‖ "INDEX"`（共 8+2+1+5 = 16 字节）
   - `l_k = u3_k mod L`：mod 运算对 L | 2^32 或近似均匀（L=128 时偏差 < 2^-32，可忽略）
   - 入口校验：空 Y、K<1、L<1、K>255（单字节 k 编码会回绕）均抛 `std::invalid_argument`
3. `tests/test_clf_derive_indices.cpp` (259 行) — 9 个测试覆盖：
   - `clf_derive_indices_deterministic`：spec 验收测试 #1 —— 相同 (Y, pk, t, K, L) → 相同 `{l_k}`（5 次重复调用全相等）
   - `clf_derive_indices_shape_and_range`：spec 验收测试 #2 —— `indices.size()==K`、每个 `l_k ∈ [0, L)`；L=1 退化为全 0
   - `clf_derive_indices_input_dependent`：spec 验收测试 #3 —— 不同 Y / pk / t 产生两两互异的索引集
   - `clf_derive_indices_uniform_distribution`：spec 验收测试 #4 —— 10000 个 PK × K=4 调用，128-bin 直方图 max/min < 2.0（真实均匀约 1.05；阈值 2.0 为裕量），验证 HMAC-SHA256 在 PRF 假设下的均匀性（VF_Print §6 Theorem 3）
   - `clf_derive_indices_rejects_invalid_args`：空 Y / K<1 / L<1 / K>255 均抛 `std::invalid_argument`；K=255（单字节 k 上限）边界用例通过
   - `clf_derive_indices_minimal_params`：K=1, L=8 最小实例 round-trip
   - `clf_derive_indices_domain_separated_from_orrc_seed`：spec 验收测试 #5 —— `derive_indices`（"INDEX" 标签）与 M3 `derive_raw_seed`（"ORRC_SEED" 标签）即使 (Y, pk, t) 相同也产生互异的 HMAC 输出（w.h.p.），证明域分隔有效
   - `clf_derive_indices_default_paper_params_no_self_collision`：K=5, L=128 单次调用内 ≥ K-1 个索引互异（生日界限 K^2/(2L)=25/256≈0.1 期望碰撞，故不强制全部互异）
   - `clf_derive_indices_independent_across_calls`：两次不相关 (pk, t) 调用产生的索引集互异；k=0 起始索引几乎必然不同
4. `tests/test_runner.cpp` — 注册 `run_clf_derive_indices_tests()` 在 main 第 13 节调用
5. `CMakeLists.txt` — 新增 `src/clf/derive_indices.cpp`、`src/clf/derive_indices.h` 到 `database_fingerprint` 源列表、`tests/test_clf_derive_indices.cpp` 到测试源列表
6. `Makefile` — 新增 `src/clf/derive_indices.cpp` 到 `LIB_SRCS`、`tests/test_clf_derive_indices.cpp` 到 `TEST_SRCS`

**关键设计决策**：
- **k 0-indexed vs FP 1-indexed**：原 FP `Algorithm 1` 用 `k ∈ [1, K]`（LSB 1-indexed）编码 `seed = Y ‖ pk ‖ t ‖ k`；CLF `derive_indices` 用 `k ∈ [0, K-1]`（0-indexed）以与 M6/M8 VBE×K 一一对应（一个 VBE 证明对应一个 k）。这仅是标签选择；HMAC 的 PRF 安全性不依赖 k 的具体编码，只要 (Y, pk, t, k) 全空间映射到 HMAC 输入空间即可。
- **"INDEX" 标签作为后缀**：spec 写 `PRNG(Y ‖ PK_i ‖ t_attr ‖ k ‖ "INDEX")`，将标签放在消息末尾。这与 M3 `"ORRC_SEED"`（也作为后缀）保持一致。后缀而非前缀的好处：避免与 `pk_i || t_attr || k` 的固定宽度前缀编码产生前缀歧义——若把标签放前缀，`"INDEX" ‖ uint64(pk_i)` 与 `"INDEX" ‖ uint64(pk_i')` 仅在 pk_i ≠ pk_i' 时不同，但 HMAC 内部 SHA-256 处理整个消息，前缀歧义本无问题；这里采用后缀是为与 M3 对齐并简化审计阅读。
- **u3 取前 4 字节大端**：spec 写 `取 seed_k 前 4 字节（大端）u3_k`。这复刻原 FP 的 `U3 = int.from_bytes(stream[8:12], 'big')` 约定（algorithm_analysis §Line 7）；前 4 字节而非后 4 字节避免与 SHA-256 内部 padding 字节相关。big-endian 是网络字节序，跨平台一致。
- **mod L 偏差**：`l_k = u3_k mod L`，其中 `u3_k ∈ [0, 2^32)` 均匀（在 HMAC PRF 假设下）。当 L=128 = 2^7 时，`2^32 mod 128 = 0`，故 mod 运算完全均匀（无偏差）。对一般 L，偏差为 `(2^32 mod L) / 2^32 < 2^-31`（L < 2^31），可忽略。M5 不对 mod 偏差做拒绝采样——CLF 中 L=128 固定（Fingerprint::LENGTH_BITS），偏差严格为 0。
- **K ≤ 255 防御性边界**：spec 编码 `uint8(k)` 要求 k ∈ [0, 255]。实际 K = ⌈log₂(Δ)⌉ + 1 ≤ ~30（对 Δ < 2^29），K ≤ 255 永远不会触发；但 `derive_indices` 仍校验以防调用方误传大 K 导致 k 静默回绕（k=0 与 k=256 产生相同索引，破坏确定性）。
- **不依赖 M2 `CLFPublicSetup`**：spec 验收测试只传 (Y, pk, t, K, L) 五元组，不传 `CLFPublicSetup`。M5 仅依赖 OpenSSL HMAC（既有）+ M1 `CLFParams`（仅用于 K/L 默认值的引用，但本函数直接接 K/L 整数）—— 实际 M5 不引用任何 M0/M1/M2/M3/M4 符号，是 CLF 子模块中最独立的一个。这使得 M5 可在 M1 完成后立即启动（与 M2/M3/M4 并行）。

**构建验证**：
- `make` → ✅ 编译 `src/clf/derive_indices.cpp` + 链接 `build/test_fingerprint`（链接 `build/liborrc.a` + libsodium + OpenSSL）
- `make test` → ✅ **150 / 150 测试通过**（M4 后 141 个 + 新增 9 个 CLF.DeriveIndices 测试）
- `cmake -S . -B cmake-build-debug` → ✅ 正确配置或rc 静态库与 M5 源
- `cmake --build cmake-build-debug --target database_fingerprint` → ✅ 编译 `derive_indices.cpp` + `test_clf_derive_indices.cpp` 并链接成功
- `cmake --build cmake-build-debug --target benchmark` → ✅ 编译成功（M5 不影响 benchmark 目标）
- `./cmake-build-debug/database_fingerprint` → ✅ 150/150 通过
- 无 linter 错误

**约束自检**：
- ✅ 可单独 Commit：M5 改动仅新增 `src/clf/{derive_indices.h, derive_indices.cpp}`、`tests/test_clf_derive_indices.cpp`，并增量更新 `CMakeLists.txt`、`Makefile`、`tests/test_runner.cpp`
- ✅ 可单独测试：`test_clf_derive_indices.cpp` 通过 `test_runner.cpp` 的 `run_clf_derive_indices_tests()` 注册，可在 `make test` 下独立运行；既有 141 个测试全部仍通过
- ✅ 不依赖未来代码：M5 仅依赖 OpenSSL 3（HMAC-SHA256，既有依赖）+ 标准库；不引用 M0（ORRC）、M1（CLFParams 在头文件未被 derive_indices.h 引用）、M2（CLFPublicSetup）、M3（commit_entry）、M4（commit_fingerprint）、M6+ 任何符号；测试文件引入 M3 `commit_entry.h` 仅为 `derive_raw_seed` 域分隔对比，不影响 M5 实现的独立性
- ✅ ≤ 500 行：新增 46 (derive_indices.h) + 143 (derive_indices.cpp) + 259 (test_clf_derive_indices.cpp) = **448 行**，严格满足 500 行预算

---

## 5. 关键技术决策

### 5.1 第三方库接入

| 库 | 用途 | 接入方式 |
|----|------|----------|
| **libsodium** | Ristretto255 群运算、SHA-512、CSPRNG | Homebrew 安装，`find_package` 或手动路径查找 |
| **OpenSSL 3** | HMAC-MD5 / HMAC-SHA256 / AES-CTR（既有） | 维持现状 |
| **ORRC `liborrc.a`** | 承诺 / OpenLDP / 4 个 ZKP 子协议 | M0 vendor 进 `third_party/orrc/` |

### 5.2 模块布局

```
database_fingerprint/
├── CMakeLists.txt                  # 修改：增加 orrc 静态库与 clf 源
├── Makefile                        # 修改：增加 libsodium 链接
├── third_party/
│   └── orrc/                       # M0 新增：vendored ORRC cpp_impl
│       ├── include/orrc/*.hpp
│       └── src/{scalar,point,crypto,commitscheme}.cpp
├── src/
│   ├── crypto/                     # 既有
│   ├── fingerprint/                # 既有
│   ├── privacy/                    # 既有
│   └── clf/                        # M1–M9 新增
│       ├── types.h                 # M1
│       ├── params.{h,cpp}          # M1
│       ├── setup.{h,cpp}           # M2
│       ├── commit_entry.{h,cpp}    # M3
│       ├── commit_fingerprint.{h,cpp} # M4
│       ├── derive_indices.{h,cpp}  # M5
│       ├── vbe.{h,cpp}             # M6
│       ├── open_fp.{h,cpp}         # M7
│       ├── hidden_fp.{h,cpp}       # M8
│       └── extract.{h,cpp}         # M9
└── tests/
    ├── test_orrc_smoke.cpp         # M0
    ├── test_clf_params.cpp         # M1
    ├── test_clf_setup.cpp          # M2
    ├── test_clf_commit_entry.cpp   # M3
    ├── test_clf_commit_fingerprint.cpp # M4
    ├── test_clf_derive_indices.cpp # M5
    ├── test_clf_vbe.cpp            # M6
    ├── test_clf_open_fp.cpp        # M7
    ├── test_clf_hidden_fp.cpp      # M8
    ├── test_clf_extract.cpp        # M9
    ├── test_clf_e2e.cpp            # M10
    └── test_runner.cpp             # 修改：注册 clf 测试套件
```

### 5.3 命名空间与一致性

- 所有 CLF 代码位于 `namespace clf`；ORRC 代码维持 `namespace orrc`；既有指纹代码无 namespace（顶层）。
- CLF 类型优先复用既有 `Fingerprint`、`RelationalDatabase`、`FingerprintParams`，不重复定义。
- Pedersen 生成元 `h_fp` 与 ORRC 内部 `h_` **不共享**（不同用途：前者承诺指纹，后者承诺扰动 t），分别存储。

### 5.4 VBE 复用策略（修订）

以 M6/M8 的隐藏联合关系为准。保留现有群运算和指纹承诺；不预设复用 `ZeroKnowledgeProofA`，不使用公开 b 的 `verify_vbe` 接口。具体后端已选为 Pedersen 标量承诺、共享响应 Schnorr 方程与乘法证明，详见 [v1 构造](CLF_HIDDEN_FP_CONSTRUCTION.md)。重复索引直接复用 f_l，群等式共享变量响应，乘法门通过同一组承诺绑定。
### 5.5 提取阶段 `t_mask` 的来源

`VF_Print_Protocol_Design.md` §3.7 的 `Extract` 假设 owner 在审计阶段公开 `t_mask^{i,t}`（ORRC θ 的 t 分量）。两种工程方案：
1. **预存并签名**：`EntryCommitment` 内部存 `t_mask`（owner 私有），审计时由 owner 显式公布并签名（推荐，M3 已在 `EntryCommitment` 中预留字段）。
2. **Merkle 根公布**：在 CommitEntry 阶段计算 `H(t_mask)` 并公开 Merkle 根，审计时公布 `t_mask` 与 Merkle 证明。

Owner 内部提取可直接使用保存的掩码；对外审计暂不采用上述任一方案作为已完成保证。事后签名不能证明掩码与原 ORRC 承诺一致，Merkle 根也必须与原承诺建立一致性关系；详见 M8.4。

---

## 6. 风险与缓解

| 风险 | 影响 | 缓解措施 |
|------|------|----------|
| libsodium 与 OpenSSL 同时使用导致链接冲突 | M0 阻塞 | 测试 `sodium_init()` 与 `OPENSSL_init_ssl()` 共存；两库符号无冲突（已验证） |
| Ristretto255 与现有 `Fingerprint` 128-bit 不匹配 | M1 类型设计 | `Fingerprint` 继续以 16 字节存储；CLF 内部将 `f_c[l]` 按 bit 取出做 Pedersen 系数 |
| 隐藏取位或跨子关系见证不一致 | M6/M8 可靠性 | 按修订联合关系构造，不能用 prover 入口断言替代恶意证明者模型 |
| Owner 同时控制两份种子，及多 SP 共享掩码 | LDP 与归属安全 | 按 M8.4 重建安全模型；HMAC 实现和统计测试不能替代证明 |
| 多 SP 场景下 `com_{f_c}` 不可区分 | M10 多 SP 测试 | 不同 SP 使用不同 `ID_internal`，`f_c` 不同；Pedersen hiding 保证 `com_{f_c}` 不可区分 |
| M6/M8 基线证明较大 | 数据库分发成本 | v1 的 L=128 单条目证明约 40–47 KB；先测真实群效率，再决定压缩，不能沿用旧少量额外群运算估计 |

---

## 7. 提交规范建议

每个 Milestone 对应一个 Git commit，建议格式：

```
clf(m{n}): {title}

{1-3 句中文描述本 MS 的核心交付与测试结果}

Implements: {VF_Print §x.x}
Depends on: {M{n-1}, M{n-2}, ...}
Tests: test_clf_{name}.cpp
Lines: {impl + tests}
```

示例：
```
clf(m0): vendor ORRC C++ implementation and wire up libsodium build

将 Cryptographic-Commitments-on-Anonymizable-Data/cpp_impl 复制到
third_party/orrc/，在 CMakeLists.txt 与 Makefile 中接入 libsodium
并增加 orrc 静态库目标。新增 test_orrc_smoke.cpp 验证基本 setup/
commit/openldp 调用可用。

Implements: VF_Print §3.1 (复用 ORRC.Setup)
Depends on: external libsodium
Tests: tests/test_orrc_smoke.cpp
Lines: 80 + 120 = 200
```

---

## 8. 下一步行动（2026-09-08 更新）

1. **已完成**：M0–M10，包括 M8 真实 Ristretto255 后端、M7 OpenFP、M9 无需原始库的提取，以及单/多 SP、subset、位翻转和审计闭环；完整 C++ 测试 173/173 通过。M6 并入联合证明，不提供公开 b 的独立验证接口。
2. **实现记录**：[构造文档 §10](CLF_HIDDEN_FP_CONSTRUCTION.md#10-真实群实现与验证记录2026-09-08)记录接口、环境、构建命令和单条目测量。K=1 的证明 40064 字节，生成约 85 ms、完整验证约 110 ms（单次测量）。旧 benchmark 目标在 Windows 上受既有 macOS 头文件限制，未通过。
3. **下一步工作**：实现认证发布记录与收件凭据的传输/存储，补充批量吞吐测量、完整安全归约及独立密码学审查。
4. **真实数据实验**：[`Video_Games_5` 端到端报告](CLF_VIDEO_GAMES_E2E_REPORT.md)扫描 497,577 条 JSONL 记录后固定抽样 96 条，逐条生成并验证 HiddenFP 证明；正常/70% subset/30% bit-flip 分别匹配 128/128/102 位，均正确指控 SP-3。中间产物保存在 `results/clf_video_games_5_e2e/`。
4. **已知证明边界**：M7 已按 `SHAT` HMAC 派生 s_hat，但当前 HiddenFP 后端接收 s_hat 作为见证，不证明其 HMAC 派生正确。若安全目标要求对恶意 Owner 强制该派生，需要新增可验证 PRF 关系或调整信任模型。
5. **继续保留的安全工作**：认证发布记录通过何种渠道交给 SP、审计掩码与原承诺绑定、收件凭据、随机性及多 SP 模型、完整安全归约与独立审查。`HiddenFPExpectedRelease` 必须独立可信，不能与证明从同一不可信包中接受。

---## 9. 附录：与三份设计文档的映射

| CLF 模块 | VF_Print §x | algorithm_analysis §x | ORRC §x |
|----------|-------------|------------------------|---------|
| CLF.Setup | §3.1 | — | §5.1 |
| CLF.CommitEntry | §3.2 | §Part 2 Line 6 | §5.2 |
| CLF.CommitFingerprint | §3.3 | §Part 2 Line 3 | — (Pedersen 新增) |
| CLF.DeriveIndices | §3.4 | §Part 2 Line 9 | — |
| CLF.OpenFP | §3.5 | §Part 2 Line 7-10 | §5.6 |
| VBE | §4.2 | — | §6.1 (复用 prove_pi_a) |
| ProveHiddenFP / VerifyHiddenFP | §4.3 / §4.4 | — | §6.4 (复用 prove_openldp) |
| CLF.Extract | §3.7 | §Part 3 | — (t_mask 来自 ORRC θ) |

---

*本文档由设计分析自动生成，作为 CLF 融合协议实现的总进度跟踪。*
*更新方式：每完成一个 Milestone 后，在第 4 节"实现进度跟踪表"勾选状态并填入提交 hash 与日期。*
