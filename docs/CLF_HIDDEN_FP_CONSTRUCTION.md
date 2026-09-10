# CLF HiddenFP v1：具体证明构造与实现规格

日期：2026-09-07。

**当前交付（2026-09-09 更新）**：具体构造、代数检查和 C++/Ristretto255 联合证明后端已完成；M7 OpenFP、M9 Extract 和 M10 端到端测试均已接入。完整 C++ 测试 173/173 通过。**尚未交付**：认证发布记录的传输/存储、完整安全定理、批量性能优化及独立密码学审查。详细运行记录见 §10。

本文件具体化 [实现进度文档 M6/M8](CLF_IMPLEMENTATION_PROGRESS.md)。协议总体状态仍以该文档的进度表为准；运行时代码完成不等于完整协议安全目标成立。

## 1. 后端选择与范围

选用 **Ristretto255 上的 Pedersen 标量承诺 + 广义 Schnorr 线性关系证明 + 承诺值乘法证明**，统一一个 Fiat–Shamir 挑战。复用现有 `orrc::Point`、`orrc::Scalar`、libsodium 的 SHA-512/CSPRNG；不增加 SNARK 框架或配对库。

选择理由：当前待证关系可写为少量群线性等式与标量二次乘法约束，无需把 Ristretto 群运算编码成另一个标量域上的通用电路。基线实现以可审查的方程为先，成本为 O(L + ell1 + K)，但常数大：L=128 的单条目证明约 40–47 KB。暂不做批量压缩或跨条目复用。

这里采用经典 Σ 协议的共享响应与 AND 组合原则，而不是仅让互不关联的证明共享哈希。[Schoenmakers 讲义 §5.1–§5.4](https://berry.win.tue.nl/CryptographicProtocols/LectureNotes.pdf)介绍这些基础组合方法；[Damgård《On Σ-protocols》](https://www.cs.au.dk/~ivan/Sigma.pdf)给出特殊可靠性、模拟等基本定义。下文 CLF 的分支编码及具体组合是本项目的推导，不是上述资料已经证明过的 CLF 定理。

### 1.1 群与参数

- 使用素数阶 q 的 Ristretto255 群，G 为标准基点，所有标量在 Z_q 内运算。
- 新增标量承诺基点 H：`Point::from_hash(SHA512("CLF/HiddenFP/v1/H" || uint32_be(counter)))`。从 counter=0 递增，跳过单位元和 G。H 的离散对数不能由参数提供者选定；禁止 `H = hash_to_scalar(...) * G`。
- H 是协议版本固定参数，不是任意由 prover 输入的点。现有 ORRC 参数、h_fp 也必须属于认证的参数集，并假定其所需离散对数关系未知。该前提不由一份证明自动保证。
- 参数集绑定 `ell2=K`。长度、位值、索引及群点编码必须先检查。原 c.pk 应为合法非单位元；极小概率的 x=0 承诺在创建时重采样。

### 1.2 验证范围

本构造证明“知道某份指纹承诺的打开，并使用其中指定的隐藏位生成符合 ORRC 打开关系的输出”。它不证明 PRF 密钥诚实采样、s_hat/indices 派生正确、密度筛选合规，也不直接建立 epsilon-LDP、多 SP 指纹隐藏或收件不可抵赖。上述问题继续按 M8.4 单独处理。

## 2. 固定公开语句

```text
X = (ctx, pp, pk_O, c, pi_star, sig, com_f, m_hat, indices)
ctx = (协议版本, 参数集标识, 数据集版本, SP 标识, 发布批次, PK_i, t_attr)
```

Verifier 自行核对 `expected_context` 与认证发布记录，将 `(ctx, com_f, c)` 对应起来；先验证原承诺及签名。Owner 对 c 的旧签名不证明 SP 收件，也不自动认证指纹与身份关联。密码学核心接收已通过这些前置检查的 X；对外 `VerifyFP` 不得允许跳过检查。

公开聚合量（与 `schemes/orrc/src/commitscheme.cpp` 中 `ver_openldp` 一致）：

```text
A1 = Σ_j c.a1[j]                   A2 = Σ_k c.a2[k]
alpha2 = Σ_k f_[m_hat[k]][k]
beta   = Σ_k (m_hat[k] == 0 ? c.b0[k] : c.b1[k])
G0 = Σ_j g_[0][j]                  ΔG_j = g_[1][j] - g_[0][j]
H0 = Σ_k h_[0][k]
U = sorted(unique(indices))        J = |U|
ΔH_l = Σ_{k : indices[k]=l} (h_[1][k] - h_[0][k]), l ∈ U
```

G0/H0 是公开参数的和，不是隐藏选择后的 alpha1/gamma。重复索引统一引用同一 f_l；ΔH_l 汇总同一位对应的所有位置。

## 3. 隐藏变量与乘法门

基本见证为 `f[0..L-1], rho, x, s_hat[0..ell1-1]`。引入隐藏选择位 d：0 为保留，1 为扰动；另引入隐藏标量 tau。取位直接引用 f_l，不再为 b[k] 创建可不一致的独立变量。

固定变量顺序如下；U 和 j 均按升序展开：

```text
f[0..L-1], rho, x, s_hat[0..ell1-1], d, tau,
u[0..ell1-1], v[U], p, q[0..ell1-1], r[U], a, z[0..ell1-1]
```

辅助变量及其乘法约束：

| 变量 | 必须证明的关系 | 数量 |
|---|---|---:|
| 每个 f_l、s_hat_j、d | w·w=w（bitness） | L+ell1+1 门 |
| u_j | x·s_hat_j=u_j | ell1 |
| v_l | x·f_l=v_l | J |
| p | d·x=p | 1 |
| q_j | d·u_j=q_j | ell1 |
| r_l | d·v_l=r_l | J |
| a | tau·x=a | 1 |
| z_j | tau·u_j=z_j | ell1 |

变量数 `n=L+4ell1+2J+6`；乘法门数 `m=L+4ell1+2J+3`。原指纹承诺盲化 rho 与下节每个变量的承诺盲化不同。

门顺序严格按上表；prover 不得提供可自选的门列表。Verifier 由 X 构建相同列表。不约束 tau 的 bitness，也无需单独证明 tau 非零：扰动分支的群等式会隐含这一点。

## 4. 隐藏分支与不等式的具体编码

定义仅用于解释的秘密群表达式：

```text
D1 = A1 - x·G0 - Σ_j u_j·ΔG_j
D2 = A2 - x·alpha2
D3 = beta - x·H0 - Σ_l v_l·ΔH_l
```

原目标等价于 `(d=0 ∧ D1=0 ∧ D2=0) OR (d=1 ∧ D1≠0 ∧ D3=0)`。

Prover 在首消息中提供非单位元 T：

- 保留分支：随机选 tau；独立均匀选择非单位元 T。
- 扰动分支：均匀选非零 tau，设置 `T=tau·D1`。

为使两个分支的实现一致，诚实 prover 可在两者中都采样非零 tau。T 的边缘分布在两个分支均为均匀非单位元，不能用固定点代替保留分支的随机 T。T 需要加入挑战哈希，且 verifier 必须拒绝 T=0。

需要证明的六条群线性等式为：

```text
(E0) c.pk = x·G
(E1) com_f = rho·G + Σ_l f_l·h_fp[l]
(E2) A1 - d·A1 - (x-p)·G0 - Σ_j (u_j-q_j)·ΔG_j = 0
(E3) A2 - d·A2 - (x-p)·alpha2 = 0
(E4) d·beta - p·H0 - Σ_l r_l·ΔH_l = 0
(E5) tau·A1 - a·G0 - Σ_j z_j·ΔG_j - d·T = 0
```

代入已证明的乘法约束，E2–E5 分别为：

```text
(1-d)·D1 = 0
(1-d)·D2 = 0
d·D3 = 0
tau·D1 = d·T
```

**等价性**：d=0 时，前两式强制 D1=D2=0，后两式自动满足；d=1 时，第三式强制 D3=0，第四式结合 T≠0 强制 D1≠0。反方向按上述 T/tau 构造得到见证。因此不能删除 E5、bitness 或 T 非单位元检查。

整个证明不发送 D1/D2/D3、alpha1、gamma 或 d 的明文。T 是随机化后的非零差，而非可枚举的未盲化选择聚合。

## 5. 对全部变量的承诺与线性证明

将变量统一记为 w_i。每次生成证明重新独立采样 r_i，发布：

```text
C_i = w_i·G + r_i·H
```

把 E0–E5 规范化为 `Y_j=Σ_i P_(j,i)·w_i`。Y_j、P_(j,i) 均由 X 和 T 决定；E2/E3 的常数移到左边分别为 -A1/-A2。不要把包含秘密值的计算交给 verifier。

共享响应的广义 Schnorr 步骤：

1. 每个变量独立采样 alpha_i、beta_i；发送 `U_i=alpha_i·G+beta_i·H`。
2. 对六个群等式发送 `V_j=Σ_i P_(j,i)·alpha_i`。
3. 收到挑战 e 后，返回 `s_i=alpha_i+e·w_i`、`t_i=beta_i+e·r_i`。
4. 验证全部：

```text
s_i·G + t_i·H = U_i + e·C_i
Σ_i P_(j,i)·s_i = V_j + e·Y_j
```

同一个变量在所有群等式中使用同一个 s_i。尤其 x 在公钥关系、分支关系中是同一个变量，f_l 在指纹承诺及取位乘法中是同一个变量。

## 6. 承诺值乘法证明

对于每个门 `(i,j,k)`，需要证明 `w_i·w_j=w_k`。令 A=C_i、B=C_j、C=C_k，其打开为 `(a,r_a),(b,r_b),(c,r_c)`。独立采样 d0、r0、r1，发送：

```text
D = d0·G + r0·H
E = d0·B + r1·H
```

同一个挑战 e 下返回：

```text
F  = d0 + e·a
Z0 = r0 + e·r_a
Z1 = r1 + e·(r_c - a·r_b)
```

Verifier 检查：

```text
F·G + Z0·H = D + e·A
F·B + Z1·H = E + e·C
```

第二式展开后，两边差为 `e·(ab-c)·G`；但仅此代数展开不是完整可靠性证明，还要通过第 5 节的打开知识以及 Pedersen binding 把各门绑定到同一组 w_i，详见 §8。

bitness 用 `(i,i,i)` 的同一乘法协议，得到 `w_i²=w_i`；在素数域中只有 0/1 满足。乘法协议与线性协议的临时随机数必须独立，只有 C_i 和 e 被共享。

## 7. Transcript、接口及编码

### 7.1 首消息、挑战和证明对象

```text
First = (T, C[0..n-1], U[0..n-1], V[0..5], (D_g,E_g)[0..m-1])
e = reduce_wide_le(SHA512("CLF/HiddenFP/v1/challenge" || Enc(X) || Enc(First)))
Responses = (s[0..n-1], t[0..n-1], (F_g,Z0_g,Z1_g)[0..m-1])
Proof = First || Responses
```

e 不由 prover 提交；外部 verifier 永远自己重算。使用 64 字节哈希宽归约的模偏差可忽略，理论分析将其建模为标量域随机预言机。nonce 状态不得跨证明复用；不得为不同挑战回答同一个首消息，测试中的提取器例外只用于代数实验。

### 7.2 编码约束

- 所有整数长度和索引使用 uint32 大端，PK_i 用 uint64 大端，t_attr 用 uint16 大端；计数器/序号超范围即拒绝，不截断。
- 文本为长度前缀的 UTF-8 字节串；身份/版本匹配采用认证登记的精确字节，不隐式正规化。
- 群点使用规范 32 字节 Ristretto 编码，标量使用规范 32 字节小端、值小于 q；不能以模归约接受非规范响应编码。
- X 顺序按 §2。pp 顺序为 G、H、g_、f_、h_、h_fp、ell1、ell2、K、L、epsilon、sensitivity、p、C、D；前四个尺寸及 C/D 为 uint32 大端，sensitivity 为正 int32 大端，epsilon/p 为 IEEE-754 binary64 大端并拒绝非有限值，epsilon>0、0<p<1。密码学数组按外行 0/1、内索引升序。标识必须对应这些完整参数，不能只哈希一个未认证的参数名称。
- X 中数组带 uint32 长度前缀。c 顺序为 pk、a1、a2、b0、b1；pi_star 顺序为 proofa1、proofa2、proofb。每个 A 证明顺序为 commitment0、commitments、challenges、responses（各数组长 2）；每个 B 证明顺序为 commitment0（长 2）、commitments1（长 2）、challenge1、response1、commitments2（长 2）、challenge2、response2。sig 按 r、z 编码。m_hat 以长度 K 后跟 K 个 0/1 字节编码，indices 按长度 K 后跟 K 个 uint32 编码。所有长度先按 pp 核验；不能直接序列化 C++ 内存。
- Proof 数组长度由 X 唯一确定，不再接受 prover 提供的尺寸或门定义。开始解析前用防溢出算术计算所需大小，设置应用参数上限，拒绝截断、尾随字节和不匹配版本。
- 一般 C_i/U_i/V_j/D_g/E_g 可以等于单位元，不得一概拒绝；T、G、H、c.pk 按各自非单位元约束检查。

### 7.3 C++ 实现边界

```text
prove_hidden_fp_v1(public_statement, owner_witness) -> HiddenFPProofV1
verify_hidden_fp_v1(public_statement, proof) -> bool
verify_fp(expected_context, authenticated_release, public_statement, proof) -> bool
```

`owner_witness` 只包含 x、f、rho、s_hat；d 由秘密关系判断，所有乘积及 tau 由 prover 内部构造。构造前可检查关系并报告输入错误；可靠性依赖 verifier，不能只靠该检查。

`HiddenFPProofV1` 保存 §7.1 中的群点和响应数组；不保存原 `pi_orrc`、`vec_h`、`vec_y_p`，不包含 Owner 对象。d、tau 和 w_i 的承诺会公开，值及盲化因子不会公开。首次实现保留显式 First，不做可重建首消息的压缩。

拟定最小文件分工：`hidden_fp.h/.cpp` 承载具体固定关系和完整证明，`test_clf_hidden_fp.cpp` 测试；若乘法证明确需独立测试，可在同模块内部使用辅助函数。M6 是该联合证明的取位/bitness部分，不建立公开 b 的独立 API。

Verifier 的关系构建只使用 X、T；必须由测试证明它能在不持有 OwnerState 的进程/作用域中工作。旧 ORRC `ver_openldp` 仍用于内部对照，不能当作新的隐藏验证器。

## 8. 安全论证草稿

### 8.1 完备性与关系等价

诚实见证经 §3 计算乘积，满足 §4 的六个等式。线性证明的等式由响应展开得到；乘法证明第二式使用 c=ab；两条分支的等价性已在 §4 分别证明。

本关系与 ORRC 聚合打开关系对齐；把聚合关系进一步解释为“来自唯一承诺消息的合法输出”，仍使用 ORRC 承诺有效性及其安全假设。[ORRC 原论文的 OpenLDP/VerOpenLDP 构造](https://eprint.iacr.org/2024/2044.pdf)是该层来源。本文件没有重新证明 ORRC 基础库，也没有假定工程测试可以替代原安全条件。

### 8.2 两挑战提取与见证绑定

给定同一个 X/First 下 e≠e' 的两份接受响应，从线性响应提取：

```text
w_i = (s_i-s_i')/(e-e')
r_i = (t_i-t_i')/(e-e')
```

得到每个 C_i 的打开及全部六个群等式。对于乘法门，另外提取：

```text
a* = (F-F')/(e-e')
r_a* = (Z0-Z0')/(e-e')
v* = (Z1-Z1')/(e-e')
A = a*·G + r_a*·H
C = a*·B + v*·H
```

若 a* 与全局提取出的 a 不同，则 A 得到不同消息打开，可求出 G/H 的离散对数关系。否则将全局 B 的打开代入，得到 `C=ab·G+(a r_b+v*)·H`；若全局 c≠ab，同样破坏 binding。因此在 DL 假设下，每个门满足乘法关系；bitness、取位及隐藏分支随之成立。

这是计算性特殊可靠性论证草稿，忽略破坏承诺 binding 的可忽略事件。对于非交互版本，需要在经典可编程随机预言机模型中应用 forking/提取分析，计入查询次数及归约损失；本文件不声称量子随机预言机安全或紧归约。

### 8.3 特殊诚实验证者零知识模拟

给定真公开语句 X 与目标挑战 e，不知道见证也可：

1. 独立均匀选非单位元 T 和每个群点 C_i。
2. 均匀选全部 s_i、t_i，设 `U_i=s_iG+t_iH-eC_i`、`V_j=Σ_i P_(j,i)s_i-eY_j`。
3. 每个门独立均匀选 F、Z0、Z1，设 `D=FG+Z0H-eA`、`E=FB+Z1H-eC`。

所有验证等式均成立。诚实执行中 C_i 因独立均匀盲化而均匀；T 在两分支也均匀非零。固定 e 后，诚实响应是独立随机 nonce 的平移，与以上模拟分布一致；共享变量带来的线性关系由同一组 s_i 保留。由此给出交互版本的特殊 HVZK 模拟草稿。

转为非交互 ZK 时，模拟器需要在 `(X,First)` 上将随机预言机编程为 e，并处理先前查询碰撞；不能把“随机选 e 的接受 transcript”当成对真实哈希的有效伪造。该论证只保证证明没有增加见证泄露，不能隐藏 X 中输出数据自身已经泄露的信息。

### 8.4 未决事项

- 完整 forking/ZK 归约、参数生成假设和与 ORRC 前置验证组合的形式化表述，仍需独立审查。
- 多 SP 输出使用共享掩码时，两个扰动输出的 XOR 会消去掩码；公开索引可能增加可利用关联。完整指纹隐藏及串谋安全不由上述模拟证明推出。
- 随机性不可操纵、PRF 派生正确、公开高位的邻接语义、密度检查、误指控阈值与认证收件依旧不在这个关系中。
- 运行时验证仍需处理点/标量编码、尺寸、随机数、错误传播及侧信道；本文件的数学模型不是实现审计。

## 9. 成本基线与实现验收

Proof 不含 X 和应用层报文头时：T 为 1 点，C/U 为 2n 点，V 为 6 点，每个乘法门 2 点；响应共 2n+3m 个标量。Ristretto 点与标量均为 32 字节：

```text
proof_bytes = 32 · (4n + 5m + 7)
```

| L | ell1 | K | J | n | m | Proof 字节 | KiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 128 | 1 | 1 | 1 | 140 | 137 | 40064 | 39.125 |
| 128 | 5 | 5 | 5 | 164 | 161 | 46976 | 45.875 |

J<K 时体积按去重后的 J 降低。上述是确定的结构估算，不是实测性能；每条目都证明全部 L 位，百万条目规模仅证明就约 40 GB（第一行，十进制）。因此它是先验证正确性的基线，不能沿用原“少量额外标量乘”的效率主张。

**可执行代数检查**：

```text
python tests/check_clf_hidden_relation.py
```

脚本使用 Python 标准库及不安全的加法模素数玩具群；点的离散对数公开、随机数固定，不能用于生成实际数据证明。它检查：

1. 小素数域上所有 D1/D2/D3/d 组合的分支等价性，包括非 bit d。
2. 两分支、重复索引、变量与门数量以及所有方程。
3. 绕过 prover 自检构造错误见证，verifier 拒绝。
4. 篡改输出、指纹承诺、索引、上下文、公钥、响应、T=0 及跨语句拼接。
5. 线性关系全部成立但 f_l=2 的样例，确认 bitness 乘法门独立拒绝。
6. 同首消息双挑战提取全局见证和乘法门输入。
7. 无见证的指定挑战模拟；确认它不是实际 Fiat–Shamir 哈希下的伪造。

2026-09-07：上述 **7/7 测试通过**。不计入旧 C++ 的 150 个测试，也不作为密码学安全证明。

**实现验收清单（2026-09-08 更新）**：

1. 已完成：现有 Point/Scalar 上的固定关系、线性协议与乘法协议，以及真实群上的正负样例、双挑战提取与模拟检查。
2. 已完成：规范 Proof 编码、哈希和严格解析；非规范标量、非法点、截断、超限、尾随字节等测试。X 当前为类型化公开对象，提供内部规范编码与摘要，不提供网络 X 解码器。
3. 已完成：ORRC/签名验证和外部可信摘要核对；调用方仍须从认证渠道获得 expected release，不能把它与证明一起从不可信发送端读取。
4. 已完成 M10 完整流水线；单条目体积/耗时已实测，批量吞吐、密码学安全审查及后续压缩仍未完成。

## 10. 真实群实现与验证记录（2026-09-08）

### 10.1 交付文件与接口

- `schemes/clf/hidden_fp.h`：公开语句、Owner 见证、证明结构、摘要核对及编解码接口。
- `schemes/clf/hidden_fp.cpp`：固定 H 推导、六条群关系、全部乘法门、共享挑战、证明生成与验证。
- `schemes/clf/hidden_fp_internal.h`：内部代数引擎及白盒测试入口；不作为应用/网络 API。测试故意复用首消息提取见证，应用不得使用这些入口。
- `tests/test_clf_hidden_fp.cpp`：新增 10 项真实群测试，覆盖两分支、重复索引、篡改、解析、绕过 prover 检查的错误见证、bitness 独立约束以及提取/模拟。

`verify_hidden_fp_v1` 检查公开输入、证明、ORRC 承诺及 Owner 签名，但不认证外部发布记录。应用边界 `verify_fp(expected, X, proof)` 另外核对 expected.context 和 SHA-512 语句摘要。`HiddenFPExpectedRelease` 是**独立可信输入**，不是新签名，也不证明 SP 收件。摘要绑定完整 X（包括输出和原证明），因此重发时若原证明或签名改变，必须重新登记对应摘要。

v1 配置固定 L=128、1≤K≤32、ell2=K、1≤ell1≤255、ell1+K≤256，context 每个字符串最多 4096 字节且为非空合法 UTF-8；其余范围按代码入口验证。有限配置在分配 Proof 数组前就确定大小。M3 对 x=0 的极小概率输出增加重采样，以匹配新验证入口。

M7 的 `open_fp` 已调用 SHAT HMAC 派生 `s_hat`，并直接从 fingerprint 的派生索引取位。当前 prover 仍把 `s_hat` 作为秘密见证，**不证明其 HMAC 派生正确**；这项限制应作为可信 Owner 假设，或通过后续可验证 PRF 关系消除。

### 10.2 构建与测试

验证环境：Windows、MinGW GCC 12.2.0、libsodium 1.0.22（官方 MinGW 开发包）、本机 OpenSSL 1.1.1k。OpenSSL 仅为本次已有算法的构建依赖记录，不是生产部署版本推荐；原项目文档以 OpenSSL 3 为环境基线，后续应在该环境另行验证。

CMake 改为 `find_package(OpenSSL REQUIRED)`，不再强制 Homebrew dylib 路径。下面命令使用当前工作区内的忽略目录，不改已有 `cmake-build-debug`：

```powershell
cmake -S . -B build/hidden-fp -G "MinGW Makefiles" `
  -DOPENSSL_ROOT_DIR=D:/enves/mingw64/opt `
  "-DSODIUM_INCLUDE_DIR=$PWD/build/deps/libsodium-win64/include" `
  "-DSODIUM_LIBRARY=$PWD/build/deps/libsodium-win64/lib/libsodium.dll.a" `
  -DCMAKE_BUILD_TYPE=Release
cmake --build build/hidden-fp --target database_fingerprint -j 4
$env:PATH = "$PWD/build/deps/libsodium-win64/bin;D:/enves/mingw64/opt/bin;$env:PATH"
./build/hidden-fp/database_fingerprint.exe
```

libsodium 包来源：[官方发布目录](https://download.libsodium.org/libsodium/releases/libsodium-1.0.22-mingw.tar.gz)，下载文件 SHA-256 为 `1D99E0AFAF27BCE664249232E9DC628AE6BB7B49F0AB53AD6DB372B028A35D9D`。包及日志只保存在忽略的 `build/` 中，没有提交依赖二进制。

结果：`database_fingerprint` 构建成功，**160/160 测试通过**（旧 150 + 新 10）；新两个 `.cpp` 经 `-Wall -Wextra -Wpedantic -fsyntax-only` 检查无警告。`git diff --check` 通过。

范围限制：同次尝试构建旧 `benchmark` 目标失败，原因是既有 `experiments/ndss/timer.h` 无条件包含 macOS 的 `mach/mach.h`；本次未修改该模块。旧 fingerprint_generator 在 GCC Release 构建中有 `-Wstringop-overread` 警告，未在本任务中审计或修复。因此不宣称所有平台和全部目标均通过。

### 10.3 单次测量（非中位数基准）

| K | 唯一索引数 J | 分支 | Proof 字节 | 生成 ms | 完整验证 ms |
|---:|---:|---|---:|---:|---:|
| 1 | 1 | 保留 | 40064 | 86.27 | 110.39 |
| 1 | 1 | 扰动 | 40064 | 84.59 | 109.70 |
| 5 | 1 | 保留 | 44672 | 105.01 | 126.91 |
| 5 | 1 | 扰动 | 44672 | 107.03 | 135.35 |

另一个 K=5、J=5 测试验证实际序列化大小为 **46976 字节**，未单独计时。完整验证包含语句摘要核对、ORRC 承诺和签名验证；生成包含源承诺/签名验证。以上不是数据库批量吞吐测试，也不是证明安全性的统计检验。
