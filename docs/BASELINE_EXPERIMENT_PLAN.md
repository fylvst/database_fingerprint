# NDSS、ORRC 与 CLF Baseline 实验指标

本文定义以 NDSS 指纹方案和 ORRC 承诺方案作为 baseline 时，三组实验应记录的指标、统一变量和比较边界。实验目标不是用一个“总耗时”给三种方案排序，而是回答以下三个问题：

1. CLF 为 NDSS 增加可验证发布和不可抵赖能力后，增加了多少计算、通信和存储开销？
2. CLF 将 ORRC 用于指纹发布后，保留了多少 LDP 效用，又增加了多少隐藏指纹证明开销？
3. CLF 是否仍能达到 NDSS 的指纹恢复、抗攻击和泄露者识别效果？

## 1. 能力边界

| 能力 | NDSS | ORRC | CLF |
|---|---:|---:|---:|
| 数据库指纹嵌入与提取 | ✓ | N/A | ✓ |
| 泄露者识别 | ✓ | N/A | ✓ |
| 随机响应/LDP 发布 | ✓，由嵌入随机过程提供 | ✓ | ✓ |
| 原始消息承诺与公开验证 | N/A | ✓ | ✓ |
| 发布结果合法性的零知识证明 | N/A | ✓，验证者使用公开的 `theta_hat` | ✓，联合证明隐藏指纹相关见证 |
| 指纹承诺 | N/A | N/A | ✓ |
| 不依赖原始数据库提取 | N/A | N/A | ✓ |
| 可审计指控/不可抵赖材料 | N/A | N/A | ✓ |

表中的 N/A 必须保留在结果中，不能记为 0。0 会错误地表示该方案以零成本提供了相应能力。

## 2. 统一实验设置

三种实现必须在相同机器、编译器、优化级别和单线程设置下运行。每组配置至少独立运行 10 次，报告中位数以及第 25、75 百分位；首次预热运行不计入结果。随机实验应记录随机种子。

### 2.1 数据与参数

| 变量 | 建议取值 | 控制目的 |
|---|---|---|
| 数据集 | `Video_Games_5.json`，整数属性 `unixReviewTime` | 使用同一真实数据分布 |
| 记录数 `N` | 100、1K、10K、100K；CLF 无法完成大规模点时另给线性外推，但外推与实测分栏 | 观察扩展性 |
| 指纹长度 `L` | 128；补充 64、256 的敏感性实验 | 控制识别空间和 CLF 指纹承诺规模 |
| 隐私预算 `epsilon` | 0.5、1、2、4、8 | 观察隐私—效用—开销关系 |
| 属性敏感度 `Delta` / 位数 `K` | 使用相同推导规则；记录最终 `K` | 保证三者处理相同消息宽度 |
| 服务提供者数量 `C` | 10、100、1K | 观察识别阈值及 per-SP 状态开销 |
| 攻击强度 | 子集保留率 10%–100%；位翻转率 0%–50% | 比较鲁棒性退化曲线 |

数据预处理必须只做一次并复用同一份规范化输入：完整扫描 JSON；丢弃缺少 `unixReviewTime`、无法解析或超出 `int32` 的记录；按固定种子抽样；保存原始行号、主键、规范化值和抽样种子。三个方案必须使用完全相同的样本顺序和参数。

### 2.2 通用性能口径

所有耗时都同时报告：

- **每条记录延迟**：总耗时除以实际处理记录数，单位 ms/entry。
- **吞吐量**：实际处理记录数除以墙钟时间，单位 entries/s。
- **端到端墙钟时间**：包含方案要求的全部密码学步骤，不包含 JSON 扫描与结果写盘。
- **阶段耗时**：Setup、Owner 离线阶段、发布/嵌入、验证、提取/审计分别计时。
- **峰值 RSS**：进程执行该阶段时的最大常驻内存。
- **通信/材料体积**：使用规范编码后的字节数，不能用 C++ `sizeof` 估算动态结构。

另外记录一次 JSON 扫描和预处理耗时，但将其作为数据管线成本单列，不计入协议速度。

## 3. NDSS baseline 应关注的指标

NDSS 实验的重点是指纹效用和鲁棒性。它没有承诺及零知识证明，因此不记录证明生成、验证或证明大小。

### 3.1 性能

| 指标 | 定义 |
|---|---|
| 指纹生成时间 | 为一个 SP 从主密钥和内部 ID 生成 `L` 位指纹的时间 |
| 嵌入时间与吞吐量 | Algorithm 1 对 `N` 条记录完成选择、扰动和写回的时间 |
| 提取时间与吞吐量 | Algorithm 2 从泄露数据库恢复指纹的时间 |
| 识别时间 | 将提取指纹与 `C` 个候选指纹比较并输出嫌疑 SP 的时间 |
| 峰值 RSS | 嵌入、提取两个阶段分别记录 |
| 输出存储增量 | 指纹数据库相对规范化原库的增量字节数；通常没有密码学旁证材料 |

### 3.2 效用、正确性和鲁棒性

| 指标 | 建议计算方式 |
|---|---|
| 修改率 | 被修改属性单元数 / 可嵌入属性单元数 |
| 平均绝对误差 MAE | `mean(abs(R_f - R))`，只对实验属性计算 |
| 均方根误差 RMSE | `sqrt(mean((R_f - R)^2))` |
| 指纹位恢复率 | 正确恢复位数 / `L` |
| 位覆盖率 | 收到至少一张有效票的指纹位数 / `L` |
| 平票率 | 多数投票为平票的位数 / `L` |
| 识别成功率 | 正确识别实验 SP 的独立试验数 / 总试验数 |
| 误指控率 | 将非泄露 SP 判为泄露者的试验数 / 总试验数 |
| 攻击鲁棒曲线 | 分别绘制恢复率、识别成功率随子集保留率和位翻转率的变化 |

若复现论文中的隐私密度估计，还应报告密度估计绝对误差、阈值误差和不同 `epsilon` 下的失败率；这些结果应与指纹恢复率分开，因为它们回答的是不同问题。

## 4. ORRC baseline 应关注的指标

ORRC 实验的重点是承诺、LDP 打开及公开验证的成本和正确性。ORRC 本身不生成数据库指纹，也不能识别泄露者，因此指纹恢复率和识别成功率均为 N/A。

### 4.1 性能与通信

| 指标 | 定义 |
|---|---|
| Setup 时间及公共参数大小 | 对每组 `(ell1, ell2)` 独立记录 |
| Commit 时间 | `Commit(m, theta)` 的单实例延迟 |
| VerCommit 时间 | 验证承诺证明的单实例延迟 |
| Open 时间 | 非扰动打开的单实例延迟，作为协议内部参考 |
| VerOpen 时间 | 非扰动打开验证延迟 |
| OpenLDP 时间 | 生成随机响应结果与证明的延迟 |
| VerOpenLDP 时间 | 验证 LDP 打开证明的延迟 |
| 批量吞吐量 | 对 `N` 个独立条目执行 Commit、OpenLDP、验证的 entries/s |
| 承诺材料大小 | `c + pi_star + signature` 的规范编码字节数，字段也分别记录 |
| LDP 发布材料大小 | `m_hat + vec_h + vec_y_p + pi_hat` 的规范编码字节数，字段也分别记录 |
| 峰值 RSS | Commit 批处理和 OpenLDP/验证批处理分别记录 |

### 4.2 正确性与 LDP 效用

| 指标 | 建议计算方式 |
|---|---|
| VerCommit 接受率 | 诚实承诺被接受的比例，应为 100% |
| VerOpenLDP 接受率 | 诚实发布被接受的比例，应为 100% |
| 篡改拒绝率 | 分别篡改 `c`、`m_hat`、辅助点和证明后被拒绝的比例 |
| 原值保持率 | `m_hat == m` 的实例数 / 总实例数 |
| 输出误差 | 对相同 `K` 位消息解码为整数后计算 MAE/RMSE，作为与 NDSS/CLF 的效用交集 |
| 经验输出分布 | 对固定 `m` 重复采样，报告各 `m_hat` 的频率及与理论随机响应分布的最大绝对偏差 |
| 经验隐私比 | 对相邻输入估计同一输出的概率比；仅作实现 sanity check，不替代形式化 LDP 证明 |

ORRC 的验证接口公开使用 `theta_hat`，而 CLF 的联合证明隐藏指纹相关见证。比较证明大小和验证时间时必须在表头注明这一能力差异。

## 5. CLF 应关注的指标

CLF 需要同时记录 NDSS 的提取指标、ORRC 的承诺/LDP 指标以及融合产生的额外成本。

### 5.1 分阶段性能与材料大小

| 指标 | 定义 |
|---|---|
| Setup 时间及公共参数大小 | ORRC 参数与 `L` 个 Pedersen 指纹生成元 |
| CommitEntry 时间 | 确定性 `theta` 推导、ORRC Commit 和签名的合计及分项时间 |
| CommitFingerprint 时间 | 每个 SP 生成指纹及 Pedersen 向量承诺的时间 |
| DeriveIndices 时间 | 每条记录推导 `{l_k}` 的时间 |
| OpenFP 时间 | ORRC OpenLDP 与 HiddenFP 联合证明生成的合计及分项时间 |
| VerifyFP 时间 | 前置承诺/签名检查与 HiddenFP 验证的合计及分项时间 |
| Extract 时间 | 在不读取原始数据库的条件下累计投票并恢复指纹的时间 |
| Identify 时间 | 在 `C` 个候选 SP 中完成指控的时间 |
| 公开预处理材料大小 | 每条记录的 `c + pi_star + signature + context` |
| 每次发布材料大小 | `m_hat + HiddenFP statement + proof`；共享字段只计一次 |
| per-SP 材料大小 | `com_f`、认证发布记录及审计所需材料 |
| 峰值 RSS | CommitEntry、OpenFP、VerifyFP、Extract 分别记录 |

### 5.2 效用、鲁棒性与安全功能

CLF 应记录与 NDSS 完全相同的修改率、MAE、RMSE、指纹位恢复率、覆盖率、平票率、识别成功率、误指控率和两类攻击曲线。此外还要记录：

| 指标 | 定义 |
|---|---|
| 证明完备率 | 诚实 `OpenFP` 发布被 `VerifyFP` 接受的比例 |
| 篡改拒绝率 | 分别篡改承诺、指纹承诺、索引、输出、上下文和证明后的拒绝比例 |
| 无原库提取一致率 | CLF 无原库提取结果与使用原库辅助的参考提取结果一致的指纹位比例 |
| 有效投票率 | 通过认证、去重和分支过滤的投票数 / 泄露库中候选投票数 |
| 审计成功率 | 诚实发布记录能够形成可验证指控材料的比例 |
| 冒充/抵赖拒绝率 | 错误 SP 身份、错误上下文、重复记录或篡改材料被拒绝的比例 |

## 6. 应直接展示的比较结果

论文或报告至少应包含以下图表：

1. **效用图**：三种方案的 MAE/RMSE 随 `epsilon` 变化。ORRC 和 CLF可直接比较；NDSS 只有在使用相同属性、`K` 和隐私参数推导时才放在同图。
2. **每条记录成本图**：NDSS Embed、ORRC Commit+OpenLDP、CLF CommitEntry+OpenFP 的 ms/entry 和 bytes/entry。图注必须列出每条柱子包含的功能。
3. **验证开销图**：ORRC VerCommit+VerOpenLDP 与 CLF VerifyFP 的时间和材料大小；NDSS 标为 N/A。
4. **指纹恢复图**：NDSS 与 CLF 的位恢复率和识别成功率随 `N`、`epsilon` 变化；ORRC 标为 N/A。
5. **攻击鲁棒图**：NDSS 与 CLF 在子集攻击、位翻转攻击下的恢复率与误指控率；ORRC 可单独展示篡改拒绝率，不能混作指纹鲁棒性。
6. **扩展性图**：墙钟时间、吞吐量和峰值 RSS 随 `N` 变化；另外展示 CLF 随 `L`、`K` 的证明生成、验证时间与证明体积。
7. **CLF 增量开销表**：`CLF - ORRC` 的 HiddenFP/指纹承诺开销，以及 `CLF / NDSS` 的端到端成本倍率。

## 7. 推荐的核心结论口径

性能实验应分别给出以下结论，避免声称 CLF 在纯速度上优于两个 baseline：

- 相对 NDSS，报告 CLF 为可验证发布、隐藏指纹绑定、无原库提取和可审计指控支付的成本，同时确认指纹效用和攻击鲁棒性是否保持。
- 相对 ORRC，报告 CLF 新增 HiddenFP、指纹承诺、提取和识别后的增量成本，同时确认随机响应效用和公开验证正确性是否保持。
- CLF 的主要性能目标应设为“额外安全功能的成本可量化且随数据量近似线性扩展”，而不是要求其绝对耗时小于功能更少的 baseline。

## 8. 结果文件建议

统一输出长表 CSV，每行表示一次独立运行：

```text
scheme,scenario,seed,N,L,K,epsilon,delta,C,attack_type,attack_ratio,
stage,time_ms,entries_per_sec,peak_rss_bytes,artifact_bytes,
modified_rate,mae,rmse,bit_recovery_rate,coverage_rate,tie_rate,
identification_success,false_accusation_rate,verify_accept_rate,tamper_reject_rate
```

不适用字段写 `NA`，实验未执行的字段写空值，两者不能混用。另保存 `environment.json`，记录 Git commit、编译器版本、编译参数、CPU、内存、操作系统、依赖版本和数据集 SHA-256。

## 9. 当前统一实验入口

三种方案已分别实现为以下程序：

- `ndss_video_games_metrics`：`experiments/ndss/video_games_metrics.cpp`
- `orrc_video_games_metrics`：`experiments/orrc/video_games_metrics.cpp`
- `clf_video_games_e2e`：`experiments/clf/video_games_e2e.cpp`

在 PowerShell 中可以统一运行：

```powershell
./experiments/run_baselines.ps1 `
  -Dataset dataset/Video_Games_5.json/Video_Games_5.json `
  -Output results/baseline_comparison `
  -SampleSize 96
```

输出目录包含共享的 `preprocessed_records.csv` 和 `environment.json`，以及互不覆盖的 `ndss_results.csv`、`orrc_results.csv`、`clf_results.csv`。CLF 原有的证明、发布和投票审计材料也保存在该目录中。

`clf_results.csv` 同时保留端到端汇总时间，并给出可与 ORRC 对齐的独立计时列：`setup_ms`、`commit_fingerprint_ms`、`commit_entry_ms`、`open_fp_ms`、`verify_fp_ms`、三个攻击场景各自的 `extract_*_ms` 与 `identify_*_ms`。篡改验证、证明编码/文件写入和审计分别记录为 `tamper_verify_ms`、`artifact_io_ms`、`audit_ms`，不混入纯协议阶段的吞吐量分母。
