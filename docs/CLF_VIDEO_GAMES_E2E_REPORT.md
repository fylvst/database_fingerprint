# CLF `Video_Games_5` 真实数据端到端实验

运行日期：2026-09-09。

## 数据与范围

- 输入：`dataset/Video_Games_5.json/Video_Games_5.json`
- 格式：Amazon Review JSONL
- 文件大小：466,833,438 字节
- 总记录数：497,577
- 实验样本：96 条
- 抽样方式：扫描完整文件后进行固定种子 reservoir sampling，种子为 `0x564944454f47414d`
- CLF 整数属性：`unixReviewTime`
- 样本溯源字段：源行号、`reviewerID`、`asin`、`overall`、`verified`

本实验的“端到端”表示每个样本都真实执行 CommitEntry、CommitFingerprint、OpenFP、HiddenFP 证明生成与验证、泄露库组装、Extract 和 Identify。它不表示对全部 497,577 条记录生成证明。按本次 96 条证明的实测时间和体积线性估算，全量运行会产生约 23 GB 证明并耗时数十小时，因此实验采用完整文件扫描后的可复现样本。

## 参数

- 服务提供方数量 `C=5`
- 目标服务提供方：SP-3
- `K=5`
- `L=128`
- 指控阈值 `D=70`
- 指纹属性范围：`0..2,000,000,000`
- HiddenFP 证明：Ristretto255 后端

## 结果

| 场景 | 保留数据 | 攻击 | 有效投票 | 与 SP-3 指纹匹配 | 指控结果 |
|---|---:|---:|---:|---:|---:|
| 正常 | 100% | 无 | 475 | 128/128 | SP-3 |
| Subset | 70% | 删除 30% 行 | 340 | 128/128 | SP-3 |
| Bit flip | 100% | 确定性翻转 30% 低 K 位 | 475 | 102/128 | SP-3 |

共生成并成功验证 96 份 HiddenFP 证明，合计 4,505,664 字节。96 个 Entry 签名全部通过验证，目标指纹承诺 opening 通过验证。扫描和抽样耗时 3.37 秒，证明生成与验证耗时 60.36 秒，总耗时 65.46 秒。

## 中间产物

实验输出位于 `results/clf_video_games_5_e2e/`：

- `summary.json`：参数、耗时和三种场景结果。
- `selected_records.csv`：样本来源及发布前后的时间戳值。
- `releases.jsonl`：每条公开输出的 `m_hat`、索引、语句摘要、证明文件和验证状态。
- `proofs/*.bin`：96 份规范编码的 HiddenFP 证明。
- `audit_openings_private.csv`：M9 使用的 `(s,t_mask)`；这是 Owner 私有审计材料。
- `votes_*.csv`：三种场景下每个指纹索引的 `c0/c1` 票数、覆盖状态和提取位。

实验不保存 Owner 签名私钥、ORRC opening key、原始指纹对象或 Pedersen 盲化因子。`votes_normal.csv` 可重建本次提取出的指纹估计，并且本次恰好恢复 128/128 位，因此整个结果目录都应按实验材料管理。程序源码中的固定 Y 仅为可复现测试密钥，不能用于生产。

## 复现

```powershell
cmake -S . -B build/hidden-fp
cmake --build build/hidden-fp --target clf_video_games_e2e -j 4
$env:PATH = "$PWD/build/deps/libsodium-win64/bin;D:/enves/mingw64/opt/bin;$env:PATH"
./build/hidden-fp/clf_video_games_e2e.exe `
  dataset/Video_Games_5.json/Video_Games_5.json `
  results/clf_video_games_5_e2e `
  96
```

第三个参数控制样本数，最小为 32。重复运行会使用相同样本；证明本身包含新随机数，因此证明字节和语句摘要会变化，但验证、提取和指控结论应保持一致。
