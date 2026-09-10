# Database Fingerprint

本仓库实现并比较三种数据库指纹方案。方案实现、实验程序和测试已经分开：

- `schemes/ndss/`：NDSS 方案，包括密码学工具、指纹生成/嵌入/提取和隐私预算代码。
- `schemes/orrc/`：ORRC 的 C++ 实现及参考 Rust 实现。
- `schemes/clf/`：CLF 融合方案；依赖 NDSS 的指纹组件和 ORRC 的承诺协议。
- `experiments/`：按方案组织的性能、攻击和数据集实验。
- `tests/`：按方案组织的单元与协议测试，共用测试框架位于 `tests/common/`。

完整结构和依赖关系见 [`docs/PROJECT_LAYOUT.md`](docs/PROJECT_LAYOUT.md)。
三种方案的 baseline 实验指标与公平比较口径见
[`docs/BASELINE_EXPERIMENT_PLAN.md`](docs/BASELINE_EXPERIMENT_PLAN.md)。

## 构建与测试

```bash
cmake -S . -B build
cmake --build build --target database_fingerprint
./build/database_fingerprint
```

NDSS benchmark 和 CLF Video Games 端到端实验分别对应 `benchmark` 与
`clf_video_games_e2e` 构建目标。
