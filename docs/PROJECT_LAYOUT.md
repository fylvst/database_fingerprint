# 项目目录结构

项目按“方案实现、实验、测试、数据和结果”分层。新增代码应放入对应方案目录，避免再次把协议实现与实验入口混在一起。

```text
database_fingerprint/
├── schemes/
│   ├── ndss/
│   │   ├── crypto/          # 公共密码学工具
│   │   ├── fingerprint/     # 指纹生成、嵌入与提取
│   │   └── privacy/         # 差分隐私与预算管理
│   ├── orrc/
│   │   ├── include/orrc/    # C++ 公共头文件
│   │   ├── src/             # C++ 实现
│   │   └── rust-impl/       # ORRC 参考 Rust 实现
│   └── clf/                 # CLF 协议实现
├── experiments/
│   ├── ndss/                # NDSS benchmark、攻击与绘图
│   └── clf/                 # CLF 数据集端到端实验
├── tests/
│   ├── common/              # 测试框架与统一入口
│   ├── ndss/
│   ├── orrc/
│   ├── clf/
│   └── legacy/              # 不参与当前构建的旧测试入口
├── dataset/                 # 实验输入数据
├── results/                 # 实验输出
└── docs/                    # 设计、进度与实验报告
```

## 构建依赖

```mermaid
flowchart LR
    NDSS[ndss library]
    ORRC[orrc library]
    CLF[clf library]
    Tests[database_fingerprint tests]
    NExp[NDSS benchmark]
    CExp[CLF dataset experiment]

    NDSS --> CLF
    ORRC --> CLF
    NDSS --> Tests
    ORRC --> Tests
    CLF --> Tests
    NDSS --> NExp
    CLF --> CExp
```

CMake 分别生成 `ndss`、`orrc`、`clf` 三个静态库。CLF 只通过这两个库依赖 NDSS 与 ORRC，不直接编译它们的源文件。实验目标也只链接所需方案库。

## 目录约定

- 协议或算法实现放入 `schemes/<方案>/`。
- 数据集适配、计时、攻击模拟、结果导出和绘图放入 `experiments/<方案>/`。
- 测试文件放入 `tests/<方案>/`；跨方案测试按被测的上层方案归类。
- `dataset/` 保存输入，`results/` 保存可复现实验输出，生成文件不放回方案源码目录。

2026-09-10 之前文档中的旧路径可按以下关系换算：`src/{crypto,fingerprint,privacy}` 对应 `schemes/ndss/`，`src/clf` 对应 `schemes/clf`，`third_party/orrc` 对应 `schemes/orrc`，`bench` 对应 `experiments/ndss`。
