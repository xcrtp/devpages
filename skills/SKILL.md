# SKILL — 渐进式披露入口

**纪律**：一次只展开一份。开场用 `hub brief`；需要细节时 `hub skill <名>`；不要把 `references/` 全读进上下文。

| 何时 | 读哪份 |
|---|---|
| rust 工具链没了、要重建 | `rust-env` |
| 要装配目录、担心写错层、配额/设备号 | `workspace` |
| 要编译 zela、想拿二进制缓存 | `remote-build` |
| 要恢复跨会话上下文、切项目口吻 | `context` |
| 要动 submodule、查指向 | `submodule` |
| 要同步、发现 Agent、拿远端构建缓存 | `devpages` |
| 要追加/搜索记忆、设 topic、查计数 brief | `memory` |

## 调用形状

```
./hub skill              # 打印本索引
./hub skill rust-env     # 打印一份细节
./hub status             # 完整性判据，不是细节
./hub doctor             # 环境、子模块与同步后端复核
./hub peers              # 只读发现同包内 Agent 形状
./hub mem               # Memory 索引 + Top-N（按需展开）
```

## 边界

- `references/` 里写的是可核对方法与验算方式，不是经验教训；内容变了整体替换。
- skill 不判实现正确性，不写状态词、不回填裁决。
- 项目上下文在 `contexts/`，不在 skill 里；skill 只讲方法与通道。
