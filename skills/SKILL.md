# SKILL — 渐进式披露入口

**纪律**：一次只展开一份。开场用 `loom brief`；需要细节时 `loom skill <名>`；不要把 `references/` 全读进上下文。

| 何时 | 读哪份 |
|---|---|
| 要装配目录、担心写错层、配额/设备号 | `workspace` |
| 要懂值守通道、分支隔离、回传与心跳 | `devpages` |
| 要追加/搜索记忆、设 topic、查计数 brief | `memory` |

## 调用形状

```
./loom skill              # 打印本索引
./loom skill memory       # 打印一份细节
./loom status             # 完整性判据，不是细节
./loom doctor             # 单二进制与通道复核
./loom check              # 呈现判据声明与当前读数
./loom project            # 当前项目指针
./loom mem                # Memory 索引 + Top-N（按需展开）
```

## 边界

- `references/` 里写的是可核对方法与验算方式，不是经验教训；内容变了整体替换。
- skill 不判实现正确性，不写状态词、不回填裁决。
- 包内无项目内容；项目由 `loom clone` / `loom send` / `loom rrun` 注入远端。
