# reference: memory — Memory 与计数 brief

**何时读**：要追加/搜索记忆、设 active topic、或想知道为什么每隔几条命令会自动出现一段 brief。

## 形态

```
memory/
├── index.json      极轻索引：schema / 状态枚举 / 权重表 / brief_top_n / brief_every（可全读）
└── entries.jsonl   追加式单文件：一条一行，body 按需取
bin/runtime.json    覆盖式、易失、会话级：count / topic / access
```

像 Skill 一样「索引 + 按需展开」：**索引小到可以每次全读，条目永远不整包灌进来**。用结构化 JSONL 而非纯 Markdown，是对 GAPS 的根本分野——烂账的病根是每次查看必须全读整份文档且无结构，不是"记了经历"。

## 可审计

条目带 `id / ts / agent / topic / status / summary / body / sha`；`mem show` 用 `id|ts|agent|topic|summary` 重算 sha 校验。状态变更**不改写原条**，而是追加一条 `{"kind":"close","ref":"m0001"}` 事件；`mem` 现算 active 视图，审计能读全历史，**读取从不读历史**。状态封闭表：`open / pending / tbd / closed`，`closed` 降权不删。

单文件追加也避开手册红线：持久层建 200 小文件要 60s，一条记忆一文件会把配额与元数据操作一起拖垮。

## 命令面

```
loom mem                        索引 + Top-N（不展开 body）
loom mem topics                 Topic 关联计数
loom mem topic <名>             设 active topic
loom mem add <topic> <status> <summary> [body]
loom mem close <id>             追加 close 事件
loom mem search <词> [topic] [status]   只给索引行
loom mem show <id>              展开 body + sha 校验
loom lrun <命令> [cwd]          本地执行
loom rrun <命令> [cwd]          远端值守执行
```

`lrun` / `rrun` **不做自动分发**：本地与远端由人显式选，loom 不替你判断。旧 `loom run` 归位为 `rrun` 别名，仍计数，不漏埋点。

## LRU 与权重

```
w = 状态加权 + topic 匹配 + min(访问次数, cap) × w_access + 新近分
```

权重表在 `memory/index.json` 里给，loom 只读不写；形状稳定、口径外置。`mem search` / `mem show` 命中登记访问；每次 `lrun` / `rrun` 也给 active topic 下未关闭条目一次访问事件——**每次转发就是一次访问，LRU 零额外机制**。最新加的、未关闭的、待确定的自然浮上来，`closed` 沉底。

## 计数 brief

`bin/runtime.json` 的 `count` 每过 `brief_every`（默认 5，可 `LOOM_BRIEF_EVERY` 覆盖）就自动插一段 brief：规则锚点、三层分工、命令面、active topic、Memory Top-N。**注入发生在本地壳层、命令输出之前**，远端 `cmd.json` / `out.json` 一字节不改，检查侧判据不受影响。计数是会话级、易失的，新会话归零合理——brief 防的是会话内漂移。

## 边界

- Memory **只做记录**：不参与 loom 拒收、不进主干、不变成下一次准入条件；判定权在第三方检查侧。
- 自动插入的是**提醒**，不是准入。
- 跨会话底座仍是自包含包（解压 + `loom brief`）；Memory 补的是"当前有哪些条目在"，不是"上一轮说了什么"。
- 断网时静态层全在，`rrun` 退化并带理由说明，不伪称在线。

## 验算

```
loom mem                        # 索引 + Top-3，不展开 body
loom mem search <词>            # 命中行数 + 索引行
loom mem show <id>              # sha 校验 ✅
loom mem topic devpages; loom mem # topic 匹配项权重上浮
loom lrun x5                    # 第 5 次前出现自动 brief
```
