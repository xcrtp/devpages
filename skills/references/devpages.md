# devpages — 同步、Agent 发现、构建与缓存

## 身份
`devpages` 是**传输与编译后端**，不是协作平台：不建 issue、不开 PR 审查、不用 Pages 承载上下文。包仍自包含，解包即用；联网只是可选的一条同步通道。

## 多远程分支隔离工作流

| 分支形态 | 承载 |
|---|---|
| `main` | 站点、编译工作流、包形状镜像（管理器源码） |
| `agent/<名>` | 一个 Agent 一支；分支根 `agents/<名>.json` 是当前形状声明 |
| `work/<主题>` | 一项工作一支；本地 worktree 对应，跑完即弃 |

分支名不带日期与版本史。一个工作、一个分支、一个工作目录；合并不是必需步骤，形状同步靠提交内容而非合流。

## 提交仓库内容做 Agent 交流
- **内容即消息**：提交的是形状声明 JSON（名字、当前形状串、可读读数、所属分支），不是叙述、不是进度、不是审查意见。
- commit message 只作形状锚点（`shape: <名>`），不写"上一轮怎样""因为所以"。
- `hub sync [分支]` 写一份声明并推送；`hub peers` 只读各分支的当前声明，不读提交历史、不读别的 Agent 的经历。
- 发现结果不参与判定、不回填准入条件。经历可查阅，形状才生效。

## 构建与缓存
```
hub remote-build <项目>   # workflow_dispatch，本地不编译
hub cache-get             # 按 artifact 名 + key 提示取回到 bin/
```
`remote-build.yml` 的产物是**独立缓存分支**——orphan 提交只含一份二进制，强推到 `cache/zela-bin`，实体经 `api.github.com` 的 `contents/raw` 读写。它归位为「无值守会话时的一次性编译」备用通道；默认产物通道是值守的 `__put` 回传（见下）。

不上传 Actions 工件：工件下载会 302 到白名单外 Azure blob 域，`cache-get` 也不消费它。此前积累的冗余 `zela-bin` / `hub-bin` 工件已清理，只留 Pages 部署自身的 `github-pages` 工件（18 个，合计约 0.5 MiB）。这省下共享的 500 MB 工件配额，也避免"看着有产物其实取不到"的假成功。

编译目标可切 `gnu` / `musl`；静态 PIE 产物跨 glibc 版本可用，动态产物只保证同代 runner 可用。单文件受 Contents API 100 MB 限制，base64 通道实际稳妥上限约 75 MiB；普通 git 提交 >50 MiB 有警告、>100 MiB 被阻止。`cache-get` 带 `Accept: application/vnd.github.raw+json`，否则 1 MB 以上文件的 `content` 会是空串。

```
hub remote-build zela       # 编译 + 强推独立分支
hub cache-get               # 经 contents/raw 取回，ELF 形状准入
hub cache-drop              # 用完即弃
```

形状准入：下载体必须是 `\x7fELF`；不是就带理由拒收，不留坏文件。判据是本地产物 sha12 与分支 blob 一致，且能实跑。

## 收拢的散件
| 原先散在 | 现在 |
|---|---|
| 环境 df/stat/probe 大段命令 | `doctor` 一次出读数 |
| 回复规范与项目口吻 | `context` / 顶层三份 |
| 记忆（上次发生什么） | 覆盖式当前陈述，无事件日志 |
| 其他 Agent 感知 | `peers` 只读形状发现 |
| 跨会话协作 | 包即状态 + 分支提交内容 |

## 验算
- `hub doctor` 显示同步后端可达与分支数；
- `hub sync` 后另起一处 `hub peers` 读到同一 name 与 shape 串；
- `hub remote-build` 返回 204 且 run 出现在 Actions；
- `hub cache-get` 后 `bin/` 出现 ELF 二进制，两次同输入 sha 相同。

## 边界
判定权在第三方检查侧。`peers` 可查阅、`check` 可复算，但都不进主干、不参与判定。缺凭证时命令只打印计划或标 ⚠，不改包、不写状态词。

## patch 叠加（不改上游）

上游仓只读。改动以 `git diff` 文本提交到 `patches/`，`patches/index.json` 记 `base_sha` 与可观察 `marker`。编译步骤 clone 上游 → 核 HEAD 与 `base_sha` → `git apply` → 编译 → 强推独立分支 → `cache-get` → 实跑 → `cache-drop`。

```
hub patch <本地.patch>                     # 覆盖式提交，带 sha 更新
hub remote-build zela <patch名>            # inputs.patch
hub cache-get                              # ELF 准入 + sha12 读数
hub cache-drop
```

**基准漂移时显式拒绝**，不静默失效：patch 与上游形状绑在同一根轴上，上游一漂，编译带理由红，需重新生成 patch。这与 spec 的单向性同构：patch 是形状声明，不是历史记录；实现（workflow）对齐它。

替代形态对比：fork 上游（完整历史，但多一个仓、与"不另立仓库"冲突）；overlay 分支镜像 815 份源码（不需要 apply，但搬运重）；单文件 raw 覆盖（最简单，但只适合一个文件、没有可复算的 diff 形状）。patch 叠加是"最小可复算形状"，故为默认通道。

## 编译缓存（与 Fetch 缓存分开）

Fetch 缓存只管依赖拉取，`target/` 不缓存 ⇒ 每次全量编译。`actions/cache@v4` 缓存 `zela-src/target` 整目录，key 由 `Cargo.lock` 哈希 + target + `patches/**` 哈希构成；`restore-keys: zela-target-<target>-` 允许部分命中，交给 cargo 自己按 fingerprint 决定重编哪些 crate。

```
hub build-readout           # 读 cache_hit / compile_seconds / bin_sha12
```

实测三档读数：冷编译 321 秒（总 354 秒）；同 key 精确命中 56 秒（总 83 秒）；改一行 patch 后部分命中 46 秒（总约 90 秒），产物 sha12 随 patch 变化，未命中版 `11754db2068e`、增量版 `978fdb952e33`。`target/` 1.6G，压缩缓存条目约 424 MB，仓库缓存额度 10 GB 足够。

**判据**：同 key 连跑两次 `cache_hit=true` 且 `compile_seconds` 显著下降、`bin_sha12` 不变；改源码时精确命中失效但 `compile_seconds` 仍远小于冷编译。读数由 workflow 覆盖式写到 `build-readout.json`，hub 经 `contents/raw` 读回，不读 run 日志（日志下载会落到白名单外域）。

时钟口径：`compile_seconds` 只覆盖 `cargo build`，apt 与 `rustup target add` 移出计时，读数才反映纯编译增量。

## 值守会话（高频短命令）

值守不是取代沙箱，是把「需要远端编译环境」的项目相关命令收拢到一处。

| 层 | 场所 | 读数 |
|---|---|---|
| 项目无关 / 纯本地文件 | 沙箱 | 3–5 ms |
| 需最新二进制、源码、target、工具链 | 值守 runner | 2.8–3.2 s 往返 |
| 一次性大编译 | `remote-build` dispatch | 冷 321s / 命中 56s |

runner 上二进制、源码、`target/`、musl 工具链常驻，命令回执只有几 KB；不再把 45 MiB 二进制拉回沙箱，也不必担心沙箱缺工具链或 glibc 版本。

```
hub shell [名]              # 建 shell/<名> 分支 + 触发 shell.yml
hub run <命令> [cwd]        # 提交 cmd.json，等 out.json 回执
hub shell-drop [名]         # 用完即弃
```

**轮询粒度**：runner 侧 300 ms、hub 侧 200 ms。runner 用 `If-None-Match` / ETag 条件请求，304 不计入 REST 配额，因此细粒度轮询不消耗 5000/h 额度；实测值守两分钟加七条命令仅用 27 次配额。命令变化才 200，触发执行并覆盖式写回 `out.json`，每次命令重置空闲计时（默认 20 分钟）。

**形状**：`cmd.json` 是结构化声明（nonce、cmd、cwd、env、timeout），`out.json` 是读数（nonce、exit_code、stdout、stderr、elapsed_ms、bin_sha12）。nonce 去重保证同一命令不重复执行，也防止读到上一次回执。会话分支独立、强推可弃，与主分支零静态引用。

**成本**：启动一次约 105 秒（编译准备，可命中 target 缓存），之后只付空闲 runner 时长。相比每次 dispatch 固定 12–15 秒开销，超过约 8 条命令即回本；二进制不随包，免去每轮 45 MiB 传输。

**边界**：不是交互 TTY，无流式输出、无 Ctrl-C；命令形状里 timeout 默认 900 秒，长编译可直接走 `hub run`，`remote-build` 归位为备用。空闲 20 分钟自退，`shell-drop` 显式回收分支；主分支 workflow 更新对已启动 run 不生效。判定读数在 `out.json`，不由值守进程自己裁定。

## 文件回传（`__put` 特殊命令）

原先「单独跑一个 dispatch → 强推独立分支 → `hub cache-get` 取回」归位为备用。默认链路是：在值守 Shell 里执行命令生成文件，再用一个特殊命令让值守把文件回传给 hub。编译也走 `hub run`（命令 timeout 放宽到 900 秒，编译缓存已命中时 46 秒）。

```
hub run 'cargo build --release ...'        # 值守内生成/更新产物
hub run '__put zela-bin'                  # 特殊命令：告诉值守回传
hub get <远端文件> [本地名]               # 同形状的人用入口
```

**形状**：`cmd.json` 多一个 `put` 字段即成为特殊命令；值守看到它就不执行 shell（`cmd` 为空），改为读文件并回传，`out.json` 回执带 `put_name` / `put_size` / `put_sha12` / `put_written` / `put_via`。按体积分流：≤1 MiB 走会话分支 `file`（base64 承载）；更大走 `cache/<session>` 的 orphan 强推，回执带 `put_branch`。hub 收到同 nonce 回执后按 `put_via` 选路径，经 `contents/raw` 读回，比对 sha12 不符就带理由拒收，一致才落到 `bin/`，并回收大文件的独立分支。

```
cmd.json   { nonce, cmd: "", put: "zela-bin", timeout: 900 }
file       小文件原始字节（base64 承载）
cache/<s>  大文件单 blob（orphan 强推）
out.json   { nonce, exit_code, put_size, put_sha12, put_written, put_via, put_branch }
```

**判据**：回执 `exit_code=0`、`put_written=true`、`put_sha12` 与读回字节一致、本地落地体积等于 `put_size`。第一次试过把 45 MiB 二进制直接塞 contents 的 base64 承载，PUT 失败（`put_written=false`），hub 当时读到旧 `file` 形状而 sha12 不符——因此既有准入检查 `put_written`，也有 sha12 比对，不会把旧形状当新产物。通道仍是 `api.github.com`，不经过工件 blob 域。

**实测**：小文件 258 字节往返约 5.9 秒；45 MiB 静态二进制走 orphan 强推往返约 13 秒、落地 sha12 `978fdb952e33`、`[PATCHED-BY-HUB-2]` 可跑；值守内短命令往返约 3.6 秒。

**包形状**：`bin/zela-bin` 不随包。需要本地副本才 `hub get zela-bin`；日常跑命令用 `hub run './zela-bin ...'`，二进制留在 runner 上。`cache-get` 归位为 `hub get zela-bin` 的别名；独立分支与 `cache-drop` 仅在备用通道触发过时才有用。

**边界**：回传大文件走独立分支强推，不再受 contents API 的 base64 承载限制；分支读完即回收。若文件远超 git 单 blob 100 MiB 上限，需分块或改自托管通道。

## 值守能力面（八项增补）

| 能力 | 入口 | 形状 / 读数 |
|---|---|---|
| 存活探测 | `hub which` | `heartbeat.json`（5s 粒度），新鲜度 ≤15s 判在线 |
| 反向上传 | `hub send` / `__send` | `cmd.upload`，回执 `upload_sha12` / `upload_written` |
| 串式命令 | `hub steps <json>` | `cmd.steps`，回执 `step_readouts`，一次往返 |
| 会话内编译读数 | `hub run` 含 cargo build | 回执 `compile_seconds` / `cache_hit` / `compile_cache_hit` |
| 并发组收敛 | `shell.yml` 的 `concurrency` | 同名 dispatch 状态 `pending`，不抢分支 |
| drop 连带 cancel | `hub shell-drop` | POST `actions/runs/<id>/cancel`，分支同删 |
| 判据外置 | `hub check` + `checks/shapes.json` | 只呈现声明面与当前读数，不下判定 |
| 配额/并发探针 | `hub doctor` | `rate_limit` core 剩余、`in_progress` run 数 |

**心跳**：值守每 5 秒覆盖式写 `heartbeat.json`（schema、session、at、nonce、branch）；PUT 不经过 ETag 条件请求，约 480 次/小时/会话，在 5000/h 额度内。`hub which` 不提交命令，纯读形状的新鲜度，避免为探测本身制造一次执行。

**上传**：与 `__put` 对称。≤1 MiB 的本地文件以 base64 放进 `cmd.upload`（path + content），值守写到 runner 的 `cwd` 下并回执 `upload_sha12`；hub 比对本地 sha12。大文件不塞命令形状，仍走独立分支通道。

**串式**：`steps` 是 `{cmd,cwd,timeout}` 数组，顺序执行、遇非零即停（可 `continue_on_error`），stdout/stderr 聚合、各项 exit_code 进 `step_readouts`。连续探查只付一次约 3–5 秒往返。

**编译读数**：`取回编译缓存` 步骤的 `cache-hit` / `cache-matched-key` 经 env 注入值守脚本，进每份 `out.json`；命令含 `cargo build` 时另给 `compile_seconds`。实测命中编译缓存下 0.32 秒、`cache_hit=true`，不必再查 `build-readout.json`。

**并发与回收**：`concurrency: shell-${{ inputs.session }}` 且 `cancel-in-progress: false`，重复开同名会话排队不并发；实测二次 dispatch 状态 `pending`。`hub shell` 回读新 run id 记进 `bin/shell.json`，`hub shell-drop` 先 cancel 再删分支；实测 run 收敛为 `completed/cancelled`、会话分支消失。

**判据外置**：`checks/shapes.json` 声明 `cmd.json` / `out.json` / `heartbeat.json` / `file` / `cache_branch` 该有什么字段；`hub check` 只把声明面与当前读数并排呈现，判定由第三方检查侧复算，不写回本包。

**两个实测坑**：`rate_limit` 是 `api.github.com` 根端点，不是 `/repos/<repo>/rate_limit`（后者 404）；contents API 在刚 PUT 后可能短暂返回旧 sha 导致下一次 PUT 409，故 `cmd.json` 提交带 cache-buster 且 409 重试 4 次。cancel 返回 `{}` 也算成功。

**边界**：`send` 上限 1 MiB；`steps` 不提供交互 TTY；心跳与读数都是覆盖式形状，会话结束即弃。`__put` 大文件仍走 orphan 强推并读完即回收。

## 编译速度实测（旧项目：改 `list.rs` 标记）

用最先做过的 patch 项目复测：把 `list.rs` 里 `[PATCHED-BY-HUB-2]` 改成别的字符串 → 编译 → 回传 → 沙箱实跑 → 改回 → 编译 → 恢复基线哈希。

| 阶段 | 旧链路 | 值守链路 |
|---|---|---|
| 冷编译（无 target 缓存） | 321 s | — |
| 改一行、部分回退缓存 | 46 s | — |
| 改一行、target 常驻热缓存 | — | **6.7–6.9 s** |
| 无改动 no-op | — | 0.32 s |
| 端到端（改→编译→拿到可跑二进制→实跑） | ~103 s | **28.8 s** |

值守读数：改一行 `COMPILE_MS=6688/6717/6739`，`cache_hit=true`，`hub run` 往返 10–12 s；`__put` 回传 45 MiB 并回收分支 14–18 s；端到端 28.8 s。编译本身约 **6.9×**，端到端约 **3.6×**，相对冷编译约 **48×**。

**可复算**：改回后 `strip ./zela-bin`，`bin_sha12` 回到 `978fdb952e33`，`list` 显示 `[PATCHED-BY-HUB-2]`；`[HUB-E2E-TEST]` 版本落地 sha12 `ccba9306fadd` 且可跑。会话恢复基线，本地 `bin/` 不留二进制。

**实测坑**：增量编译产物 `cp` 后若忘了 `strip`，字形等价但 `bin_sha12` 变成 `48fe017c520d`；补一次 `strip`（198 ms）即回到基线。哈希准入能立刻发现这处形状漂移，不会把"功能一样"当成"产物一样"。

## 命令面归位：lrun / rrun / Memory

`hub run` 归位为 `rrun` 的别名，仍计数，不漏埋点。本地与远端由人显式选，**不做自动分发**：

```
hub lrun <命令> [cwd]     本地执行
hub rrun <命令> [cwd]     远端值守执行
```

两条都过同一个会话级计数面（覆盖式 `bin/runtime.json`），每 `brief_every` 次自动插一段 brief；注入发生在本地壳层、命令输出之前，远端 `cmd.json` / `out.json` 一字节不改。Memory 的形状、权重、Topic 关联、LRU、判据声明见 `skills/references/memory.md` 与 `checks/shapes.json`，本份不重复。

**边界**：Memory 只做记录，不参与 hub 拒收、不进主干、不变成下一次准入条件；自动插入的是提醒而非准入。计数易失、新会话归零，brief 防的是会话内漂移。
