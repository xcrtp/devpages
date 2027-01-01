# devpages — 同步后端与值守通道（项目无关）

**何时读**：要开值守会话、理解命令往返、回传文件、或核对接下来的分支隔离形状。

## 定位

根目录 `loom.config.json` 持久给出 `repository`、`agent` 与 `pat_file`。PAT 实体随本地包、由 `pat_file` 指向，不进远程；`loom config` 查看、`loom config set` 覆盖式改。env `LOOM_REPO` / `LOOM_AGENT` / `LOOM_PAT_FILE` / `LOOM_TOKEN` 可临时覆盖，不必每次指定，明文不进读数。

远端仓库只作**传输与编译后端**：同步、Agent 发现、值守执行、二进制构建与缓存。多远程分支隔离工作流，通过提交仓库内容做 Agent 交流；不建 issue、不建 PR、不把协作过程的结论回填主干。

## 命令通道

```
loom shell [名]             开值守会话 → shell/<名> 分支
loom rrun / loom lrun        远端 / 本地，两条命令不做自动分发
loom steps <步骤.json>       串式命令，一次往返
loom send / __send           本地 → runner 上传（≤1 MiB）
loom get / __put             runner → 本地回传（≤1 MiB 走 file，更大走 orphan 强推并读完即回收）
loom which                  心跳存活探测（5s 粒度，阈值 15s）
loom shell-drop             删会话分支并 cancel run
```

`cmd.json` / `out.json` 走 `api.github.com` contents；ETag 条件请求 304 不计 REST 配额；nonce 去重、409 重试。注入发生在本地壳层，远端形状一字节不改。

## 分支隔离

`agent/<名>` 放形状声明、`work/<名>` 放进行中的工作、`shell/<名>` 放值守会话、`cache/<名>` 放临时回传。前缀即角色，用完即弃；`concurrency: shell-${{ inputs.session }}` 防同名会话抢分支。

## 项目注入

值守 runner 的 prepare 不假定任何项目：`inputs.project_url` 为空就跳过克隆，缓存与构建步骤由 `inputs.cache_path` / `inputs.build_cmd` 决定。项目通过 `loom clone` / `loom send` / `loom rrun` 进入远端工作目录，包内只留 `bin/project.json` 指针。

## 边界与验算

- 判据外置：`checks/shapes.json` 声明形状，第三方检查侧复算，`loom check` 只呈现。
- 公共仓库标准 runner 不消耗计费额度；单 job 6 小时硬上限、值守空闲自退。
- `loom doctor` 一次给出后端可达、REST 配额、并发 run、心跳新鲜度四项读数。

## 承载层自适应（send）

`loom send` 按体积自动选档，用户不感知片：≤ `LOOM_PART_SIZE`（默认 16 KiB）单片直送；中档自动切片、序号落地、合并后按总 sha12 准入，不符带理由拒收并删坏片；超过 `LOOM_BRANCH_LIMIT`（默认 4 MiB）走 orphan 强推独立分支、runner 取回、读完回收。命令去向仍由人显式选（`lrun` 本地 / `rrun` 远端），这里只自适应一份文件怎么送。大 body 的 API 提交走 stdin，避开命令行单参数上限。

## 独立 Git 同步

`loom git clone <url> [目录]` 在包外引入本地仓（默认 `--depth 1`，`LOOM_GIT_DEPTH` 可调），`.git` 不进 loom 包；`loom git status|push|pull [目录] [分支]` 做本地仓与远端的拓扑同步，方向显式，不做隐式自动同步。认证由 `http.extraHeader` 临时注入，明文不落盘、不进读数。

## 模板独立来源寻址

`loom.config.json` 的 `repository` 只管同步后端与编译值守；模板来源走 `loom template pull <owner/repo>@ref:path [名] [路径:角色,...]`，与 `LOOM_REPO` 解耦。浅克隆到易失层，按上游 `template.json` 的 `files(path, role, sha)` 抽形状（无 manifest 时按关注面白名单），落地 `templates/<名>`，`source` 写成可回溯的上游串。之后 `loom init <名>` / `loom adopt <名>` 走现有投影。

解析顺序：本地目录 → 包内 `templates/<名>` → 同步后端 `template/<名>` 分支；本地优先，换 `LOOM_REPO` 不影响已有本地模板。拉取显式触发、不做隐式自动同步；上游 404 或断网带理由退化，静态层仍可用。拉来的内容不进 `checks/shapes.json`，判定仍由第三方检查侧复算。

Skill 不另开写入口：Template 提供文件与 sha 声明，Skill 决定哪些文件按什么角色进索引；`skill` 索引由 manifest 生成，正文按 `reference` 取。Memory 不做自动合并，只读索引行，由人显式导入带来源的新条。

## 工作缓存注册与存活准入

`loom work-cache [show|add <路径>|setup "<命令>"|del <值>|push]` 维护包根 `bin/work-cache.json`（覆盖式）：`paths` 是 runner 重启时要恢复的目录，`setup` 是恢复后执行的命令。每次变更自动覆盖式推到后端 main 的 `bin/work-cache.json`。值守 workflow 启动时读该形状，`actions/cache@v4` 按 `loom-work-<session>-<manifest sha12>` 恢复，job **正常结束**时由 post-save 落盘；cancel 不保存，所以 `loom shell-drop` 先发 `quit` 让值守正常退出，再 cancel 兜底并回收残留 in_progress run。

`rrun` / `get` / `send` / `steps` 提交前先做心跳新鲜度准入（20s 阈值、带 cache-buster 防抖动）：值守不在线就带理由拒收，不提交、不傻等 180s；命令期间每 2s 复核一次，连续两次失联才早退。恢复命令与缓存读数写进 `out.json` 的 `work_cache_hit` / `work_cache_key`，由 `loom run` 呈现，不进 `checks/shapes.json`。
