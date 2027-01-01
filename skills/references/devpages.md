# devpages — 同步后端与值守通道（项目无关）

**何时读**：要开值守会话、理解命令往返、回传文件、或核对接下来的分支隔离形状。

## 定位

根目录 `hub.config.json` 持久给出 `repository`、`agent`、`pat_file` 与 `fingerprint`（PAT 的 sha12）。PAT 实体随本地包、由 `pat_file` 指向，不进远程；`hub config` 查看、`hub config set` 覆盖式改、`hub config pin` 钉随包凭证的指纹。env `HUB_REPO` / `HUB_AGENT` / `HUB_PAT_FILE` / `HUB_FINGERPRINT` / `HUB_TOKEN` 可临时覆盖，不必每次指定，明文不进读数。

远端仓库只作**传输与编译后端**：同步、Agent 发现、值守执行、二进制构建与缓存。多远程分支隔离工作流，通过提交仓库内容做 Agent 交流；不建 issue、不建 PR、不把协作过程的结论回填主干。

## 命令通道

```
hub shell [名]             开值守会话 → shell/<名> 分支
hub rrun / hub lrun        远端 / 本地，两条命令不做自动分发
hub steps <步骤.json>       串式命令，一次往返
hub send / __send           本地 → runner 上传（≤1 MiB）
hub get / __put             runner → 本地回传（≤1 MiB 走 file，更大走 orphan 强推并读完即回收）
hub which                  心跳存活探测（5s 粒度，阈值 15s）
hub shell-drop             删会话分支并 cancel run
```

`cmd.json` / `out.json` 走 `api.github.com` contents；ETag 条件请求 304 不计 REST 配额；nonce 去重、409 重试。注入发生在本地壳层，远端形状一字节不改。

## 分支隔离

`agent/<名>` 放形状声明、`work/<名>` 放进行中的工作、`shell/<名>` 放值守会话、`cache/<名>` 放临时回传。前缀即角色，用完即弃；`concurrency: shell-${{ inputs.session }}` 防同名会话抢分支。

## 项目注入

值守 runner 的 prepare 不假定任何项目：`inputs.project_url` 为空就跳过克隆，缓存与构建步骤由 `inputs.cache_path` / `inputs.build_cmd` 决定。项目通过 `hub clone` / `hub send` / `hub rrun` 进入远端工作目录，包内只留 `bin/project.json` 指针。

## 边界与验算

- 判据外置：`checks/shapes.json` 声明形状，第三方检查侧复算，`hub check` 只呈现。
- 公共仓库标准 runner 不消耗计费额度；单 job 6 小时硬上限、值守空闲自退。
- `hub doctor` 一次给出后端可达、REST 配额、并发 run、心跳新鲜度四项读数。
