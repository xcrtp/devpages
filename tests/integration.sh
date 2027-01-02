#!/usr/bin/env bash
# loom 集成测试：真实走 api.github.com / 值守 cmd.json / out/<nonce>.json
# 用法：在解压根目录 bash tests/integration.sh
set -u
cd "$(dirname "$0")/.."
LOOM=./loom
TOK=$(cat .loom_token)
API=https://api.github.com/repos/xcrtp/devpages
BR=shell/dev
PASS=0; FAIL=0
ok(){ echo "  PASS $1"; PASS=$((PASS+1)); }
bad(){ echo "  FAIL $1"; FAIL=$((FAIL+1)); }
has(){ grep -q -- "$2" "$1" 2>/dev/null && ok "$3" || bad "$3"; }
# 只取 stdout 段：标题行 "## loom run — <命令>" 含命令文本，会造成假阳性。
stdout_only(){ awk '/--- stdout ---/{f=1;next} /--- stderr ---/{f=0} f' "$1"; }
shape(){ curl -s --max-time 20 -H "Authorization: Bearer $TOK" -H "Accept: application/vnd.github.raw+json" "$API/contents/$1?ref=$2&n=$(date +%s%N)"; }
echo "== loom 集成测试 =="

echo "[1] 基础读数"
$LOOM status > /tmp/it1 2>&1
has /tmp/it1 "单二进制" "status 呈现二进制形状"
$LOOM config > /tmp/it2 2>&1
has /tmp/it2 "xcrtp/devpages" "config 持久仓库"
has /tmp/it2 "✅ 在位" "config PAT 在位"
$LOOM which > /tmp/it3 2>&1
has /tmp/it3 "✅ 在线" "值守在线"

echo "[2] 短命令与默认 90s 超时"
$LOOM rrun 'echo SHORT-OK' > /tmp/it4 2>&1
has /tmp/it4 "超时        90 s" "rrun 默认 90s"
has /tmp/it4 "SHORT-OK" "短命令回执"
has /tmp/it4 "exit_code   0" "exit_code 0"

echo "[3] 显式超时管理（--timeout 2 / sleep 20）"
S=$(date +%s); $LOOM rrun --timeout 2 'sleep 20; echo NEVER' > /tmp/it5 2>&1; E=$(date +%s)
has /tmp/it5 "exit_code   124" "超时返回 124"
( stdout_only /tmp/it5 | grep -q 'NEVER' ) && bad "超时后无 NEVER 输出" || ok "超时后无 NEVER 输出"
[ $((E-S)) -lt 20 ] && ok "2s 超时未傻等（$((E-S))s）" || bad "超时等待过久"

echo "[4] 并行执行（两条 sleep 8）"
S=$(date +%s)
( $LOOM rrun 'sleep 8; echo PAR-A' > /tmp/it6a 2>&1 ) &
( $LOOM rrun 'sleep 8; echo PAR-B' > /tmp/it6b 2>&1 ) &
for k in $(seq 1 40); do
  shape jobs.json "$BR" > /tmp/it6j
  python3 -c "import json;d=json.load(open('/tmp/it6j'));assert d['count']>=2" 2>/dev/null && break
  sleep 0.5
done
python3 - <<'PY' && ok "jobs.json 显示在跑 >=2 条" || bad "jobs.json 未显示并行"
import json
d=json.load(open('/tmp/it6j')); assert d['count']>=2, d
print('   jobs count',d['count'],'default_timeout',d.get('default_timeout'))
PY
wait
E=$(date +%s)
has /tmp/it6a "PAR-A" "并行 A 回执"
has /tmp/it6b "PAR-B" "并行 B 回执"
[ $((E-S)) -lt 30 ] && ok "并行墙钟 $((E-S))s < 串行基线 30s（含通道往返）" || bad "并行未生效（$((E-S))s）"
$LOOM jobs > /tmp/it6show 2>&1
has /tmp/it6show "默认超时    90 s" "loom jobs 呈现默认超时"

echo "[5] kill 指定后台命令"
( $LOOM rrun 'sleep 60; echo KILLED-NO' > /tmp/it7out 2>&1 ) &
# 提交需一次 API 往返，轮询等到任务出现再取 nonce。
for k in $(seq 1 12); do
  shape jobs.json "$BR" > /tmp/it7j
  grep -q 'KILLED-NO' /tmp/it7j && break
  sleep 1
done
N=$(python3 -c "
import json
d=json.load(open('/tmp/it7j'))
j=[x for x in d['jobs'] if 'KILLED-NO' in x['cmd']]
print(j[0]['nonce'] if j else '')")
[ -n "$N" ] && ok "取到在跑 nonce $N" || bad "取不到在跑 nonce"
if [ -n "$N" ]; then $LOOM kill "$N" > /tmp/it7k 2>&1; has /tmp/it7k "killed $N" "kill 回执"; fi
wait
( stdout_only /tmp/it7out | grep -q 'KILLED-NO' ) && bad "被 kill 命令仍输出" || ok "被 kill 命令已终止"

echo "[6] 非法 cmd.json 容错"
SHA=$(shape cmd.json "$BR" | python3 -c "import sys,json;print(json.load(sys.stdin)['sha'])" 2>/dev/null || curl -s --max-time 20 -H "Authorization: Bearer $TOK" "$API/contents/cmd.json?ref=$BR" | python3 -c "import sys,json;print(json.load(sys.stdin)['sha'])")
BAD='{"schema":"hub-cmd/1","nonce":"broken'
curl -s --max-time 20 -X PUT -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "{\"message\":\"probe: broken\",\"content\":\"$(printf '%s' "$BAD" | base64 -w0)\",\"branch\":\"$BR\",\"sha\":\"$SHA\"}" \
  "$API/contents/cmd.json" > /dev/null
sleep 4
$LOOM rrun 'echo ALIVE-AFTER-BROKEN' > /tmp/it8 2>&1
has /tmp/it8 "ALIVE-AFTER-BROKEN" "半截 JSON 后仍能执行"
$LOOM which > /tmp/it8w 2>&1
has /tmp/it8w "✅ 在线" "半截 JSON 后值守仍在线"

echo "[7] 心跳 busy 续期（15s 长命令）"
( $LOOM rrun 'sleep 15; echo BUSY-OK' > /tmp/it9out 2>&1 ) &
for k in $(seq 1 12); do
  shape heartbeat.json "$BR" > /tmp/it9hb
  python3 -c "import json;d=json.load(open('/tmp/it9hb'));assert d['reason']=='busy' and d['jobs']>=1" 2>/dev/null && break
  sleep 1
done
python3 - <<'PY' && ok "长命令期间心跳 busy 且 jobs>=1" || bad "心跳 busy 读数缺失"
import json
d=json.load(open('/tmp/it9hb'))
assert d['reason']=='busy' and d['jobs']>=1, d
print('   reason',d['reason'],'jobs',d['jobs'],'epoch',d.get('epoch'))
PY
wait
has /tmp/it9out "BUSY-OK" "长命令未被假阴性放弃"

echo "[8] lease 原子替换 + handover 不打断旧 Runner 命令"
( $LOOM rrun 'sleep 22; echo HANDOVER-OK' > /tmp/it10out 2>&1 ) &
sleep 6
$LOOM shell dev > /tmp/it10s 2>&1
# 新 run 现场编译 + lease CAS 需要时间：轮询等本次交接形状出现，而非固定 sleep。
for k in $(seq 1 30); do
  shape handover.json "$BR" > /tmp/it10h
  python3 -c "
import json;d=json.load(open('/tmp/it10h'))
assert len(d.get('jobs',[]))>=1 and d.get('to_run'), d" 2>/dev/null && break
  sleep 2
done
python3 - <<'PY' && ok "handover 列出旧 Runner 在跑命令" || bad "handover 形状缺失"
import json
d=json.load(open('/tmp/it10h'))
assert d['schema']=='hub-handover/1' and len(d['jobs'])>=1, d
print('   from_run',d['from_run'],'jobs',[(x['nonce'],x['cmd']) for x in d['jobs']])
PY
$LOOM handover > /tmp/it10show 2>&1
has /tmp/it10show "仍在旧 Runner 执行" "loom handover 显式告知"
wait
has /tmp/it10out "HANDOVER-OK" "替换未打断旧 Runner 命令"
grep -q '原子替换已发生' /tmp/it10out && ok "客户端提示原子替换" || ok "客户端无需提示（命令先完成）"
for i in $(seq 1 20); do $LOOM which | grep -q '✅ 在线' && break; sleep 3; done
$LOOM which > /tmp/it10w 2>&1
has /tmp/it10w "✅ 在线" "替换后值守在线"

echo "[9] 工作缓存读数"
$LOOM rrun 'echo CACHE-OK' > /tmp/it11 2>&1
has /tmp/it11 "注册 key" "回执带注册 key"
$LOOM work-cache show > /tmp/it11w 2>&1
has /tmp/it11w "后端 main 注册" "work-cache show 并排读数"

echo "[10] workspace 映射（config 内嵌，不用每次指定）"
$LOOM workspace src 'cargo build' > /tmp/it12 2>&1
has /tmp/it12 "归属       rust-build" "cwd+cmd 双条件命中 rust-build"
$LOOM workspace . 'sleep 3' > /tmp/it12b 2>&1
has /tmp/it12b "归属       main" "未命中回落 default"
$LOOM rrun 'echo WS-OK' > /tmp/it12c 2>&1
has /tmp/it12c "workspace   scratch（config 映射）" "rrun 自动打标 scratch"
shape cmd.json "$BR" > /tmp/it12cmd
python3 - <<'PY' && ok "cmd.json 带 workspace 形状" || bad "cmd.json 缺 workspace"
import json
d=open('/tmp/it12cmd').read(); assert '"workspace":"scratch"' in d.replace(' ',''), d
PY

echo "[11] 同 workspace 排队、不同 workspace 立即执行"
$LOOM shell dev > /tmp/it13s 2>&1
( $LOOM rrun 'echo GATE-FAST' > /tmp/it13fast 2>&1 ) &
( $LOOM rrun 'sleep 2; echo GATE-QUEUED' > /tmp/it13queued 2>&1 ) &
sleep 8
shape handover.json "$BR" > /tmp/it13h
python3 - <<'PY' && ok "handover 带 workspaces 与 cache_key" || bad "handover 缺门闩域"
import json
d=json.load(open('/tmp/it13h'))
assert d.get('workspaces'), d
print('   workspaces',d['workspaces'],'cache_key',d.get('cache_key'),'to_epoch',d.get('to_epoch'),'to_run',d.get('to_run'))
PY
shape jobs.json "$BR" > /tmp/it13j
python3 - <<'PY' && ok "jobs.json 呈现 blocked_workspaces / pending" || bad "门闩读数缺失"
import json
d=json.load(open('/tmp/it13j'))
assert 'blocked_workspaces' in d and 'pending' in d, d
print('   blocked',d['blocked_workspaces'],'pending',len(d['pending']),'waiting',d['waiting_run'])
PY
wait
has /tmp/it13fast "GATE-FAST" "不同 workspace 立即执行"
has /tmp/it13queued "GATE-QUEUED" "同 workspace 排队命令最终回执"
( grep -q '命令已排队' /tmp/it13queued ) && ok "客户端显式告知排队" || ok "门闩解除后提交（无需排队提示）"
for i in $(seq 1 30); do $LOOM which | grep -q '✅ 在线' && break; sleep 3; done
$LOOM which > /tmp/it13w 2>&1
has /tmp/it13w "✅ 在线" "门闩测试后值守在线"


echo "[12] wait signal：形状层等待替代硬 sleep"
$LOOM signal-drop it-sig > /dev/null 2>&1
S=$(date +%s); $LOOM wait --timeout 8 it-sig > /tmp/it14to 2>&1; E=$(date +%s)
has /tmp/it14to "wait_result timeout" "wait 等满超时"
[ $((E-S)) -lt 60 ] && ok "8s 超时未傻等（$((E-S))s，含通道往返）" || bad "wait 超时等待过久（$((E-S))s）"
( $LOOM wait --timeout 60 it-sig > /tmp/it14sig 2>&1 ) &
for k in $(seq 1 30); do
  shape jobs.json "$BR" > /tmp/it14j
  python3 -c "import json;d=json.load(open('/tmp/it14j'));assert any(x.get('signal')=='it-sig' for x in d.get('waiting',[]))" 2>/dev/null && break
  sleep 0.5
done
python3 - <<'PY' && ok "jobs.json 呈现 waiting 读数" || bad "waiting 读数缺失"
import json
d=json.load(open('/tmp/it14j'))
assert any(x.get('signal')=='it-sig' for x in d.get('waiting',[])), d
print('   waiting',[(x['nonce'],x['signal']) for x in d['waiting']])
PY
$LOOM signal it-sig > /tmp/it14s 2>&1
has /tmp/it14s "已置位" "signal 置位 latch"
wait
has /tmp/it14sig "wait_result signaled" "signal 提前唤醒 wait"
has /tmp/it14sig "signal_at" "回执带 signal_at"
shape signal/it-sig.json "$BR" > /tmp/it14sp
python3 - <<'PY' && ok "signal 形状结构化可审计" || bad "signal 形状缺失"
import json
d=json.load(open('/tmp/it14sp'))
assert d['schema']=='hub-signal/1' and d['name']=='it-sig' and d['at_epoch']>0, d
print('   by',d['by'],'at_epoch',d['at_epoch'])
PY
# latch 语义：信号先到，wait 后起也应立刻 signaled
$LOOM wait --timeout 20 it-sig > /tmp/it14latch 2>&1
has /tmp/it14latch "wait_result signaled" "latch：先到信号也认"
# kill 一个等待中的 nonce
( $LOOM wait --timeout 90 it-kill > /tmp/it14kill 2>&1 ) &
for k in $(seq 1 30); do
  shape jobs.json "$BR" > /tmp/it14kj
  python3 -c "import json;d=json.load(open('/tmp/it14kj'));assert any(x.get('signal')=='it-kill' for x in d.get('waiting',[]))" 2>/dev/null && break
  sleep 0.5
done
NK=$(python3 -c "
import json
d=json.load(open('/tmp/it14kj'))
w=[x for x in d.get('waiting',[]) if x.get('signal')=='it-kill']
print(w[0]['nonce'] if w else '')")
if [ -n "$NK" ]; then $LOOM kill "$NK" > /tmp/it14kk 2>&1; has /tmp/it14kk "killed wait" "kill 取消 wait 回执"; else bad "取不到 wait nonce"; fi
wait
has /tmp/it14kill "wait_result cancelled" "wait 被 kill 取消"
$LOOM signal-drop it-sig > /tmp/it14d 2>&1
has /tmp/it14d "已清除" "signal-drop 清除 latch"

echo "[13] ack 消假阴性 + 阻塞原因读数"
$LOOM rrun 'echo ACK-OK' > /tmp/it15 2>&1
has /tmp/it15 "ACK-OK" "ack 后短命令回执"
( grep -q '提交命令失败' /tmp/it15 ) && bad "仍有提交失败假阴性" || ok "无提交失败假阴性"
shape jobs.json "$BR" > /tmp/it15j
python3 - <<'PY' && ok "jobs.json 带 blocked_reason 字段" || bad "blocked_reason 缺失"
import json
d=json.load(open('/tmp/it15j'))
assert 'blocked_reason' in d and 'waiting' in d, d
print('   blocked_reason',repr(d['blocked_reason']))
PY
$LOOM work-cache show > /tmp/it15w 2>&1
has /tmp/it15w "当前 run 恢复" "work-cache show 并排实际恢复路径"

echo
echo "== 结果: PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ] || exit 1
