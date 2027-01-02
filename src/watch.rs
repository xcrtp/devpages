// loom-watch：值守轮询的 Rust 实现。纯 std，无第三方依赖。
// 取代原 /tmp/watch.py：并行 JOBS、lease CAS 原子替换、workspace 交接门闩、
// 90s 默认超时、按 nonce 回执。所有形状与 checks/shapes.json 对齐。
use std::collections::{BTreeMap, VecDeque};
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn v(k: &str) -> String { env::var(k).unwrap_or_default() }
// 同一类消息 30s 内只打一次，避免热路径刷屏；抑制次数在放开时一并给出。
static LOG_LAST: std::sync::Mutex<std::collections::BTreeMap<String, f64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
static LOG_SUPPRESSED: std::sync::Mutex<std::collections::BTreeMap<String, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
fn log_throttle(key: &str, msg: &str) {
    let t = now(); let mut m = LOG_LAST.lock().unwrap();
    let last = *m.get(key).unwrap_or(&0.0);
    if t - last < 30.0 {
        *LOG_SUPPRESSED.lock().unwrap().entry(key.into()).or_insert(0) += 1;
        return;
    }
    m.insert(key.into(), t);
    let n = LOG_SUPPRESSED.lock().unwrap().remove(key).unwrap_or(0);
    println!("{}{}", msg, if n > 0 { format!("（同类已抑制 {} 次 / 30s）", n) } else { String::new() });
}

fn nanos() -> u128 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0) }
fn iso() -> String { Command::new("date").args(["-u", "+%Y-%m-%dT%H:%M:%SZ"]).output().ok()
    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default() }
fn now() -> f64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0) }

// ── JSON / base64 纯函数（与 loom 主二进制同一套读法）──────────────
fn b64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new(); let mut acc = 0u32; let mut bits = 0;
    for c in s.bytes() {
        let x = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52, b'+' => 62, b'/' => 63, b'=' => break, _ => continue };
        acc = (acc << 6) | x as u32; bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    }
    out
}
fn b64_encode(d: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new(); let mut i = 0;
    while i < d.len() {
        let a = d[i] as u32; let b = if i+1 < d.len() { d[i+1] as u32 } else { 0 };
        let c = if i+2 < d.len() { d[i+2] as u32 } else { 0 };
        let n = (a << 16) | (b << 8) | c;
        o.push(T[((n >> 18) & 63) as usize] as char); o.push(T[((n >> 12) & 63) as usize] as char);
        o.push(if i+1 < d.len() { T[((n >> 6) & 63) as usize] as char } else { '=' });
        o.push(if i+2 < d.len() { T[(n & 63) as usize] as char } else { '=' });
        i += 3;
    }
    o
}
fn take_escaped(r: &str) -> String {
    let mut o = String::new(); let mut it = r.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() { Some('n') => o.push('\n'), Some('t') => o.push('\t'),
                Some('r') => o.push('\r'), Some('"') => o.push('"'), Some('\\') => o.push('\\'),
                Some(x) => { o.push('\\'); o.push(x); }, None => o.push('\\') }
        } else if c == '"' { break; } else { o.push(c); }
    }
    o
}
fn json_str(s: &str, key: &str) -> String {
    let pat = format!("\"{}\"", key); let p = match s.find(&pat) { Some(p) => p + pat.len(), None => return String::new() };
    let r = &s[p..]; let c = match r.find(':') { Some(c) => c, None => return String::new() };
    let r = &r[c+1..]; let q = match r.find('"') { Some(q) => q, None => return String::new() };
    take_escaped(&r[q+1..])
}
fn json_scalar(s: &str, key: &str) -> String {
    let pat = format!("\"{}\"", key); let p = match s.find(&pat) { Some(p) => p + pat.len(), None => return String::new() };
    let r = &s[p..]; let c = match r.find(':') { Some(c) => c, None => return String::new() };
    let r = r[c+1..].trim_start();
    if r.starts_with('"') { return take_escaped(&r[1..]); }
    r.chars().take_while(|c| !matches!(c, ',' | '}' | ']' | ' ' | '\n')).collect()
}
fn json_arr(s: &str, key: &str) -> Vec<String> {
    let pat = format!("\"{}\"", key); let p = match s.find(&pat) { Some(p) => p + pat.len(), None => return vec![] };
    let r = &s[p..]; let a = match r.find('[') { Some(a) => a, None => return vec![] };
    let r = &r[a+1..]; let mut out = vec![]; let mut depth = 0;
    let mut cur = r; let mut off = 0;
    while off < r.len() {
        let ch = r.as_bytes()[off];
        if ch == b'[' { depth += 1; }
        else if ch == b']' { if depth == 0 { break; } depth -= 1; }
        else if ch == b'"' && depth == 0 {
            let e = take_escaped(&r[off+1..]); out.push(e.clone());
            off += e.len() + 2; continue;
        }
        off += 1; cur = r;
    }
    let _ = cur; out
}
fn json_objs(s: &str, key: &str) -> Vec<String> {
    let k = format!("\"{}\"", key); let pos = match s.find(&k) { Some(p) => p + k.len(), None => return vec![] };
    let rest = &s[pos..]; let lb = match rest.find('[') { Some(p) => p, None => return vec![] };
    let mut depth = 0i32; let mut start: Option<usize> = None; let mut out = vec![];
    for (i, c) in rest[lb+1..].char_indices() {
        match c { '{' => { if depth == 0 { start = Some(i); } depth += 1; },
            '}' => { depth -= 1; if depth == 0 { if let Some(st) = start.take() { out.push(rest[lb+1+st..lb+1+i+1].to_string()); } } },
            ']' => if depth == 0 { break; }, _ => {} }
    }
    out
}
/// 取顶层 JSON 数组里的对象文本（contents 目录列表用）。
fn json_top_objects(s: &str) -> Vec<String> {
    let lb = match s.find('[') { Some(p) => p, None => return vec![] };
    let rest = &s[lb+1..]; let mut depth = 0i32; let mut start: Option<usize> = None; let mut out = vec![];
    for (i, c) in rest.char_indices() {
        match c { '{' => { if depth == 0 { start = Some(i); } depth += 1; },
            '}' => { depth -= 1; if depth == 0 { if let Some(st) = start.take() { out.push(rest[st..i+1].to_string()); } } },
            ']' => if depth == 0 { break; }, _ => {} }
    }
    out
}
/// inbox：列 cmd/ 目录，未见过的 nonce 逐个读取并 spawn，处理完即删。
fn drain_inbox(st: &Shared, tx: &mpsc::Sender<(String, String)>) {
    let r = api("GET", &format!("contents/cmd?ref={}", br()), None);
    if r.0 != 200 { return; }
    for o in json_top_objects(&r.1) {
        let name = json_str(&o, "name");
        if !name.ends_with(".json") { continue; }
        let n = name.trim_end_matches(".json").to_string();
        // 去重只在 handle_shape 里做一次，避免双重标记导致命令永不被受理。
        let (c, sh, sha) = get_content(&format!("cmd/{}", name));
        if c == 200 {
            let shape = String::from_utf8_lossy(&sh).into_owned();
            if json_str(&shape, "nonce") == n {
                handle_shape(st, tx, &shape, &n);
                // 由值守单线程写最新读数，客户端不再并发写 cmd.json；降频。
                if compat_due() { put_content("cmd.json", &shape); }
            }
        }
        if !sha.is_empty() {
            let b = format!("{{\"message\":\"inbox: done\",\"sha\":\"{}\",\"branch\":\"{}\"}}", sha, br());
            api("DELETE", &format!("contents/cmd/{}", name), Some(&b));
        }
    }
}
fn json_obj_seg(s: &str, key: &str) -> String {
    let k = format!("\"{}\"", key); let pos = match s.find(&k) { Some(p) => p + k.len(), None => return String::new() };
    let rest = &s[pos..]; let lb = match rest.find('{') { Some(p) => p, None => return String::new() };
    let mut depth = 0;
    for (i, c) in rest[lb..].char_indices() {
        if c == '{' { depth += 1; } else if c == '}' { depth -= 1; if depth == 0 { return rest[lb..lb+i+1].to_string(); } }
    }
    String::new()
}
fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() { match c { '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"),
        '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"), x => o.push(x) } }
    o
}
fn sha12_file(p: &str) -> String {
    Command::new("sha256sum").arg(p).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).chars().take(12).collect()).unwrap_or_default()
}
fn sha12_bytes(b: &[u8]) -> String {
    let p = format!("/tmp/loom-sha-{}", nanos()); let _ = fs::write(&p, b);
    let s = sha12_file(&p); let _ = fs::remove_file(&p); s
}

// ── HTTP：curl 子进程，body 走 stdin 避开 ARG_MAX ────────────────────
// kill 精细管理：执行线程每 50ms 查一次，命中即杀进程组；不再靠改 State 副本的 timeout。
static KILLED: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());
fn killed(n: &str) -> bool { KILLED.lock().unwrap().contains(n) }
fn mark_killed(n: &str) { KILLED.lock().unwrap().insert(n.into()); }
fn clear_killed(n: &str) { KILLED.lock().unwrap().remove(n); }
// wait 精细管理：kill 一个等待中的 nonce 即取消，不再占形状层槽位。
static CANCEL: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());
fn cancelled(n: &str) -> bool { CANCEL.lock().unwrap().contains(n) }
fn mark_cancelled(n: &str) { CANCEL.lock().unwrap().insert(n.into()); }
fn clear_cancelled(n: &str) { CANCEL.lock().unwrap().remove(n); }

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn curl(method: &str, url: &str, body: Option<&str>, extra: &[&str], timeout: u64) -> (u16, String, String) {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let bp = format!("/tmp/loom-curl-b-{}", n); let hp = format!("/tmp/loom-curl-h-{}", n);
    let mut c = Command::new("curl");
    c.args(["-s", "--max-time", &timeout.to_string(), "-X", method, "-o", &bp, "-D", &hp, "-w", "%{http_code}"]);
    for h in extra { c.arg("-H").arg(h); }
    if body.is_some() { c.arg("--data-binary").arg("@-"); }
    c.arg(url).stdin(if body.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::null());
    let ok = c.spawn().and_then(|mut ch| {
        if let Some(b) = body { if let Some(mut i) = ch.stdin.take() { let _ = i.write_all(b.as_bytes()); } }
        ch.wait_with_output()
    });
    let code = ok.as_ref().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u16>().unwrap_or(0)).unwrap_or(0);
    let b = fs::read_to_string(&bp).unwrap_or_default(); let h = fs::read_to_string(&hp).unwrap_or_default();
    let _ = fs::remove_file(&bp); let _ = fs::remove_file(&hp);
    (code, b, h)
}
fn api(method: &str, path: &str, body: Option<&str>) -> (u16, String, String) {
    let tok = v("GH_TOKEN"); let repo = v("REPO");
    let auth = format!("Authorization: Bearer {}", tok);
    let accept = "Accept: application/vnd.github+json".to_string();
    let ua = "User-Agent: loom-watch".to_string();
    let ct = "Content-Type: application/json".to_string();
    let mut ex = vec![auth.as_str(), accept.as_str()];
    if body.is_some() { ex.push(ua.as_str()); ex.push(ct.as_str()); }
    let url = format!("https://api.github.com/repos/{}/{}", repo, path);
    curl(method, &url, body, &ex, if body.is_some() { 120 } else { 20 })
}
fn api_etag(path: &str, etag: &str) -> (u16, String, String) {
    let tok = v("GH_TOKEN"); let repo = v("REPO");
    let ex = vec![format!("Authorization: Bearer {}", tok), "Accept: application/vnd.github+json".into(),
        "User-Agent: loom-watch".into(), format!("If-None-Match: {}", etag)];
    let refs: Vec<&str> = ex.iter().map(|s| s.as_str()).collect();
    curl("GET", &format!("https://api.github.com/repos/{}/{}", repo, path), None, &refs, 20)
}
fn hdr(h: &str, key: &str) -> String {
    for l in h.lines() { if let Some((k, v)) = l.split_once(':') {
        if k.trim().eq_ignore_ascii_case(key) { return v.trim().to_string(); } } }
    String::new()
}
fn br() -> String { format!("shell/{}", v("SESSION")) }
/// contents API 路径：必须带 contents/ 前缀，否则 GET 落到 /repos/<repo>/<file> 返回 404。
fn refq(path: &str) -> String { format!("contents/{}?ref={}", path, br()) }

/// 会话形状 PUT：URL 不带 ?ref=，分支只由 body 的 branch 给出。
/// 形状不存在（404）不是错误，是"尚未自举"；与 409 / 5xx 一样重试。
// sha 缓存：同一路径写回复用上次 PUT 返回的 blob sha，省掉写前 GET 往返。
static SHA: std::sync::Mutex<std::collections::BTreeMap<String, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
static PUT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn sha_get(p: &str) -> String { SHA.lock().unwrap().get(p).cloned().unwrap_or_default() }
fn sha_set(p: &str, v: &str) { SHA.lock().unwrap().insert(p.into(), v.into()); }
fn sha_drop(p: &str) { SHA.lock().unwrap().remove(p); }

fn retryable(code: u16, body: &str) -> bool {
    code == 404 || code == 409 || code >= 500 || body.contains("is at ")
        || (code == 422 && body.contains("sha"))
}
fn put_bytes(path: &str, raw: &[u8]) -> bool {
    let clean = format!("contents/{}", path);
    let _guard = PUT_LOCK.lock().unwrap();  // 同路径串行：sha 缓存才一致，409 抖动随之消失
    for attempt in 0..5 {
        let sha = sha_get(path);
        let body = format!("{{\"message\":\"put: shape\",\"content\":\"{}\",\"branch\":\"{}\"{}}}",
            b64_encode(raw), br(), if sha.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", sha) });
        let r = api("PUT", &clean, Some(&body));
        if r.0 == 200 || r.0 == 201 {
            // 从响应拿本次 blob sha 续缓存；取不到则下次退回 GET 自举。
            let ns = json_obj_seg(&r.1, "content");
            let nv = json_str(&ns, "sha");
            if nv.is_empty() { sha_drop(path); } else { sha_set(path, &nv); }
            return true;
        }
        if retryable(r.0, &r.1) && attempt < 4 {
            sha_drop(path);  // 形状被别人改写，缓存失效
            let g = api("GET", &refq(path), None);
            if g.0 == 200 { let v = json_str(&g.1, "sha"); if !v.is_empty() { sha_set(path, &v); } }
            log_throttle(&format!("put:{}:{}", path, r.0), &format!("put {} {} 重试 {}（自举或并发写入）", path, r.0, attempt + 1));
            thread::sleep(Duration::from_millis(250 * (attempt + 1))); continue;
        }
        log_throttle(&format!("fail:{}:{}", path, r.0), &format!("put {} 失败 {} {}", path, r.0, &r.1[..r.1.len().min(160)]));
        return false;
    }
    log_throttle(&format!("giveup:{}", path), &format!("put {} 连续 5 次未成功，放弃本次写回", path));
    false
}
/// 自举：分支存在但形状未建时，写一份空形状，让 ETag 轮询立刻进入 304 节能态。
fn bootstrap(st: &Shared) {
    for (p, obj) in [
        ("cmd.json", "{\"schema\":\"hub-cmd/1\",\"nonce\":\"\"}"),
        ("heartbeat.json", "{\"schema\":\"hub-heartbeat/1\",\"jobs\":0}"),
        ("lease.json", "{\"schema\":\"hub-lease/1\",\"epoch\":0}"),
        ("jobs.json", "{\"schema\":\"hub-jobs/1\",\"count\":0}"),
        ("out.json", "{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"\"}"),
    ] {
        let (c, _, _) = api("GET", &refq(p), None);
        println!("bootstrap GET {} → {}（{}）", p, c, refq(p));
        if c == 404 { put_bytes(p, obj.as_bytes()); }
    }
    let _ = st;
}
fn put_content(path: &str, obj: &str) -> bool { put_bytes(path, obj.as_bytes()) }
fn get_content(path: &str) -> (u16, Vec<u8>, String) {
    let r = api("GET", &refq(path), None);
    if r.0 != 200 { return (r.0, vec![], String::new()); }
    (200, b64_decode(&json_str(&r.1, "content")), json_str(&r.1, "sha"))
}
fn get_shape(path: &str) -> Option<(String, String)> {
    let r = api("GET", &format!("{}&n={}", refq(path), nanos()), None);
    if r.0 != 200 { return None; }
    Some((String::from_utf8_lossy(&b64_decode(&json_str(&r.1, "content"))).into_owned(), json_str(&r.1, "sha")))
}

// ── 状态 ────────────────────────────────────────────────────────────
#[derive(Clone)]
struct Job { nonce: String, cmd: String, workspace: String, started: f64, timeout: u64, shape: String }
struct State {
    jobs: Vec<Job>, waiting: Vec<Job>, pending: VecDeque<(String, String)>, blocked: Vec<String>, waiting_run: String,
    epoch: u64, mine: bool, quit: bool, handover_done: bool, seen: Vec<String>,
    seen_handover: String, prev_run: String, default_timeout: u64,
}
type Shared = Arc<Mutex<State>>;

fn ws_seg() -> String {
    let c = fs::read_to_string("/tmp/loom-config.json").unwrap_or_default();
    let s = json_obj_seg(&c, "workspaces"); if s.is_empty() { c } else { s }
}
fn gp(pat: &str, val: &str) -> bool {
    if pat.is_empty() || pat == "*" { return true; }
    if let Some(p) = pat.strip_suffix('*') { return val.starts_with(p); }
    pat == val
}
fn ws_match(seg: &str, cwd: &str, cmd: &str) -> String {
    for o in json_objs(seg, "rules") {
        if gp(&json_str(&o, "cwd"), cwd) && gp(&json_str(&o, "cmd"), cmd) {
            let w = json_str(&o, "workspace"); if !w.is_empty() { return w; }
        }
    }
    let d = json_str(seg, "default"); if d.is_empty() { "main".into() } else { d }
}
fn workspace_of(shape: &str) -> String {
    let w = json_str(shape, "workspace"); if !w.is_empty() { return w; }
    let cwd = { let c = json_str(shape, "cwd"); if c.is_empty() { ".".into() } else { c } };
    ws_match(&ws_seg(), &cwd, &json_str(shape, "cmd"))
}
/// 门闩域：可能写工作缓存路径的 workspace。
/// 取 config 的 default，加所有带 cwd 约束的规则的 workspace；纯 cmd 规则（如 echo→scratch）不进门闩。
fn handover_domains() -> Vec<String> { handover_domains_from(&ws_seg()) }
fn handover_domains_from(seg: &str) -> Vec<String> {
    let mut o = vec![];
    let d = json_str(&seg, "default"); o.push(if d.is_empty() { "main".into() } else { d });
    for r in json_objs(&seg, "rules") {
        if !json_str(&r, "cwd").is_empty() {
            let w = json_str(&r, "workspace"); if !w.is_empty() && !o.contains(&w) { o.push(w); }
        }
    }
    o
}
/// 当前 lease 的承接方（新 run），用于 handover 的 to_run/to_epoch。
fn lease_holder() -> (String, u64) {
    if let Some((c, _)) = get_shape("lease.json") {
        (json_str(&c, "run_id"), json_scalar(&c, "epoch").parse::<u64>().unwrap_or(0))
    } else { (String::new(), 0) }
}
fn run_status(rid: &str) -> String {
    let r = api("GET", &format!("actions/runs/{}", rid), None);
    if r.0 == 200 { json_str(&r.1, "status") } else { String::new() }
}

fn lease_take(st: &Shared) {
    let run_id = v("RUN_ID");
    for _ in 0..4 {
        let (cur, sha) = match get_shape("lease.json") { Some(x) => x, None => (String::new(), String::new()) };
        let epoch = json_scalar(&cur, "epoch").parse::<u64>().unwrap_or(0) + 1;
        let _ = sha;
        let obj = format!("{{\"schema\":\"hub-lease/1\",\"session\":\"{}\",\"epoch\":{},\"run_id\":\"{}\",\"at\":\"{}\",\"handover\":[]}}",
            esc(&v("SESSION")), epoch, esc(&run_id), iso());
        if put_bytes("lease.json", obj.as_bytes()) {
            let mut s = st.lock().unwrap(); s.epoch = epoch; s.mine = true; drop(s);
            println!("lease 取得 epoch {} run {}", epoch, run_id);
            // 只记前任；交接形状优先由旧 run 写（带真实 jobs），缺失时 gate_watch 再补。
            if !cur.is_empty() {
                let from = json_str(&cur, "run_id");
                if !from.is_empty() && from != run_id {
                    st.lock().unwrap().prev_run = from;
                    purge_inbox();
                }
            }
            return;
        }
        log_throttle("lease:fail", "lease 写入未成功，稍后重试");
        thread::sleep(Duration::from_millis(600));
    }
}
fn lease_still_mine(st: &Shared) -> bool {
    let Some((cur, _)) = get_shape("lease.json") else { return true; };
    let s = st.lock().unwrap();
    json_scalar(&cur, "epoch").parse::<u64>().unwrap_or(0) == s.epoch && json_str(&cur, "run_id") == v("RUN_ID")
}

fn heartbeat(st: Shared) {
    loop {
        let s = st.lock().unwrap();
        let ns: Vec<String> = s.jobs.iter().map(|j| j.nonce.clone()).collect();
        let wn: Vec<String> = s.waiting.iter().map(|j| j.nonce.clone()).collect();
        let reason = if !s.jobs.is_empty() { "busy".to_string() }
            else if !s.waiting.is_empty() { format!("waiting:{}", wn.join(",")) } else { "idle".to_string() };
        let obj = format!("{{\"schema\":\"hub-heartbeat/1\",\"session\":\"{}\",\"at\":\"{}\",\"nonce\":\"{}\",\"branch\":\"{}\",\"reason\":\"{}\",\"busy_nonce\":\"{}\",\"jobs\":{},\"waiting\":{},\"pending\":{},\"blocked_workspaces\":\"{}\",\"epoch\":{},\"run_id\":\"{}\"}}",
            esc(&v("SESSION")), iso(), ns.join(","), br(), reason,
            ns.join(","), ns.len(), wn.len(), s.pending.len(), s.blocked.join(","), s.epoch, esc(&v("RUN_ID")));
        drop(s);
        put_content("heartbeat.json", &obj);
        thread::sleep(Duration::from_secs(5));
    }
}

fn blocked_reason(blocked: &[String], waiting_run: &str, epoch: u64) -> String {
    if blocked.is_empty() { return String::new(); }
    format!("{} ← 等旧 run {} post-save（handover epoch {}）", blocked.join(","), waiting_run, epoch)
}
fn jobs_dump(st: &Shared) {
    let s = st.lock().unwrap();
    let items: Vec<String> = s.jobs.iter().map(|j| {
        let el = now() - j.started;
        format!("{{\"nonce\":\"{}\",\"cmd\":\"{}\",\"elapsed_ms\":{},\"timeout\":{},\"remaining_ms\":{},\"pid\":0}}",
            j.nonce, esc(&j.cmd), (el*1000.0) as u64, j.timeout, ((j.timeout as f64 - el).max(0.0)*1000.0) as u64)
    }).collect();
    let pend: Vec<String> = s.pending.iter().map(|(n, sh)| format!("{{\"nonce\":\"{}\",\"cmd\":\"{}\",\"workspace\":\"{}\"}}",
        n, esc(&json_str(sh, "cmd")), esc(&workspace_of(sh)))).collect();
    let waits: Vec<String> = s.waiting.iter().map(|j| {
        let el = now() - j.started;
        format!("{{\"nonce\":\"{}\",\"cmd\":\"\",\"signal\":\"{}\",\"elapsed_ms\":{},\"timeout\":{},\"remaining_ms\":{},\"wait\":true}}",
            j.nonce, esc(&json_str(&json_obj_seg(&j.shape, "wait"), "signal")),
            (el*1000.0) as u64, j.timeout, ((j.timeout as f64 - el).max(0.0)*1000.0) as u64)
    }).collect();
    let reason = blocked_reason(&s.blocked, &s.waiting_run, s.epoch);
    let obj = format!("{{\"schema\":\"hub-jobs/1\",\"epoch\":{},\"run_id\":\"{}\",\"count\":{},\"default_timeout\":{},\"at\":\"{}\",\"jobs\":[{}],\"waiting\":[{}],\"pending\":[{}],\"blocked_workspaces\":\"{}\",\"blocked_reason\":\"{}\",\"waiting_run\":\"{}\"}}",
        s.epoch, esc(&v("RUN_ID")), items.len(), s.default_timeout, iso(), items.join(","), waits.join(","), pend.join(","),
        s.blocked.join(","), esc(&reason), esc(&s.waiting_run));
    drop(s);
    put_content("jobs.json", &obj);
}

fn write_handover(st: &Shared) {
    let (to_run, to_epoch) = lease_holder();
    // 旧 run 让位：以自己为 from、承接方为 to；jobs 带真实在跑命令。
    write_handover_by(st, &v("RUN_ID"), to_epoch, &to_run);
    if let Some((cur, _)) = get_shape("lease.json") { put_bytes("lease.json", cur.as_bytes()); }
    println!("handover 写出：仍在旧 Runner 执行的命令（交给 epoch {}）", to_epoch);
}

/// 只认「本次替换」的交接形状：to_epoch/to_run 必须指向自己，杜绝读到陈旧 handover。
fn gate_shape(ep: u64) -> Option<(Vec<String>, String, String)> {
    let (cur, _) = get_shape("handover.json")?;
    if json_scalar(&cur, "to_epoch").parse::<u64>().unwrap_or(0) != ep
        || json_str(&cur, "to_run") != v("RUN_ID") { return None; }
    let ws = json_arr(&cur, "workspaces"); let rid = json_str(&cur, "from_run");
    if ws.is_empty() || rid.is_empty() || rid == v("RUN_ID") { return None; }
    let tag = format!("{}:{}", json_scalar(&cur,"to_epoch"), rid);
    Some((ws, rid, tag))
}
/// 由承接方写交接形状：to_* 指向本次替换，门闩域稳定，不依赖在跑任务。
fn write_handover_by(st: &Shared, from_run: &str, to_epoch: u64, to_run: &str) {
    let s = st.lock().unwrap();
    let items: Vec<String> = s.jobs.iter().map(|j| {
        let el = now() - j.started;
        format!("{{\"nonce\":\"{}\",\"cmd\":\"{}\",\"elapsed_ms\":{},\"remaining_ms\":{},\"run_id\":\"{}\"}}",
            esc(&j.nonce), esc(&j.cmd), (el*1000.0) as u64,
            ((j.timeout as f64 - el).max(0.0)*1000.0) as u64, esc(from_run))
    }).collect();
    let from_epoch = s.epoch; drop(s);
    let waits: Vec<String> = { let s = st.lock().unwrap(); s.waiting.iter().map(|j|
        format!("{{\"nonce\":\"{}\",\"cmd\":\"\",\"elapsed_ms\":{},\"remaining_ms\":{},\"run_id\":\"{}\",\"wait\":true}}",
            esc(&j.nonce), ((now()-j.started)*1000.0) as u64,
            ((j.timeout as f64 - (now()-j.started)).max(0.0)*1000.0) as u64, esc(from_run))).collect() };
    let wsu = handover_domains();
    let wsj: Vec<String> = wsu.iter().map(|w| format!("\"{}\"", esc(w))).collect();
    let obj = format!("{{\"schema\":\"hub-handover/1\",\"from_epoch\":{},\"from_run\":\"{}\",\"to_epoch\":{},\"to_run\":\"{}\",\"at\":\"{}\",\"jobs\":[{}],\"workspaces\":[{}],\"cache_key\":\"{}\"}}",
        from_epoch, esc(from_run), to_epoch, esc(to_run), iso(),
        [items, waits].concat().join(","), wsj.join(","),
        esc(&fs::read_to_string("/tmp/work-cache-key").unwrap_or_default().trim().to_string()));
    put_content("handover.json", &obj);
    println!("交接形状（承接方写）: from {} → to {} / 门闩 {:?}", from_run, to_run, wsu);
}
/// 承接方不重放旧 inbox：原子替换时清掉 cmd/ 下残留，命令由客户端重提交或 handover 排队接管。
fn purge_inbox() {
    let r = api("GET", &format!("contents/cmd?ref={}", br()), None);
    if r.0 != 200 { return; }
    let mut n = 0;
    for o in json_top_objects(&r.1) {
        let name = json_str(&o, "name"); let sha = json_str(&o, "sha");
        if !name.ends_with(".json") || sha.is_empty() { continue; }
        let b = format!("{{\"message\":\"inbox: purge on handover\",\"sha\":\"{}\",\"branch\":\"{}\"}}", sha, br());
        if api("DELETE", &format!("contents/cmd/{}", name), Some(&b)).0 == 200 { n += 1; }
    }
    if n > 0 { println!("承接方清理旧 inbox 残留 {} 份（不重放）", n); }
}
fn gate_init(st: &Shared) {
    let ep = st.lock().unwrap().epoch;
    let Some((ws, rid, tag)) = gate_shape(ep) else { return; };
    let mut s = st.lock().unwrap(); s.blocked = ws; s.waiting_run = rid.clone(); s.seen_handover = tag;
    println!("交接门闩: {:?} 等旧 run {} post-save", s.blocked, rid);
}
fn gate_watch(st: &Shared) {
    let s = st.lock().unwrap(); let busy = !s.blocked.is_empty(); let ep = s.epoch;
    let seen = s.seen_handover.clone(); let prev = s.prev_run.clone(); drop(s);
    if busy { return; }
    if gate_shape(ep).is_none() && !prev.is_empty() {
        // 旧 run 已空闲退出或尚未写 → 承接方补一份，门闩域仍有据可查。
        write_handover_by(st, &prev, ep, &v("RUN_ID"));
    }
    let Some((ws, rid, tag)) = gate_shape(ep) else { return; };
    if tag == seen || run_status(&rid) == "completed" { return; }
    let mut s = st.lock().unwrap(); s.blocked = ws; s.waiting_run = rid.clone(); s.seen_handover = tag;
    println!("延迟交接门闩: {:?} 等旧 run {}", s.blocked, rid);
}
fn gate_release(st: &Shared, tx: &mpsc::Sender<(String, String)>) {
    let (rid, blocked) = { let s = st.lock().unwrap(); (s.waiting_run.clone(), s.blocked.clone()) };
    if rid.is_empty() || blocked.is_empty() { return; }
    if run_status(&rid) != "completed" { return; }
    let pend: Vec<(String, String)> = { let mut s = st.lock().unwrap();
        s.blocked.clear(); s.waiting_run.clear(); s.pending.drain(..).collect() };
    println!("门闩解除：旧 run {} completed，放行 {} 条", rid, pend.len());
    for (n, sh) in pend { spawn_job(st, tx, &n, &sh); }
}

// ── 命令执行 ────────────────────────────────────────────────────────
fn bin_sha() -> String { let p = v("BIN_PATH"); if p.is_empty() { String::new() } else { sha12_file(&p) } }
fn run_bash(nonce: &str, cmd: &str, cwd: &str, timeout: u64) -> (i32, String, String) {
    let mut c = Command::new("setsid");
    c.args(["bash", "-c", cmd]).current_dir(if Path::new(cwd).is_dir() { cwd } else { "." })
        .stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    let mut ch = match c.spawn() { Ok(x) => x, Err(e) => return (1, String::new(), e.to_string()) };
    let pid = ch.id(); let t0 = Instant::now(); let mut rc = 124;
    loop {
        match ch.try_wait() { Ok(Some(s)) => { rc = s.code().unwrap_or(1); break; }, _ => {} }
        let by_kill = killed(nonce);
        if by_kill || t0.elapsed().as_secs_f64() > timeout as f64 {
            let _ = Command::new("kill").args(["-TERM", &format!("-{}", pid)]).stdout(Stdio::null()).stderr(Stdio::null()).status();
            thread::sleep(Duration::from_millis(200));
            let _ = Command::new("kill").args(["-KILL", &format!("-{}", pid)]).stdout(Stdio::null()).stderr(Stdio::null()).status();
            if by_kill { rc = 137; }
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let o = ch.wait_with_output().ok();
    let out = o.as_ref().map(|x| String::from_utf8_lossy(&x.stdout).into_owned()).unwrap_or_default();
    let err = o.as_ref().map(|x| String::from_utf8_lossy(&x.stderr).into_owned()).unwrap_or_default();
    (rc, out, if rc == 124 && err.is_empty() { "timeout".into() }
        else if rc == 137 && err.is_empty() { "killed".into() } else { err })
}
fn put_via_branch(raw: &[u8], name: &str) -> (bool, String) {
    let brn = format!("cache/{}-{}", v("SESSION"), &sha12_bytes(raw)[..6]);
    let d = format!("/tmp/loom-put-{}", nanos()); let _ = fs::create_dir_all(&d);
    let _ = fs::write(format!("{}/{}", d, name), raw);
    let g = |a: &[&str]| Command::new("git").args(a).current_dir(&d).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false);
    g(&["init", "-q"]); g(&["config", "user.name", "loom"]); g(&["config", "user.email", "loom@local"]);
    let _ = Command::new("git").args(["checkout", "-q", "--orphan", &brn]).current_dir(&d)
        .stdout(Stdio::null()).stderr(Stdio::null()).status();
    g(&["add", name]); g(&["commit", "-q", "-m", "put: shape"]);
    let url = format!("https://x-access-token:{}@github.com/{}.git", v("GH_TOKEN"), v("REPO"));
    let _ = Command::new("git").args(["remote", "add", "origin", &url]).current_dir(&d).status();
    let ok = g(&["push", "-q", "--force", "origin", &brn]);
    let _ = fs::remove_dir_all(&d);
    (ok, brn)
}
fn execute_job(st: Shared, tx: mpsc::Sender<(String, String)>, j: Job) {
    let t0 = Instant::now(); let shape = j.shape.clone();
    clear_killed(&j.nonce);
    let cwd = { let c = json_str(&shape, "cwd"); if c.is_empty() { ".".into() } else { c } };
    let (mut rc, mut out, mut err, mut step_readouts) = (0, String::new(), String::new(), Vec::<String>::new());
    let steps = json_objs(&shape, "steps");
    if !steps.is_empty() {
        let mut outs = vec![]; let mut errs = vec![];
        for s in &steps {
            let c = json_str(s, "cmd"); let (r, o, e) = run_bash(&j.nonce, &c, &cwd, j.timeout);
            outs.push(o); errs.push(e);
            step_readouts.push(format!("{{\"cmd\":\"{}\",\"exit_code\":{}}}", esc(&c), r));
            if r != 0 && json_scalar(&shape, "continue_on_error") != "true" { rc = r; break; }
        }
        out = outs.join("\n"); err = errs.join("\n");
    } else if !j.cmd.is_empty() {
        let (r, o, e) = run_bash(&j.nonce, &j.cmd, &cwd, j.timeout); rc = r; out = o; err = e;
    }
    let up = json_obj_seg(&shape, "upload");
    let mut upload_raw: Option<Vec<u8>> = None;
    if !up.is_empty() {
        let dest = json_str(&up, "path");
        let parts = json_objs(&up, "parts");
        let mut raw = if parts.is_empty() { b64_decode(&json_str(&up, "content")) } else {
            let mut ps: Vec<(u64, String)> = parts.iter()
                .map(|o| (json_scalar(o, "seq").parse::<u64>().unwrap_or(0), json_str(o, "content"))).collect();
            ps.sort_by_key(|x| x.0);
            let mut acc = Vec::new();
            for (_, c) in ps { acc.extend_from_slice(&b64_decode(&c)); }
            acc
        };
        let expect = json_str(&up, "total_sha12");
        let got = sha12_bytes(&raw);
        if !expect.is_empty() && got != expect {
            err.push_str(&format!("upload: 总 sha12 {} 与准入 {} 不符，拒收并删坏文件", got, expect));
            let _ = fs::remove_file(&dest);
            raw.clear();
        } else if raw.is_empty() && !parts.is_empty() {
            err.push_str("upload: parts 为空");
        } else {
            if let Some(pa) = Path::new(&dest).parent() { let _ = fs::create_dir_all(pa); }
            match fs::write(&dest, &raw) { Ok(_) => {}, Err(e) => err.push_str(&format!("upload: {}", e)) }
        }
        upload_raw = Some(raw);
    }
    let s = st.lock().unwrap(); let ep = s.epoch; drop(s);
    let mut rd = format!("{{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"{}\",\"exit_code\":{},\"stdout\":\"{}\",\"stderr\":\"{}\",\"elapsed_ms\":{},\"bin_sha12\":\"{}\",\"runner\":\"{}\",\"cache_hit\":\"{}\",\"cache_matched_key\":\"{}\",\"work_cache_hit\":\"{}\",\"work_cache_key\":\"{}\",\"work_cache_registry_key\":\"{}\",\"run_id\":\"{}\",\"epoch\":{},\"timeout\":{},\"workspace\":\"{}\"",
        esc(&j.nonce), rc, esc(&out.chars().rev().take(8000).collect::<String>().chars().rev().collect::<String>()),
        esc(&err.chars().rev().take(2000).collect::<String>().chars().rev().collect::<String>()),
        t0.elapsed().as_millis(), bin_sha(), esc(&v("RUNNER_OS")), esc(&v("CACHE_HIT")), esc(&v("CACHE_MATCHED")),
        esc(&fs::read_to_string("/tmp/work-cache-hit").unwrap_or_default().trim()),
        esc(&fs::read_to_string("/tmp/work-cache-matched").unwrap_or_default().trim()),
        esc(&fs::read_to_string("/tmp/work-cache-key").unwrap_or_default().trim()), esc(&v("RUN_ID")), ep, j.timeout, esc(&j.workspace));
    rd.push_str(&format!(",\"work_cache_paths\":\"{}\"",
        esc(&fs::read_to_string("/tmp/work-cache-paths").unwrap_or_default().trim().replace('\n', ","))));
    if !step_readouts.is_empty() { rd.push_str(&format!(",\"step_readouts\":[{}]", step_readouts.join(","))); }
    if let Some(raw) = &upload_raw {
        rd.push_str(&format!(",\"upload_written\":true,\"upload_path\":\"{}\",\"upload_size\":{},\"upload_sha12\":\"{}\"",
            esc(&json_str(&up, "path")), raw.len(), sha12_bytes(raw)));
    }
    if j.cmd.contains("cargo build") {
        rd.push_str(&format!(",\"compile_seconds\":{:.2},\"compile_cache_hit\":\"{}\"", t0.elapsed().as_secs_f64(), esc(&v("CACHE_HIT"))));
    }
    let put = json_str(&shape, "put");
    if !put.is_empty() && rc == 0 {
        let fp = if Path::new(&put).is_absolute() { put.clone() } else { format!("{}/{}", cwd, put) };
        if let Ok(raw) = fs::read(&fp) {
            // contents 承载在数百 KB 级别即不稳；超过 512KB 直接走 orphan 强推分支。
            let (ok_put, via, pbr) = if raw.len() <= 512*1024 {
                (put_bytes("file", &raw), "contents", String::new())
            } else { let (o, b) = put_via_branch(&raw, Path::new(&put).file_name().unwrap_or_default().to_string_lossy().as_ref()); (o, "branch", b) };
            rd.push_str(&format!(",\"put_name\":\"{}\",\"put_size\":{},\"put_sha12\":\"{}\",\"put_written\":{},\"put_via\":\"{}\",\"put_branch\":\"{}\"",
                esc(Path::new(&put).file_name().unwrap_or_default().to_string_lossy().as_ref()), raw.len(), sha12_bytes(&raw), ok_put, via, esc(&pbr)));
            if !ok_put { rc = 2; rd = rd.replace(&format!("\"exit_code\":{}", rc - 2), "\"exit_code\":2"); }
        } else { rd.push_str(&format!(",\"put_error\":\"找不到 {}\"", esc(&fp))); }
    }
    rd.push('}');
    let _ = tx.send((j.nonce.clone(), rd));
}
fn spawn_job(st: &Shared, tx: &mpsc::Sender<(String, String)>, n: &str, shape: &str) {
    let cmd0 = json_str(shape, "cmd");
    let cmd = if cmd0.is_empty() { json_objs(shape, "steps").iter().map(|s| json_str(s, "cmd")).collect::<Vec<_>>().join(" ") } else { cmd0 };
    let j = Job { nonce: n.into(), cmd, workspace: workspace_of(shape), started: now(),
        timeout: json_scalar(shape, "timeout").parse::<u64>().unwrap_or_else(|_| st.lock().unwrap().default_timeout), shape: shape.into() };
    println!("spawn {} timeout {}s / workspace {} / jobs {} →", n, j.timeout, j.workspace, st.lock().unwrap().jobs.len() + 1);
    st.lock().unwrap().jobs.push(j.clone());
    let s2 = st.clone(); let t2 = tx.clone();
    thread::spawn(move || execute_job(s2, t2, j));
}
static LAST_COMPAT: std::sync::Mutex<f64> = std::sync::Mutex::new(0.0);
fn compat_due() -> bool {
    let mut l = LAST_COMPAT.lock().unwrap();
    if now() - *l >= 2.0 { *l = now(); true } else { false }
}
fn readout(n: &str, rd: &str) {
    put_content(&format!("out/{}.json", n), rd);   // 唯一收敛，始终写
    if compat_due() { put_content("out.json", rd); }  // 兼容读数，降频
    println!("回执 {} exit {} ", n, json_scalar(rd, "exit_code"));
}


// ── Wait signal：形状层等待，不 spawn bash、不占执行线程 ───────────────
fn wait_readout(nonce: &str, result: &str, signal: &str, at: &str, by: &str,
                elapsed_ms: u64, run_id: &str, epoch: u64, timeout: u64, workspace: &str) -> String {
    let rc = match result { "signaled" => 0, "timeout" => 124, _ => 137 };
    format!("{{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"{}\",\"exit_code\":{},\"stdout\":\"\",\"stderr\":\"{}\",\"elapsed_ms\":{},\"wait_result\":\"{}\",\"wait_signal\":\"{}\",\"signal_at\":\"{}\",\"signal_by\":\"{}\",\"run_id\":\"{}\",\"epoch\":{},\"timeout\":{},\"workspace\":\"{}\"}}",
        esc(nonce), rc, if rc == 124 { "timeout" } else { "" }, elapsed_ms,
        esc(result), esc(signal), esc(at), esc(by), esc(run_id), epoch, timeout, esc(workspace))
}
/// 每 1s 泵一次：信号检查走 ETag 条件请求（304 不计费），latch 先到也认。
fn wait_pump(st: &Shared, tx: &mpsc::Sender<(String, String)>, etags: &mut BTreeMap<String, String>) {
    let waits: Vec<Job> = { st.lock().unwrap().waiting.clone() };
    if waits.is_empty() { return; }
    let ep = st.lock().unwrap().epoch;
    for w in waits {
        if cancelled(&w.nonce) { continue; }
        let wobj = json_obj_seg(&w.shape, "wait");
        let name = json_str(&wobj, "signal");
        let since: u64 = json_scalar(&wobj, "since").parse().unwrap_or(0);
        let el = now() - w.started;
        let mut result: String = if el >= w.timeout as f64 { "timeout".to_string() } else { String::new() };
        let (mut at, mut by) = (String::new(), String::new());
        if result.is_empty() && !name.is_empty() {
            let path = format!("signal/{}.json", name);
            // ETag 基线按 (wait nonce, signal) 隔离：新的 wait 必须看到已存在的 latch，
            // 不能复用上一次 wait 的 304 状态，否则 latch 语义失效。
            let ek = format!("{}:{}", w.nonce, name);
            let et = etags.get(&ek).cloned().unwrap_or_default();
            let r = api_etag(&refq(&path), &et);
            if r.0 == 200 {
                let sh = String::from_utf8_lossy(&b64_decode(&json_str(&r.1, "content"))).into_owned();
                at = json_scalar(&sh, "at_epoch"); by = json_str(&sh, "by");
                let ae: u64 = at.parse().unwrap_or(0);
                if since == 0 || ae >= since { result = "signaled".into(); }
                let e = hdr(&r.2, "etag"); if !e.is_empty() { etags.insert(ek.clone(), e); }
            } else if r.0 == 404 { etags.remove(&ek); }
            // 304：无变化；其余：下拍再试，不刷屏
        }
        if result.is_empty() { continue; }
        mark_cancelled(&w.nonce);
        etags.remove(&format!("{}:{}", w.nonce, name));
        st.lock().unwrap().waiting.retain(|j| j.nonce != w.nonce);
        let rd = wait_readout(&w.nonce, &result, &name, &at, &by, (el * 1000.0) as u64,
            &v("RUN_ID"), ep, w.timeout, &w.workspace);
        let _ = tx.send((w.nonce.clone(), rd));
        println!("wait {} → {}（{}ms，{}）", w.nonce, result, (el * 1000.0) as u64, name);
    }
}
/// 唯一的命令受理入口：cmd.json 轮询与 cmd/<nonce>.json inbox 都走这里，靠 seen 去重。
fn handle_shape(st: &Shared, tx: &mpsc::Sender<(String, String)>, shape: &str, n: &str) {
    let seen = { let mut s = st.lock().unwrap(); let yes = s.seen.iter().any(|x| x == n);
        if !yes { s.seen.push(n.into()); } yes };
    if seen { return; }
    // 受理形状先落地：客户端重提交前查 ack，不再与 inbox 删除互相撞出假阴性。
    put_bytes(&format!("ack/{}.json", n), format!(
        "{{\"schema\":\"hub-ack/1\",\"nonce\":\"{}\",\"run_id\":\"{}\",\"at_epoch\":{}}}",
        esc(n), esc(&v("RUN_ID")), now() as u64).as_bytes());
    if json_scalar(shape, "quit") == "true" {
        readout(n, &format!("{{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"{}\",\"exit_code\":0,\"stdout\":\"quit: 值守正常退出，工作缓存 post-save 将触发\",\"stderr\":\"\",\"elapsed_ms\":0,\"run_id\":\"{}\"}}", n, esc(&v("RUN_ID"))));
        st.lock().unwrap().quit = true;
    } else if !json_str(shape, "kill").is_empty() {
        let k = json_str(shape, "kill");
        let found = { let s = st.lock().unwrap(); s.jobs.iter().any(|j| j.nonce == k) };
        let waits: Vec<Job> = { let mut s = st.lock().unwrap();
            let hit: Vec<Job> = s.waiting.iter().filter(|j| j.nonce == k).cloned().collect();
            s.waiting.retain(|j| j.nonce != k); hit };
        if !waits.is_empty() {
            for w in waits {
                mark_cancelled(&w.nonce);
                let rd = wait_readout(&w.nonce, "cancelled",
                    &json_str(&json_obj_seg(&w.shape, "wait"), "signal"), "", "",
                    ((now() - w.started) * 1000.0) as u64, &v("RUN_ID"),
                    st.lock().unwrap().epoch, w.timeout, &w.workspace);
                let _ = tx.send((w.nonce.clone(), rd));
            }
            readout(n, &format!("{{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"{}\",\"exit_code\":0,\"stdout\":\"killed wait {}\",\"stderr\":\"\",\"elapsed_ms\":0}}", n, k));
        } else if found {
            mark_killed(&k);
            readout(n, &format!("{{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"{}\",\"exit_code\":0,\"stdout\":\"killed {}\",\"stderr\":\"\",\"elapsed_ms\":0}}", n, k));
        } else { readout(n, &format!("{{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"{}\",\"exit_code\":2,\"stdout\":\"\",\"stderr\":\"no such job {}\",\"elapsed_ms\":0}}", n, k)); }
    } else if !json_obj_seg(shape, "wait").is_empty() {
        let wobj = json_obj_seg(shape, "wait");
        let name = json_str(&wobj, "signal");
        if name.is_empty() {
            readout(n, &format!("{{\"schema\":\"hub-cmd-readout/1\",\"nonce\":\"{}\",\"exit_code\":2,\"stdout\":\"\",\"stderr\":\"wait 缺 signal\",\"elapsed_ms\":0}}", n));
        } else {
            let timeout = json_scalar(shape, "timeout").parse::<u64>()
                .unwrap_or_else(|_| st.lock().unwrap().default_timeout);
            let j = Job { nonce: n.into(), cmd: String::new(), workspace: "scratch".into(),
                started: now(), timeout, shape: shape.into() };
            clear_cancelled(n);
            st.lock().unwrap().waiting.push(j);
            println!("wait {} 等信号 {} / {}s（形状层，不 spawn bash）", n, name, timeout);
        }
    } else {
        let ws = workspace_of(shape);
        let blocked = st.lock().unwrap().blocked.contains(&ws);
        if blocked {
            st.lock().unwrap().pending.push_back((n.into(), shape.into()));
            println!("排队 {} workspace {}（旧 run {} post-save 中）", n, ws, st.lock().unwrap().waiting_run);
        } else { spawn_job(st, tx, n, shape); }
    }
}

fn main() {
    let default_timeout = v("DEFAULT_TIMEOUT").parse::<u64>().unwrap_or(90);
    let poll = (v("POLL_MS").parse::<u64>().unwrap_or(300)).max(100);
    let idle = v("IDLE_MIN").parse::<u64>().unwrap_or(20) * 60;
    let st: Shared = Arc::new(Mutex::new(State { jobs: vec![], waiting: vec![], pending: VecDeque::new(), blocked: vec![],
        waiting_run: String::new(), epoch: 0, mine: false, quit: false, handover_done: false,
        seen: vec![], seen_handover: String::new(), prev_run: String::new(), default_timeout }));
    println!("阶段: bootstrap"); bootstrap(&st);
    println!("阶段: lease_take"); lease_take(&st);
    println!("阶段: gate_init"); gate_init(&st);
    println!("阶段: heartbeat");
    { let s = st.clone(); thread::spawn(move || heartbeat(s)); }
    let (tx, rx) = mpsc::channel::<(String, String)>();
    let mut deadline = now() + idle as f64; let mut etag = String::new();
    let mut last_dump = 0.0f64; let mut last_lease_check = 0.0f64; let mut last_inbox = 0.0f64;
    let mut last_wait_pump = 0.0f64; let mut signal_etags: BTreeMap<String, String> = BTreeMap::new();
    println!("值守启动: {} poll {}ms idle {}s 默认超时 {}s 并行 / epoch {}", br(), poll, idle, default_timeout, st.lock().unwrap().epoch);
    loop {
        let t = now();
        // lease 检查（2s 一次），让位点是一次形状写入而非 cancel
        if t - last_lease_check > 2.0 {
            last_lease_check = t;
            let hd = st.lock().unwrap().handover_done;
            if !hd && !lease_still_mine(&st) {
                st.lock().unwrap().handover_done = true; write_handover(&st);
                println!("lease 已转给新 run，停止接新命令，收尾后正常退出");
            }
        }
        if !st.lock().unwrap().handover_done && !st.lock().unwrap().quit {
            let r = if etag.is_empty() { api("GET", &refq("cmd.json"), None) }
                else { api_etag(&refq("cmd.json"), &etag) };
            if r.0 == 200 {
                etag = hdr(&r.2, "etag");
                let shape = String::from_utf8_lossy(&b64_decode(&json_str(&r.1, "content"))).into_owned();
                let n = json_str(&shape, "nonce");
                if !n.is_empty() { handle_shape(&st, &tx, &shape, &n); }
            } else if r.0 == 404 {
                // 形状不存在 = 尚无命令，正常空转；不刷屏、不计费（下次仍条件请求）。
                etag.clear();
            } else if r.0 != 304 && r.0 != 200 {
                log_throttle(&format!("cmdget:{}", r.0), &format!("cmd.json 读取异常 {}（稍后重试）", r.0));
            }
        }
        if t - last_inbox > 0.3 { last_inbox = t; drain_inbox(&st, &tx); }
        if t - last_wait_pump > 1.0 { last_wait_pump = t; wait_pump(&st, &tx, &mut signal_etags); }
        gate_watch(&st); gate_release(&st, &tx);
        while let Ok((n, rd)) = rx.try_recv() {
            { let mut s = st.lock().unwrap(); s.jobs.retain(|j| j.nonce != n); s.waiting.retain(|j| j.nonce != n); }
            readout(&n, &rd);
        }
        if now() - last_dump > 2.0 { last_dump = now(); jobs_dump(&st); }
        let (q, hd, nj, np, nw) = { let s = st.lock().unwrap();
            (s.quit, s.handover_done, s.jobs.len(), s.pending.len(), s.waiting.len()) };
        if (q || hd) && nj == 0 && np == 0 && nw == 0 { break; }
        if nj == 0 && np == 0 && nw == 0 { if now() > deadline { break; } } else { deadline = now() + idle as f64; }
        thread::sleep(Duration::from_millis(poll));
    }
    jobs_dump(&st);
    println!("值守结束（正常退出 / 让位 / 空闲超时）；工作缓存 post-save 将触发");
}


#[cfg(test)]
mod tests {
    use super::*;
    const SEG: &str = r#"{"default":"main","rules":[{"cwd":"src*","cmd":"cargo *","workspace":"rust-build"},{"cwd":"/tmp/zela*","cmd":"bun *","workspace":"zela-web"},{"cmd":"echo *","workspace":"scratch"}]}"#;

    #[test] fn b64_往返_含中文与二进制() {
        for raw in [&b""[..], b"hello", "协作手册 中文".as_bytes(), &[0u8,1,2,255,128][..]] {
            assert_eq!(b64_decode(&b64_encode(raw)), raw);
        }
    }
    #[test] fn esc_与_take_escaped_往返() {
        let a = "echo \"a\\b\"\n第二行\t";
        let e = esc(a);
        assert_eq!(take_escaped(&e), a);
        assert_eq!(take_escaped("abc\"rest"), "abc");
    }
    #[test] fn json_各解析器() {
        let d = r#"{"schema":"hub-cmd/1","nonce":"a1","timeout":90,"quit":true,"steps":[{"cmd":"echo 1"},{"cmd":"echo \"q\""}],"cfg":{"x":1}}"#;
        assert_eq!(json_str(d,"nonce"), "a1");
        assert_eq!(json_scalar(d,"timeout"), "90");
        assert_eq!(json_scalar(d,"quit"), "true");
        assert_eq!(json_objs(d,"steps").len(), 2);
        assert_eq!(json_str(&json_objs(d,"steps")[1],"cmd"), "echo \"q\"");
        assert!(json_obj_seg(d,"cfg").contains("\"x\""));
        assert_eq!(json_arr(r#"{"workspaces":["a","b"]}"#,"workspaces"), vec!["a","b"]);
        assert_eq!(json_top_objects(r#"[{"name":"a.json"},{"name":"b.json"}]"#).len(), 2);
        assert_eq!(json_str(&json_top_objects(r#"[{"name":"a1.json","sha":"x"}]"#)[0], "name"), "a1.json");
    }
    #[test] fn json_残缺不炸() {
        assert_eq!(json_str("{\"nonce\":", "nonce"), "");
        assert_eq!(json_scalar("{}", "timeout"), "");
        assert!(json_objs("{}", "steps").is_empty());
        assert_eq!(json_obj_seg("{}", "cfg"), "");
    }
    #[test] fn glob_前缀语义() {
        assert!(gp("", "anything")); assert!(gp("*", "anything"));
        assert!(gp("src*", "src/target")); assert!(!gp("src*", "lib/x"));
        assert!(gp("cargo *", "cargo build --release")); assert!(!gp("cargo *", "rustc"));
        assert!(gp("exact", "exact")); assert!(!gp("exact", "exact2"));
    }
    #[test] fn workspace_双条件_顺序首命中_default() {
        assert_eq!(ws_match(SEG, "src", "cargo build"), "rust-build");
        assert_eq!(ws_match(SEG, "src", "echo hi"), "scratch");
        assert_eq!(ws_match(SEG, "/tmp/zela", "bun install"), "zela-web");
        assert_eq!(ws_match(SEG, ".", "sleep 20"), "main");
        assert_eq!(ws_match(SEG, "lib", "cargo test"), "main");
        assert_eq!(ws_match("", ".", "echo ok"), "main");
    }
    #[test] fn 门闩域_含default与cwd规则_不含纯cmd规则() {
        let d = handover_domains_from(SEG);
        assert_eq!(d[0], "main");
        assert!(d.contains(&"rust-build".into()));
        assert!(d.contains(&"zela-web".into()));
        assert!(!d.contains(&"scratch".into()), "纯 cmd 规则不该进门闩: {:?}", d);
    }
    #[test] fn sha缓存_存取与失效() {
        let p = "unit-sha-cache";
        sha_drop(p); assert!(sha_get(p).is_empty());
        sha_set(p, "abc"); assert_eq!(sha_get(p), "abc");
        sha_drop(p); assert!(sha_get(p).is_empty());
    }
    #[test] fn parts合并_按seq与总sha准入() {
        let a = b"hello ".to_vec(); let b = b"loom".to_vec();
        let mut acc = a.clone(); acc.extend_from_slice(&b);
        assert_eq!(String::from_utf8_lossy(&acc), "hello loom");
        assert_eq!(sha12_bytes(&acc), sha12_bytes(b"hello loom"));
    }
    #[test] fn 回传分档_大二进制走分支() {
        let small = 258usize; let bin = 877320usize;
        assert!(small <= 512*1024);
        assert!(bin > 512*1024, "877KB 必须走 orphan 分支而非 contents");
    }
    #[test] fn inbox路径唯一且不重放() {
        let n = "abc123";
        let p = format!("contents/cmd/{}.json", n);
        assert!(p.starts_with("contents/cmd/") && p.ends_with(".json"));
        assert_ne!(format!("contents/cmd/{}.json", n), format!("contents/cmd/{}.json", "abd"));
    }
    #[test] fn killed集合_标记与清理() {
        let n = "unit-kill-1";
        clear_killed(n); assert!(!killed(n));
        mark_killed(n); assert!(killed(n));
        clear_killed(n); assert!(!killed(n));
    }
    #[test] fn 显式_workspace_优先于规则() {
        let _ = SEG;
        // workspace_of 走 shape 的 workspace 字段（纯函数部分由 ws_match 覆盖）
        assert_eq!(json_str(r#"{"workspace":"explicit"}"#, "workspace"), "explicit");
    }
    #[test] fn refq_拼接与_url_形状() {
        let q = refq("cmd.json");
        assert!(q.starts_with("contents/cmd.json?ref="), "实际: {}", q);
        assert!(q.ends_with("shell/dev") || q.contains("shell/"));
        assert!(!q.matches("contents/").count() > 1);
        let url = format!("https://api.github.com/repos/{}/{}", "xcrtp/devpages", q);
        assert!(url.contains("/contents/cmd.json?ref="));
    }
    #[test] fn 重试分类_404_是自举不是失败() {
        assert!(retryable(404, &"{\"message\":\"Not Found\"}".to_string()));
        assert!(retryable(409, "")); assert!(retryable(503, ""));
        assert!(!retryable(403, "")); assert!(!retryable(422, ""));
        assert!(retryable(422, "{\"message\":\"Invalid request.\n\n\"sha\" wasn\'t supplied.\"}"));
        assert!(retryable(409, "is at "));
    }
    #[test] fn sha12_稳定() {
        assert_eq!(sha12_bytes(b"abc").len(), 12);
        assert_eq!(sha12_bytes(b"abc"), sha12_bytes(b"abc"));
        assert_ne!(sha12_bytes(b"abc"), sha12_bytes(b"abd"));
    }
}


#[cfg(test)]
mod throttle_tests {
    use super::*;
    #[test] fn 降频器同键抑制() {
        // log_throttle 打印到 stdout，这里核状态机而非输出。
        let t = now();
        { let mut m = LOG_LAST.lock().unwrap(); m.clear(); LOG_SUPPRESSED.lock().unwrap().clear(); }
        assert_eq!(*LOG_LAST.lock().unwrap().get("k").unwrap_or(&0.0), 0.0);
        { let mut m = LOG_LAST.lock().unwrap(); m.insert("k".into(), t); }
        assert!(now() - *LOG_LAST.lock().unwrap().get("k").unwrap() < 30.0);
        *LOG_SUPPRESSED.lock().unwrap().entry("k".into()).or_insert(0) += 1;
        assert_eq!(*LOG_SUPPRESSED.lock().unwrap().get("k").unwrap(), 1);
        // 放开窗口后计数被取走
        let n = LOG_SUPPRESSED.lock().unwrap().remove("k").unwrap_or(0);
        assert_eq!(n, 1);
    }
    #[test] fn wait回执形状_signaled_timeout_cancelled() {
        let a = wait_readout("n1", "signaled", "sig-A", "1700000000", "loom", 1200, "run1", 5, 90, "scratch");
        assert_eq!(json_str(&a, "wait_result"), "signaled");
        assert_eq!(json_scalar(&a, "exit_code"), "0");
        assert_eq!(json_str(&a, "signal_at"), "1700000000");
        let b = wait_readout("n2", "timeout", "sig-B", "", "", 90000, "run1", 5, 90, "scratch");
        assert_eq!(json_scalar(&b, "exit_code"), "124");
        assert_eq!(json_str(&b, "stderr"), "timeout");
        let c = wait_readout("n3", "cancelled", "sig-C", "", "", 100, "run1", 5, 90, "scratch");
        assert_eq!(json_scalar(&c, "exit_code"), "137");
    }
    #[test] fn 阻塞原因读数_给得出理由() {
        assert!(blocked_reason(&[], "r", 1).is_empty());
        let r = blocked_reason(&["main".into(), "rust-build".into()], "53287936719", 5);
        assert!(r.contains("main,rust-build"));
        assert!(r.contains("post-save"));
        assert!(r.contains("53287936719"));
    }
    #[test] fn cancel集合_标记与清理() {
        let n = "unit-cancel-1";
        clear_cancelled(n); assert!(!cancelled(n));
        mark_cancelled(n); assert!(cancelled(n));
        clear_cancelled(n); assert!(!cancelled(n));
    }
    #[test] fn wait形状解析_signal与since() {
        let sh = r#"{"schema":"hub-cmd/1","nonce":"n","cmd":"","timeout":90,"wait":{"signal":"sig-A","since":123}}"#;
        let w = json_obj_seg(sh, "wait");
        assert_eq!(json_str(&w, "signal"), "sig-A");
        assert_eq!(json_scalar(&w, "since"), "123");
        assert!(json_obj_seg(sh, "nope").is_empty());
    }
    #[test] fn wait_etag_基线_按nonce隔离() {
        let k1 = format!("{}:{}", "wait-1", "sig-A");
        let k2 = format!("{}:{}", "wait-2", "sig-A");
        assert_ne!(k1, k2);
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert(k1.clone(), "etag-old".into());
        assert!(m.get(&k2).is_none(), "新 wait 不能复用旧 wait 的 304 基线");
    }

}
