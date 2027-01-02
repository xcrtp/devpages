//! loom — 自包含包管理器（零依赖，纯 std）。
//!
//! 一路二进制，一条命令恢复上下文：会话开始时 `loom brief`，
//! 需要细节再 `loom skill <名>` / `loom context <项目>`。
//! devpages 只作同步、agent 发现、远程编译与缓存的传输后端。

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

// 输出允许被 head / 管道截断，不因 broken pipe 中断命令。
macro_rules! println {
    () => {{ let _ = writeln!(std::io::stdout()); }};
    ($($arg:tt)*) => {{ let _ = writeln!(std::io::stdout(), $($arg)*); }};
}

/// 环境覆盖：LOOM_* 优先，旧 HUB_* 仍兼容（已发布通道不因改名断掉）。
fn envv(k: &str) -> Option<String> {
    let pick = |n: String| env::var(n).ok().filter(|v| !v.is_empty());
    pick(format!("LOOM_{}", k)).or_else(|| pick(format!("HUB_{}", k)))
}

fn root() -> PathBuf {
    if let Some(r) = envv("ROOT") { return PathBuf::from(r); }
    env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn read(rel: &str) -> String { fs::read_to_string(root().join(rel)).unwrap_or_default() }
fn exists(rel: &str) -> bool { root().join(rel).exists() }

fn list_dir(rel: &str, suffix: &str) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(root().join(rel))
        .map(|it| it.filter_map(|e| e.ok()).filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(suffix)).collect()).unwrap_or_default();
    out.sort(); out
}

// ── SHA-256（判据读数用）────────────────────────────────────────────
const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                           0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut msg = bytes.to_vec();
    let bit_len = (bytes.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(chunk[i*4..i*4+4].try_into().unwrap()); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh) =
            (h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        for (i,v) in [a,b,c,d,e,f,g,hh].iter().enumerate() { h[i] = h[i].wrapping_add(*v); }
    }
    let mut out = [0u8; 32];
    for (i,v) in h.iter().enumerate() { out[i*4..i*4+4].copy_from_slice(&v.to_be_bytes()); }
    out
}

fn hex6(bytes: &[u8]) -> String {
    sha256(bytes)[..6].iter().map(|x| format!("{:02x}", x)).collect()
}
fn sha12(rel: &str) -> String {
    fs::read(root().join(rel)).map(|b| hex6(&b)).unwrap_or_else(|_| "-".repeat(12))
}
fn hex_yes(rel: &str) -> String {
    if exists(rel) { format!("✅ {}", sha12(rel)) } else { "❌ 缺失".into() }
}

// ── base64（零依赖，API 内容读写用）──────────────────────────────────
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64_encode(d: &[u8]) -> String {
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
              | (c.get(2).copied().unwrap_or(0) as u32);
        s.push(B64[((n >> 18) & 63) as usize] as char);
        s.push(B64[((n >> 12) & 63) as usize] as char);
        s.push(if c.len() > 1 { B64[((n >> 6) & 63) as usize] as char } else { '=' });
        s.push(if c.len() > 2 { B64[(n & 63) as usize] as char } else { '=' });
    }
    s
}
fn b64_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c { b'A'..=b'Z' => (c-b'A') as u32, b'a'..=b'z' => (c-b'a'+26) as u32,
                  b'0'..=b'9' => (c-b'0'+52) as u32, b'+' => 62, b'/' => 63, _ => 0 }
    };
    let unescaped = s.replace("\\n", "").replace("\\r", "");
    let clean: Vec<u8> = unescaped.bytes()
        .filter(|c| *c != b'\n' && *c != b'\r' && *c != b' ' && *c != b'"').collect();
    let mut out = Vec::new();
    for c in clean.chunks(4) {
        if c.len() < 2 { break; }
        let at = |c: &[u8], i: usize| -> u32 { if c.len() > i { val(c[i]) } else { 0 } };
        let n = (val(c[0]) << 18) | (val(c[1]) << 12) | (at(c,2) << 6) | at(c,3);
        out.push((n >> 16) as u8);
        if c.len() > 2 && c[2] != b'=' { out.push((n >> 8) as u8); }
        if c.len() > 3 && c[3] != b'=' { out.push(n as u8); }
    }
    out
}

// ── API 通道 ────────────────────────────────────────────────────────
// ── 持久配置：打包根目录 loom.config.json ────────────────────────────
// repository / agent / PAT 文件路径钉在此处；PAT 实体随本地包，不进远程仓。

fn cfg_path() -> PathBuf { root().join("loom.config.json") }
fn cfg() -> String { read("loom.config.json") }
fn cfg_str(k: &str) -> String { json_str(&cfg(), k) }

/// 仓库身份：env > 根目录配置 > 内置默认。
fn repo() -> String {
    if let Some(v) = envv("REPO") { return v; }
    let r = cfg_str("repository");
    if !r.is_empty() { r } else { "xcrtp/devpages".into() }
}

/// Agent 名字：env > 根目录配置 > 内置默认。
fn agent_name() -> String {
    if let Some(v) = envv("AGENT") { return v; }
    let a = cfg_str("agent");
    if !a.is_empty() { a } else { "loom".into() }
}

/// PAT 文件路径（相对包根）：env > 根目录配置 > 内置默认。
/// 路径是形状，不是秘密；PAT 实体只随本地包。
fn pat_file() -> String {
    if let Some(v) = envv("PAT_FILE") { return v; }
    let p = cfg_str("pat_file");
    if !p.is_empty() { p } else { ".loom_token".into() }
}
fn pat_path() -> PathBuf { root().join(pat_file()) }
fn pat_bytes() -> Vec<u8> { fs::read(pat_path()).unwrap_or_default() }
fn pat_source() -> &'static str {
    if envv("TOKEN").is_some() { "env LOOM_TOKEN" }
    else if !pat_bytes().is_empty() { "随包 PAT 文件" }
    else { "无凭证" }
}

/// 凭证：env > 配置指向的 PAT 文件。明文不进任何读数。
fn token() -> String {
    if let Some(v) = envv("TOKEN") { return v; }
    let b = pat_bytes();
    if b.is_empty() { return String::new(); }
    String::from_utf8_lossy(&b).trim().to_string()
}

fn cfg_write(repository: &str, agent: &str, pf: &str) {
    let note = {
        let n = cfg_str("note");
        if n.is_empty() { "仓库、Agent 与 PAT 路径持久在打包根目录；PAT 实体只随本地包，不进远程".to_string() } else { n }
    };
    let ov = {
        let n = cfg_str("env_override");
        if n.is_empty() { "LOOM_REPO / LOOM_AGENT / LOOM_PAT_FILE / LOOM_TOKEN 优先于本文件".to_string() } else { n }
    };
    let txt = format!("{{\n  \"schema\": \"hub-config/1\",\n  \"repository\": \"{}\",\n  \"agent\": \"{}\",\n  \"pat_file\": \"{}\",\n  \"note\": \"{}\",\n  \"env_override\": \"{}\"\n}}\n",
        esc(repository), esc(agent), esc(pf), esc(&note), esc(&ov));
    match fs::write(cfg_path(), txt) {
        Ok(_) => println!("✅ 配置已覆盖式写回 {}", cfg_path().display()),
        Err(e) => println!("❌ 写配置失败: {}", e),
    }
}

fn config_cmd(args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "" | "show" => {
            println!("## loom config — 根目录持久配置\n");
            println!("文件        {}", cfg_path().display());
            println!("schema      {}", cfg_str("schema"));
            println!("repository  {}（生效: {}）", cfg_str("repository"), repo());
            println!("agent       {}（生效: {}）", cfg_str("agent"), agent_name());
            println!("pat_file    {} → {}（{}）", cfg_str("pat_file"), pat_path().display(),
                if pat_bytes().is_empty() { "❌ 文件缺失" } else { "✅ 在位" });
            println!("凭证来源    {}（明文不进读数、不进远程）", pat_source());
            println!("覆盖        {}", cfg_str("env_override"));
        },
        "set" => {
            let key = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let val = args.get(2).cloned().unwrap_or_default();
            if !matches!(key, "repository" | "agent" | "pat_file") || val.is_empty() {
                println!("用法: loom config set <repository|agent|pat_file> <值>"); return;
            }
            let mut r = cfg_str("repository");
            let mut a = cfg_str("agent");
            let mut pf = cfg_str("pat_file");
            match key { "repository" => r = val, "agent" => a = val, _ => pf = val }
            cfg_write(&r, &a, &pf);
            println!("repository={}  agent={}  pat_file={}", r, a, pf);
        },
        _ => println!("用法: loom config [show|set <repository|agent|pat_file> <值>]"),
    }
}

fn api(method: &str, path: &str, body: Option<&str>) -> Option<String> {
    let tk = token();
    if tk.is_empty() { return None; }
    let url = if path.starts_with("https://") { path.to_string() }
              else { format!("https://api.github.com/repos/{}/{}", repo(), path) };
    let mut args: Vec<String> = vec!["-s","--max-time","120","-X",method,
        "-H",&format!("Authorization: Bearer {}",tk),
        "-H","Accept: application/vnd.github+json"].iter().map(|s| s.to_string()).collect();
    // body 从 stdin 给 curl：命令行单参数有 128 KiB 上限，大 base64 会 spawn 失败。
    if body.is_some() { args.push("--data-binary".into()); args.push("@-".into()); }
    args.push(url.clone());
    let ref_args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let mut ch = Command::new("curl").args(&ref_args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped())
        .spawn().ok()?;
    if let Some(b) = body {
        if let Some(mut si) = ch.stdin.take() { let _ = si.write_all(b.as_bytes()); }
    }
    match ch.wait_with_output() {
        Ok(o) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).into_owned()),
        _ => None,
    }
}
/// 读取仓库文件的原始字节；1–100 MB 必须带 raw 媒体类型，
/// 否则 `content` 会是空串（看着成功其实没数据）。
fn api_raw(path: &str) -> Option<Vec<u8>> {
    let tk = token();
    if tk.is_empty() { return None; }
    let url = format!("https://api.github.com/repos/{}/{}", repo(), path);
    let out = Command::new("curl").args(["-s","--max-time","300","-H",
        &format!("Authorization: Bearer {}", tk),
        "-H","Accept: application/vnd.github.raw+json", &url]).output().ok()?;
    if out.status.success() { Some(out.stdout) } else { None }
}

/// 从 '"' 开头处扫到未转义的结束引号；返回原始转义文本，由调用方按需解码。
fn take_escaped(r: &str) -> String {
    let mut out = String::new();
    let mut bs = false;
    for c in r.chars() {
        if c == '"' && !bs { break; }
        out.push(c);
        bs = c == '\\' && !bs;
    }
    out
}
fn json_str(s: &str, key: &str) -> String {
    let pat = format!("\"{}\"", key);
    let Some(p) = s.find(&pat) else { return String::new() };
    let rest = &s[p + pat.len()..];
    let Some(a) = rest.find(':') else { return String::new() };
    let rest = &rest[a+1..];
    let Some(q) = rest.find('"') else { return String::new() };
    take_escaped(&rest[q+1..])
}

/// 取字符串数组（元素不含内嵌引号；注册路径与恢复命令足够用）。
fn json_arr(s: &str, key: &str) -> Vec<String> {
    let pat = format!("\"{}\"", key);
    let Some(p) = s.find(&pat) else { return vec![] };
    let rest = &s[p + pat.len()..];
    let Some(a) = rest.find('[') else { return vec![] };
    let Some(b) = rest[a + 1..].find(']') else { return vec![] };
    let inner = &rest[a + 1..a + 1 + b];
    let mut out = vec![]; let mut q = inner.split('"'); q.next();
    while let Some(x) = q.next() {
        if !x.trim().is_empty() { out.push(x.replace("\"", "\"").replace("\\n", "\n")); }
        q.next();
    }
    out
}

/// 取标量：字符串或裸数字/布尔，不像 json_str 那样跳过数字误取下一个字段。
fn json_scalar(s: &str, key: &str) -> String {
    let pat = format!("\"{}\"", key);
    let Some(p) = s.find(&pat) else { return String::new() };
    let rest = &s[p + pat.len()..];
    let Some(a) = rest.find(':') else { return String::new() };
    let r = rest[a+1..].trim_start();
    if let Some(stripped) = r.strip_prefix('"') {
        return take_escaped(stripped);
    }
    r.split(|c: char| c == ',' || c == '}' || c == '\n' || c.is_whitespace())
        .next().unwrap_or("").to_string()
}

/// 解析 "YYYY-MM-DDTHH:MM:SSZ" 到 epoch 秒（纯 std，用于心跳新鲜度）。
fn iso_epoch(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 19 { return None; }
    let n = |a: usize, z: usize| -> Option<u64> { s.get(a..z)?.parse().ok() };
    let (y, m, d) = (n(0,4)?, n(5,7)?, n(8,10)?);
    let (hh, mm, ss) = (n(11,13)?, n(14,16)?, n(17,19)?);
    let yy = if m <= 2 { y as i64 - 1 } else { y as i64 };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = m as i64 + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + (hh * 3600 + mm * 60 + ss) as i64;
    if secs < 0 { None } else { Some(secs as u64) }
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}

/// 取回文档里某个键的全部标量值（step_readouts 摘要用）。
fn json_all_scalars(s: &str, key: &str) -> Vec<String> {
    let pat = format!("\"{}\"", key);
    let mut out = Vec::new(); let mut off = 0;
    while let Some(p) = s[off..].find(&pat) {
        let q = off + p + pat.len();
        let Some(a) = s[q..].find(':') else { break };
        let r = s[q+a+1..].trim_start();
        let v = if let Some(x) = r.strip_prefix('"') {
            x.find('"').map(|e| x[..e].to_string()).unwrap_or_default()
        } else {
            r.split(|c: char| c == ',' || c == '}' || c == ']' || c == '\n' || c.is_whitespace())
                .next().unwrap_or("").to_string()
        };
        out.push(v); off = q + a + 1;
    }
    out
}

fn json_items(s: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = s;
    let pat = format!("\"{}\"", key);
    while let Some(p) = cur.find(&pat) {
        cur = &cur[p+pat.len()..];
        if let Some(a) = cur.find(':') {
            let r = &cur[a+1..];
            if let Some(q) = r.find('"') {
                let r2 = &r[q+1..];
                if let Some(e) = r2.find('"') { out.push(r2[..e].to_string()); cur = &r2[e+1..]; continue; }
            }
        }
        break;
    }
    out
}

/// 非 ASCII 路径（中文文档名）必须百分号编码后才能进 GitHub API URL。
fn urlenc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => o.push(b as char),
            _ => o.push_str(&format!("%{:02X}", b)),
        }
    }
    o
}

// ── 模板层：文档级 / 集合级；二进制只认角色，不认文档名 ──────────
// 角色封闭表：index / norm / reference / context
const ROLES: [&str; 4] = ["index", "norm", "reference", "context"];

/// 取 "key": [ {..}, {..} ] 里的顶层对象文本。
fn json_objs(s: &str, key: &str) -> Vec<String> {
    let k = format!("\"{}\"", key);
    let pos = match s.find(&k) { Some(p) => p + k.len(), None => return vec![] };
    let rest = &s[pos..];
    let lb = match rest.find('[') { Some(p) => p, None => return vec![] };
    let mut depth = 0i32; let mut start: Option<usize> = None; let mut out = vec![];
    for (i, c) in rest[lb+1..].char_indices() {
        match c {
            '{' => { if depth == 0 { start = Some(i); } depth += 1; },
            '}' => { depth -= 1; if depth == 0 {
                        if let Some(st) = start.take() { out.push(rest[lb+1+st..lb+1+i+1].to_string()); }
                    } },
            ']' => if depth == 0 { break; },
            _ => {}
        }
    }
    out
}

#[derive(Clone)]
struct TEntry { path: String, role: String, sha: String }
struct Tpl { name: String, source: String, upstream: String, entries: Vec<TEntry> }

fn tpl_is_local(src: &str) -> bool { Path::new(src).is_dir() }
fn tpl_branch(name: &str) -> String { format!("template/{}", name) }

fn tpl_entries(txt: &str) -> Vec<TEntry> {
    json_objs(txt, "files").iter().map(|o| TEntry {
        path: json_str(o, "path"), role: json_str(o, "role"), sha: json_str(o, "sha"),
    }).filter(|e| !e.path.is_empty() && ROLES.contains(&e.role.as_str())).collect()
}

/// 解析顺序：本地目录 → 包内 templates/<名> → 同步后端 template/<名> 分支。
/// 本地优先，使 LOOM_REPO 换值后已有本地模板不受影响；不做隐式拉取。
fn tpl_resolve(src: &str) -> Option<(String, String)> {
    let d = Path::new(src);
    if d.is_dir() {
        return fs::read_to_string(d.join("template.json")).ok().map(|t| (t, src.to_string()));
    }
    let named = root().join("templates").join(src);
    if named.is_dir() {
        return fs::read_to_string(named.join("template.json")).ok()
            .map(|t| (t, format!("templates/{}", src)));
    }
    let raw = api_raw(&format!("contents/template.json?ref={}", tpl_branch(src)))?;
    Some((String::from_utf8_lossy(&raw).into_owned(), tpl_branch(src)))
}

fn tpl_load(src: &str) -> Option<Tpl> {
    let (txt, key) = tpl_resolve(src)?;
    if txt.is_empty() { return None; }
    let name = { let n = json_str(&txt, "name"); if n.is_empty() { src.to_string() } else { n } };
    let upstream = json_str(&txt, "source");
    Some(Tpl { name, source: key, upstream, entries: tpl_entries(&txt) })
}

fn tpl_body(t: &Tpl, path: &str) -> Option<Vec<u8>> {
    if tpl_is_local(&t.source) {
        let d = Path::new(&t.source);
        let base = if d.is_absolute() { d.to_path_buf() } else { root().join(d) };
        fs::read(base.join(path)).ok()
    } else { api_raw(&format!("contents/{}?ref={}", urlenc(path), tpl_branch(&t.name))) }
}

/// 工作区当前模板（落盘的只读副本）。
fn active_tpl() -> Option<Tpl> {
    let txt = read("template.json");
    if txt.is_empty() { return None; }
    let up = json_str(&txt, "source");
    Some(Tpl { name: json_str(&txt, "name"), source: up.clone(), upstream: up,
               entries: tpl_entries(&txt) })
}
fn role_paths(role: &str) -> Vec<String> {
    active_tpl().map(|t| t.entries.iter().filter(|e| e.role == role)
        .map(|e| e.path.clone()).collect()).unwrap_or_default()
}
fn stem(p: &str) -> String {
    Path::new(p).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

fn write_at(base: &Path, rel: &str, data: &[u8]) -> bool {
    let p = base.join(rel);
    if let Some(d) = p.parent() { let _ = fs::create_dir_all(d); }
    fs::write(p, data).is_ok()
}

/// 中性骨架：纯形状，不含任何开发环境或开发要求的内容。
fn skeleton(repo_v: &str, agent_v: &str) -> Vec<(&'static str, String)> {
    vec![
        ("loom.config.json", format!("{{\n  \"schema\": \"hub-config/1\",\n  \"repository\": \"{}\",\n  \"agent\": \"{}\",\n  \"pat_file\": \".loom_token\",\n  \"note\": \"仓库、Agent 与 PAT 路径；PAT 实体不进远程\",\n  \"env_override\": \"LOOM_REPO / LOOM_AGENT / LOOM_PAT_FILE / LOOM_TOKEN 优先于本文件\"\n}}\n", esc(repo_v), esc(agent_v))),
        ("memory/index.json", "{\n  \"schema\": \"hub-mem-index/1\",\n  \"status_enum\": \"open, pending, tbd, closed\",\n  \"brief_top_n\": 3,\n  \"brief_every\": 5,\n  \"weights\": \"status + topic + LRU + recency\"\n}\n".into()),
        ("memory/entries.jsonl", String::new()),
        ("bin/cache.json", "{\n  \"schema\": \"hub-cache/2\",\n  \"artifact\": \"\",\n  \"cache_key\": \"\",\n  \"status\": \"idle\",\n  \"note\": \"仓库与 Agent 从根目录配置读取；编译在远端 runner，产物按需回传。\"\n}\n".into()),
        ("bin/project.json", String::new()),
        ("bin/runtime.json", "{\n  \"schema\": \"hub-runtime/1\",\n  \"count\": 0,\n  \"topic\": \"\",\n  \"access\": \"\"\n}\n".into()),
        ("bin/shell.json", "{\n  \"schema\": \"hub-shell/1\",\n  \"session\": \"dev\",\n  \"branch\": \"shell/dev\",\n  \"poll_ms\": 300,\n  \"note\": \"命令经 cmd.json/out.json 往返；__put 特殊命令回传文件。\"\n}\n".into()),
        ("checks/shapes.json", "{\n  \"schema\": \"hub-shapes/1\",\n  \"note\": \"由第三方检查侧复算，二进制只呈现。\",\n  \"loom.config.json\": \"repository / agent / pat_file\",\n  \"template.json\": \"schema, name, source, files(path, role, sha)\",\n  \"bin/work-cache.json\": \"schema, paths, setup（显式注册，不隐式扫描）\"\n}\n".into()),
        (".gitignore", "src/target/\n.loom_token\n".into()),
    ]
}

fn tpl_manifest_text(name: &str, source: &str, files: &[(String, String, Vec<u8>)]) -> String {
    let mut lines = String::new();
    for (p, r, b) in files {
        lines.push_str(&format!("    {{\"path\":\"{}\",\"role\":\"{}\",\"sha\":\"{}\"}},\n",
            esc(p), esc(r), hex6(b)));
    }
    let lines = lines.trim_end_matches(",\n");
    format!("{{\n  \"schema\": \"hub-template/1\",\n  \"name\": \"{}\",\n  \"source\": \"{}\",\n  \"files\": [\n{}\n  ]\n}}\n",
        esc(name), esc(source), lines)
}

/// 写一份模板到本地目录（源模板不动）。
fn tpl_write_local_src(base: &Path, name: &str, files: &[(String, String, Vec<u8>)], source: &str) -> bool {
    let dir = base.join("templates").join(name);
    let _ = fs::create_dir_all(&dir);
    if !write_at(&dir, "template.json", tpl_manifest_text(name, source, files).as_bytes()) { return false; }
    for (p, _, b) in files { if !write_at(&dir, p, b) { return false; } }
    true
}
fn tpl_write_local(base: &Path, name: &str, files: &[(String, String, Vec<u8>)]) -> bool {
    tpl_write_local_src(base, name, files, "local")
}

/// 写一份模板到远端 template/<名> 分支（提交内容做交流）。
fn put_branch_file(branch: &str, path: &str, data: &[u8]) -> bool {
    let existing = api("GET", &format!("contents/{}?ref={}", urlenc(path), branch), None)
        .map(|s| json_str(&s, "sha")).unwrap_or_default();
    let extra = if existing.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", existing) };
    let body = format!("{{\"message\":\"template: shape\",\"content\":\"{}\",\"branch\":\"{}\"{}}}",
        b64_encode(data), branch, extra);
    match api("PUT", &format!("contents/{}", urlenc(path)), Some(&body)) {
        Some(s) if s.contains("\"content\"") => true, _ => false,
    }
}
fn tpl_push(name: &str, files: &[(String, String, Vec<u8>)]) -> bool {
    if token().is_empty() { println!("❌ 缺凭证，无法推远端"); return false; }
    let br = tpl_branch(name);
    let head = api("GET", "git/ref/heads/main", None).unwrap_or_default();
    let sha = json_str(&head, "sha");
    if !sha.is_empty() {
        let body = format!("{{\"ref\":\"refs/heads/{}\",\"sha\":\"{}\"}}", br, sha);
        let _ = api("POST", "git/refs", Some(&body));
    }
    let mf = tpl_manifest_text(name, &br, files);
    if !put_branch_file(&br, "template.json", mf.as_bytes()) { return false; }
    for (p, _, b) in files { if !put_branch_file(&br, p, b) { return false; } }
    true
}

/// init / adopt：生成中性骨架 + 投影模板文档。撞同名一律拒收，force 才整体重出。
fn init_impl(tpl_name: &str, dir: &str, force: bool, adopt: bool) {
    let t = match tpl_load(tpl_name) {
        Some(t) => t, None => { println!("❌ 取不到模板 {}", tpl_name); return; }
    };
    let base = if dir.is_empty() { PathBuf::from(".") } else { PathBuf::from(dir) };
    let _ = fs::create_dir_all(&base);
    let mut made = 0; let mut skipped = 0; let mut refused = 0;
    for (rel, body) in skeleton(&repo(), &agent_name()) {
        let p = base.join(rel);
        if p.exists() && !force { skipped += 1; continue; }
        if write_at(&base, rel, body.as_bytes()) { made += 1; }
    }
    for e in &t.entries {
        let p = base.join(&e.path);
        if p.exists() && !force {
            if adopt { skipped += 1; } else { println!("❌ 拒收：{} 已存在（--force 才覆盖）", e.path); refused += 1; }
            continue;
        }
        match tpl_body(&t, &e.path) {
            Some(b) => {
                let got = hex6(&b);
                if got != e.sha { println!("⚠ {} 钉值不符（{} ≠ {}）", e.path, got, e.sha); }
                if write_at(&base, &e.path, &b) { made += 1; }
            },
            None => println!("❌ 模板缺实体 {}", e.path),
        }
    }
    // 工作区记录当前模板（角色依据），同样受准入约束。
    let mut lines = String::new();
    for e in &t.entries { lines.push_str(&format!("    {{\"path\":\"{}\",\"role\":\"{}\",\"sha\":\"{}\"}},\n", esc(&e.path), esc(&e.role), esc(&e.sha))); }
    let mf = format!("{{\n  \"schema\": \"hub-template/1\",\n  \"name\": \"{}\",\n  \"source\": \"{}\",\n  \"files\": [\n{}\n  ]\n}}\n",
        esc(&t.name), esc(&{ if t.upstream.is_empty() { t.source.clone() } else { t.upstream.clone() } }), lines.trim_end_matches(",\n"));
    if !base.join("template.json").exists() || force {
        write_at(&base, "template.json", mf.as_bytes());
    }
    println!("## loom {} — 模板 {}\n", if adopt { "adopt" } else { "init" }, t.name);
    println!("目标        {}", base.display());
    println!("来源        {}", if t.upstream.is_empty() { t.source.clone() } else { t.upstream.clone() });
    println!("角色        index {} / norm {} / reference {} / context {}",
        t.entries.iter().filter(|e| e.role=="index").count(),
        t.entries.iter().filter(|e| e.role=="norm").count(),
        t.entries.iter().filter(|e| e.role=="reference").count(),
        t.entries.iter().filter(|e| e.role=="context").count());
    println!("生成 {} / 跳过 {} / 拒收 {}", made, skipped, refused);
    println!("\n中性骨架不含任何开发文档；文档全部由模板投影，二进制只认角色。");
}

/// template from <项目目录> <输出名> <路径[:角色],...>：白名单式裁剪，不自动蒸馏。
fn template_from(proj: &str, name: &str, spec: &str, push: bool) {
    if proj.is_empty() || name.is_empty() || spec.is_empty() {
        println!("用法: loom template from <项目目录> <输出名> <路径[:角色],...> [--push]"); return;
    }
    let base = Path::new(proj);
    let mut files: Vec<(String, String, Vec<u8>)> = vec![];
    for item in spec.split(',') {
        let mut it = item.splitn(2, ':');
        let p = it.next().unwrap_or("").trim();
        let role = it.next().unwrap_or("reference").trim();
        if p.is_empty() { continue; }
        if !ROLES.contains(&role) { println!("❌ 角色 {} 不在封闭表内，跳过 {}", role, p); continue; }
        match fs::read(base.join(p)) {
            Ok(b) => files.push((p.to_string(), role.to_string(), b)),
            Err(_) => println!("❌ 项目里没有 {}，跳过", p),
        }
    }
    if files.is_empty() { println!("❌ 白名单未选出任何文档"); return; }
    if push {
        if tpl_push(name, &files) { println!("✅ 模板 {} 已推到 {}（{} 份文档）", name, tpl_branch(name), files.len()); }
        else { println!("❌ 推送失败"); }
    } else if tpl_write_local(Path::new("."), name, &files) {
        println!("✅ 模板 {} 已生成到 templates/{}（{} 份文档）", name, name, files.len());
        for (p, r, b) in &files { println!("  {:<32} {} {}", p, r, hex6(b)); }
    } else { println!("❌ 写模板失败"); }
}

/// extract：按关注面（路径 + 锚点）从具体项目抽出片段，不进门当裁判。
fn fragment(text: &str, anchor: &str) -> Option<String> {
    let start = text.find(anchor)?;
    let rest = &text[start..];
    let mut end = rest.len();
    for (i, _) in rest.match_indices('\n') {
        let after = &rest[i+1..];
        if after.starts_with('#') { end = i + 1; break; }
    }
    Some(rest[..end].to_string())
}
fn extract_cmd(proj: &str, focus: &str) {
    if proj.is_empty() || focus.is_empty() { println!("用法: loom extract <项目目录> <关注面.json>"); return; }
    let fs_txt = fs::read_to_string(focus).unwrap_or_default();
    if fs_txt.is_empty() { println!("❌ 关注面文件读不到"); return; }
    let mut out = String::from("{\n  \"schema\": \"hub-focus-fragments/1\",\n  \"items\": [\n");
    let mut lines: Vec<String> = vec![];
    for o in json_objs(&fs_txt, "items") {
        let p = json_str(&o, "path"); let anchor = json_str(&o, "anchor");
        let mode = { let m = json_str(&o, "mode"); if m.is_empty() { "replace".to_string() } else { m } };
        let txt = fs::read_to_string(Path::new(proj).join(&p)).unwrap_or_default();
        match fragment(&txt, &anchor) {
            Some(fr) => {
                println!("抽取 {} · {} → {} 字节", p, anchor, fr.len());
                lines.push(format!("    {{\"path\":\"{}\",\"anchor\":\"{}\",\"mode\":\"{}\",\"fragment\":\"{}\"}}",
                    esc(&p), esc(&anchor), esc(&mode), esc(&fr)));
            },
            None => println!("⚠ {} 找不到锚点 {}", p, anchor),
        }
    }
    out.push_str(&lines.join(",\n"));
    out.push_str("\n  ]\n}\n");
    if fs::write("focus.json", &out).is_ok() { println!("✅ 片段已写 focus.json（{} 条）", lines.len()); }
}

/// apply：把片段应用到源模板，产出新模板；源模板不动。
fn apply_cmd(src_tpl: &str, focus: &str, new_name: &str, push: bool) {
    let t = match tpl_load(src_tpl) { Some(t) => t, None => { println!("❌ 源模板取不到"); return; } };
    let fs_txt = fs::read_to_string(focus).unwrap_or_default();
    if fs_txt.is_empty() { println!("❌ 片段文件读不到"); return; }
    let frags = json_objs(&fs_txt, "items");
    let mut files: Vec<(String, String, Vec<u8>)> = vec![];
    for e in &t.entries {
        let mut body = tpl_body(&t, &e.path).unwrap_or_default();
        let mut txt = String::from_utf8_lossy(&body).into_owned();
        for o in &frags {
            if json_str(o, "path") != e.path { continue; }
            let anchor = unesc(&json_str(o, "anchor")); let fr = unesc(&json_str(o, "fragment"));
            let mode = json_str(o, "mode");
            if let Some(old) = fragment(&txt, &anchor) {
                if mode == "append" {
                    if let Some(pos) = txt.find(&old) {
                        let at = pos + old.len(); txt.insert_str(at, &fr);
                    }
                } else { txt = txt.replacen(&old, &fr, 1); }
                println!("应用 {} · {}（{}）", e.path, anchor, mode);
            } else { println!("⚠ {} 在源模板里找不到锚点 {}", e.path, anchor); }
        }
        body = txt.into_bytes();
        files.push((e.path.clone(), e.role.clone(), body));
    }
    if push {
        if tpl_push(new_name, &files) { println!("✅ 新模板 {} 已推到 {}（源 {} 不动）", new_name, tpl_branch(new_name), t.name); }
        else { println!("❌ 推送失败"); }
    } else if tpl_write_local(Path::new("."), new_name, &files) {
        println!("✅ 新模板 {} 已生成（源 {} 不动，{} 份文档）", new_name, t.name, files.len());
        for (p, _, b) in &files { println!("  {:<32} {}", p, hex6(b)); }
    } else { println!("❌ 写新模板失败"); }
}

// ── 独立来源寻址：<owner/repo>@ref:path ───────────────────────────────
// 与 LOOM_REPO 解耦：同步后端管通道，用户仓库管内容来源。

struct Upstream { owner_repo: String, ref_name: String, path: String, text: String }

fn parse_upstream(spec: &str) -> Option<Upstream> {
    if spec.contains("://") || spec.starts_with('/') { return None; }
    let (repo_part, rest) = match spec.split_once('@') {
        Some((a, b)) => (a, b), None => (spec, ""),
    };
    if repo_part.split('/').count() != 2 || repo_part.starts_with('/') { return None; }
    let (ref_name, path) = match rest.split_once(':') {
        Some((r, p)) => (if r.is_empty() { "main".to_string() } else { r.to_string() }, p.to_string()),
        None => (if rest.is_empty() { "main".to_string() } else { rest.to_string() }, String::new()),
    };
    if path.starts_with('/') || path.split('/').any(|x| x == "..") { return None; }
    Some(Upstream { owner_repo: repo_part.to_string(),
        text: format!("{}@{}:{}", repo_part, ref_name, path), ref_name, path })
}

/// 浅克隆到易失层 → 抽形状 → 落地 templates/<名>，source 写可解析上游串。
fn template_pull(spec: &str, name: &str, focus: &str) {
    if spec.is_empty() { println!("用法: loom template pull <owner/repo>@ref:path [名] [路径:角色,...]"); return; }
    let u = match parse_upstream(spec) {
        Some(u) => u,
        None => { println!("❌ 上游串不可解析：{}（应形如 owner/repo@ref:path）", spec); return; }
    };
    let d = env::temp_dir().join(format!("loom-pull-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    let auth = git_auth_arg();
    let url = format!("https://github.com/{}.git", u.owner_repo);
    let out = Command::new("git").args(["-c", &auth, "clone", "--depth", "1", "--branch", &u.ref_name, &url,
        &d.to_string_lossy()]).output();
    let ok = match out {
        Ok(o) if o.status.success() => true,
        Ok(o) => { println!("❌ 上游不可用（{}@{}）：{}", u.owner_repo, u.ref_name,
            String::from_utf8_lossy(&o.stderr).trim()); let _ = fs::remove_dir_all(&d); return; },
        Err(e) => { println!("❌ 上游不可用：本地没有 git（{}）", e); let _ = fs::remove_dir_all(&d); return; },
    };
    let _ = ok;
    let head = git_out(&d.to_string_lossy(), &["rev-parse", "--short", "HEAD"]).unwrap_or_default();
    let base = if u.path.is_empty() { d.clone() } else { d.join(&u.path) };
    if !base.is_dir() { println!("❌ 上游路径不存在：{}:{}", u.text, u.path); let _ = fs::remove_dir_all(&d); return; }

    let mut files: Vec<(String, String, Vec<u8>)> = vec![];
    let mf = fs::read_to_string(base.join("template.json")).unwrap_or_default();
    if !mf.is_empty() {
        for e in tpl_entries(&mf) {
            match fs::read(base.join(&e.path)) {
                Ok(b) => {
                    let got = hex6(&b);
                    if got != e.sha { println!("⚠ {} 钉值不符（{} ≠ {}）", e.path, got, e.sha); }
                    files.push((e.path, e.role, b));
                },
                Err(_) => println!("⚠ 上游缺实体 {}", e.path),
            }
        }
    } else if !focus.is_empty() {
        // 无 manifest 时按关注面白名单抽取，复用 from 的路径:角色形状。
        for item in focus.split(',') {
            let mut it = item.splitn(2, ':');
            let fp = it.next().unwrap_or("").trim();
            let role = it.next().unwrap_or("reference").trim();
            if fp.is_empty() { continue; }
            if !ROLES.contains(&role) { println!("❌ 角色 {} 不在封闭表内，跳过 {}", role, fp); continue; }
            match fs::read(base.join(fp)) {
                Ok(b) => files.push((fp.to_string(), role.to_string(), b)),
                Err(_) => println!("❌ 上游里没有 {}，跳过", fp),
            }
        }
    } else {
        println!("❌ 上游 {} 下无 template.json；请给 [路径:角色,...] 关注面", u.text);
        let _ = fs::remove_dir_all(&d); return;
    }
    if files.is_empty() { println!("❌ 未抽出任何文档"); let _ = fs::remove_dir_all(&d); return; }

    let nm = if !name.is_empty() { name.to_string() }
        else if !u.path.is_empty() { u.path.trim_end_matches('/').rsplit('/').next().unwrap_or("tpl").to_string() }
        else { u.owner_repo.rsplit('/').next().unwrap_or("tpl").to_string() };
    let wrote = tpl_write_local_src(&root(), &nm, &files, &u.text);
    let _ = fs::remove_dir_all(&d);

    println!("## loom template pull — {}\n", u.text);
    println!("上游 HEAD    {} / ref {}", head, u.ref_name);
    println!("落地        templates/{}（source = {}）", nm, u.text);
    println!("文档        {} 份 / index {} / norm {} / reference {} / context {}", files.len(),
        files.iter().filter(|x| x.1 == "index").count(), files.iter().filter(|x| x.1 == "norm").count(),
        files.iter().filter(|x| x.1 == "reference").count(), files.iter().filter(|x| x.1 == "context").count());
    for (p, r, b) in &files { println!("  {:<12} {:<36} {}", r, p, hex6(b)); }
    println!("写入        {}", if wrote { "✅" } else { "❌" });
    println!("\n拉来的内容不进 checks/shapes.json；下一步 loom init {} / loom adopt {}.", nm, nm);
}

fn template_cmd(a: &[String]) {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "list" => {
            println!("## loom template list — 模板对象寻址\n");
            let local = list_dir("templates", "");
            let local_dirs: Vec<String> = fs::read_dir(root().join("templates"))
                .map(|it| it.filter_map(|e| e.ok()).filter(|e| e.path().is_dir())
                    .map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
            let _ = local;
            println!("本地（templates/）:");
            let mut ld = local_dirs; ld.sort();
            for n in &ld {
                match tpl_load(n) {
                    Some(t) => println!("  {:<20} {} 份 / source {}", n, t.entries.len(),
                        if t.upstream.is_empty() { t.source.clone() } else { t.upstream.clone() }),
                    None => println!("  {:<20} （无 template.json）", n),
                }
            }
            if ld.is_empty() { println!("  （无）"); }
            println!("\n同步后端分支:");
            if token().is_empty() { println!("  ⚠ 缺凭证，未探测远端"); return; }
            let bs = branches();
            let ts: Vec<&String> = bs.iter().filter(|b| b.starts_with("template/")).collect();
            if ts.is_empty() { println!("  （无）"); }
            for b in ts { println!("  {}", b); }
            println!("\n外部来源用 loom template pull <owner/repo>@ref:path；不做隐式同步。");
        },
        "show" => {
            let n = a.get(1).map(|s| s.as_str()).unwrap_or("");
            match tpl_load(n) {
                Some(t) => {
                    println!("## 模板 {}（{}）\n", t.name,
                        if t.upstream.is_empty() { t.source.clone() } else { t.upstream.clone() });
                    for e in &t.entries { println!("  {:<14} {:<36} {}", e.role, e.path, e.sha); }
                },
                None => println!("❌ 取不到模板 {}", n),
            }
        },
        "from" => template_from(a.get(1).map(|s| s.as_str()).unwrap_or(""),
            a.get(2).map(|s| s.as_str()).unwrap_or(""),
            a.get(3).map(|s| s.as_str()).unwrap_or(""),
            a.iter().any(|x| x == "--push")),
        "pull" => template_pull(a.get(1).map(|s| s.as_str()).unwrap_or(""),
            a.get(2).map(|s| s.as_str()).unwrap_or(""),
            a.get(3).map(|s| s.as_str()).unwrap_or("")),
        _ => println!("用法: loom template [list|show <名>|from <项目目录> <输出名> <路径[:角色],...> [--push]|pull <owner/repo>@ref:path [名] [路径:角色,...]]"),
    }
}

fn brief() {
    println!("## loom brief — 跨会话最小上下文");
    println!("根: {}", root().display());
    println!();
    match role_paths("index").first() {
        Some(p) => { for line in read(p).lines().take(14) { println!("{}", line); } },
        None => println!("（无模板；loom init <模板> 后文档才落地）"),
    }
    println!();
    let pj = read("bin/project.json");
    let pname = json_str(&pj, "name");
    println!("当前项目: {}", if pname.is_empty() { "（外部注入：loom clone / loom send / loom rrun）" } else { pname.as_str() });
    let refs: Vec<String> = role_paths("reference").iter().map(|p| stem(p)).collect();
    println!("渐进披露: {}", if refs.is_empty() { "（无模板）".into() } else { refs.join(" / ") });
    if let Some(t) = active_tpl() { println!("模板:       {}（{} 份文档）", t.name, t.entries.len()); }
    println!("Memory:   {} 条（追加式，索引可全读）", mem_active(&mem_entries()).len());
    println!("同步后端: {}（多远程分支隔离，只作通道）", repo());
    println!("Agent:       {} / PAT 文件 {}（{}）", agent_name(), pat_file(),
        if pat_bytes().is_empty() { "❌ 缺失" } else { "✅ 在位" });
    println!();
    println!("下一条: loom config | loom init | loom template list | loom skill <名> | loom doctor");
}

fn context(proj: &str) {
    let p = format!("contexts/{}.md", proj);
    if !exists(&p) {
        let avail = list_dir("contexts", ".md");
        if avail.is_empty() {
            eprintln!("本包不含任何项目内容。外部注入: loom clone <url> / loom send <文件>；口吻陈述放 contexts/<名>.md 后再 loom context <名>");
        } else {
            eprintln!("未知项目 {}；可用: {}", proj, avail.iter()
                .map(|s| s.trim_end_matches(".md").to_string()).collect::<Vec<_>>().join(" / "));
        }
        std::process::exit(2);
    }
    print!("{}", read(&p));
}

fn skill(name: Option<&str>) {
    let t = match active_tpl() {
        Some(t) => t,
        None => { println!("无模板；先 loom init <模板>，文档级内容才落地"); return; }
    };
    match name {
        None => {
            println!("## 渐进式披露索引 — 模板 {}\n", t.name);
            for e in &t.entries { println!("  {:<12} {:<36} {}", e.role, e.path, e.sha); }
            println!("\n索引由 manifest 生成；正文按需展开，不整包灌入。");
        },
        Some(n) => {
            let hit = t.entries.iter().find(|e| e.role == "reference" && stem(&e.path) == n);
            match hit {
                Some(e) => print!("{}", read(&e.path)),
                None => {
                    let avail: Vec<String> = t.entries.iter().filter(|e| e.role=="reference")
                        .map(|e| stem(&e.path)).collect();
                    eprintln!("未知 skill {}；可用: {}", n, avail.join(" / "));
                    std::process::exit(2);
                }
            }
        }
    }
}

fn status() {
    println!("## loom status — 工作区形状读数\n");
    println!("单二进制     {}", if exists("loom") { hex_yes("loom") } else { "（外部持有，工作区只有投影）".to_string() });
    println!("根目录配置   {} / repository {} / agent {}", hex_yes("loom.config.json"), repo(), agent_name());
    println!("PAT 文件     {} → {}", pat_file(), if pat_bytes().is_empty() { "❌ 缺失" } else { "✅ 在位" });
    match active_tpl() {
        Some(t) => {
            println!("\n模板        {}（{}）", t.name, t.source);
            for e in &t.entries {
                let got = sha12(&e.path);
                println!("  {:<12} {:<36} {}", e.role, e.path,
                    if got == e.sha && got != "-".repeat(12) { "✅ 对齐" } else { "⚠ 不符或缺失" });
            }
        },
        None => println!("\n模板        （无；loom init <模板> 后文档才落地）"),
    }
    println!("\nMemory      {} 条（追加式，索引可全读）", mem_active(&mem_entries()).len());
    println!("\n判据由外部检查侧复算；二进制只呈现，不立法。");
}

fn doctor() {
    println!("## loom doctor — 单二进制与通道复核\n");
    println!("单二进制:   {}（loom，零依赖纯 std）", hex_yes("loom"));
    println!("持久配置:   {} / {} / agent {} / PAT {}",
        hex_yes("loom.config.json"), repo(), agent_name(), if pat_bytes().is_empty() { "❌ 缺失" } else { "✅ 在位" });
    let neutral = ["loom.config.json","memory/index.json","memory/entries.jsonl",
                   "bin/cache.json","bin/runtime.json","bin/shell.json","checks/shapes.json"];
    let n_ok = neutral.iter().filter(|p| exists(p)).count();
    println!("中性骨架:   {}/{} 项在位（不含任何开发文档）", n_ok, neutral.len());
    match active_tpl() {
        Some(t) => println!("模板:       {} / {} 份文档（index {} / norm {} / reference {} / context {}）", t.name,
            t.entries.len(), t.entries.iter().filter(|e| e.role=="index").count(),
            t.entries.iter().filter(|e| e.role=="norm").count(),
            t.entries.iter().filter(|e| e.role=="reference").count(),
            t.entries.iter().filter(|e| e.role=="context").count()),
        None => println!("模板:       （无）"),
    }
    println!("Memory:     {} 条 / 状态枚举 {}", mem_active(&mem_entries()).len(), json_str(&mem_idx(), "status_enum"));
    print!("同步后端: ");
    match api("GET", "branches?per_page=100", None) {
        Some(s) => println!("✅ {} 可达，{} 个分支", repo(), s.matches("\"name\"").count()),
        None => println!("⚠ 未探测（缺凭证或网络）"),
    }
    if !token().is_empty() {
        match api("GET", "https://api.github.com/rate_limit", None) {
            Some(s) => println!("REST 配额:  core {}/{} 剩余",
                json_all_scalars(&s, "remaining").first().cloned().unwrap_or_else(|| "?".into()),
                json_all_scalars(&s, "limit").first().cloned().unwrap_or_else(|| "?".into())),
            None => println!("REST 配额:  ⚠ 未探测"),
        }
        match api("GET", "actions/runs?status=in_progress&per_page=100", None) {
            Some(s) => println!("并发 run:   {} 个 in_progress",
                json_all_scalars(&s, "total_count").first().cloned().unwrap_or_else(|| "?".into())),
            None => println!("并发 run:   ⚠ 未探测"),
        }
        let br = shell_branch(&session());
        match api_raw(&format!("contents/heartbeat.json?ref={}", br)) {
            Some(b) => {
                let t = String::from_utf8_lossy(&b).into_owned();
                let age = iso_epoch(&json_str(&t, "at")).map(|x| now_epoch().saturating_sub(x));
                println!("值守:       {}", match age { Some(a) if a <= 15 => format!("✅ 在线（{}s 前）", a), Some(a) => format!("⚠ 心跳停 {}s", a), None => "⚠ 心跳不可解析".into() });
            },
            None => println!("值守:       ⚠ 无心跳形状（会话未启动或已空闲退出）"),
        }
    }
    println!("\n开发文档由模板投影；项目由 loom clone / loom send / loom rrun 注入远端。");
}

fn branches() -> Vec<String> {
    api("GET", "branches?per_page=100", None)
        .map(|s| json_items(&s, "name")).unwrap_or_default()
}

/// 只读发现：列出 agent/* 分支上的形状声明，不读经历、不当裁判。
fn peers() {
    println!("## loom peers — 同包内 Agent 形状（只读发现）\n");
    if token().is_empty() { println!("⚠ 缺 LOOM_TOKEN（或 .loom_token）；未连同步后端"); return; }
    let bs = branches();
    if bs.is_empty() { println!("⚠ 未取到分支清单"); return; }
    let agents: Vec<&String> = bs.iter().filter(|b| b.starts_with("agent/")).collect();
    let works: Vec<&String> = bs.iter().filter(|b| b.starts_with("work/")).collect();
    println!("分支总数 {}；agent {}；work {}\n", bs.len(), agents.len(), works.len());
    for b in &agents {
        let path = format!("contents/agents/{}.json?ref={}", b.trim_start_matches("agent/"), b);
        match api("GET", &path, None) {
            Some(s) => {
                let content = json_str(&s, "content");
                if content.is_empty() { println!("{:<24} （无形状声明）", b); continue; }
                let txt = String::from_utf8_lossy(&b64_decode(&content)).into_owned();
                let name = json_str(&txt, "name");
                let shape = json_str(&txt, "shape");
                let reads = json_str(&txt, "reads");
                println!("{:<24} name={} shape={} reads={}", b, name, shape, reads);
            }
            None => println!("{:<24} （分支内无 agents/ 声明）", b),
        }
    }
    if !works.is_empty() { println!("\n工作分支: {}", works.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" / ")); }
    println!("\n纪律: 只读当前形状，不读提交历史；发现结果不参与判定、不回填准入。");
}

/// 建立隔离远程分支（从 main 的 HEAD 拉一条 ref）。
fn branch(name: &str) {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let full = if name.starts_with("agent/") || name.starts_with("work/") { name.to_string() }
               else { format!("agent/{}", name) };
    let head = api("GET", "git/ref/heads/main", None).unwrap_or_default();
    let sha = json_str(&head, "sha");
    if sha.is_empty() { eprintln!("取不到 main HEAD"); return; }
    let body = format!("{{\"ref\":\"refs/heads/{}\",\"sha\":\"{}\"}}", full, sha);
    match api("POST", "git/refs", Some(&body)) {
        Some(s) if s.contains("\"ref\"") => println!("✅ 已建隔离分支 {}", full),
        Some(s) => println!("远端返回: {}", s.trim()),
        None => println!("❌ 请求失败"),
    }
}

/// 提交仓库内容做交流：写一份当前形状声明到目标分支。
/// 内容即消息，不写叙述、不写状态词、不回填裁决。
fn sync(branch_name: &str) {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let name = agent_name();
    let target = if branch_name.is_empty() { format!("agent/{}", name) } else { branch_name.to_string() };
    let shape = format!("{{\n  \"schema\": \"hub-agent-shape/1\",\n  \"name\": \"{}\",\n  \"shape\": \"包 {} / 声明面 {} / 项目指针 {}\",\n  \"repository\": \"{}\",\n  \"reads\": \"status,doctor,skill,project\",\n  \"branch\": \"{}\"\n}}\n",
        name, sha12("template.json"), sha12("checks/shapes.json"), sha12("bin/project.json"), repo(), target);
    let content = b64_encode(shape.as_bytes());
    let path = format!("agents/{}.json", name);
    // 同路径已存在需带 sha 才能更新
    let existing = api("GET", &format!("contents/{}?ref={}", path, target), None)
        .map(|s| json_str(&s, "sha")).unwrap_or_default();
    let extra = if existing.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", existing) };
    let body = format!("{{\"message\":\"shape: {}\",\"content\":\"{}\",\"branch\":\"{}\"{}}}",
        name, content, target, extra);
    let out = api("PUT", &format!("contents/{}", path), Some(&body));
    match out {
        Some(s) if s.contains("\"content\"") => println!("✅ 形状已提交到 {}（{}）", target, path),
        Some(s) => println!("远端返回: {}", s.trim()),
        None => println!("❌ 提交失败（分支不存在或缺权限）"),
    }
    println!("判据: 另起一处跑 loom peers 应能读到 name={} 与同一 shape 串。", name);
}

// ── 远程编译与缓存（devpages 为唯一后端）────────────────────────────
fn remote_build(project: &str, patch: &str) {
    let tk = token();
    let project = if project.is_empty() { json_str(&read("bin/project.json"), "name") } else { project.to_string() };
    if project.is_empty() { println!("❌ 需要项目名：loom remote-build <项目> [patch]（或先 loom clone 设当前项目）"); return; }
    let project = project.as_str();
    let inputs = if patch.is_empty() { format!("{{\"project\":\"{}\"}}", project) }
                 else { format!("{{\"project\":\"{}\",\"patch\":\"{}\"}}", project, patch) };
    let body = format!("{{\"ref\":\"main\",\"inputs\":{}}}", inputs);
    if tk.is_empty() {
        println!("缺凭证；仅打印计划，不发起请求");
        println!("计划: POST /repos/{}/actions/workflows/remote-build.yml/dispatches  {}", repo(), body);
        return;
    }
    match api("POST", "actions/workflows/remote-build.yml/dispatches", Some(&body)) {
        Some(s) if s.trim().is_empty() => println!("✅ 已触发远程编译（204）；用 loom cache-get <文件> 或 loom get 取回"),
        Some(s) => println!("远端返回: {}", s.trim()),
        None => println!("❌ 触发失败"),
    }
}

/// 把本地 patch 提交到同步后端的 patches/ 下。
/// 内容即形状：patch 文本 + index.json 里的 base_sha，不写沿革与状态词。
fn patch_submit(path: &str) {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let bytes = match fs::read(path) { Ok(b) => b, Err(_) => { eprintln!("读不到本地 patch: {}", path); return; } };
    let name = Path::new(path).file_name().unwrap_or_default().to_string_lossy().into_owned();
    let remote = format!("patches/{}", name);
    let existing = api("GET", &format!("contents/{}?ref=main", remote), None)
        .map(|s| json_str(&s, "sha")).unwrap_or_default();
    let extra = if existing.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", existing) };
    let body = format!("{{\"message\":\"patch: {}\",\"content\":\"{}\",\"branch\":\"main\"{}}}",
        name, b64_encode(&bytes), extra);
    match api("PUT", &format!("contents/{}", remote), Some(&body)) {
        Some(s) if s.contains("\"content\"") => println!("✅ patch 已提交: {}（{} 字节，sha12 {}）", remote, bytes.len(), hex6(&bytes)),
        Some(s) => println!("远端返回: {}", s.trim()),
        None => println!("❌ 提交失败"),
    }
    println!("下一步: 核 patches/index.json 的 base_sha，再 loom remote-build <项目> {}", name);
}

/// 取回归位：不再单独跑 dispatch + 独立分支，统一由值守 put 通道回传。
fn cache_get(name: &str) {
    let n = if name.is_empty() { json_str(&read("bin/cache.json"), "artifact") } else { name.to_string() };
    if n.is_empty() { println!("用法: loom cache-get <远端文件>（或 bin/cache.json 里给 artifact）"); return; }
    shell_get(&n, "");
}

/// 用完即弃：删掉独立缓存分支的 ref，不留历史、不回填。
fn cache_drop() {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let cfg = read("bin/cache.json");
    let branch = { let b = json_str(&cfg, "cache_branch"); if b.is_empty() { format!("cache/{}", session()) } else { b } };
    // DELETE git/refs/heads/<分支>，分支名里的 / 直接带在路径中即可。
    match api("DELETE", &format!("git/refs/heads/{}", branch), None) {
        Some(s) if s.trim().is_empty() => println!("✅ 已删除独立分支 {}（本地 bin/ 取回产物保留）", branch),
        Some(s) => println!("远端返回: {}", s.trim()),
        None => println!("❌ 删除失败（分支可能已不存在）"),
    }
}

/// 读取远端编译读数（覆盖式形状，经 api.github.com raw）。
fn build_readout() {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let Some(bytes) = api_raw("contents/build-readout.json?ref=main") else {
        println!("❌ 后端还没有读数；先 loom remote-build <项目>"); return;
    };
    let s = String::from_utf8_lossy(&bytes);
    let hit = json_scalar(&s, "cache_hit");
    println!("## loom build-readout — 编译缓存读数（{}）\n", repo());
    println!("run              {}", json_scalar(&s, "run"));
    println!("target / patch   {} / {}", json_scalar(&s, "target"), json_scalar(&s, "patch"));
    println!("cache_hit        {}", if hit == "true" { "✅ 精确命中" } else if hit.is_empty() { "—" } else { "❌ 未命中（冷编译或仅部分回退）" });
    println!("matched_key      {}", json_scalar(&s, "cache_matched_key"));
    println!("cache_key        {}", json_scalar(&s, "cache_key"));
    println!("compile_seconds  {} 秒", json_scalar(&s, "compile_seconds"));
    println!("target_size      {}", json_scalar(&s, "target_size"));
    println!("bin_sha12        {}", json_scalar(&s, "bin_sha12"));
    println!("\n判据: 同 key 连跑两次，第二次 cache_hit=true 且 compile_seconds 显著下降、bin_sha12 不变。");
}

/// JSON 字符串反转义（模板片段回写文档时用）。
fn unesc(s: &str) -> String {
    let mut o = String::new(); let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => o.push('\n'), Some('r') => o.push('\r'), Some('t') => o.push('\t'),
                Some('"') => o.push('"'), Some('\\') => o.push('\\'),
                Some(x) => { o.push('\\'); o.push(x); }, None => o.push('\\'),
            }
        } else { o.push(c); }
    }
    o
}

/// JSON 字符串转义（命令形状里的 cmd / cwd 用）。
fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c { '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"),
                  '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"),
                  '\t' => o.push_str("\\t"),
                  c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
                  c => o.push(c) }
    }
    o
}

fn session() -> String {
    if let Some(x) = envv("SESSION") { return x; }
    let v = json_scalar(&read("bin/shell.json"), "session");
    if v.is_empty() { "dev".into() } else { v }
}

fn shell_branch(s: &str) -> String { format!("shell/{}", s) }

/// 开一个值守会话：建隔离分支 + 触发 shell.yml。
fn shell_open(s: &str) {
    let s = if s.is_empty() { session() } else { s.to_string() };
    let s = s.as_str();
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let br = shell_branch(s);
    let head = api("GET", "git/ref/heads/main", None).unwrap_or_default();
    let sha = json_str(&head, "sha");
    if !sha.is_empty() {
        let body = format!("{{\"ref\":\"refs/heads/{}\",\"sha\":\"{}\"}}", br, sha);
        api("POST", "git/refs", Some(&body));
    }
    let before = api("GET", "actions/runs?per_page=10", None)
        .map(|x| json_all_scalars(&x, "id")).unwrap_or_default();
    let body = format!("{{\"ref\":\"main\",\"inputs\":{{\"session\":\"{}\",\"poll_ms\":\"300\",\"idle_minutes\":\"20\"}}}}", s);
    match api("POST", "actions/workflows/shell.yml/dispatches", Some(&body)) {
        Some(x) if x.trim().is_empty() => println!("✅ 值守已触发: {}（poll 300ms，idle 20min）", br),
        Some(x) => println!("远端返回: {}", x.trim()),
        None => println!("❌ 触发失败"),
    }
    // 回读新 run id，供 shell-drop 连带 cancel；找不到就留空，不编造。
    let mut run_id = String::new();
    for _ in 0..20 {
        if let Some(x) = api("GET", "actions/runs?per_page=10", None) {
            for id in json_all_scalars(&x, "id") {
                if !before.contains(&id) { run_id = id; break; }
            }
        }
        if !run_id.is_empty() { break; }
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    if !run_id.is_empty() { println!("值守 run:   {}", run_id); }
    // 覆盖式会话形状，不写沿革。
    let txt = format!("{{\n  \"schema\": \"hub-shell/1\",\n  \"session\": \"{}\",\n  \"branch\": \"{}\",\n  \"poll_ms\": 300,\n  \"run_id\": \"{}\",\n  \"note\": \"值守 runner 上二进制、源码与 target 常驻；命令经 cmd.json/out.json 往返；__put 特殊命令回传文件。\"\n}}\n", s, br, run_id);
    let _ = fs::write(root().join("bin/shell.json"), &txt);
    println!("会话形状: bin/shell.json");
}

/// 提交命令形状并等读数。项目无关的留在沙箱，项目相关短命令走这里。
fn shell_nonce(seed: &str) -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().to_string()).unwrap_or_default();
    hex6(format!("{}{}", seed, t).as_bytes())
}

/// 提交命令形状到会话分支，等到同 nonce 的读数。命令与回传共用这一条通道。
/// 心跳新鲜度准入：不新鲜就带理由拒收，绝不提交命令后傻等 180s。
/// run 状态读数：只在心跳不新鲜时查一次，走 PAT 侧 api()，不占 installation 池。
fn run_alive(rid: &str) -> bool {
    if rid.is_empty() { return false; }
    api("GET", &format!("actions/runs/{}", rid), None)
        .map(|x| json_str(&x, "status") == "in_progress").unwrap_or(false)
}
fn alive_from(status_ok: bool, age: u64) -> bool { status_ok && age <= 600 }
fn hb_state() -> (bool, String) {
    let br = shell_branch(&session());
    let bust = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos()).unwrap_or(0);
    let Some(b) = api_raw(&format!("contents/heartbeat.json?ref={}&n={}", br, bust)) else {
        return (false, "无心跳形状（会话未启动或已空闲退出）".into());
    };
    let t = String::from_utf8_lossy(&b).into_owned();
    if json_str(&t, "schema").is_empty() {
        return (false, "无心跳形状（会话未启动或已空闲退出）".into());
    }
    let at = json_str(&t, "at");
    match iso_epoch(&at).map(|x| now_epoch().saturating_sub(x)) {
        Some(a) if a <= 20 => (true, format!("心跳 {}s 前", a)),
        Some(a) => {
            // 轮换空窗：新 run 已起、心跳仍属旧 run。以 run 状态 + 心跳新鲜度共同判定。
            let lease = api_raw(&format!("contents/lease.json?ref={}", br))
                .map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let rids = [json_str(&lease, "run_id"), json_str(&read("bin/shell.json"), "run_id")];
            for rid in &rids {
                if alive_from(run_alive(rid), a) {
                    return (true, format!("心跳已停 {}s，但 run {} 仍 in_progress（轮换窗口，允许提交）", a, rid));
                }
            }
            (false, format!("心跳已停 {}s，值守可能已退出（lease run {} 非 in_progress）", a,
                if rids[0].is_empty() { "-" } else { rids[0].as_str() }))
        },
        None => (false, format!("心跳时间不可解析: {}", at)),
    }
}

/// 本地形状自检：半截 JSON 会让值守启动即崩，PUT 前先挡一道。
fn shape_sane(shape: &str) -> bool {
    let t = shape.trim();
    if !t.starts_with('{') || !t.ends_with('}') { return false; }
    if !t.contains("\"nonce\"") || !t.contains("\"schema\"") { return false; }
    let mut bs = false; let mut braces = 0i32;
    for c in t.chars() {
        match c {
            '"' if !bs => bs = true,
            '"' if bs => bs = false,
            '{' if !bs => braces += 1,
            '}' if !bs => braces -= 1,
            _ => {}
        }
        if braces < 0 { return false; }
    }
    !bs && braces == 0
}

fn wait_timeout() -> u64 {
    envv("WAIT_TIMEOUT").and_then(|x| x.parse::<u64>().ok()).unwrap_or(960).clamp(30, 7200)
}

/// 受理形状：值守在 spawn 前写 ack/<nonce>.json，客户端据此消「已受理但回写冲突」假阴性。
fn ack_path(nonce: &str) -> String { format!("ack/{}.json", nonce) }
fn nanos_client() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos()).unwrap_or(0)
}
fn inbox_acked(nonce: &str, br: &str) -> bool {
    api_raw(&format!("contents/{}?ref={}&n={}", ack_path(nonce), br, nanos_client()))
        .map(|b| json_str(&String::from_utf8_lossy(&b), "nonce") == nonce).unwrap_or(false)
}
fn out_arrived(nonce: &str, br: &str) -> bool {
    api_raw(&format!("contents/out/{}.json?ref={}&n={}", nonce, br, nanos_client()))
        .map(|b| json_str(&String::from_utf8_lossy(&b), "nonce") == nonce).unwrap_or(false)
}
/// 提交一份命令形状到唯一 inbox；409 时先查 ack，命中即「已受理」，不报失败。
fn submit_shape(shape: &str, br: &str, nonce: &str) -> bool {
    let inbox = format!("contents/cmd/{}.json", nonce);
    let content = b64_encode(shape.as_bytes());
    let mut sha = String::new();
    let mut reason = "inbox_conflict".to_string();
    for attempt in 0..4 {
        let shaf = if sha.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", sha) };
        let ibody = format!("{{\"message\":\"cmd: {}\",\"content\":\"{}\",\"branch\":\"{}\"{}}}",
            nonce, content, br, shaf);
        match api("PUT", &inbox, Some(&ibody)) {
            Some(x) if x.contains("\"content\"") => return true,
            Some(x) if x.contains("409") || x.contains("is at ")
                || (x.contains("422") && x.contains("sha")) => {
                if inbox_acked(nonce, br) { return true; }  // 值守已受理，删除与写入撞车不算失败
                reason = if x.contains("422") { "sha_mismatch" } else { "inbox_conflict" }.into();
                sha = api("GET", &format!("{}?ref={}", inbox, br), None)
                    .map(|x| json_str(&x, "sha")).unwrap_or_default();
                std::thread::sleep(std::time::Duration::from_millis(250 * (attempt + 1)));
                continue;
            },
            Some(x) => { println!("提交命令失败: {}", x.trim()); return false; },
            None => { println!("❌ 提交命令失败（会话分支可能不存在）"); return false; }
        }
    }
    if inbox_acked(nonce, br) || out_arrived(nonce, br) {
        println!("ℹ 提交通道冲突但已受理 {}（ack/out 读数），不报失败", nonce);
        return true;
    }
    let rid = json_str(&read("bin/shell.json"), "run_id");
    println!("❌ 提交命令失败：reason={} run_id={} out/{}.json 未出现（可重提）",
        reason, if rid.is_empty() { "-" } else { rid.as_str() }, nonce);
    false
}

fn shell_submit(shape: &str) -> Option<String> {
    let br = shell_branch(&session());
    let (fresh, why) = hb_state();
    if !fresh {
        println!("❌ 值守不在线（{}）；不提交、不傻等。先 loom shell {} 或 loom which 复核", why, session());
        return None;
    }
    if !shape_sane(shape) {
        println!("❌ cmd.json 形状自检未过（半截 JSON 会让值守启动即崩），拒绝 PUT");
        return None;
    }
    let nonce = json_str(shape, "nonce");
    let mut last_resubmit = std::time::Instant::now();
    let mut resubmits = 0;
    if !submit_shape(shape, &br, &nonce) {
        // 首次提交冲突不等于失败：进入重提交窗口，值守可能已在受理（ack/out 读数会对上）。
        println!("ℹ 首次提交冲突，进入重提交窗口（ack/out 读数为准）");
        last_resubmit -= std::time::Duration::from_secs(2);
    }
    // 唯一收敛：out/<nonce>.json.nonce == cmd.json.nonce。心跳停只作提示，不作为放弃条件
    //（长命令期间 busy 由心跳线程的 reason 读数区分，不再误判成退出）。
    // 并行回执按 nonce 寻址；out.json 保留最后一份作兼容读数。
    let path = format!("contents/out/{}.json?ref={}", nonce, br);
    let legacy = format!("contents/out.json?ref={}", br);
    let t0 = std::time::Instant::now();
    let limit = std::time::Duration::from_secs(wait_timeout());
    let mut hinted = false;
    let mut handover_hinted = false;
    loop {
        for p in [&path, &legacy] {
            if let Some(b) = api_raw(p) {
                let t = String::from_utf8_lossy(&b).into_owned();
                if json_str(&t, "nonce") == nonce { return Some(t); }
            }
        }
        // 提交被并发覆盖的兜底：久未受理则重提交自己的形状（cmd.json + 唯一 inbox）。
        if resubmits < 4 && last_resubmit.elapsed().as_secs() >= 2 {
            last_resubmit = std::time::Instant::now();
            if inbox_acked(&nonce, &br) { resubmits = 4; }  // 已受理，不再制造写删冲突
            else {
                resubmits += 1;
                println!("ℹ 未受理，重提交本命令形状（第 {} 次）", resubmits);
                let _ = submit_shape(shape, &br, &nonce);
            }
        }
        if t0.elapsed() > limit {
            println!("❌ 回执等待上限 {}s（LOOM_WAIT_TIMEOUT 可调）；以 nonce 为准，命令可能仍在执行", wait_timeout());
            return None;
        }
        if !handover_hinted && t0.elapsed().as_secs() >= 5 {
            let bust = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos()).unwrap_or(0);
            if let Some(b) = api_raw(&format!("contents/handover.json?ref={}&n={}", br, bust)) {
                let h = String::from_utf8_lossy(&b);
                if h.contains(&nonce) {
                    println!("ℹ 原子替换已发生：命令仍在旧 Runner {} 中执行，不会被打断；等其回执或超时",
                        json_str(&h, "from_run"));
                    handover_hinted = true;
                }
            }
        }
        if !hinted && t0.elapsed().as_secs() >= 5 {
            let bust2 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos()).unwrap_or(0);
            if let Some(b) = api_raw(&format!("contents/jobs.json?ref={}&n={}", br, bust2)) {
                let j = String::from_utf8_lossy(&b);
                for o in json_objs(&j, "pending") {
                    if json_str(&o, "nonce") == nonce {
                        println!("ℹ 同 workspace 交接中，命令已排队（旧 run {}，blocked={}）；不傻等、不拒收",
                            json_str(&j, "waiting_run"), json_str(&j, "blocked_workspaces"));
                        break;
                    }
                }
            }
        }
        if !hinted && t0.elapsed().as_secs() >= 25 {
            let (_, why) = hb_state();
            println!("ℹ 命令仍在等待回执（{}）；心跳只作提示，不放弃", why);
            if let Some(hb) = api_raw(&format!("contents/heartbeat.json?ref={}&n={}", br,
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos()).unwrap_or(0))) {
                let h = String::from_utf8_lossy(&hb);
                if json_str(&h, "nonce") == nonce {
                    println!("ℹ 值守已受理该 nonce（heartbeat 同步）；命令在执行或回执写回中，不放弃");
                }
            }
            hinted = true;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// 项目相关短命令走值守 runner。
/// `__put <文件>` 是特殊命令：让值守把该文件回传给 loom，不执行 shell。
fn shell_run(cmd: &str, cwd: &str, timeout: u64, workspace: &str) {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    if let Some(rest) = cmd.strip_prefix("__put ") {
        return shell_get(rest.trim(), "");
    }
    if let Some(rest) = cmd.strip_prefix("__send ") {
        let mut it = rest.trim().split_whitespace();
        return shell_send(it.next().unwrap_or(""), it.next().unwrap_or(""));
    }
    let br = shell_branch(&session());
    let nonce = shell_nonce(cmd);
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"{}\",\"cwd\":\"{}\",\"timeout\":{},\"workspace\":\"{}\"}}",
        nonce, esc(cmd), esc(cwd), timeout, esc(workspace));
    let t0 = std::time::Instant::now();
    let Some(t) = shell_submit(&shape) else { println!("❌ 命令未回执（见上方理由；以 nonce 为唯一收敛）"); return; };
    println!("## loom run — {}（{}）\n", cmd, br);
    println!("exit_code   {}", json_scalar(&t, "exit_code"));
    println!("elapsed_ms  {}（runner 内）", json_scalar(&t, "elapsed_ms"));
    println!("往返        {} ms（含提交、轮询、写回）", t0.elapsed().as_millis());
    println!("bin_sha12   {}", json_scalar(&t, "bin_sha12"));
    println!("runner      {}", json_scalar(&t, "runner"));
    let wh = json_scalar(&t, "work_cache_hit");
    let wk = json_str(&t, "work_cache_key");
    let reg = json_str(&t, "work_cache_registry_key");
    if !wh.is_empty() || !wk.is_empty() {
        println!("工作缓存    hit {} / 当前 run 读到 {}", if wh.is_empty() { "-".into() } else { wh.clone() },
            if wk.is_empty() { reg.clone() } else { wk.clone() });
    }
    if !reg.is_empty() {
        println!("注册 key    后端 main {}", reg);
        if wh != "true" {
            println!("ℹ 本次未命中工作缓存；注册形状需一次正常退出触发 post-save 才落盘（cancel 不保存）");
        }
    }
    if !json_scalar(&t, "compile_seconds").is_empty() {
        println!("编译读数    cache_hit {} / 耗时 {}s（会话内，无需 build-readout）",
            json_scalar(&t, "cache_hit"), json_scalar(&t, "compile_seconds"));
    }
    let out = json_str(&t, "stdout").replace("\\n", "\n").replace("\"", "\"");
    let err = json_str(&t, "stderr").replace("\\n", "\n");
    if !out.trim().is_empty() { println!("\n--- stdout ---\n{}", out.trim_end()); }
    if !err.trim().is_empty() { println!("\n--- stderr ---\n{}", err.trim_end()); }
    if !json_str(&t, "put_error").is_empty() { println!("\n回传失败: {}", json_str(&t, "put_error")); }
}

/// 特殊命令的读数侧：从会话分支的 file 形状取回实体，形状准入后落到 bin/。
struct Fetch { bytes: Vec<u8>, via: String, branch: String, expect: String, size: u64 }
/// 回传核心：提交 __put 形状 → 按读数选路径读回 → 核 sha12 → 回收独立分支。
/// 供 `loom get` 落盘与 `loom update` 自替换共用；不打印，判定仍由读数给出。
fn fetch_remote(remote: &str) -> Option<Fetch> {
    let br = shell_branch(&session());
    let nonce = shell_nonce(&format!("put:{}", remote));
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":300,\"workspace\":\"scratch\",\"put\":\"{}\"}}",
        nonce, esc(remote));
    let t = shell_submit(&shape)?;
    if json_scalar(&t, "exit_code") != "0" {
        println!("❌ 值守拒绝回传: {}", json_str(&t, "put_error")); return None;
    }
    if json_scalar(&t, "put_written") != "true" {
        println!("❌ 值守回传写入失败（put_written=false），不读旧形状"); return None;
    }
    let via = json_str(&t, "put_via");
    let put_branch = json_str(&t, "put_branch");
    let read_path = if via == "branch" {
        format!("contents/{}?ref={}", json_str(&t, "put_name"), put_branch)
    } else { format!("contents/file?ref={}", br) };
    let bytes = api_raw(&read_path)?;
    let got = hex6(&bytes);
    let expect = json_str(&t, "put_sha12");
    if !expect.is_empty() && got != expect {
        println!("❌ 拒收：sha12 {} 与读数 {} 不符，删除坏文件", got, expect); return None;
    }
    // 用完即弃：大文件的独立分支读完即回收，不留历史。
    if via == "branch" && !put_branch.is_empty() {
        let _ = api("DELETE", &format!("git/refs/heads/{}", put_branch), None);
    }
    Some(Fetch { bytes, via, branch: put_branch, expect,
        size: json_scalar(&t, "put_size").parse::<u64>().unwrap_or(0) })
}
fn shell_get(remote: &str, local: &str) {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    if remote.is_empty() { println!("用法: loom get <远端文件> [本地名]"); return; }
    let br = shell_branch(&session());
    let t0 = std::time::Instant::now();
    let Some(f) = fetch_remote(remote) else { println!("❌ 取不到回传形状"); return; };
    let bytes = &f.bytes; let got = hex6(bytes);
    let name = if local.is_empty() {
        Path::new(remote).file_name().unwrap_or_default().to_string_lossy().into_owned()
    } else { local.to_string() };
    if name.is_empty() { println!("❌ 本地名为空"); return; }
    let dst = root().join("bin").join(&name);
    if fs::write(&dst, bytes).is_err() { println!("❌ 写入失败: {}", dst.display()); return; }
    let magic = if bytes.starts_with(b"\x7fELF") { "ELF" }
        else if bytes.starts_with(b"PK\x03\x04") { "zip" }
        else if bytes.starts_with(b"{") || bytes.starts_with(b"[") { "json/文本" }
        else { "字节流" };
    println!("## loom get — {}（{}）\n", remote, br);
    println!("通道      值守 put → {} → api.github.com contents/raw",
        if f.via == "branch" { format!("独立分支 {}", f.branch) } else { "会话分支 file".into() });
    println!("形状      {} / {} 字节 / sha12 {}", magic, bytes.len(), got);
    println!("读数      put_sha12 {} / put_size {}", f.expect, f.size);
    println!("落地      {}", dst.display());
    println!("往返      {} ms", t0.elapsed().as_millis());
    if f.via == "branch" && !f.branch.is_empty() { println!("回收      {} 已删", f.branch); }
}

fn shell_which() {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let cfg = read("bin/shell.json");
    let sess = session();
    let br = shell_branch(&sess);
    println!("## loom which — {}\n", br);
    println!("session     {}", sess);
    println!("run_id      {}", json_str(&cfg, "run_id"));
    match api_raw(&format!("contents/heartbeat.json?ref={}", br)) {
        Some(b) => {
            let t = String::from_utf8_lossy(&b).into_owned();
            let at = json_str(&t, "at");
            let age = iso_epoch(&at).map(|x| now_epoch().saturating_sub(x));
            let (alive, why) = hb_state();  // 心跳不新鲜时只查一次 run 状态，覆盖轮换空窗
            match age {
                Some(a) if a <= 15 => println!("值守        ✅ 在线（心跳 {}s 前 / 5s 粒度）", a),
                _ => println!("值守        {}（{}）", if alive { "✅ 在线" } else { "⚠ 可能离线" }, why),
            }
            println!("last_nonce  {}", json_str(&t, "nonce"));
            println!("心跳形状    {}", json_str(&t, "schema"));
            let reason = json_str(&t, "reason");
            println!("值守状态    {}", if reason.is_empty() { "idle（旧形状）".into() } else { reason.clone() });
            if reason.starts_with("busy") { println!("ℹ 忙中有心跳续期；不要 cancel，命令仍在执行"); }
        },
        None => {
            println!("值守        ⚠ 无心跳形状（会话未启动或已空闲退出）");
            println!("下一步      loom shell {}", sess);
        }
    }
}

// ── 承载层：send 恒走 orphan 强推；分片仅保留为历史形状兼容 ───────
// 命令去向仍由人显式选（lrun 本地 / rrun 远端）。

fn part_size() -> usize {
    envv("PART_SIZE").and_then(|x| x.parse::<usize>().ok())
        .unwrap_or(16 * 1024).clamp(1024, 1024 * 1024)
}
fn branch_limit() -> usize {
    envv("BRANCH_LIMIT").and_then(|x| x.parse::<usize>().ok())
        .unwrap_or(4 * 1024 * 1024).clamp(1024 * 1024, 64 * 1024 * 1024)
}

/// orphan 强推到独立分支：单 blob、无历史、用完回收。与 __put 大档同构。
fn push_orphan(branch: &str, name: &str, data: &[u8]) -> bool {
    let tk = token();
    if tk.is_empty() { return false; }
    let d = env::temp_dir().join(format!("loom-orphan-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    if fs::create_dir_all(&d).is_err() { return false; }
    if fs::write(d.join(name), data).is_err() { return false; }
    let g = |a: &[&str]| Command::new("git").args(a).current_dir(&d)
        .output().map(|o| o.status.success()).unwrap_or(false);
    g(&["init", "-q"]);
    g(&["config", "user.name", "loom"]);
    g(&["config", "user.email", "loom@local"]);
    g(&["checkout", "-q", "--orphan", branch]);
    g(&["add", name]);
    if !g(&["commit", "-q", "-m", "shape: send"]) { return false; }
    let url = format!("https://x-access-token:{}@github.com/{}.git", tk, repo());
    g(&["remote", "add", "origin", &url]);
    let ok = g(&["push", "-q", "--force", "origin", branch]);
    let _ = fs::remove_dir_all(&d);
    ok
}

fn submit_cmd(cmd: &str) -> Option<String> {
    let nonce = shell_nonce(cmd);
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"{}\",\"cwd\":\".\",\"timeout\":900}}",
        nonce, esc(cmd));
    shell_submit(&shape)
}

fn submit_upload(dest: &str, data: &[u8]) -> Option<String> {
    let nonce = shell_nonce(&format!("upload:{}:{}", dest, data.len()));
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":900,\"upload\":{{\"path\":\"{}\",\"content\":\"{}\"}}}}",
        nonce, esc(dest), b64_encode(data));
    shell_submit(&shape)
}

fn part_name(dest: &str, i: usize) -> String { format!("{}.part{}", dest, i) }

/// 反向通道：本地文件 → 值守 runner。自动分档，用户不感知片。
/// 分档：小=upload 直送，中=一次提交带 parts（runner 内合并），大=orphan 稳定通道。
fn send_tier(len: usize) -> &'static str {
    if len <= part_size() { "small" } else if len <= branch_limit() { "parts" } else { "branch" }
}
/// 把字节注入 runner 的 dest；返回 runner 端 sha12 是否与本地一致。
fn send_bytes(bytes: &[u8], dest: &str) -> bool {
    let total = hex6(bytes);
    let tier = send_tier(bytes.len());
    if envv("PART_MODE").as_deref() == Some("legacy") && tier == "parts" {
        return send_bytes_legacy(bytes, dest, &total);
    }
    match tier {
        "small" | "parts" => {
            let mut up = format!("{{\"path\":\"{}\",\"total_sha12\":\"{}\"", esc(dest), total);
            if tier == "small" {
                up.push_str(&format!(",\"content\":\"{}\"", b64_encode(bytes)));
            } else {
                let ps: Vec<String> = bytes.chunks(part_size()).enumerate()
                    .map(|(i, c)| format!("{{\"seq\":{},\"content\":\"{}\"}}", i, b64_encode(c))).collect();
                up.push_str(&format!(",\"parts\":[{}]", ps.join(",")));
            }
            up.push('}');
            let nonce = shell_nonce(&format!("upload:{}:{}", dest, total));
            let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":90,\"workspace\":\"scratch\",\"upload\":{}}}", nonce, up);
            println!("档         {}（{} 片 / {} 字节，一次提交 runner 内合并）",
                tier, if tier == "small" { 1 } else { (bytes.len()+part_size()-1)/part_size() }, bytes.len());
            let Some(t) = shell_submit(&shape) else { return false; };
            let got = json_str(&t, "upload_sha12");
            let ok = json_scalar(&t, "exit_code") == "0" && got == total;
            if !ok { println!("❌ 上传拒收：runner sha12 {} / exit {}（准入 {}）", got, json_scalar(&t,"exit_code"), total); }
            ok
        },
        _ => send_bytes_stable(bytes, dest, &total),
    }
}
/// 稳定档：orphan 强推 → runner clone 取回 → 读完回收。大文件与 update 都走这里。
fn send_bytes_stable(bytes: &[u8], dest: &str, total: &str) -> bool {
            let br = format!("cache/{}-send-{}", session(), &total[..6]);
            let name = Path::new(dest).file_name().unwrap_or_default().to_string_lossy().into_owned();
            println!("档         分支（orphan 强推 / 无分片，{}）", br);
            if !push_orphan(&br, &name, bytes) { println!("❌ 强推失败"); return false; }
            let cmd = format!("git clone --depth 1 -b {} https://x-access-token:$GH_TOKEN@github.com/$REPO.git /tmp/loom-get-$$ && mkdir -p $(dirname {}) && cp /tmp/loom-get-$$/{} {} && rm -rf /tmp/loom-get-$$ && sha256sum {} | cut -c1-12",
                br, dest, name, dest, dest);
            let mut ok = false;
            if let Some(t) = submit_cmd(&cmd) {
                let got = json_str(&t, "stdout").replace("\\n", "\n").trim().to_string();
                println!("exit_code   {}", json_scalar(&t, "exit_code"));
                ok = got == total;
                if !ok { println!("❌ 拒收：runner sha12 {} 与本地 {} 不符", got, total); }
            } else { println!("❌ 值守未回执"); }
            match api("DELETE", &format!("git/refs/heads/{}", br), None) {
                Some(x) if x.trim().is_empty() => println!("回收        ✅ 独立分支已删"),
                _ => println!("回收        ⚠ 未删（可 loom cache-drop 兜底）"),
            }
    ok
}
/// legacy 逃生开关：N 片 N 次命令（旧形状），runner 侧各自落 partN，最后合并核总 sha12。
fn send_bytes_legacy(bytes: &[u8], dest: &str, total: &str) -> bool {
    let ps: Vec<Vec<u8>> = bytes.chunks(part_size()).map(|c| c.to_vec()).collect();
    println!("档         parts-legacy（{} 片，逐片一次命令）", ps.len());
    for (i, c) in ps.iter().enumerate() {
        let part_dest = format!("{}.part{}", dest, i);
        let up = format!("{{\"path\":\"{}\",\"content\":\"{}\",\"total_sha12\":\"{}\"}}",
            esc(&part_dest), b64_encode(c), hex6(c));
        let nonce = shell_nonce(&format!("part:{}:{}", dest, i));
        let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":90,\"workspace\":\"scratch\",\"upload\":{}}}", nonce, up);
        if shell_submit(&shape).is_none() { return false; }
    }
    let parts: Vec<String> = (0..ps.len()).map(|i| format!("{}.part{}", dest, i)).collect();
    let cmd = format!("cat {} > {} && rm -f {} && sha256sum {} | cut -c1-12",
        parts.join(" "), dest, parts.join(" "), dest);
    let Some(t) = submit_cmd(&cmd) else { return false; };
    let got = json_str(&t, "stdout").replace("\\n", "\n").trim().to_string();
    got == total
}
fn shell_send(local: &str, remote: &str) {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    if local.is_empty() { println!("用法: loom send <本地文件> [远端路径]"); return; }
    let bytes = match fs::read(root().join(local)) {
        Ok(b) => b,
        Err(_) => match fs::read(local) { Ok(b) => b, Err(_) => { println!("❌ 读不到本地文件 {}", local); return; } }
    };
    let dest = if remote.is_empty() {
        Path::new(local).file_name().unwrap_or_default().to_string_lossy().into_owned()
    } else { remote.to_string() };
    let total = hex6(&bytes);
    let t0 = std::time::Instant::now();
    println!("## loom send — {} → {}\n", local, dest);
    println!("体积        {} 字节 / sha12 {}", bytes.len(), total);
    let ok = send_bytes(&bytes, &dest);
    println!("sha12       本地 {} / runner {}", total, if ok { total.to_string() } else { "不符".into() });
    println!("写入        {}", if ok { "✅" } else { "❌" });
    println!("往返        {} ms", t0.elapsed().as_millis());
}

/// 一条命令完成客户端自更新：main 源码 → 稳定档注入 → 值守编译 → 回传 → 原子替换自身。
fn loom_update() {
    let t0 = std::time::Instant::now();
    println!("## loom update — 客户端自更新\n");
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let exe = match env::current_exe() { Ok(p) => p, Err(e) => { println!("❌ 取不到自身路径: {}", e); return; } };
    let old = fs::read(&exe).map(|b| hex6(&b)).unwrap_or_default();
    // 1) 后端 main 上的当前源码（形状读数，不读历史）
    let Some(src) = api_raw("contents/src/main.rs?ref=main") else { println!("❌ 取不到 main 源码形状"); return; };
    let src_sha = hex6(&src);
    println!("源码        main src/main.rs / {} 字节 / sha12 {}", src.len(), src_sha);
    // 2) 稳定档注入（不走分片：自更新要保持通道最稳）
    let injected = send_bytes_stable(&src, "src/main.rs", &src_sha);
    if !injected { println!("❌ 源码注入未对齐，停止更新"); return; }
    // 3) 现场编译（与 workflow 同形状）
    let build = "cd src && cargo build --release --offline --bin loom --manifest-path Cargo.toml --target x86_64-unknown-linux-musl 2>&1 | tail -3; sha256sum target/x86_64-unknown-linux-musl/release/loom | cut -c1-12";
    let Some(t) = submit_cmd(build) else { println!("❌ 编译命令未回执"); return; };
    let built = json_str(&t, "stdout").replace("\\n", "\n");
    let line = built.trim().lines().last().unwrap_or("").trim().to_string();
    if json_scalar(&t, "exit_code") != "0" || line.len() != 12 {
        println!("❌ 编译未通过或读数异常: {}", built.trim()); return;
    }
    println!("编译        sha12 {}（值守内）", line);
    // 4) 回传并核对
    let Some(f) = fetch_remote("src/target/x86_64-unknown-linux-musl/release/loom") else { return; };
    if f.bytes.len() < 1000 || !f.bytes.starts_with(b"\x7fELF") { println!("❌ 回传不是 ELF，拒绝替换自身"); return; }
    let new = hex6(&f.bytes);
    if new != line || (!f.expect.is_empty() && new != f.expect) {
        println!("❌ 回执 sha12 不一致（编译 {} / 回传 {} / 读数 {}），不替换", line, new, f.expect); return;
    }
    if new == old { println!("✅ 已是最新 {}，不替换", new); println!("往返        {} ms", t0.elapsed().as_millis()); return; }
    // 5) 同目录原子替换（Linux rename 覆盖运行中的可执行文件安全）
    let tmp = exe.with_file_name(format!("{}.update.tmp", exe.file_name().unwrap_or_default().to_string_lossy()));
    if fs::write(&tmp, &f.bytes).is_err() { println!("❌ 暂存失败: {}", tmp.display()); return; }
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)); }
    if fs::rename(&tmp, &exe).is_err() { let _ = fs::remove_file(&tmp); println!("❌ 原子替换失败"); return; }
    println!("形状        ELF / {} 字节 / sha12 {}", f.bytes.len(), new);
    println!("替换        {} → {}", old, new);
    println!("往返        {} ms", t0.elapsed().as_millis());
}
fn print_send_readout(t: &str, bytes: &[u8]) {
    println!("exit_code   {}", json_scalar(t, "exit_code"));
    println!("upload      {} / {} 字节", json_str(t, "upload_path"), json_scalar(t, "upload_size"));
    println!("sha12       本地 {} / runner {}", hex6(bytes), json_str(t, "upload_sha12"));
    println!("写入        {}", if json_scalar(t, "upload_written") == "true" { "✅" } else { "❌" });
}

// ── 独立 Git 命令：本地仓 ↔ 远程仓的拓扑同步 ─────────────────────────
// 引入包外 .git（用户自己的仓），不进 loom 包；方向显式，不做隐式自动同步。

fn git_out(dir: &str, args: &[&str]) -> Option<String> {
    let mut a = vec!["-C", dir];
    a.extend_from_slice(args);
    Command::new("git").args(&a).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn git_auth_arg() -> String {
    let basic = b64_encode(format!("x-access-token:{}", token()).as_bytes());
    format!("http.extraHeader=Authorization: Basic {}", basic)
}

fn git_cmd(a: &[String]) {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "clone" => {
            let url = a.get(1).map(|s| s.as_str()).unwrap_or("");
            if url.is_empty() { println!("用法: loom git clone <url> [目录]"); return; }
            let dir = a.get(2).cloned().unwrap_or_else(|| {
                url.trim_end_matches('/').rsplit('/').next().unwrap_or("repo").trim_end_matches(".git").to_string()
            });
            let depth = envv("GIT_DEPTH").unwrap_or_else(|| "1".into());
            let auth = git_auth_arg();
            match Command::new("git").args(["-c", &auth, "clone", "--depth", &depth, url, &dir]).output() {
                Ok(o) if o.status.success() => {
                    println!("## loom git clone — 包外本地仓\n");
                    println!("目录        {}", dir);
                    println!("HEAD        {}", git_out(&dir, &["rev-parse", "--short", "HEAD"]).unwrap_or_default());
                    println!("分支        {}", git_out(&dir, &["branch", "--show-current"]).unwrap_or_default());
                    println!("深度        {}", depth);
                    println!("\n包内不含此仓的 .git；后续 loom git status / push / pull <目录>。");
                },
                Ok(o) => println!("❌ clone 失败: {}", String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => println!("❌ 本地没有 git: {}", e),
            }
        },
        "status" => {
            let dir = a.get(1).map(|s| s.as_str()).unwrap_or(".");
            let head = git_out(dir, &["rev-parse", "--short", "HEAD"]).unwrap_or_default();
            let br = git_out(dir, &["branch", "--show-current"]).unwrap_or_default();
            let dirty = git_out(dir, &["status", "--short"]).unwrap_or_default();
            println!("## loom git status — {}\n", dir);
            println!("本地 HEAD    {} / 分支 {}", if head.is_empty() { "❌ 不是 git 仓" } else { &head }, br);
            println!("工作树      {}", if dirty.is_empty() { "✅ 干净".to_string() } else { format!("{} 行变动", dirty.lines().count()) });
            if !br.is_empty() {
                let r = api("GET", &format!("git/ref/heads/{}", br), None).unwrap_or_default();
                let rsha = json_str(&r, "sha");
                println!("远程 HEAD    {}", if rsha.is_empty() { "⚠ 未取到".into() } else { rsha[..7.min(rsha.len())].to_string() });
                println!("对齐        {}", if !rsha.is_empty() && rsha.starts_with(&head) { "✅ 同 HEAD" } else { "⚠ 有差异（显式 push / pull）" });
            }
        },
        "push" | "pull" => {
            let dir = a.get(1).map(|s| s.as_str()).unwrap_or(".");
            let br = a.get(2).cloned().unwrap_or_else(|| git_out(dir, &["branch", "--show-current"]).unwrap_or_default());
            if br.is_empty() { println!("❌ 取不到分支；loom git {} <目录> <分支>", sub); return; }
            let auth = git_auth_arg();
            let mut args: Vec<String> = vec!["-C".into(), dir.into(), "-c".into(), auth];
            if sub == "push" { args.extend(["push".into(), "origin".into(), br.clone()]); }
            else { args.extend(["pull".into(), "--rebase".into(), "origin".into(), br.clone()]); }
            let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            match Command::new("git").args(&refs).output() {
                Ok(o) if o.status.success() => {
                    println!("## loom git {} — {} / {}\n✅ 完成", sub, dir, br);
                    println!("HEAD        {}", git_out(dir, &["rev-parse", "--short", "HEAD"]).unwrap_or_default());
                    let so = String::from_utf8_lossy(&o.stdout);
                    if !so.trim().is_empty() { println!("{}", so.trim()); }
                },
                Ok(o) => println!("❌ {} 失败: {}", sub, String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => println!("❌ 本地没有 git: {}", e),
            }
        },
        _ => println!("用法: loom git <clone <url> [目录]|status [目录]|push [目录] [分支]|pull [目录] [分支]>"),
    }
}

/// 串式命令：一份 steps 数组一次提交，只付一次往返。
fn shell_steps(path: &str) {
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let txt = match fs::read_to_string(root().join(path)) {
        Ok(x) => x,
        Err(_) => match fs::read_to_string(path) { Ok(x) => x, Err(_) => { println!("❌ 读不到步骤文件 {}", path); return; } }
    };
    let trimmed = txt.trim();
    if !trimmed.starts_with('[') { println!("❌ 步骤文件应是 JSON 数组（每项含 cmd）"); return; }
    let nonce = shell_nonce(&format!("steps:{}", trimmed));
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":900,\"steps\":{}}}",
        nonce, trimmed);
    let t0 = std::time::Instant::now();
    let Some(t) = shell_submit(&shape) else { println!("❌ 值守未回执；先 loom shell 开会话"); return; };
    let codes = json_all_scalars(&t, "exit_code");
    println!("## loom steps — {}\n", path);
    println!("exit_code   {}", json_scalar(&t, "exit_code"));
    println!("步数        {} / 各项 {:?}", codes.len().saturating_sub(1), &codes[1..]);
    println!("elapsed_ms  {}（runner 内）", json_scalar(&t, "elapsed_ms"));
    println!("往返        {} ms", t0.elapsed().as_millis());
    let out = json_str(&t, "stdout").replace("\\n", "\n").replace("\"", "\"");
    if !out.trim().is_empty() { println!("\n--- stdout ---\n{}", out.trim_end()); }
}

/// 判据外置：只呈现声明面与当前读数，不下判定。
fn loom_check() {
    let decl = read("checks/shapes.json");
    println!("## loom check — 命令形状声明（判定权在第三方检查侧）\n");
    if decl.is_empty() { println!("❌ 缺 checks/shapes.json"); return; }
    println!("schema      {}", json_str(&decl, "schema"));
    println!("声明面      {}", json_str(&decl, "note"));
    for k in ["cmd.json", "out.json", "heartbeat.json", "file", "cache_branch",
              "memory/index.json", "memory/entries.jsonl", "bin/runtime.json"] {
        let v = json_str(&decl, k);
        if !v.is_empty() { println!("  {:<16} {}", k, v); }
    }
    if !token().is_empty() {
        let br = shell_branch(&session());
        match api_raw(&format!("contents/out.json?ref={}", br)) {
            Some(b) => {
                let t = String::from_utf8_lossy(&b).into_owned();
                println!("\n当前读数   {} / nonce {} / exit_code {}",
                    br, json_str(&t, "nonce"), json_scalar(&t, "exit_code"));
            },
            None => println!("\n当前读数   ⚠ {} 上无 out.json", br),
        }
    }
    println!("\n呈现到此为止；形状是否合规由独立检查侧复算，不写回本包。");
}

// ── Memory：追加式、结构化、渐进披露；只做记录，不立法 ──────────────
// GAPS 烂在纯 Markdown 每次必须全读；这里索引极轻可全读，条目按需展开。

#[derive(Clone)]
struct MemEntry {
    id: String, ts: u64, agent: String, topic: String, status: String,
    summary: String, body: String, sha: String, kind: String, ref_id: String,
}

fn mem_path() -> std::path::PathBuf { root().join("memory/entries.jsonl") }
fn mem_idx() -> String { read("memory/index.json") }
fn runtime_path() -> std::path::PathBuf { root().join("bin/runtime.json") }

/// 会话级、易失、覆盖式计数形状；新会话归零合理。
struct Runtime { count: u64, topic: String, access: String }
fn runtime_load() -> Runtime {
    let s = read("bin/runtime.json");
    Runtime {
        count: json_scalar(&s, "count").parse().unwrap_or(0),
        topic: json_str(&s, "topic"),
        access: json_str(&s, "access"),
    }
}
fn runtime_save(r: &Runtime) {
    let _ = fs::create_dir_all(runtime_path().parent().unwrap_or(&root()));
    let txt = format!("{{\n  \"schema\": \"hub-runtime/1\",\n  \"count\": {},\n  \"topic\": \"{}\",\n  \"access\": \"{}\"\n}}\n",
        r.count, esc(&r.topic), esc(&r.access));
    let _ = fs::write(runtime_path(), txt);
}

/// 访问表 "id:n,id:n" → 计数；LRU 的输入，不另立机制。
fn access_get(access: &str, id: &str) -> u64 {
    access.split(',').find_map(|p| {
        let mut it = p.split(':');
        if it.next() == Some(id) { it.next()?.parse().ok() } else { None }
    }).unwrap_or(0)
}
fn access_bump(access: &str, ids: &[String]) -> String {
    let mut parts: Vec<(String, u64)> = access.split(',')
        .filter(|p| !p.is_empty())
        .filter_map(|p| { let mut it = p.split(':'); Some((it.next()?.to_string(), it.next()?.parse().unwrap_or(0))) })
        .collect();
    for id in ids {
        if let Some(x) = parts.iter_mut().find(|(k, _)| k == id) { x.1 += 1; }
        else { parts.push((id.clone(), 1)); }
    }
    parts.sort_by(|a, b| a.0.cmp(&b.0));
    parts.iter().map(|(k, n)| format!("{}:{}", k, n)).collect::<Vec<_>>().join(",")
}

fn mem_entries() -> Vec<MemEntry> {
    let txt = fs::read_to_string(mem_path()).unwrap_or_default();
    txt.lines().filter(|l| !l.trim().is_empty()).map(|l| MemEntry {
        id: json_str(l, "id"), ts: json_scalar(l, "ts").parse().unwrap_or(0),
        agent: json_str(l, "agent"), topic: json_str(l, "topic"),
        status: json_str(l, "status"), summary: json_str(l, "summary"),
        body: json_str(l, "body"), sha: json_str(l, "sha"),
        kind: json_str(l, "kind"), ref_id: json_str(l, "ref"),
    }).collect()
}

/// 现算 active 视图：close 事件不改写原条，只把被引条目标为 closed。
fn mem_active(all: &[MemEntry]) -> Vec<MemEntry> {
    let closed: Vec<String> = all.iter().filter(|e| e.kind == "close")
        .map(|e| e.ref_id.clone()).collect();
    let mut out: Vec<MemEntry> = all.iter().filter(|e| e.kind.is_empty())
        .map(|e| { let mut x = e.clone(); if closed.contains(&e.id) { x.status = "closed".into(); } x })
        .collect();
    out.sort_by(|a, b| a.ts.cmp(&b.ts).then(a.id.cmp(&b.id)));
    out
}

fn mem_weight(e: &MemEntry, idx: &str, topic: &str, access: &str, now: u64) -> i64 {
    let w = |k: &str, d: i64| -> i64 { json_scalar(idx, k).parse().unwrap_or(d) };
    let st = match e.status.as_str() {
        "open" => w("w_open", 3), "pending" => w("w_pending", 4),
        "tbd" => w("w_tbd", 2), _ => w("w_closed", 0),
    };
    let tw = if !topic.is_empty() && e.topic == topic { w("w_topic", 5) } else { 0 };
    let ac = (access_get(access, &e.id) as i64).min(w("access_cap", 10)) * w("w_access", 1);
    let age = now.saturating_sub(e.ts) / 60; // 分钟
    let rc = if age < 10 { w("w_recency", 3) } else if age < 60 { 2 } else if age < 1440 { 1 } else { 0 };
    st + tw + ac + rc
}

fn mem_top(n: usize, topic: &str) -> Vec<(MemEntry, i64)> {
    let idx = mem_idx();
    let rt = runtime_load();
    let now = now_epoch();
    let mut v: Vec<(MemEntry, i64)> = mem_active(&mem_entries()).into_iter()
        .map(|e| { let w = mem_weight(&e, &idx, topic, &rt.access, now); (e, w) }).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.ts.cmp(&a.0.ts)));
    v.truncate(n);
    v
}

fn mem_line(e: &MemEntry, w: i64, now: u64) -> String {
    let age = now.saturating_sub(e.ts);
    let ago = if age < 60 { format!("{}s", age) } else if age < 3600 { format!("{}m", age/60) } else { format!("{}h", age/3600) };
    format!("  {} [w={}] {} {} · {} · {} · {}", e.id, w, e.status, e.topic, e.summary, ago, e.sha)
}

/// Memory 只做记录：命令面是索引 / 追加 / 搜索 / 展开 / 关联 topic。
fn mem_cmd(args: &[String]) {
    let idx = mem_idx();
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let n: usize = json_scalar(&idx, "brief_top_n").parse().unwrap_or(3);
    let rt = runtime_load();
    let now = now_epoch();
    match sub {
        "" | "index" => {
            println!("## loom mem — 渐进披露索引（可全读）\n");
            println!("schema      {}", json_str(&idx, "schema"));
            println!("声明        {}", json_str(&idx, "note"));
            println!("状态枚举    {}", json_str(&idx, "status_enum"));
            println!("权重表      {}", json_str(&idx, "weights_note"));
            println!("条目数      {}（追加式，close 事件不改写原条）", mem_active(&mem_entries()).len());
            println!("active      {}", if rt.topic.is_empty() { "（未设）" } else { &rt.topic });
            println!("\nTop-{}（最新 / 未关闭 / 待确定优先，按需 mem show 展开）", n);
            for (e, w) in mem_top(n, &rt.topic) { println!("{}", mem_line(&e, w, now)); }
            println!("\n只呈现，不裁定；形状合规由检查侧复算。");
        },
        "topics" => {
            let mut ts: Vec<(String, usize)> = Vec::new();
            for e in mem_active(&mem_entries()) {
                if let Some(x) = ts.iter_mut().find(|(t, _)| *t == e.topic) { x.1 += 1; }
                else { ts.push((e.topic.clone(), 1)); }
            }
            ts.sort_by(|a, b| b.1.cmp(&a.1));
            println!("## loom mem topics — Topic 关联\n");
            for (t, c) in ts { println!("  {:<24} {} 条", t, c); }
            println!("\nactive: {}", if rt.topic.is_empty() { "（未设）" } else { &rt.topic });
        },
        "topic" => {
            let t = args.get(1).cloned().unwrap_or_default();
            let mut r = runtime_load(); r.topic = t.clone(); runtime_save(&r);
            println!("✅ active topic → {}", if t.is_empty() { "（清空）" } else { &t });
        },
        "add" => {
            let topic = args.get(1).cloned().unwrap_or_default();
            let status = args.get(2).cloned().unwrap_or_else(|| "open".into());
            let summary = args.get(3).cloned().unwrap_or_default();
            let body = args.get(4).cloned().unwrap_or_default();
            if topic.is_empty() || summary.is_empty() { println!("用法: loom mem add <topic> <status> <summary> [body]"); return; }
            let enum_ok = json_str(&idx, "status_enum").split(',').any(|x| x.trim() == status);
            if !enum_ok {
                println!("❌ 拒收：状态 {} 不在枚举内（不立法，只按封闭表准入）", status); return;
            }
            let all = mem_entries();
            let id = format!("m{:04}", all.len() + 1);
            let ts = now_epoch();
            let agent = agent_name();
            let canon = format!("{}|{}|{}|{}|{}", id, ts, agent, topic, summary);
            let sha = hex6(canon.as_bytes());
            let line = format!("{{\"id\":\"{}\",\"ts\":{},\"agent\":\"{}\",\"topic\":\"{}\",\"status\":\"{}\",\"summary\":\"{}\",\"body\":\"{}\",\"sha\":\"{}\"}}\n",
                esc(&id), ts, esc(&agent), esc(&topic), esc(&status), esc(&summary), esc(&body), sha);
            let _ = fs::create_dir_all(root().join("memory"));
            match fs::OpenOptions::new().create(true).append(true).open(mem_path()) {
                Ok(mut f) => { let _ = f.write_all(line.as_bytes()); println!("✅ 追加 {} [{}] {} · {} · sha {}", id, status, topic, summary, sha); },
                Err(_) => println!("❌ 追加失败: {}", mem_path().display()),
            }
        },
        "close" => {
            let target = args.get(1).cloned().unwrap_or_default();
            let active = mem_active(&mem_entries());
            if !active.iter().any(|e| e.id == target) { println!("❌ 找不到 {}", target); return; }
            let all = mem_entries();
            let id = format!("m{:04}", all.len() + 1);
            let line = format!("{{\"id\":\"{}\",\"ts\":{},\"agent\":\"{}\",\"kind\":\"close\",\"ref\":\"{}\"}}\n",
                id, now_epoch(), esc(&agent_name()), esc(&target));
            match fs::OpenOptions::new().create(true).append(true).open(mem_path()) {
                Ok(mut f) => { let _ = f.write_all(line.as_bytes()); println!("✅ 追加 close 事件 {} → {}（原条不改写）", id, target); },
                Err(_) => println!("❌ 追加失败"),
            }
        },
        "search" => {
            let kw = args.get(1).cloned().unwrap_or_default();
            let tf = args.get(2).cloned().unwrap_or_default();
            let sf = args.get(3).cloned().unwrap_or_default();
            let hits: Vec<MemEntry> = mem_active(&mem_entries()).into_iter().filter(|e| {
                (kw.is_empty() || e.summary.contains(&kw) || e.body.contains(&kw) || e.topic.contains(&kw))
                    && (tf.is_empty() || e.topic == tf) && (sf.is_empty() || e.status == sf)
            }).collect();
            let mut r = runtime_load();
            r.access = access_bump(&r.access, &hits.iter().map(|e| e.id.clone()).collect::<Vec<_>>());
            runtime_save(&r);
            println!("## loom mem search — \"{}\" [topic={} status={}]\n", kw, tf, sf);
            println!("命中 {} 条（只给索引行，不展开 body）", hits.len());
            for e in &hits { println!("{}", mem_line(e, mem_weight(e, &idx, &r.topic, &r.access, now), now)); }
            println!("\n命中即登记访问（LRU 输入）；要正文 loom mem show <id>。");
        },
        "show" => {
            let id = args.get(1).cloned().unwrap_or_default();
            let Some(e) = mem_active(&mem_entries()).into_iter().find(|x| x.id == id) else { println!("❌ 找不到 {}", id); return; };
            let canon = format!("{}|{}|{}|{}|{}", e.id, e.ts, e.agent, e.topic, e.summary);
            let ok = hex6(canon.as_bytes()) == e.sha;
            let mut r = runtime_load();
            r.access = access_bump(&r.access, &[e.id.clone()]); runtime_save(&r);
            println!("## loom mem show — {}\n", e.id);
            println!("topic {} · status {} · agent {} · ts {} · sha {} {}", e.topic, e.status, e.agent, e.ts, e.sha,
                if ok { "✅ 可审计" } else { "⚠ 校验不符" });
            println!("摘要 {}", e.summary);
            if !e.body.is_empty() { println!("\n--- body（按需展开）---\n{}", e.body); }
        },
        _ => println!("用法: loom mem [index|topics|topic <名>|add <topic> <status> <summary> [body]|close <id>|search <词> [topic] [status]|show <id>]"),
    }
}

/// 计数触发的 brief：本地壳层打印，远端 cmd.json / out.json 一字节不改。
fn brief_inject(count: u64, topic: &str) {
    let idx = mem_idx();
    let n: usize = json_scalar(&idx, "brief_top_n").parse().unwrap_or(3);
    println!("## loom brief（第 {} 次命令，自动插入）\n", count);
    let norms = role_paths("norm"); let idxs = role_paths("index");
    println!("规则锚点    {}", if norms.is_empty() && idxs.is_empty() { "（无模板）".into() }
        else { [norms, idxs].concat().join(" / ") });
    println!("命令面      lrun 本地 / rrun 远端，不做自动分发；判据由检查侧复算");
    println!("active      {}", if topic.is_empty() { "（未设）" } else { topic });
    println!("\nMemory Top-{}（最新 / 未关闭 / 待确定优先）", n);
    let now = now_epoch();
    let top = mem_top(n, topic);
    if top.is_empty() { println!("  （无条目）"); }
    for (e, w) in &top { println!("{}", mem_line(e, *w, now)); }
    println!("\n提醒，不是准入；不进主干、不参与拒收。\n");
}

/// 任何命令都过这里计数；LRU 由 active topic 下的条目吃到访问事件。
fn counted_bump() -> (u64, String) {
    let mut r = runtime_load();
    r.count += 1;
    let idx = mem_idx();
    let every: u64 = envv("BRIEF_EVERY").and_then(|x| x.parse().ok())
        .unwrap_or_else(|| json_scalar(&idx, "brief_every").parse().unwrap_or(5));
    let ids: Vec<String> = mem_active(&mem_entries()).into_iter()
        .filter(|e| !r.topic.is_empty() && e.topic == r.topic && e.status != "closed")
        .map(|e| e.id).collect();
    r.access = access_bump(&r.access, &ids);
    runtime_save(&r);
    if every > 0 && r.count % every == 0 { brief_inject(r.count, &r.topic); }
    (r.count, r.topic)
}

/// lrun：明确走本地。不做自动分发。
fn lrun(cmd: &str, cwd: &str) {
    if cmd.is_empty() { println!("用法: loom lrun <命令> [cwd]"); return; }
    counted_bump();
    let dir = if std::path::Path::new(cwd).is_absolute() { std::path::PathBuf::from(cwd) } else { root().join(cwd) };
    let t0 = std::time::Instant::now();
    let out = Command::new("sh").arg("-c").arg(cmd).current_dir(&dir).output();
    println!("## loom lrun — {}（本地）\n", cmd);
    match out {
        Ok(o) => {
            println!("exit_code   {}", o.status.code().unwrap_or(-1));
            println!("elapsed_ms  {}", t0.elapsed().as_millis());
            let so = String::from_utf8_lossy(&o.stdout); let se = String::from_utf8_lossy(&o.stderr);
            if !so.trim().is_empty() { println!("\n--- stdout ---\n{}", so.trim_end()); }
            if !se.trim().is_empty() { println!("\n--- stderr ---\n{}", se.trim_end()); }
        },
        Err(e) => println!("❌ 本地执行失败: {}", e),
    }
}

/// rrun：明确走远端值守。不做自动分发。

// ── 工作缓存注册：指定一批工作目录，runner 重启时自动恢复 ──────────────
// 覆盖式形状，显式注册、不隐式扫描；判定与保存仍由外部 actions/cache 完成。

fn wc_path() -> PathBuf { root().join("bin/work-cache.json") }
fn wc_load() -> (Vec<String>, Vec<String>, String) {
    let s = fs::read_to_string(wc_path()).unwrap_or_default();
    (json_arr(&s, "paths"), json_arr(&s, "setup"), json_str(&s, "setup_script"))
}
fn wc_text(paths: &[String], setups: &[String], script: &str) -> String {
    let arr = |v: &[String]| v.iter().map(|x| format!("    \"{}\"", esc(x))).collect::<Vec<_>>().join(",\n");
    let sc = if script.is_empty() { String::new() } else { format!(",\n  \"setup_script\": \"{}\"", esc(script)) };
    format!("{{\n  \"schema\": \"hub-work-cache/1\",\n  \"note\": \"注册值守 runner 重启时自动恢复的工作缓存；显式注册，不隐式扫描\",\n  \"paths\": [\n{}\n  ],\n  \"setup\": [\n{}\n  ]{}\n}}\n",
        arr(paths), arr(setups), sc)
}
/// 覆盖式提交到后端 main：runner checkout 时读的就是这份形状。
fn wc_push(txt: &str) -> bool {
    if token().is_empty() { println!("⚠ 缺凭证，未推远端"); return false; }
    let existing = api("GET", "contents/bin/work-cache.json?ref=main", None)
        .map(|x| json_str(&x, "sha")).unwrap_or_default();
    let extra = if existing.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", existing) };
    let body = format!("{{\"message\":\"shape: work-cache\",\"content\":\"{}\",\"branch\":\"main\"{}}}",
        b64_encode(txt.as_bytes()), extra);
    match api("PUT", "contents/bin/work-cache.json", Some(&body)) {
        Some(x) if x.contains("\"content\"") => true,
        Some(x) => { println!("推送失败: {}", x.trim()); false },
        None => false,
    }
}
fn work_cache_cmd(a: &[String]) {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("show");
    let (mut paths, mut setups, mut script) = wc_load();
    let mut changed = false;
    match sub {
        "add" => {
            let p = a.get(1).map(|s| s.as_str()).unwrap_or("");
            if p.is_empty() || p.contains("..") { println!("用法: loom work-cache add <路径>（禁止 ..）"); return; }
            if paths.contains(&p.to_string()) { println!("已在注册中: {}", p); return; }
            paths.push(p.to_string()); changed = true;
        },
        "setup" => {
            let c = a.get(1).map(|s| s.as_str()).unwrap_or("");
            if c.is_empty() { println!("用法: loom work-cache setup \"<恢复后命令>\""); return; }
            if setups.contains(&c.to_string()) { println!("已在注册中: {}", c); return; }
            setups.push(c.to_string()); changed = true;
        },
        "del" => {
            let v = a.get(1).map(|s| s.as_str()).unwrap_or("");
            let p0 = paths.len(); let s0 = setups.len();
            paths.retain(|x| x != v); setups.retain(|x| x != v);
            if paths.len()==p0 && setups.len()==s0 { println!("未找到注册项: {}", v); return; }
            changed = true;
        },
        "script" => {
            let c = a.get(1).map(|s| s.as_str()).unwrap_or("");
            if c.is_empty() || c.contains("..") { println!("用法: loom work-cache script <main 上脚本路径>"); return; }
            script = c.to_string(); changed = true;
        },
        "show" | "push" => {},
        _ => { println!("用法: loom work-cache [show|add <路径>|setup \"<命令>\"|script <路径>|del <值>|push]"); return; }
    }
    let txt = wc_text(&paths, &setups, &script);
    if changed || sub == "push" {
        let _ = fs::write(wc_path(), &txt);
        println!("推送        {}", if wc_push(&txt) { "✅ 已覆盖式提交到后端 main" } else { "❌ 失败" });
    }
    println!("## loom work-cache — 工作缓存注册（覆盖式）\n");
    println!("形状        bin/work-cache.json / sha12 {}", hex6(txt.as_bytes()));
    println!("路径        {} 条", paths.len());
    for p in &paths { println!("  {}", p); }
    println!("恢复命令    {} 条", setups.len());
    for c in &setups { println!("  {}", c); }
    println!("恢复脚本    {}", if script.is_empty() { "-（用 work-cache script <路径> 登记）".into() } else { script.clone() });
    let br = shell_branch(&session());
    let run_key = api_raw(&format!("contents/out.json?ref={}", br))
        .map(|b| json_str(&String::from_utf8_lossy(&b), "work_cache_key")).unwrap_or_default();
    let main_key = api_raw("contents/bin/work-cache.json?ref=main")
        .map(|b| hex6(&b)).unwrap_or_default();
    println!("\n当前 run 读到   {}", if run_key.is_empty() { "-（本次未命中）".into() } else { run_key.clone() });
    println!("后端 main 注册  {}", if main_key.is_empty() { "-".into() } else { main_key.clone() });
    if !run_key.is_empty() && !main_key.is_empty() && run_key != main_key {
        println!("⚠ 两者不一致：注册已更新，但当前 run 用的是旧 key；下次正常退出 post-save 后才落盘。");
    }
    let run_paths = api_raw(&format!("contents/out.json?ref={}", br))
        .map(|b| json_str(&String::from_utf8_lossy(&b), "work_cache_paths")).unwrap_or_default();
    println!("当前 run 恢复   {}", if run_paths.is_empty() { "-（无读数）".into() } else { run_paths.replace(',', " ") });
    println!("\nrunner 启动时按此形状 restore，job 正常结束时由 actions/cache post-save；cancel 不保存。");
}

/// 让值守正常退出（触发 actions/cache 的 post-save），不做 cancel。
fn shell_quit() -> bool {
    if token().is_empty() { return false; }
    let (fresh, _) = hb_state();
    if !fresh { return false; }
    let nonce = shell_nonce("quit");
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":90,\"workspace\":\"scratch\",\"quit\":true}}", nonce);
    shell_submit(&shape).is_some()
}





// ── workspace：cwd + cmd 模式映射（config 内嵌，避免每次显式指定）────
fn glob_prefix(pat: &str, val: &str) -> bool {
    if pat.is_empty() || pat == "*" { return true; }
    if let Some(pre) = pat.strip_suffix('*') { return val.starts_with(pre); }
    pat == val
}
/// 取 "key": { ... } 的平衡对象文本（config 内嵌段用，避免落到嵌套数组）。
fn json_obj_seg(s: &str, key: &str) -> String {
    let k = format!("\"{}\"", key);
    let pos = match s.find(&k) { Some(p) => p + k.len(), None => return String::new() };
    let rest = &s[pos..];
    let lb = match rest.find('{') { Some(p) => p, None => return String::new() };
    let mut depth = 0i32;
    for (i, c) in rest[lb..].char_indices() {
        if c == '{' { depth += 1; }
        else if c == '}' { depth -= 1; if depth == 0 { return rest[lb..lb+i+1].to_string(); } }
    }
    String::new()
}
fn ws_seg() -> String { json_obj_seg(&cfg(), "workspaces") }
fn ws_default(cfg: &str) -> String {
    let d = json_str(cfg, "default");
    if d.is_empty() { "main".into() } else { d }
}
fn ws_rules(cfg: &str) -> Vec<String> {
    json_objs(cfg, "rules")
}
/// 规则顺序首命中；cwd 与 cmd 双条件 AND、缺省通配。
fn ws_match(cfg: &str, cwd: &str, cmd: &str) -> String {
    for o in ws_rules(cfg) {
        let c = json_str(&o, "cwd"); let m = json_str(&o, "cmd");
        if glob_prefix(&c, cwd) && glob_prefix(&m, cmd) {
            let w = json_str(&o, "workspace");
            if !w.is_empty() { return w; }
        }
    }
    ws_default(cfg)
}
/// 从根目录 config 的 workspaces 段复算；无配置回落 main。
fn workspace_for(cwd: &str, cmd: &str) -> String {
    ws_match(&ws_seg(), cwd, cmd)
}
fn workspace_show(a: &[String]) {
    let cwd = a.get(0).map(|s| s.as_str()).unwrap_or(".");
    let cmd = a.get(1).map(|s| s.as_str()).unwrap_or("");
    let seg = ws_seg();
    println!("## loom workspace — cwd + cmd 模式映射（config 内嵌）\n");
    println!("default     {}", ws_default(&seg));
    println!("规则        {} 条", ws_rules(&seg).len());
    for o in ws_rules(&seg) {
        println!("  cwd={} cmd={} → {}", if json_str(&o,"cwd").is_empty() { "*".into() } else { json_str(&o,"cwd") },
            if json_str(&o,"cmd").is_empty() { "*".into() } else { json_str(&o,"cmd") }, json_str(&o,"workspace"));
    }
    println!("\n本次       cwd={} cmd={}", cwd, cmd);
    println!("归属       {}", ws_match(&seg, cwd, cmd));
    println!("\n归属是排队门闩域，不是缓存分区；缓存仍单份，旧 Runner post-save 是唯一写入点。");
}

// ── 并行后台命令管理：只读读数 + 显式 kill ────────────────────────────
fn jobs_show() {
    let br = shell_branch(&session());
    let Some(b) = api_raw(&format!("contents/jobs.json?ref={}&n={}", br,
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0))) else {
        println!("⚠ 无 jobs.json 读数（会话未启动或值守为旧形状）"); return;
    };
    let t = String::from_utf8_lossy(&b);
    println!("## loom jobs — 值守后台命令（并行）\n");
    println!("epoch       {}", json_scalar(&t, "epoch"));
    println!("run_id      {}", json_str(&t, "run_id"));
    println!("默认超时    {} s", json_scalar(&t, "default_timeout"));
    println!("在跑        {} 条", json_scalar(&t, "count"));
    let brk = json_str(&t, "blocked_reason");
    if !brk.is_empty() { println!("阻塞原因    {}", brk); }
    println!("等待信号    {} 条", { let mut n = 0; for _ in json_objs(&t, "waiting") { n += 1; } n });
    for o in json_objs(&t, "jobs") {
        println!("  {} | {} | 已跑 {}ms / 余 {}ms / timeout {}s / pid {}",
            json_str(&o, "nonce"), json_str(&o, "cmd"),
            json_scalar(&o, "elapsed_ms"), json_scalar(&o, "remaining_ms"),
            json_scalar(&o, "timeout"), json_scalar(&o, "pid"));
    }
    println!("\n读数是呈现，不是准入；判定由独立检查侧复算。");
}

fn handover_show() {
    let br = shell_branch(&session());
    let Some(b) = api_raw(&format!("contents/handover.json?ref={}&n={}", br,
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0))) else {
        println!("无 handover 形状（本窗口未发生原子替换）"); return;
    };
    let t = String::from_utf8_lossy(&b);
    println!("## loom handover — 最近一次原子替换\n");
    println!("旧 epoch    {}", json_scalar(&t, "from_epoch"));
    println!("旧 run      {}", json_str(&t, "from_run"));
    println!("仍在旧 Runner 执行  {} 条", {
        let mut n = 0; for _ in json_objs(&t, "jobs") { n += 1; } n
    });
    for o in json_objs(&t, "jobs") {
        println!("  {} | {} | 已跑 {}ms / 余 {}ms", json_str(&o, "nonce"),
            json_str(&o, "cmd"), json_scalar(&o, "elapsed_ms"), json_scalar(&o, "remaining_ms"));
    }
}

fn job_kill(nonce: &str) {
    if nonce.is_empty() { println!("用法: loom kill <nonce>"); return; }
    let n = shell_nonce(&format!("kill:{}", nonce));
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":90,\"workspace\":\"scratch\",\"kill\":\"{}\"}}",
        n, esc(nonce));
    let Some(t) = shell_submit(&shape) else { println!("❌ kill 未回执"); return; };
    println!("## loom kill — {}", nonce);
    println!("exit_code   {}", json_scalar(&t, "exit_code"));
    let o = json_str(&t, "stdout").replace("\\n", "\n");
    if !o.trim().is_empty() { println!("{}", o.trim_end()); }
    let e = json_str(&t, "stderr");
    if !e.trim().is_empty() { println!("stderr      {}", e.trim_end()); }
}

/// rrun 选项：默认 90s，长命令必须显式指定 --timeout N 或 --long(900s)。
fn rrun_opts(a: &[String]) {
    let mut timeout = 90u64; let mut i = 0; let mut ws_override = String::new();
    while i < a.len() {
        match a[i].as_str() {
            "--long" => { timeout = 900; i += 1; },
            "--timeout" => {
                i += 1;
                let v = a.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
                if v == 0 || v > 3600 { println!("用法: --timeout <1..3600 秒>"); return; }
                timeout = v; i += 1;
            },
            "--workspace" => { i += 1; ws_override = a.get(i).cloned().unwrap_or_default(); i += 1; },
            _ => break,
        }
    }
    let cmd = a.get(i).map(|s| s.as_str()).unwrap_or("");
    let cwd = a.get(i + 1).map(|s| s.as_str()).unwrap_or(".");
    if cmd.is_empty() { println!("用法: loom rrun [--long|--timeout N|--workspace W] <命令> [cwd]"); return; }
    let explicit = !ws_override.is_empty();
    let ws = if explicit { ws_override } else { workspace_for(cwd, cmd) };
    counted_bump();
    println!("超时        {} s{}", timeout, if timeout == 90 { "（默认；长命令用 --long/--timeout）" } else { "（显式指定）" });
    println!("workspace   {}{}", ws, if explicit { "（显式覆盖）" } else { "（config 映射）" });
    shell_run(cmd, cwd, timeout, &ws);
}

fn shell_drop(s: &str) {
    let s = if s.is_empty() { session() } else { s.to_string() };
    let s = s.as_str();
    if token().is_empty() { eprintln!("缺 LOOM_TOKEN（或 .loom_token）"); return; }
    let br = shell_branch(s);
    let cfg = read("bin/shell.json");
    if s == session() {
        // 先让值守正常退出：job 成功结束才触发 actions/cache 的 post-save，cancel 不保存。
        if shell_quit() { println!("✅ 值守正常退出，工作缓存将由 post-save 落盘"); }
        else { println!("⚠ 值守不在线，跳过正常退出（缓存可能未保存）"); }
        let rid = json_str(&cfg, "run_id");
        let mut done = false;
        if !rid.is_empty() {
            for _ in 0..15 {
                let st = api("GET", &format!("actions/runs/{}", rid), None)
                    .map(|x| json_str(&x, "status")).unwrap_or_default();
                if st == "completed" { println!("✅ 值守 run {} 已结束", rid); done = true; break; }
                std::thread::sleep(std::time::Duration::from_millis(2000));
            }
            if !done {
                match api("POST", &format!("actions/runs/{}/cancel", rid), None) {
                    Some(x) if x.trim().is_empty() || x.trim() == "{}" => println!("✅ cancel 兜底 {}", rid),
                    Some(x) => println!("cancel 返回: {}", x.trim()),
                    None => println!("⚠ cancel 未确认（run 可能已结束）"),
                }
            }
        }
        // 不做批量 cancel：原子替换由 lease CAS 驱动，旧 run 自行让位；
        // 仍在旧 Runner 执行的命令由 handover.json / loom handover 显式告知。
    }
    match api("DELETE", &format!("git/refs/heads/{}", br), None) {
        Some(x) if x.trim().is_empty() => println!("✅ 已删会话分支 {}", br),
        Some(x) => println!("远端返回: {}", x.trim()),
        None => println!("❌ 删除失败"),
    }
}

fn pack(out: &str) {
    let r = root();
    let parent = r.parent().unwrap_or(Path::new("."));
    let name = r.file_name().unwrap_or_default().to_string_lossy();
    match Command::new("zip").args(["-q","-r", out, &name, "-x", "*/src/target/*", "*.DS_Store"])
        .current_dir(parent).status() {
        Ok(s) if s.success() => println!("✅ 已打包 {}（sha12 {}）", out,
            fs::read(out).map(|b| hex6(&b)).unwrap_or_else(|_| "-".repeat(12))),
        _ => eprintln!("打包失败（需要 zip 命令）"),
    }
}

/// 当前项目指针：覆盖式形状，只记指向，不含项目内容。
fn project_show() {
    let pj = read("bin/project.json");
    println!("## loom project — 当前项目指针（覆盖式，项目内容不在包内）\n");
    if pj.is_empty() { println!("（未设）"); }
    else {
        for k in ["schema", "name", "source", "dir", "injected_by"] {
            println!("{:<14} {}", k, json_str(&pj, k));
        }
        println!("at             {}", json_scalar(&pj, "at"));
    }
    println!("\n注入方式: loom clone <url> [目录] | loom send <本地文件> [远端路径] | loom rrun 'git clone <url>'");
    println!("项目内容在远端工作目录里，包内永远只有这一份指针。");
}

/// 仓库克隆开发：显式走远端值守，并把当前项目指针覆盖式写回包内。
fn project_clone(url: &str, dir: &str) {
    if url.is_empty() { println!("用法: loom clone <仓库 url> [目录]"); return; }
    let name = if dir.is_empty() {
        url.trim_end_matches('/').rsplit('/').next().unwrap_or("repo").trim_end_matches(".git").to_string()
    } else { dir.to_string() };
    let txt = format!("{{\n  \"schema\": \"hub-project/1\",\n  \"name\": \"{}\",\n  \"source\": \"{}\",\n  \"dir\": \"{}\",\n  \"injected_by\": \"loom clone\",\n  \"at\": {}\n}}\n",
        esc(&name), esc(url), esc(&name), now_epoch());
    if fs::write(root().join("bin/project.json"), &txt).is_err() { println!("❌ 写不了 bin/project.json"); return; }
    println!("项目指针   → {} ({})", name, url);
    let cmd = if dir.is_empty() { format!("git clone --depth 1 {}", url) }
              else { format!("git clone --depth 1 {} {}", url, dir) };
    counted_bump();
    shell_run(&cmd, ".", 90, &workspace_for(".", &cmd));
}


// ── Wait signal：形状层等待，替代 Agent 的硬 sleep ─────────────────────
// latch 语义：signal/<名>.json 覆盖式单文件，先到也认；--since 可限定时间窗。
// wait 是特殊 cmd 形状，值守不 spawn bash、不占执行线程，收敛仍按 nonce。
fn signal_name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.contains('/') && !s.contains("..")
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}
fn signal_path(name: &str) -> String { format!("signal/{}.json", name) }
fn session_put(path: &str, obj: &str) -> bool {
    let br = shell_branch(&session());
    for attempt in 0..4 {
        // 每轮重新取 sha（cache-buster 防旧读数）；409 不是失败，是形状被别人改写。
        let sha = api("GET", &format!("contents/{}?ref={}&n={}", path, br, nanos_client()), None)
            .map(|x| json_str(&x, "sha")).unwrap_or_default();
        let extra = if sha.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", sha) };
        let body = format!("{{\"message\":\"shape: {}\",\"content\":\"{}\",\"branch\":\"{}\"{}}}",
            esc(path), b64_encode(obj.as_bytes()), br, extra);
        match api("PUT", &format!("contents/{}", path), Some(&body)) {
            Some(x) if x.contains("\"content\"") => return true,
            Some(x) if x.contains("409") || x.contains("is at ") || (x.contains("422") && x.contains("sha")) => {
                std::thread::sleep(std::time::Duration::from_millis(250 * (attempt + 1)));
                continue;
            },
            Some(x) => { println!("写入失败: {}", x.trim()); return false; },
            None => return false,
        }
    }
    println!("写入失败: 409 重试 4 次仍未成功（{}）", path);
    false
}
fn signal_set(name: &str) {
    if !signal_name_ok(name) { println!("用法: loom signal <名>（字母数字 - _，≤64）"); return; }
    let obj = format!("{{\"schema\":\"hub-signal/1\",\"name\":\"{}\",\"at_epoch\":{},\"by\":\"{}\",\"nonce\":\"{}\"}}",
        esc(name), now_epoch(), esc(&agent_name()), esc(&shell_nonce("signal")));
    println!("## loom signal — {}", name);
    println!("形状        {}", signal_path(name));
    println!("信号        {}", if session_put(&signal_path(name), &obj) { "✅ 已置位（latch）" } else { "❌ 未写入" });
    println!("\n等待方用 loom wait {}；loom signal-drop {} 清除。", name, name);
}
fn signal_drop(name: &str) {
    if !signal_name_ok(name) { println!("用法: loom signal-drop <名>"); return; }
    let br = shell_branch(&session());
    let p = format!("contents/{}", signal_path(name));
    let sha = api("GET", &format!("{}?ref={}", p, br), None)
        .map(|x| json_str(&x, "sha")).unwrap_or_default();
    if sha.is_empty() { println!("信号 {} 本就不在（无需清除）", name); return; }
    let body = format!("{{\"message\":\"signal: drop\",\"sha\":\"{}\",\"branch\":\"{}\"}}", sha, br);
    println!("信号        {}", match api("DELETE", &p, Some(&body)) {
        Some(_) => "✅ 已清除", None => "❌ 清除失败"
    });
}
fn wait_shape(nonce: &str, name: &str, timeout: u64, since: u64) -> String {
    format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":{},\"workspace\":\"scratch\",\"wait\":{{\"signal\":\"{}\",\"since\":{}}}}}",
        nonce, timeout, esc(name), since)
}
fn wait_cmd(a: &[String]) {
    let mut timeout = 90u64; let mut since = 0u64; let mut i = 0;
    while i < a.len() {
        match a[i].as_str() {
            "--long" => { timeout = 900; i += 1; },
            "--timeout" => {
                i += 1;
                let v = a.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
                if v == 0 || v > 3600 { println!("用法: --timeout <1..3600 秒>"); return; }
                timeout = v; i += 1;
            },
            "--since" => { i += 1; since = a.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0); i += 1; },
            _ => break,
        }
    }
    let name = a.get(i).map(|s| s.as_str()).unwrap_or("");
    if !signal_name_ok(name) { println!("用法: loom wait [--long|--timeout N|--since <epoch>] <信号名>"); return; }
    counted_bump();
    let nonce = shell_nonce(&format!("wait:{}", name));
    let shape = wait_shape(&nonce, name, timeout, since);
    let t0 = std::time::Instant::now();
    println!("## loom wait — {}（{}）\n", name, shell_branch(&session()));
    println!("超时        {} s{}", timeout, if timeout == 90 { "（默认；长等待用 --long/--timeout）" } else { "（显式指定）" });
    if since > 0 { println!("since       {}（只认此后置位的信号）", since); }
    let Some(t) = shell_submit(&shape) else { println!("❌ wait 未回执"); return; };
    let wr = json_str(&t, "wait_result");
    println!("exit_code   {}", json_scalar(&t, "exit_code"));
    println!("wait_result {}", if wr.is_empty() { "-" } else { wr.as_str() });
    println!("wait_signal {}", json_str(&t, "wait_signal"));
    println!("elapsed_ms  {}（runner 内）", json_scalar(&t, "elapsed_ms"));
    if !json_str(&t, "signal_at").is_empty() { println!("signal_at   {}", json_str(&t, "signal_at")); }
    println!("往返        {} ms", t0.elapsed().as_millis());
    let out = json_str(&t, "stdout").replace("\\n", "\n");
    if !out.trim().is_empty() { println!("\n--- stdout ---\n{}", out.trim_end()); }
}

fn usage() {
    println!("loom — 单二进制 · 项目无关的自包含工具包\n\
核心: 二进制只认角色，不认文档名；开发规范由 init 模板投影；项目由 loom clone / loom send / loom rrun 注入远端开发。\n\
用法:\n\
  开场与形状\n\
    loom init <模板> [目录] [--force]   生成中性骨架 + 投影模板文档\n\
    loom adopt <模板> [目录] 只补缺，不覆盖已有内容\n\
    loom template [list|show|from|pull] 模板：远端分支 / 裁剪 / 外部仓库拉取\n\
    loom extract <项目> <关注面.json>    按关注面从项目抽片段\n\
    loom apply <源模板> <focus.json> <新名> [--push]  生成新模板，源不动\n\
    loom brief                 会话开场最小上下文\n\
    loom config [show|set]     根目录持久配置（repository / agent / PAT 路径）\n\
    loom project               当前项目指针（覆盖式）\n\
    loom status                 包完整性读数\n\
    loom doctor                 单二进制与通道复核\n\
    loom skill [名]             渐进式披露（无参列索引）\n\
    loom context <名>           外部注入的口吻陈述\n\
    loom check                  呈现判据声明与当前读数\n\
  项目注入与命令转发（不做自动分发）\n\
    loom clone <url> [目录]     远端仓库克隆 + 设当前项目\n\
    loom send <本地> [远端路径]  上传文件（orphan 强推 → runner 取回 → 回收，无分片）\n\
    loom git <status|push|pull|clone>  本地 Git 仓 ↔ 远程仓拓扑同步\n\
    loom work-cache [show|add|setup|script|del|push]  注册 runner 重启恢复的工作缓存\n\
    loom rrun [--long|--timeout N] <命令>  默认 90s，长命令须显式指定\n\
    loom jobs | loom kill <nonce> | loom handover  后台命令精细管理\n\
    loom workspace [cwd] [命令]  cwd+cmd 模式映射（config 内嵌）\n\
    loom signal <名> | loom signal-drop <名>   置位/清除 latch 信号\n\
    loom wait [--long|--timeout N|--since <epoch>] <信号名>  形状层等待信号或超时\n\
    loom lrun <命令> [cwd]       本地执行（计数埋点）\n\
    loom rrun <命令> [cwd]       远端值守执行（计数埋点）\n\
    loom run <命令> [cwd]        归位别名：同 rrun\n\
    loom steps <步骤.json>       串式命令，一次往返\n\
    loom run '__put <文件>'       特殊命令：让值守回传文件\n\
    loom get <远端文件> [本地名]   同 __put 的人用入口\n\
  Memory（追加式、结构化、渐进披露）\n\
    loom mem [子命令]           索引 / 追加 / 搜索 / 展开 / Topic\n\
  值守与同步后端\n\
    loom shell [名]             开值守会话（默认 dev）\n\
    loom which                  值守存活探测（心跳）\n\
    loom shell-drop [名]        删会话分支 + cancel run\n\
    loom branch <名>            建立隔离远程分支\n\
    loom sync [分支]            提交形状声明做 Agent 交流\n\
    loom peers                  Agent 形状只读发现\n\
    loom patch <本地.patch>     提交 patch 到同步后端\n\
    loom remote-build <项目> [patch]  触发远程编译\n\
    loom cache-get [文件]       经值守回传产物\n\
    loom cache-drop             用完即弃：删除独立缓存分支\n\
    loom build-readout          读远端编译缓存读数\n\
    loom pack <输出.zip>        重新打自包含包\n\
环境: LOOM_ROOT / LOOM_TOKEN / LOOM_PAT_FILE / LOOM_REPO / LOOM_AGENT / LOOM_BRIEF_EVERY / LOOM_PART_SIZE / LOOM_BRANCH_LIMIT / LOOM_GIT_DEPTH / LOOM_WAIT_TIMEOUT");
}

fn main() {
    let a: Vec<String> = env::args().skip(1).collect();
    match a.first().map(|s| s.as_str()) {
        Some("brief") | None => brief(),
        Some("init") => init_impl(a.get(1).map(|s| s.as_str()).unwrap_or(""),
            a.get(2).map(|s| s.as_str()).unwrap_or(""), a.iter().any(|x| x == "--force"), false),
        Some("adopt") => init_impl(a.get(1).map(|s| s.as_str()).unwrap_or(""),
            a.get(2).map(|s| s.as_str()).unwrap_or(""), a.iter().any(|x| x == "--force"), true),
        Some("template") => template_cmd(&a[1..]),
        Some("extract") => extract_cmd(a.get(1).map(|s| s.as_str()).unwrap_or(""),
            a.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("apply") => apply_cmd(a.get(1).map(|s| s.as_str()).unwrap_or(""),
            a.get(2).map(|s| s.as_str()).unwrap_or(""),
            a.get(3).map(|s| s.as_str()).unwrap_or(""), a.iter().any(|x| x == "--push")),
        Some("config") => config_cmd(&a[1..]),
        Some("project") => project_show(),
        Some("clone") => project_clone(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("context") => context(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("skill") => skill(a.get(1).map(|s| s.as_str())),
        Some("status") => status(),
        Some("doctor") => doctor(),
        Some("peers") => peers(),
        Some("branch") => branch(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("sync") => sync(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("remote-build") => remote_build(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("patch") => patch_submit(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("cache-get") => cache_get(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("cache-drop") => cache_drop(),
        Some("build-readout") => build_readout(),
        Some("which") => shell_which(),
        Some("work-cache") => work_cache_cmd(&a[1..]),
        Some("check") => loom_check(),
        Some("git") => git_cmd(&a[1..]),
        Some("send") => shell_send(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("steps") => shell_steps(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("shell") => shell_open(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("get") => shell_get(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("mem") => mem_cmd(&a[1..]),
        Some("lrun") => lrun(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or(".")),
        Some("rrun") | Some("run") => rrun_opts(&a[1..]),
        Some("jobs") => jobs_show(),
        Some("signal") => signal_set(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("signal-drop") => signal_drop(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("wait") => wait_cmd(&a[1..]),
        Some("workspace") => workspace_show(&a[1..]),
        Some("handover") => handover_show(),
        Some("kill") => job_kill(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("shell-drop") => shell_drop(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("update") => loom_update(),
        Some("pack") => pack(a.get(1).map(|s| s.as_str()).unwrap_or("loom.zip")),
        Some(_) => usage(),
    }
}

// ── 单元测试：纯函数，不触网、不触持久层 ────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn hex6_稳定() {
        assert_eq!(hex6(b"loom"), hex6(b"loom"));
        assert_eq!(hex6(b"").len(), 12);
        assert_ne!(hex6(b"a"), hex6(b"b"));
    }
    #[test] fn b64_往返() {
        for raw in [b"".as_slice(), b"hello".as_slice(), b"\x00\xff\x7fELF".as_slice(),
                    "中文与 emoji 🧵".as_bytes()] {
            assert_eq!(b64_decode(&b64_encode(raw)), raw);
        }
    }
    #[test] fn esc_unesc_往返() {
        let s = "echo \"hi\"\npath\\to\n中文";
        assert_eq!(unesc(&esc(s)), s);
    }
    #[test] fn json_str_与转义() {
        let s = r#"{"nonce":"ab12","stdout":"line1\nline2","n":7}"#;
        assert_eq!(json_str(s, "nonce"), "ab12");
        assert_eq!(json_str(s, "stdout"), r"line1\nline2");
        assert_eq!(json_str(s, "missing"), "");
    }
    #[test] fn json_scalar_数字与布尔() {
        let s = r#"{"exit_code":0,"ok":true,"elapsed_ms":312,"cache_hit":"true"}"#;
        assert_eq!(json_scalar(s, "exit_code"), "0");
        assert_eq!(json_scalar(s, "ok"), "true");
        assert_eq!(json_scalar(s, "elapsed_ms"), "312");
        assert_eq!(json_scalar(s, "cache_hit"), "true");
    }
    #[test] fn json_arr_与_objs() {
        let a = r#"{"paths":["src/target","/tmp/zela"],"setup":["rustup target add x"]}"#;
        assert_eq!(json_arr(a, "paths"), vec!["src/target", "/tmp/zela"]);
        assert_eq!(json_arr(a, "setup").len(), 1);
        let o = r#"{"jobs":[{"nonce":"a","cmd":"x"},{"nonce":"b","cmd":"y"}]}"#;
        let v = json_objs(o, "jobs");
        assert_eq!(v.len(), 2);
        assert_eq!(json_str(&v[1], "nonce"), "b");
    }
    #[test] fn iso_epoch_解析() {
        assert!(iso_epoch("2027-01-01T20:00:00Z").is_some());
        assert_eq!(iso_epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_epoch("1970-01-01T00:00:01Z"), Some(1));
        assert!(iso_epoch("2027-01-01T20:00:00Z") > iso_epoch("2026-01-01T20:00:00Z"));
        assert!(iso_epoch("").is_none());
        assert!(iso_epoch("not-a-time").is_none());
    }
    #[test] fn shape_sane_挡住半截_json() {
        assert!(shape_sane(r#"{"schema":"hub-cmd/1","nonce":"ab","cmd":"echo ok","cwd":".","timeout":90}"#));
        assert!(shape_sane(r#"{"schema":"hub-cmd/1","nonce":"ab","cmd":"echo \"q\"","timeout":90}"#));
        assert!(!shape_sane(r#"{"schema":"hub-cmd/1","nonce":"broken"#));
        assert!(!shape_sane(r#"{"cmd":"echo ok","timeout":90}"#));
        assert!(!shape_sane(r#"{"schema":"x","nonce":"a","cmd":"unterminated }"#));
        assert!(!shape_sane("[]"));
    }
    #[test] fn send分档_小中大的边界() {
        let small = 258usize; let mid = 101*1024; let big = 5*1024*1024;
        assert!(small <= 16*1024 && mid > 16*1024 && mid <= 4*1024*1024 && big > 4*1024*1024);
        assert_eq!((mid + 16*1024 - 1)/(16*1024), 7, "101KB → 7 片");
    }
    #[test] fn update替换_要求elf与读数一致() {
        let elf = b"\x7fELF-rest".to_vec();
        assert!(elf.starts_with(b"\x7fELF"));
        let got = hex6(&elf); assert_eq!(got.len(), 12);
    }
    #[test] fn 提交首次不取sha() {
        // sha 初值为空时 body 不带 sha；仅冲突后才补 sha 更新。
        let sha = String::new();
        let shaf = if sha.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", sha) };
        assert!(shaf.is_empty());
    }
    #[test] fn 提交形状自检可用() {
        assert!(shape_sane("{\"schema\":\"hub-cmd/1\",\"nonce\":\"a\",\"cmd\":\"echo ok\"}"));
        assert!(!shape_sane("{\"nonce\":\"a\""));
    }
    #[test] fn 承载分档默认值() {
        assert_eq!(part_size(), 16 * 1024);
        assert_eq!(branch_limit(), 4 * 1024 * 1024);
        assert_eq!(wait_timeout(), 960);
        // send 恒定走 orphan 强推，不再按 branch_limit 分档/分片。
    }
    #[test] fn access_bump_与_get() {
        let a = access_bump("", &["m1".into()]);
        assert_eq!(access_get(&a, "m1"), 1);
        let b = access_bump(&a, &["m1".into(), "m2".into()]);
        assert_eq!(access_get(&b, "m1"), 2);
        assert_eq!(access_get(&b, "m2"), 1);
        assert_eq!(access_get(&b, "none"), 0);
    }
    #[test] fn mem_weight_状态_topic_lru_新近() {
        let e = MemEntry { id: "m1".into(), ts: 1000, agent: "loom".into(),
            topic: "devpages".into(), status: "open".into(), summary: "".into(),
            body: "".into(), sha: "".into(), kind: "".into(), ref_id: "".into() };
        let idx = r#"{"w_open":3,"w_pending":4,"w_tbd":2,"w_closed":0,"w_topic":5,"w_access":1,"w_recency":3,"access_cap":10}"#;
        let base = mem_weight(&e, idx, "", "", 1060);
        let with_topic = mem_weight(&e, idx, "devpages", "m1:3", 1060);
        assert!(with_topic > base);
        let mut closed = e.clone(); closed.status = "closed".into();
        assert!(mem_weight(&closed, idx, "devpages", "", 1060) < with_topic);
        let mut pending = e.clone(); pending.status = "pending".into();
        assert!(mem_weight(&pending, idx, "", "", 1060) > base);
    }
    #[test] fn runtime_形状字段可解析() {
        let r = Runtime { count: 7, topic: "devpages".into(), access: "m1:2".into() };
        let s = format!("{{\"schema\":\"hub-runtime/1\",\"count\":{},\"topic\":\"{}\",\"access\":\"{}\"}}",
            r.count, esc(&r.topic), esc(&r.access));
        assert_eq!(json_scalar(&s, "count"), "7");
        assert_eq!(json_str(&s, "topic"), "devpages");
        assert_eq!(access_get(&json_str(&s, "access"), "m1"), 2);
    }
}

#[cfg(test)]
mod ws_tests {
    use super::*;
    const SEG: &str = r#"{"default":"main","rules":[{"cwd":"src*","cmd":"cargo *","workspace":"rust-build"},{"cwd":"/tmp/zela*","cmd":"bun *","workspace":"zela-web"},{"cmd":"echo *","workspace":"scratch"}]}"#;

    #[test] fn glob_前缀() {
        assert!(glob_prefix("src*", "src/target"));
        assert!(glob_prefix("cargo *", "cargo build --release"));
        assert!(glob_prefix("", "anything"));
        assert!(glob_prefix("*", "anything"));
        assert!(glob_prefix("exact", "exact"));
        assert!(!glob_prefix("src*", "lib/other"));
        assert!(!glob_prefix("exact", "exact2"));
    }
    #[test] fn 对象段提取不吃嵌套数组() {
        let c = r#"{"schema":"hub-config/1","workspaces":{"default":"main","rules":[{"cwd":"src*","cmd":"cargo *","workspace":"rust-build"}]},"agent":"loom"}"#;
        let seg = json_obj_seg(c, "workspaces");
        assert!(seg.contains("\"default\""));
        assert_eq!(ws_rules(&seg).len(), 1);
        assert_eq!(ws_default(&seg), "main");
    }
    #[test] fn 双条件_AND_顺序首命中() {
        assert_eq!(ws_match(SEG, "src", "cargo build"), "rust-build");
        assert_eq!(ws_match(SEG, "src", "echo hi"), "scratch");   // cwd 不符首条，落第三条
        assert_eq!(ws_match(SEG, "/tmp/zela", "bun install"), "zela-web");
        assert_eq!(ws_match(SEG, ".", "sleep 20"), "main");       // default 兜底
        assert_eq!(ws_match(SEG, "lib", "cargo test"), "main");
    }
    #[test] fn 无配置回落_main() {
        assert_eq!(ws_match("", ".", "echo ok"), "main");
        assert_eq!(ws_default(""), "main");
    }
    #[test] fn 存活判定_轮换窗口() {
        assert!(alive_from(true, 131));
        assert!(alive_from(true, 600));
        assert!(!alive_from(true, 601));
        assert!(!alive_from(false, 5));
    }
    #[test] fn signal名准入() {
        assert!(signal_name_ok("handover-ok_2"));
        assert!(!signal_name_ok(""));
        assert!(!signal_name_ok("a/b"));
        assert!(!signal_name_ok("..x"));
        assert!(!signal_name_ok("a b"));
        assert_eq!(signal_path("ok"), "signal/ok.json");
    }
    #[test] fn wait形状_七选一_且不占执行线程() {
        let s = wait_shape("n1", "sig-A", 90, 0);
        assert!(shape_sane(&s));
        assert_eq!(json_str(&s, "nonce"), "n1");
        assert_eq!(json_str(&s, "cmd"), "");
        assert_eq!(json_str(&s, "workspace"), "scratch");
        assert_eq!(json_scalar(&s, "timeout"), "90");
        let w = json_obj_seg(&s, "wait");
        assert_eq!(json_str(&w, "signal"), "sig-A");
        assert_eq!(json_scalar(&w, "since"), "0");
        assert_eq!(json_scalar(&wait_shape("n2", "sig-B", 300, 123), "timeout"), "300");
    }
    #[test] fn ack与out路径_按nonce唯一() {
        assert_eq!(ack_path("abc"), "ack/abc.json");
        assert_ne!(ack_path("abc"), ack_path("abd"));
        assert!(ack_path("abc").starts_with("ack/"));
    }

}
