//! hub — 自包含包管理器（零依赖，纯 std）。
//!
//! 一路二进制，一条命令恢复上下文：会话开始时 `hub brief`，
//! 需要细节再 `hub skill <名>` / `hub context <项目>`。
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

fn root() -> PathBuf {
    if let Ok(r) = env::var("HUB_ROOT") { return PathBuf::from(r); }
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
// ── 持久配置：打包根目录 hub.config.json ────────────────────────────
// repository / agent / PAT 文件路径 / Fingerprint(PAT 指纹) 钉在此处；
// PAT 实体随本地包，但永不进远程仓。

fn cfg_path() -> PathBuf { root().join("hub.config.json") }
fn cfg() -> String { read("hub.config.json") }
fn cfg_str(k: &str) -> String { json_str(&cfg(), k) }

/// 仓库身份：env > 根目录配置 > 内置默认。
fn repo() -> String {
    if let Ok(v) = env::var("HUB_REPO") { if !v.is_empty() { return v; } }
    let r = cfg_str("repository");
    if !r.is_empty() { r } else { "xcrtp/devpages".into() }
}

/// Agent 名字：env > 根目录配置 > 内置默认。
fn agent_name() -> String {
    if let Ok(v) = env::var("HUB_AGENT") { if !v.is_empty() { return v; } }
    let a = cfg_str("agent");
    if !a.is_empty() { a } else { "hub".into() }
}

/// PAT 文件路径（相对包根）：env > 根目录配置 > 内置默认。
/// 路径是形状，不是秘密；PAT 实体只随本地包。
fn pat_file() -> String {
    if let Ok(v) = env::var("HUB_PAT_FILE") { if !v.is_empty() { return v; } }
    let p = cfg_str("pat_file");
    if !p.is_empty() { p } else { ".hub_token".into() }
}
fn pat_path() -> PathBuf { root().join(pat_file()) }
fn pat_bytes() -> Vec<u8> { fs::read(pat_path()).unwrap_or_default() }

/// Fingerprint = PAT 内容的 sha12（不是秘密，可进远程；用于核对随包的是哪一枚凭证）。
fn fingerprint_actual() -> String {
    let b = pat_bytes();
    if b.is_empty() { return "-".repeat(12); }
    let t = String::from_utf8_lossy(&b);
    hex6(t.trim().as_bytes())
}
fn fingerprint() -> String {
    if let Ok(v) = env::var("HUB_FINGERPRINT") { if !v.is_empty() { return v; } }
    let f = cfg_str("fingerprint");
    if !f.is_empty() { f } else { fingerprint_actual() }
}
fn fingerprint_source() -> &'static str {
    if env::var("HUB_FINGERPRINT").map(|v| !v.is_empty()).unwrap_or(false) { "env" }
    else if !cfg_str("fingerprint").is_empty() { "hub.config.json" }
    else { "实算（配置未钉）" }
}
fn fingerprint_ok() -> bool { cfg_str("fingerprint") == fingerprint_actual() }
fn pat_source() -> &'static str {
    if env::var("HUB_TOKEN").map(|v| !v.is_empty()).unwrap_or(false) { "env HUB_TOKEN" }
    else if !pat_bytes().is_empty() { "随包 PAT 文件" }
    else { "无凭证" }
}

/// 凭证：env > 配置指向的 PAT 文件。明文不进任何读数。
fn token() -> String {
    if let Ok(v) = env::var("HUB_TOKEN") { if !v.is_empty() { return v; } }
    let b = pat_bytes();
    if b.is_empty() { return String::new(); }
    String::from_utf8_lossy(&b).trim().to_string()
}

fn cfg_write(repository: &str, agent: &str, pf: &str, fp: &str) {
    let note = {
        let n = cfg_str("note");
        if n.is_empty() { "仓库、Agent、PAT 路径与 PAT 指纹持久在打包根目录；PAT 实体只随本地包，不进远程".to_string() } else { n }
    };
    let ov = {
        let n = cfg_str("env_override");
        if n.is_empty() { "HUB_REPO / HUB_AGENT / HUB_PAT_FILE / HUB_FINGERPRINT / HUB_TOKEN 优先于本文件".to_string() } else { n }
    };
    let txt = format!("{{\n  \"schema\": \"hub-config/1\",\n  \"repository\": \"{}\",\n  \"agent\": \"{}\",\n  \"pat_file\": \"{}\",\n  \"fingerprint\": \"{}\",\n  \"note\": \"{}\",\n  \"env_override\": \"{}\"\n}}\n",
        esc(repository), esc(agent), esc(pf), esc(fp), esc(&note), esc(&ov));
    match fs::write(cfg_path(), txt) {
        Ok(_) => println!("✅ 配置已覆盖式写回 {}", cfg_path().display()),
        Err(e) => println!("❌ 写配置失败: {}", e),
    }
}

fn config_cmd(args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "" | "show" => {
            println!("## hub config — 根目录持久配置\n");
            println!("文件        {}", cfg_path().display());
            println!("schema      {}", cfg_str("schema"));
            println!("repository  {}（生效: {}）", cfg_str("repository"), repo());
            println!("agent       {}（生效: {}）", cfg_str("agent"), agent_name());
            println!("pat_file    {} → {}（{}）", cfg_str("pat_file"), pat_path().display(),
                if pat_bytes().is_empty() { "❌ 文件缺失" } else { "✅ 在位" });
            println!("fingerprint {}（生效: {} / 来源 {}）", cfg_str("fingerprint"), fingerprint(), fingerprint_source());
            println!("实算        {}（PAT sha12）", fingerprint_actual());
            println!("对齐        {}", if fingerprint_ok() { "✅ 钉值与随包 PAT 一致" } else { "⚠ 钉值与随包 PAT 不符" });
            println!("凭证来源    {}（明文不进读数、不进远程）", pat_source());
            println!("覆盖        {}", cfg_str("env_override"));
        },
        "set" => {
            let key = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let val = args.get(2).cloned().unwrap_or_default();
            if !matches!(key, "repository" | "agent" | "pat_file" | "fingerprint") || val.is_empty() {
                println!("用法: hub config set <repository|agent|pat_file|fingerprint> <值>"); return;
            }
            let mut r = cfg_str("repository");
            let mut a = cfg_str("agent");
            let mut pf = cfg_str("pat_file");
            let mut f = cfg_str("fingerprint");
            match key {
                "repository" => r = val, "agent" => a = val,
                "pat_file" => pf = val, _ => f = val,
            }
            cfg_write(&r, &a, &pf, &f);
            println!("repository={}  agent={}  pat_file={}  fingerprint={}", r, a, pf, f);
        },
        // 换 PAT 后一键把随包凭证的指纹钉回配置。
        "pin" => {
            let f = fingerprint_actual();
            cfg_write(&cfg_str("repository"), &cfg_str("agent"), &cfg_str("pat_file"), &f);
            println!("✅ 已钉 Fingerprint {}（随包 PAT 的 sha12）", f);
        },
        _ => println!("用法: hub config [show|set <repository|agent|pat_file|fingerprint> <值>|pin]"),
    }
}

fn api(method: &str, path: &str, body: Option<&str>) -> Option<String> {
    let tk = token();
    if tk.is_empty() { return None; }
    let url = if path.starts_with("https://") { path.to_string() }
              else { format!("https://api.github.com/repos/{}/{}", repo(), path) };
    let mut args: Vec<String> = vec!["-s","--max-time","40","-X",method,
        "-H",&format!("Authorization: Bearer {}",tk),
        "-H","Accept: application/vnd.github+json"].iter().map(|s| s.to_string()).collect();
    if let Some(b) = body { args.push("-d".into()); args.push(b.to_string()); }
    args.push(url.clone());
    let ref_args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match Command::new("curl").args(&ref_args).output() {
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

// ── 原有命令 ────────────────────────────────────────────────────────
fn brief() {
    println!("## hub brief — 跨会话最小上下文");
    println!("根: {}", root().display());
    println!();
    for line in read("交付说明.md").lines().take(14) { println!("{}", line); }
    println!();
    let pj = read("bin/project.json");
    let pname = json_str(&pj, "name");
    println!("当前项目: {}", if pname.is_empty() { "（外部注入：hub clone / hub send / hub rrun）" } else { pname.as_str() });
    println!("渐进披露: {}", list_dir("skills/references", ".md").iter()
        .map(|s| s.trim_end_matches(".md").to_string()).collect::<Vec<_>>().join(" / "));
    println!("Memory:   {} 条（追加式，索引可全读）", mem_active(&mem_entries()).len());
    println!("同步后端: {}（多远程分支隔离，只作通道）", repo());
    println!("Agent:       {} / PAT 文件 {}", agent_name(), pat_file());
    println!("Fingerprint: {}（{}，{}）", fingerprint(), fingerprint_source(), if fingerprint_ok() { "✅ 对齐" } else { "⚠ 不符" });
    println!();
    println!("下一条: hub config | hub project | hub clone <url> | hub skill <名> | hub doctor");
}

fn context(proj: &str) {
    let p = format!("contexts/{}.md", proj);
    if !exists(&p) {
        let avail = list_dir("contexts", ".md");
        if avail.is_empty() {
            eprintln!("本包不含任何项目内容。外部注入: hub clone <url> / hub send <文件>；口吻陈述放 contexts/<名>.md 后再 hub context <名>");
        } else {
            eprintln!("未知项目 {}；可用: {}", proj, avail.iter()
                .map(|s| s.trim_end_matches(".md").to_string()).collect::<Vec<_>>().join(" / "));
        }
        std::process::exit(2);
    }
    print!("{}", read(&p));
}

fn skill(name: Option<&str>) {
    match name {
        None => { println!("## 渐进式披露索引\n"); print!("{}", read("skills/SKILL.md")); }
        Some(n) => {
            let p = format!("skills/references/{}.md", n);
            if !exists(&p) {
                eprintln!("未知 skill {}；可用: {}", n, list_dir("skills/references", ".md").iter()
                    .map(|s| s.trim_end_matches(".md")).collect::<Vec<_>>().join(" / "));
                std::process::exit(2);
            }
            print!("{}", read(&p));
        }
    }
}

fn status() {
    println!("## hub status — 包完整性读数（项目无关骨架）\n");
    let items = [
        ("交付说明.md", "交付说明"), ("回复规范.md", "回复规范"), ("协作手册.md", "协作手册"),
        ("skills/SKILL.md", "skill 入口"), ("skills/references/memory.md", "Memory 设计"),
        ("skills/references/workspace.md", "工作区设计"), ("skills/references/devpages.md", "通道设计"),
        ("checks/shapes.json", "判据声明"), ("memory/index.json", "Memory 索引"),
        ("memory/entries.jsonl", "Memory 条目"), ("bin/cache.json", "通道索引"),
        ("bin/shell.json", "会话形状"), ("bin/project.json", "当前项目指针"),
        (".github/workflows/shell.yml", "值守工作流"),
        (".github/workflows/remote-build.yml", "构建工作流"), ("src/main.rs", "管理器源码"),
    ];
    for (p, label) in items { println!("{:<16} {}", label, hex_yes(p)); }
    println!("\n单二进制     {}", hex_yes("hub"));
    println!("根目录配置   {} / repository {} / agent {}", hex_yes("hub.config.json"), repo(), agent_name());
    println!("PAT 文件     {} → {}", pat_file(), hex_yes(&pat_file()));
    println!("Fingerprint  {}（{}）", fingerprint(), fingerprint_source());
    println!("指纹对齐     {}", if fingerprint_ok() { "✅ 钉值与随包 PAT 一致" } else { "⚠ 钉值与随包 PAT 不符" });
    for d in ["skills/references","memory","checks","bin","contexts",".github/workflows"] {
        let n = fs::read_dir(root().join(d)).map(|it| it.filter_map(|e| e.ok()).count()).unwrap_or(0);
        println!("目录 {:<18} {} 项", d, n);
    }
    println!("\nskill 参考 {} 份；项目内容 0 份（项目由外部注入）",
        list_dir("skills/references", ".md").len());
}

fn doctor() {
    println!("## hub doctor — 单二进制与通道复核\n");
    println!("单二进制:   {}（hub，零依赖纯 std）", hex_yes("hub"));
    println!("持久配置:   {} / {} / agent {} / PAT {}",
        hex_yes("hub.config.json"), repo(), agent_name(), if pat_bytes().is_empty() { "❌ 缺失" } else { "✅ 在位" });
    println!("Fingerprint {}（{}，{}）", fingerprint(), fingerprint_source(), if fingerprint_ok() { "✅ 对齐" } else { "⚠ 不符" });
    let mut skeleton = 0;
    for p in ["交付说明.md","回复规范.md","协作手册.md","skills/SKILL.md",
              "memory/index.json","checks/shapes.json",".github/workflows/shell.yml"] {
        if exists(p) { skeleton += 1; }
    }
    println!("骨架:       {}/7 项在位", skeleton);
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
    println!("\n项目内容不在包内；开发时由 hub clone / hub send / hub rrun 注入远端。");
}

fn branches() -> Vec<String> {
    api("GET", "branches?per_page=100", None)
        .map(|s| json_items(&s, "name")).unwrap_or_default()
}

/// 只读发现：列出 agent/* 分支上的形状声明，不读经历、不当裁判。
fn peers() {
    println!("## hub peers — 同包内 Agent 形状（只读发现）\n");
    if token().is_empty() { println!("⚠ 缺 HUB_TOKEN（或 .hub_token）；未连同步后端"); return; }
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
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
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
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
    let name = agent_name();
    let target = if branch_name.is_empty() { format!("agent/{}", name) } else { branch_name.to_string() };
    let shape = format!("{{\n  \"schema\": \"hub-agent-shape/1\",\n  \"name\": \"{}\",\n  \"shape\": \"包 {} / 声明面 {} / 项目指针 {}\",\n  \"fingerprint\": \"{}\",\n  \"repository\": \"{}\",\n  \"reads\": \"status,doctor,skill,project\",\n  \"branch\": \"{}\"\n}}\n",
        name, fingerprint(), sha12("checks/shapes.json"), sha12("bin/project.json"), fingerprint(), repo(), target);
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
    println!("判据: 另起一处跑 hub peers 应能读到 name={} 与同一 shape 串。", name);
}

// ── 远程编译与缓存（devpages 为唯一后端）────────────────────────────
fn remote_build(project: &str, patch: &str) {
    let tk = token();
    let project = if project.is_empty() { json_str(&read("bin/project.json"), "name") } else { project.to_string() };
    if project.is_empty() { println!("❌ 需要项目名：hub remote-build <项目> [patch]（或先 hub clone 设当前项目）"); return; }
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
        Some(s) if s.trim().is_empty() => println!("✅ 已触发远程编译（204）；用 hub cache-get <文件> 或 hub get 取回"),
        Some(s) => println!("远端返回: {}", s.trim()),
        None => println!("❌ 触发失败"),
    }
}

/// 把本地 patch 提交到同步后端的 patches/ 下。
/// 内容即形状：patch 文本 + index.json 里的 base_sha，不写沿革与状态词。
fn patch_submit(path: &str) {
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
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
    println!("下一步: 核 patches/index.json 的 base_sha，再 hub remote-build <项目> {}", name);
}

/// 取回归位：不再单独跑 dispatch + 独立分支，统一由值守 put 通道回传。
fn cache_get(name: &str) {
    let n = if name.is_empty() { json_str(&read("bin/cache.json"), "artifact") } else { name.to_string() };
    if n.is_empty() { println!("用法: hub cache-get <远端文件>（或 bin/cache.json 里给 artifact）"); return; }
    shell_get(&n, "");
}

/// 用完即弃：删掉独立缓存分支的 ref，不留历史、不回填。
fn cache_drop() {
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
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
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
    let Some(bytes) = api_raw("contents/build-readout.json?ref=main") else {
        println!("❌ 后端还没有读数；先 hub remote-build <项目>"); return;
    };
    let s = String::from_utf8_lossy(&bytes);
    let hit = json_scalar(&s, "cache_hit");
    println!("## hub build-readout — 编译缓存读数（{}）\n", repo());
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
    if let Ok(x) = env::var("HUB_SESSION") { return x; }
    let v = json_scalar(&read("bin/shell.json"), "session");
    if v.is_empty() { "dev".into() } else { v }
}

fn shell_branch(s: &str) -> String { format!("shell/{}", s) }

/// 开一个值守会话：建隔离分支 + 触发 shell.yml。
fn shell_open(s: &str) {
    let s = if s.is_empty() { session() } else { s.to_string() };
    let s = s.as_str();
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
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
fn shell_submit(shape: &str) -> Option<String> {
    let br = shell_branch(&session());
    let nonce = json_str(shape, "nonce");
    // contents API 在刚 PUT 过后可能短暂返回旧 sha，带 cache-buster + 409 重试。
    let mut committed = false;
    for attempt in 0..4 {
        let bust = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0);
        let existing = api("GET", &format!("contents/cmd.json?ref={}&n={}", br, bust), None)
            .map(|x| json_str(&x, "sha")).unwrap_or_default();
        let extra = if existing.is_empty() { String::new() } else { format!(",\"sha\":\"{}\"", existing) };
        let body = format!("{{\"message\":\"cmd: {}\",\"content\":\"{}\",\"branch\":\"{}\"{}}}",
            nonce, b64_encode(shape.as_bytes()), br, extra);
        match api("PUT", "contents/cmd.json", Some(&body)) {
            Some(x) if x.contains("\"content\"") => { committed = true; break; },
            Some(x) if x.contains("409") || x.contains("is at ") => {
                std::thread::sleep(std::time::Duration::from_millis(600 * (attempt + 1)));
                continue;
            },
            Some(x) => { println!("提交命令失败: {}", x.trim()); return None; },
            None => { println!("❌ 提交命令失败（会话分支可能不存在）"); return None; }
        }
    }
    if !committed { println!("❌ 提交命令失败：cmd.json 形状被并发改写（重试 4 次仍 409）"); return None; }
    let path = format!("contents/out.json?ref={}", br);
    for _ in 0..900 {
        if let Some(b) = api_raw(&path) {
            let t = String::from_utf8_lossy(&b).into_owned();
            if json_str(&t, "nonce") == nonce { return Some(t); }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    None
}

/// 项目相关短命令走值守 runner。
/// `__put <文件>` 是特殊命令：让值守把该文件回传给 hub，不执行 shell。
fn shell_run(cmd: &str, cwd: &str) {
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
    if let Some(rest) = cmd.strip_prefix("__put ") {
        return shell_get(rest.trim(), "");
    }
    if let Some(rest) = cmd.strip_prefix("__send ") {
        let mut it = rest.trim().split_whitespace();
        return shell_send(it.next().unwrap_or(""), it.next().unwrap_or(""));
    }
    let br = shell_branch(&session());
    let nonce = shell_nonce(cmd);
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"{}\",\"cwd\":\"{}\",\"timeout\":900}}",
        nonce, esc(cmd), esc(cwd));
    let t0 = std::time::Instant::now();
    let Some(t) = shell_submit(&shape) else { println!("❌ 值守未在 180s 内回执（会话未启动或已空闲退出）"); return; };
    println!("## hub run — {}（{}）\n", cmd, br);
    println!("exit_code   {}", json_scalar(&t, "exit_code"));
    println!("elapsed_ms  {}（runner 内）", json_scalar(&t, "elapsed_ms"));
    println!("往返        {} ms（含提交、轮询、写回）", t0.elapsed().as_millis());
    println!("bin_sha12   {}", json_scalar(&t, "bin_sha12"));
    println!("runner      {}", json_scalar(&t, "runner"));
    if !json_scalar(&t, "compile_seconds").is_empty() {
        println!("编译读数    cache_hit {} / 耗时 {}s（会话内，无需 build-readout）",
            json_scalar(&t, "cache_hit"), json_scalar(&t, "compile_seconds"));
    }
    let out = json_str(&t, "stdout").replace("\\n", "\n").replace("\\\"", "\"");
    let err = json_str(&t, "stderr").replace("\\n", "\n");
    if !out.trim().is_empty() { println!("\n--- stdout ---\n{}", out.trim_end()); }
    if !err.trim().is_empty() { println!("\n--- stderr ---\n{}", err.trim_end()); }
    if !json_str(&t, "put_error").is_empty() { println!("\n回传失败: {}", json_str(&t, "put_error")); }
}

/// 特殊命令的读数侧：从会话分支的 file 形状取回实体，形状准入后落到 bin/。
fn shell_get(remote: &str, local: &str) {
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
    if remote.is_empty() { println!("用法: hub get <远端文件> [本地名]"); return; }
    let br = shell_branch(&session());
    let nonce = shell_nonce(&format!("put:{}", remote));
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":900,\"put\":\"{}\"}}",
        nonce, esc(remote));
    let t0 = std::time::Instant::now();
    let Some(t) = shell_submit(&shape) else { println!("❌ 值守未回执；先 hub shell 开会话"); return; };
    if json_scalar(&t, "exit_code") != "0" {
        println!("❌ 值守拒绝回传: {}", json_str(&t, "put_error"));
        return;
    }
    if json_scalar(&t, "put_written") != "true" {
        println!("❌ 值守回传写入失败（put_written=false），不读旧形状");
        return;
    }
    let via = json_str(&t, "put_via");
    let put_branch = json_str(&t, "put_branch");
    let read_path = if via == "branch" {
        format!("contents/{}?ref={}", json_str(&t, "put_name"), put_branch)
    } else { format!("contents/file?ref={}", br) };
    let Some(bytes) = api_raw(&read_path) else {
        println!("❌ 取不到回传形状: {}", read_path); return;
    };
    let got = hex6(&bytes);
    let expect = json_str(&t, "put_sha12");
    if !expect.is_empty() && got != expect {
        println!("❌ 拒收：sha12 {} 与读数 {} 不符，删除坏文件", got, expect);
        return;
    }
    let name = if local.is_empty() {
        Path::new(remote).file_name().unwrap_or_default().to_string_lossy().into_owned()
    } else { local.to_string() };
    if name.is_empty() { println!("❌ 本地名为空"); return; }
    let dst = root().join("bin").join(&name);
    if fs::write(&dst, &bytes).is_err() { println!("❌ 写入失败: {}", dst.display()); return; }
    let magic = if bytes.starts_with(b"\x7fELF") { "ELF" }
        else if bytes.starts_with(b"PK\x03\x04") { "zip" }
        else if bytes.starts_with(b"{") || bytes.starts_with(b"[") { "json/文本" }
        else { "字节流" };
    println!("## hub get — {}（{}）\n", remote, br);
    println!("通道      值守 put → {} → api.github.com contents/raw",
        if via == "branch" { format!("独立分支 {}", put_branch) } else { "会话分支 file".into() });
    println!("形状      {} / {} 字节 / sha12 {}", magic, bytes.len(), got);
    println!("读数      put_sha12 {} / put_size {}", expect, json_scalar(&t, "put_size"));
    println!("落地      {}", dst.display());
    println!("往返      {} ms", t0.elapsed().as_millis());
    // 用完即弃：大文件的独立分支读完即回收，不留历史。
    if via == "branch" && !put_branch.is_empty() {
        match api("DELETE", &format!("git/refs/heads/{}", put_branch), None) {
            Some(x) if x.trim().is_empty() => println!("回收      {} 已删", put_branch),
            _ => println!("回收      {} 未删（可 hub shell-drop 兜底）", put_branch),
        }
    }
}

/// 存活探测：读心跳形状的新鲜度，不提交命令、不打扰值守。
fn shell_which() {
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
    let cfg = read("bin/shell.json");
    let sess = session();
    let br = shell_branch(&sess);
    println!("## hub which — {}\n", br);
    println!("session     {}", sess);
    println!("run_id      {}", json_str(&cfg, "run_id"));
    match api_raw(&format!("contents/heartbeat.json?ref={}", br)) {
        Some(b) => {
            let t = String::from_utf8_lossy(&b).into_owned();
            let at = json_str(&t, "at");
            let age = iso_epoch(&at).map(|x| now_epoch().saturating_sub(x));
            match age {
                Some(a) if a <= 15 => println!("值守        ✅ 在线（心跳 {}s 前 / 5s 粒度）", a),
                Some(a) => println!("值守        ⚠ 心跳已停 {}s，可能空闲退出", a),
                None => println!("值守        ⚠ 心跳时间不可解析: {}", at),
            }
            println!("last_nonce  {}", json_str(&t, "nonce"));
            println!("心跳形状    {}", json_str(&t, "schema"));
        },
        None => {
            println!("值守        ⚠ 无心跳形状（会话未启动或已空闲退出）");
            println!("下一步      hub shell {}", sess);
        }
    }
}

/// 反向通道：本地文件 → 值守 runner。与 __put 对称。
fn shell_send(local: &str, remote: &str) {
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
    if local.is_empty() { println!("用法: hub send <本地文件> [远端路径]"); return; }
    let bytes = match fs::read(root().join(local)) {
        Ok(b) => b,
        Err(_) => match fs::read(local) { Ok(b) => b, Err(_) => { println!("❌ 读不到本地文件 {}", local); return; } }
    };
    if bytes.len() > 1024 * 1024 {
        println!("❌ 拒收：{} 字节超过 1 MiB 的 cmd.json 承载上限", bytes.len());
        println!("   大文件请用独立分支通道，不塞命令形状。");
        return;
    }
    let dest = if remote.is_empty() {
        Path::new(local).file_name().unwrap_or_default().to_string_lossy().into_owned()
    } else { remote.to_string() };
    let nonce = shell_nonce(&format!("send:{}:{}", local, dest));
    let shape = format!("{{\"schema\":\"hub-cmd/1\",\"nonce\":\"{}\",\"cmd\":\"\",\"cwd\":\".\",\"timeout\":900,\"upload\":{{\"path\":\"{}\",\"content\":\"{}\"}}}}",
        nonce, esc(&dest), b64_encode(&bytes));
    let t0 = std::time::Instant::now();
    let Some(t) = shell_submit(&shape) else { println!("❌ 值守未回执；先 hub shell 开会话"); return; };
    println!("## hub send — {} → {}\n", local, dest);
    println!("exit_code     {}", json_scalar(&t, "exit_code"));
    println!("upload        {} / {} 字节", json_str(&t, "upload_path"), json_scalar(&t, "upload_size"));
    println!("sha12         本地 {} / runner {}", hex6(&bytes), json_str(&t, "upload_sha12"));
    println!("写入          {}", if json_scalar(&t, "upload_written") == "true" { "✅" } else { "❌" });
    println!("往返          {} ms", t0.elapsed().as_millis());
}

/// 串式命令：一份 steps 数组一次提交，只付一次往返。
fn shell_steps(path: &str) {
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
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
    let Some(t) = shell_submit(&shape) else { println!("❌ 值守未回执；先 hub shell 开会话"); return; };
    let codes = json_all_scalars(&t, "exit_code");
    println!("## hub steps — {}\n", path);
    println!("exit_code   {}", json_scalar(&t, "exit_code"));
    println!("步数        {} / 各项 {:?}", codes.len().saturating_sub(1), &codes[1..]);
    println!("elapsed_ms  {}（runner 内）", json_scalar(&t, "elapsed_ms"));
    println!("往返        {} ms", t0.elapsed().as_millis());
    let out = json_str(&t, "stdout").replace("\\n", "\n").replace("\\\"", "\"");
    if !out.trim().is_empty() { println!("\n--- stdout ---\n{}", out.trim_end()); }
}

/// 判据外置：只呈现声明面与当前读数，不下判定。
fn hub_check() {
    let decl = read("checks/shapes.json");
    println!("## hub check — 命令形状声明（判定权在第三方检查侧）\n");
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
            println!("## hub mem — 渐进披露索引（可全读）\n");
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
            println!("## hub mem topics — Topic 关联\n");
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
            if topic.is_empty() || summary.is_empty() { println!("用法: hub mem add <topic> <status> <summary> [body]"); return; }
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
            println!("## hub mem search — \"{}\" [topic={} status={}]\n", kw, tf, sf);
            println!("命中 {} 条（只给索引行，不展开 body）", hits.len());
            for e in &hits { println!("{}", mem_line(e, mem_weight(e, &idx, &r.topic, &r.access, now), now)); }
            println!("\n命中即登记访问（LRU 输入）；要正文 hub mem show <id>。");
        },
        "show" => {
            let id = args.get(1).cloned().unwrap_or_default();
            let Some(e) = mem_active(&mem_entries()).into_iter().find(|x| x.id == id) else { println!("❌ 找不到 {}", id); return; };
            let canon = format!("{}|{}|{}|{}|{}", e.id, e.ts, e.agent, e.topic, e.summary);
            let ok = hex6(canon.as_bytes()) == e.sha;
            let mut r = runtime_load();
            r.access = access_bump(&r.access, &[e.id.clone()]); runtime_save(&r);
            println!("## hub mem show — {}\n", e.id);
            println!("topic {} · status {} · agent {} · ts {} · sha {} {}", e.topic, e.status, e.agent, e.ts, e.sha,
                if ok { "✅ 可审计" } else { "⚠ 校验不符" });
            println!("摘要 {}", e.summary);
            if !e.body.is_empty() { println!("\n--- body（按需展开）---\n{}", e.body); }
        },
        _ => println!("用法: hub mem [index|topics|topic <名>|add <topic> <status> <summary> [body]|close <id>|search <词> [topic] [status]|show <id>]"),
    }
}

/// 计数触发的 brief：本地壳层打印，远端 cmd.json / out.json 一字节不改。
fn brief_inject(count: u64, topic: &str) {
    let idx = mem_idx();
    let n: usize = json_scalar(&idx, "brief_top_n").parse().unwrap_or(3);
    println!("## hub brief（第 {} 次命令，自动插入）\n", count);
    println!("规则锚点    顶层 交付说明.md / 回复规范.md / 协作手册.md（按需 hub skill 展开，不全文）");
    println!("环境        干活在易失高速层；交付去 /data/workspace；存档靠 zip + 每会话重建");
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
    let every: u64 = env::var("HUB_BRIEF_EVERY").ok().and_then(|x| x.parse().ok())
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
    if cmd.is_empty() { println!("用法: hub lrun <命令> [cwd]"); return; }
    counted_bump();
    let dir = if std::path::Path::new(cwd).is_absolute() { std::path::PathBuf::from(cwd) } else { root().join(cwd) };
    let t0 = std::time::Instant::now();
    let out = Command::new("sh").arg("-c").arg(cmd).current_dir(&dir).output();
    println!("## hub lrun — {}（本地）\n", cmd);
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
fn rrun(cmd: &str, cwd: &str) {
    if cmd.is_empty() { println!("用法: hub rrun <命令> [cwd]"); return; }
    counted_bump();
    shell_run(cmd, cwd);
}

fn shell_drop(s: &str) {
    let s = if s.is_empty() { session() } else { s.to_string() };
    let s = s.as_str();
    if token().is_empty() { eprintln!("缺 HUB_TOKEN（或 .hub_token）"); return; }
    let br = shell_branch(s);
    let cfg = read("bin/shell.json");
    if s == session() {
        let rid = json_str(&cfg, "run_id");
        if !rid.is_empty() {
            match api("POST", &format!("actions/runs/{}/cancel", rid), None) {
                Some(x) if x.trim().is_empty() || x.trim() == "{}" => println!("✅ 已 cancel 值守 run {}", rid),
                Some(x) => println!("cancel 返回: {}", x.trim()),
                None => println!("⚠ cancel 未确认（run 可能已结束）"),
            }
        }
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
    println!("## hub project — 当前项目指针（覆盖式，项目内容不在包内）\n");
    if pj.is_empty() { println!("（未设）"); }
    else {
        for k in ["schema", "name", "source", "dir", "injected_by"] {
            println!("{:<14} {}", k, json_str(&pj, k));
        }
        println!("at             {}", json_scalar(&pj, "at"));
    }
    println!("\n注入方式: hub clone <url> [目录] | hub send <本地文件> [远端路径] | hub rrun 'git clone <url>'");
    println!("项目内容在远端工作目录里，包内永远只有这一份指针。");
}

/// 仓库克隆开发：显式走远端值守，并把当前项目指针覆盖式写回包内。
fn project_clone(url: &str, dir: &str) {
    if url.is_empty() { println!("用法: hub clone <仓库 url> [目录]"); return; }
    let name = if dir.is_empty() {
        url.trim_end_matches('/').rsplit('/').next().unwrap_or("repo").trim_end_matches(".git").to_string()
    } else { dir.to_string() };
    let txt = format!("{{\n  \"schema\": \"hub-project/1\",\n  \"name\": \"{}\",\n  \"source\": \"{}\",\n  \"dir\": \"{}\",\n  \"injected_by\": \"hub clone\",\n  \"at\": {}\n}}\n",
        esc(&name), esc(url), esc(&name), now_epoch());
    if fs::write(root().join("bin/project.json"), &txt).is_err() { println!("❌ 写不了 bin/project.json"); return; }
    println!("项目指针   → {} ({})", name, url);
    let cmd = if dir.is_empty() { format!("git clone --depth 1 {}", url) }
              else { format!("git clone --depth 1 {} {}", url, dir) };
    rrun(&cmd, ".");
}

fn usage() {
    println!("hub — 单二进制 · 项目无关的自包含工具包\n\
核心: 包内只有工具与项目无关骨架；项目由 hub clone / hub send / hub rrun 注入远端开发。\n\
用法:\n\
  开场与形状\n\
    hub brief                 会话开场最小上下文\n\
    hub config [show|set|pin]  根目录持久配置（repository / agent / PAT 路径 / Fingerprint）\n\
    hub project               当前项目指针（覆盖式）\n\
    hub status                 包完整性读数\n\
    hub doctor                 单二进制与通道复核\n\
    hub skill [名]             渐进式披露（无参列索引）\n\
    hub context <名>           外部注入的口吻陈述\n\
    hub check                  呈现判据声明与当前读数\n\
  项目注入与命令转发（不做自动分发）\n\
    hub clone <url> [目录]     远端仓库克隆 + 设当前项目\n\
    hub send <本地> [远端路径]  上传文件到远端 runner\n\
    hub lrun <命令> [cwd]       本地执行（计数埋点）\n\
    hub rrun <命令> [cwd]       远端值守执行（计数埋点）\n\
    hub run <命令> [cwd]        归位别名：同 rrun\n\
    hub steps <步骤.json>       串式命令，一次往返\n\
    hub run '__put <文件>'       特殊命令：让值守回传文件\n\
    hub get <远端文件> [本地名]   同 __put 的人用入口\n\
  Memory（追加式、结构化、渐进披露）\n\
    hub mem [子命令]           索引 / 追加 / 搜索 / 展开 / Topic\n\
  值守与同步后端\n\
    hub shell [名]             开值守会话（默认 dev）\n\
    hub which                  值守存活探测（心跳）\n\
    hub shell-drop [名]        删会话分支 + cancel run\n\
    hub branch <名>            建立隔离远程分支\n\
    hub sync [分支]            提交形状声明做 Agent 交流\n\
    hub peers                  Agent 形状只读发现\n\
    hub patch <本地.patch>     提交 patch 到同步后端\n\
    hub remote-build <项目> [patch]  触发远程编译\n\
    hub cache-get [文件]       经值守回传产物\n\
    hub cache-drop             用完即弃：删除独立缓存分支\n\
    hub build-readout          读远端编译缓存读数\n\
    hub pack <输出.zip>        重新打自包含包\n\
环境: HUB_ROOT / HUB_TOKEN / HUB_PAT_FILE / HUB_REPO / HUB_AGENT / HUB_FINGERPRINT / HUB_BRIEF_EVERY");
}

fn main() {
    let a: Vec<String> = env::args().skip(1).collect();
    match a.first().map(|s| s.as_str()) {
        Some("brief") | None => brief(),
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
        Some("check") => hub_check(),
        Some("send") => shell_send(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("steps") => shell_steps(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("shell") => shell_open(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("get") => shell_get(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("mem") => mem_cmd(&a[1..]),
        Some("lrun") => lrun(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or(".")),
        Some("rrun") => rrun(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or(".")),
        Some("run") => rrun(a.get(1).map(|s| s.as_str()).unwrap_or(""), a.get(2).map(|s| s.as_str()).unwrap_or(".")),
        Some("shell-drop") => shell_drop(a.get(1).map(|s| s.as_str()).unwrap_or("")),
        Some("pack") => pack(a.get(1).map(|s| s.as_str()).unwrap_or("hub.zip")),
        Some(_) => usage(),
    }
}
