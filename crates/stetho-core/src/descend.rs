//! 归档下钻：把压缩包里的成员逐个分析一遍。
//!
//! 为什么需要：真实题目的文件基本都是「下载下来一个 zip」。只报「里面有 1 个条目」
//! 等于什么都没说，用户还得先解压、再把成员拖进来——这一步的摩擦直接决定了工具是否
//! 会被用起来。所以这里把成员解到临时目录，对每个成员跑同一套分析，结果挂在父报告下。
//!
//! ZIP 自己解（flate2 已在依赖里），7z/RAR 交给外部 7z：不自己实现 LZMA。
//! 安全边界：先列清单，成员名带 `..`、绝对路径、盘符的一律不落盘；总量、成员数、
//! 嵌套深度都有上限；临时目录用完就删。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Child, Finding, Severity};
use crate::probes::parse;
use crate::tools::{self, Registry};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_MEMBERS: usize = 48;
const MAX_MEMBER_BYTES: u64 = 128 << 20;
const MAX_ARCHIVE_BYTES: u64 = 128 << 20;
const MAX_DEPTH: u8 = 2;

struct Member {
    name: String,
    size: u64,
    method: u16,
    encrypted: bool,
    local_off: usize,
    csize: u32,
    usize_: u32,
}

/// 从中央目录读出成员清单（ZIP）
fn zip_members(d: &[u8]) -> Vec<Member> {
    let mut out = Vec::new();
    let Some(eocd) = parse::zip_eocd(d) else { return out };
    if eocd + 22 > d.len() {
        return out;
    }
    let count = u16::from_le_bytes([d[eocd + 10], d[eocd + 11]]) as usize;
    let cd_off =
        u32::from_le_bytes([d[eocd + 16], d[eocd + 17], d[eocd + 18], d[eocd + 19]]) as usize;
    let mut p = cd_off;
    for _ in 0..count.min(10_000) {
        if p + 46 > d.len() || &d[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let flags = u16::from_le_bytes([d[p + 8], d[p + 9]]);
        let method = u16::from_le_bytes([d[p + 10], d[p + 11]]);
        let csize = u32::from_le_bytes([d[p + 20], d[p + 21], d[p + 22], d[p + 23]]);
        let usize_ = u32::from_le_bytes([d[p + 24], d[p + 25], d[p + 26], d[p + 27]]);
        let nlen = u16::from_le_bytes([d[p + 28], d[p + 29]]) as usize;
        let elen = u16::from_le_bytes([d[p + 30], d[p + 31]]) as usize;
        let clen = u16::from_le_bytes([d[p + 32], d[p + 33]]) as usize;
        let local_off =
            u32::from_le_bytes([d[p + 42], d[p + 43], d[p + 44], d[p + 45]]) as usize;
        if p + 46 + nlen > d.len() {
            break;
        }
        let name = String::from_utf8_lossy(&d[p + 46..p + 46 + nlen]).to_string();
        out.push(Member {
            name,
            size: usize_ as u64,
            method,
            encrypted: flags & 1 != 0,
            local_off,
            csize,
            usize_,
        });
        p += 46 + nlen + elen + clen;
    }
    out
}

/// ZIP 里各个条目的本地头偏移（给 L0 排除「正常条目被当成内嵌文件」用）
pub fn zip_local_offsets(d: &[u8]) -> Vec<usize> {
    zip_members(d).iter().map(|m| m.local_off).collect()
}

/// 读 ZIP 里的一个具名成员（供 Office 探针用）
pub fn zip_read_member(d: &[u8], want: &str) -> Option<Vec<u8>> {
    let m = zip_members(d).into_iter().find(|m| m.name == want)?;
    if m.encrypted {
        return None;
    }
    read_member(d, &m)
}

/// 列出 ZIP 成员名
pub fn zip_names(d: &[u8]) -> Vec<String> {
    zip_members(d).into_iter().map(|m| m.name).collect()
}

/// 名字是否安全（不允许跳出输出目录）
fn safe_name(name: &str) -> bool {
    if name.is_empty() || name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return false;
    }
    // 盘符（C:\ 或 C:/）
    let b = name.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        return false;
    }
    // NUL / 控制字符
    !name.chars().any(|c| c.is_control())
}

/// 解一个 ZIP 成员到内存
fn read_member(d: &[u8], m: &Member) -> Option<Vec<u8>> {
    if m.method != 0 && m.method != 8 {
        return None;
    }
    let lo = m.local_off;
    if lo + 30 > d.len() || &d[lo..lo + 4] != b"PK\x03\x04" {
        return None;
    }
    let nlen = u16::from_le_bytes([d[lo + 26], d[lo + 27]]) as usize;
    let elen = u16::from_le_bytes([d[lo + 28], d[lo + 29]]) as usize;
    let start = lo + 30 + nlen + elen;
    let end = start.checked_add(m.csize as usize)?;
    if end > d.len() {
        return None;
    }
    let raw = &d[start..end];
    match m.method {
        0 => Some(raw.to_vec()),
        8 => {
            let mut dec = Vec::with_capacity(m.usize_ as usize);
            let mut r = flate2::read::DeflateDecoder::new(raw);
            // 解压炸弹防护：不超过声明大小 + 1 MB，也不超过总预算
            let lim = (m.usize_ as u64).min(MAX_MEMBER_BYTES) as usize + (1 << 20);
            match r.take(lim as u64).read_to_end(&mut dec) {
                Ok(_) => Some(dec),
                Err(_) => None,
            }
        }
        _ => None,
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("stethoscan-{}-{}", tag, ns))
}

/// 外部 7z 列表：返回 (成员名, 大小, 是否加密)
fn seven_zip_list(archive: &Path) -> Option<Vec<(String, u64, bool)>> {
    let reg = Registry::load();
    let exe = reg.path_of("7z")?;
    let mut cmd = Command::new(exe);
    cmd.args(["l", "-slt"])
        .arg(archive)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    tools::no_window(&mut cmd);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    let (mut cur, mut size, mut enc) = (String::new(), 0u64, false);
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(v) = line.strip_prefix("Path = ") {
            if !cur.is_empty() {
                items.push((cur.clone(), size, enc));
            }
            cur = v.to_string();
            size = 0;
            enc = false;
        } else if let Some(v) = line.strip_prefix("Size = ") {
            size = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Encrypted = ") {
            enc = v.trim() == "+";
        }
    }
    if !cur.is_empty() {
        items.push((cur, size, enc));
    }
    // 第一条是归档文件自身
    if items.first().map(|i| i.0.contains(".7z") || i.0.contains(".rar")).unwrap_or(false) {
        items.remove(0);
    }
    Some(items)
}

fn seven_zip_extract(archive: &Path, dir: &Path) -> bool {
    let Some(exe) = Registry::load().path_of("7z") else { return false };
    let mut cmd = Command::new(exe);
    cmd.arg("x")
        .arg(archive)
        .arg(format!("-o{}", dir.display()))
        .args(["-y", "-bd"]);
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    tools::no_window(&mut cmd);
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

/// 主入口：把成员分析结果 + 一条摘要 Finding 交回去
pub fn run(ctx: &FileCtx, depth: u8) -> (Vec<Child>, Vec<Finding>) {
    let mut children = Vec::new();
    let mut findings = Vec::new();
    if depth >= MAX_DEPTH || ctx.size > MAX_ARCHIVE_BYTES {
        return (children, findings);
    }
    let d = ctx.bytes();
    let is_zip = ctx.fmt_ext == "zip";
    let is_other = matches!(ctx.fmt_ext.as_str(), "7z" | "rar" | "gz" | "xz" | "bz2");

    // (成员名, 落盘路径, 大小)
    let mut staged: Vec<(String, PathBuf, u64)> = Vec::new();
    let tmp: PathBuf;

    if is_zip {
        let members = zip_members(d);
        if members.is_empty() {
            return (children, findings);
        }
        if members.len() > MAX_MEMBERS {
            findings.push(
                Finding::new(
                    "archive.too_many",
                    "L1",
                    Bucket::Visual,
                    Severity::Info,
                    0.8,
                    format!("{} 个成员，只解前 {} 个", members.len(), MAX_MEMBERS),
                )
                .detail("成员太多时逐个分析不划算，先看清单再挑。"),
            );
        }
        tmp = temp_dir("zip");
        if std::fs::create_dir_all(&tmp).is_err() {
            return (children, findings);
        }
        let mut total: u64 = 0;
        for m in members.iter().take(MAX_MEMBERS) {
            if m.encrypted || !safe_name(&m.name) || m.size > MAX_MEMBER_BYTES {
                continue;
            }
            total = total.saturating_add(m.size);
            if total > MAX_MEMBER_BYTES {
                break;
            }
            let Some(bytes) = read_member(d, m) else { continue };
            let dst = tmp.join(m.name.replace('\\', "/"));
            if let Some(parent) = dst.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&dst, &bytes).is_ok() {
                staged.push((m.name.clone(), dst, bytes.len() as u64));
            }
        }
    } else if is_other {
        let Some(list) = seven_zip_list(&ctx.path) else {
            return (children, findings);
        };
        if list.len() > MAX_MEMBERS || list.iter().any(|(n, _, _)| !safe_name(n)) {
            findings.push(
                Finding::new(
                    "archive.unsafe_or_large",
                    "L1",
                    Bucket::Blindspot,
                    Severity::Info,
                    0.7,
                    "成员数量异常或路径不安全，未自动解包".to_string(),
                )
                .detail("自动下钻有上限：成员太多、或成员名试图跳出解包目录时只列清单，不动手。"),
            );
            return (children, findings);
        }
        tmp = temp_dir("arc");
        if std::fs::create_dir_all(&tmp).is_err() {
            return (children, findings);
        }
        if !seven_zip_extract(&ctx.path, &tmp) {
            let _ = std::fs::remove_dir_all(&tmp);
            return (children, findings);
        }
        let mut files = Vec::new();
        collect_files(&tmp, &mut files);
        files.sort();
        for f in files {
            let rel = f
                .strip_prefix(&tmp)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| f.display().to_string());
            let size = std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
            staged.push((rel, f, size));
        }
    } else {
        return (children, findings);
    }

    // 逐个分析；临时目录在最后统一清理
    let mut names = Vec::new();
    for (name, p, size) in staged {
        let mut child = Child { name: name.clone(), size, report: None };
        match crate::analyze_at(&p, depth + 1) {
            Ok(r) => {
                if let Some(top) = r.findings.first() {
                    names.push(format!("{} → {}", name, top.title));
                }
                child.report = Some(r);
            }
            Err(_) => names.push(format!("{} → 分析失败", name)),
        }
        children.push(child);
    }
    let _ = std::fs::remove_dir_all(&tmp);

    if !children.is_empty() {
        let mut f = Finding::new(
            "archive.members_analyzed",
            "L1",
            Bucket::Tool,
            Severity::Info,
            0.9,
            format!("已逐个分析包内 {} 个成员", children.len()),
        )
        .detail(
            "压缩包只是外壳。这里把成员解到临时目录跑同一套探针，结论挂在下面「包内成员」。\
             加密成员无法解开，会跳过——口令通常在上一层的明文里。",
        );
        for n in names.iter().take(8) {
            f = f.ev("成员", n.clone());
        }
        f = f.act(Action::Command {
            cmd: format!("7z x \"{}\" -oout -y", ctx.path.display()),
            note: "自己解一份到 out/（工具用的是临时目录，不会留）".into(),
        });
        findings.push(f);
    }
    (children, findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_names_are_rejected() {
        assert!(safe_name("a/b.txt"));
        assert!(!safe_name("../a.txt"));
        assert!(!safe_name("..\\a.txt"));
        assert!(!safe_name("C:/Windows/x.dll"));
        assert!(!safe_name("/etc/passwd"));
        assert!(!safe_name("a\0b"));
    }

    #[test]
    fn zip_entry_parse() {
        // 用一段最小的手工 ZIP（单个 stored 条目 "hi.txt" 内容 "hello"）
        let mut d = Vec::new();
        let name = b"hi.txt";
        let data = b"hello";
        // local header
        d.extend_from_slice(b"PK\x03\x04");
        d.extend_from_slice(&20u16.to_le_bytes()); // version
        d.extend_from_slice(&0u16.to_le_bytes()); // flags
        d.extend_from_slice(&0u16.to_le_bytes()); // method stored
        d.extend_from_slice(&[0, 0, 0, 0]); // time/date
        d.extend_from_slice(&0u32.to_le_bytes()); // crc（解析不校验）
        d.extend_from_slice(&(data.len() as u32).to_le_bytes());
        d.extend_from_slice(&(data.len() as u32).to_le_bytes());
        d.extend_from_slice(&(name.len() as u16).to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(name);
        d.extend_from_slice(data);
        let cd_off = d.len();
        // central directory
        d.extend_from_slice(b"PK\x01\x02");
        d.extend_from_slice(&20u16.to_le_bytes());
        d.extend_from_slice(&20u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&[0, 0, 0, 0]);
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&(data.len() as u32).to_le_bytes());
        d.extend_from_slice(&(data.len() as u32).to_le_bytes());
        d.extend_from_slice(&(name.len() as u16).to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes()); // local offset
        d.extend_from_slice(name);
        // EOCD
        d.extend_from_slice(b"PK\x05\x06");
        d.extend_from_slice(&[0, 0, 0, 0]);
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&44u32.to_le_bytes());
        d.extend_from_slice(&(cd_off as u32).to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());

        let ms = zip_members(&d);
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].name, "hi.txt");
        let got = read_member(&d, &ms[0]).unwrap();
        assert_eq!(got, b"hello");
    }
}
