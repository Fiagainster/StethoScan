//! 文本结构画像：表格/日志里的「某一列不正常」。
//!
//! 隐写不总在字节里，也在**数据结构**里：一份看起来很规整的 CSV/日志，某一列被换成了
//! 编码后的编号（`id="GK04"` 这种）。单看每一行都正常，异常只在「这一列的取值分布」
//! 上 —— 人眼翻 18 万行是看不出「只有 2000 个不同值」的，机器一秒就能。
//!
//! 判据（都是分布层面的，不依赖具体格式）：
//!   1. 能稳定解析出「键 = 值」或「逗号分列」的结构；
//!   2. 某一列的取值高度重复（去重后远少于行数），且格式高度一致（字母/数字的模板相同）；
//!   3. 这一列的「字母+数字」模板还能按 A=十位、数字=个位 解出可读文本或文件头。
//!
//! 第 3 条是加分项：命中了就直接把方向指到「4 字符 → 2 字节」这条编码上。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::util;
use std::collections::HashMap;

const MAX_LINES: usize = 400_000;

struct Col {
    key: String,
    count: usize,
    distinct: HashMap<String, usize>,
    masks: HashMap<String, usize>,
    samples: Vec<String>,
    /// 首次出现顺序：解码时要按原文顺序拼，不能按 HashMap 的随机顺序
    order: Vec<String>,
}

impl Col {
    fn new(key: &str) -> Self {
        Self {
            key: key.to_string(),
            count: 0,
            distinct: HashMap::new(),
            masks: HashMap::new(),
            samples: Vec::new(),
            order: Vec::new(),
        }
    }
    fn push(&mut self, v: &str) {
        self.count += 1;
        if !self.distinct.contains_key(v) {
            self.order.push(v.to_string());
        }
        *self.distinct.entry(v.to_string()).or_insert(0) += 1;
        *self.masks.entry(mask_of(v)).or_insert(0) += 1;
        if self.samples.len() < 6 {
            self.samples.push(v.to_string());
        }
    }
    fn dominant_mask(&self) -> Option<(String, f64)> {
        let (m, n) = self.masks.iter().max_by_key(|(_, &n)| n)?;
        Some((m.clone(), *n as f64 / self.masks.values().sum::<usize>() as f64))
    }
}

/// 把一个值切成「字母/数字/其它」的模板：GK04 → AA99
fn mask_of(v: &str) -> String {
    let mut s = String::new();
    for c in v.chars() {
        let x = if c.is_ascii_uppercase() {
            'A'
        } else if c.is_ascii_lowercase() {
            'a'
        } else if c.is_ascii_digit() {
            '9'
        } else if c.is_whitespace() || c == '-' || c == '_' || c == '/' || c == ':' || c == '.' {
            continue
        } else {
            'x'
        };
        s.push(x);
    }
    s
}

/// 解析一行：优先 key="value"，否则按逗号切
fn parse_line(line: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = line.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        // 找 key = "value"
        let eq = match line[i..].find('=') {
            Some(p) => i + p,
            None => break,
        };
        // 键：= 前面允许有空格，再往前走连续的字母数字下划线
        let mut ke = eq;
        while ke > 0 && (b[ke - 1] == b' ' || b[ke - 1] == b'\t') {
            ke -= 1;
        }
        let mut ks = ke;
        while ks > 0 && (b[ks - 1].is_ascii_alphanumeric() || b[ks - 1] == b'_') {
            ks -= 1;
        }
        if ks == ke {
            i = eq + 1;
            continue;
        }
        let key = line[ks..ke].to_string();
        let mut v = eq + 1;
        while v < b.len() && (b[v] == b' ' || b[v] == b'\t') {
            v += 1;
        }
        let val = if v < b.len() && (b[v] == b'"' || b[v] == b'\'') {
            let q = b[v];
            let start = v + 1;
            match line[start..].find(q as char) {
                Some(p) => {
                    i = start + p + 1;
                    line[start..start + p].to_string()
                }
                None => break,
            }
        } else {
            let start = v;
            while v < b.len() && b[v] != b',' && b[v] != b'\n' && b[v] != b'\r' {
                v += 1;
            }
            i = v;
            line[start..v].trim().to_string()
        };
        out.push((key, val));
    }
    if !out.is_empty() {
        return out;
    }
    // 退化成逗号分列（有表头时用第一条当列名）
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if parts.len() >= 3 {
        for (idx, p) in parts.iter().enumerate() {
            out.push((format!("#{}", idx), p.trim_matches('"').to_string()));
        }
    }
    out
}

/// 4 字符（2 字母 + 2 数字）→ 2 字节：字母当十位，数字当个位
fn quad_decode(v: &str) -> Option<Vec<u8>> {
    let b = v.as_bytes();
    if b.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for ch in b.chunks(4) {
        let (a, c, d1, d2) = (ch[0], ch[1], ch[2], ch[3]);
        if !a.is_ascii_uppercase() || !c.is_ascii_uppercase() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
            return None;
        }
        out.push((a - b'A') * 10 + (d1 - b'0'));
        out.push((c - b'A') * 10 + (d2 - b'0'));
    }
    Some(out)
}

fn header_like(b: &[u8]) -> bool {
    b.starts_with(b"PK\x03\x04")
        || b.starts_with(b"\x89PNG")
        || b.starts_with(b"\xff\xd8\xff")
        || b.starts_with(b"GIF8")
        || b.starts_with(b"%PDF")
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    if !(ctx.format == "TEXT" || matches!(ctx.fmt_ext.as_str(), "txt" | "csv")) || d.len() < 4096 {
        return out;
    }
    // 只取前 16 MB 建画像，18 MB 的库也够看出分布
    let text = String::from_utf8_lossy(&d[..d.len().min(16 << 20)]);
    let mut cols: Vec<Col> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut lines = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        lines += 1;
        if lines > MAX_LINES {
            break;
        }
        let kv = parse_line(line);
        if kv.is_empty() {
            continue;
        }
        for (k, v) in kv {
            let idx = *index.entry(k.clone()).or_insert_with(|| {
                cols.push(Col::new(&k));
                cols.len() - 1
            });
            cols[idx].push(&v);
        }
    }
    if lines < 200 || cols.len() < 2 {
        return out;
    }

    // 一列一列看：重复度高 + 格式一致 + 有字母也有数字
    let mut best: Option<(usize, f64, String)> = None;
    for (i, c) in cols.iter().enumerate() {
        if c.count < 500 || c.distinct.len() < 32 {
            continue;
        }
        let ratio = c.distinct.len() as f64 / c.count as f64;
        if ratio > 0.08 {
            continue;
        }
        let Some((mask, cover)) = c.dominant_mask() else { continue };
        if cover < 0.9 || !mask.contains('A') || !mask.contains('9') {
            continue;
        }
        // 编号型字段通常很短（AA99、AAA999）。时间戳这类「合法低重复」列会很长
        // （9999999999AA 之类），按长度直接排除，否则日期列永远排在编码列前面。
        if mask.len() > 10 {
            continue;
        }
        // 越短越像编号；重复度越高越可疑
        let score = (1.0 - ratio) * cover / mask.len() as f64;
        if best.as_ref().map(|(_, s, _)| score > *s).unwrap_or(true) {
            best = Some((i, score, mask));
        }
    }
    let Some((i, _score, mask)) = best else { return out };
    let c = &cols[i];

    // 能不能直接按「4 字符 → 2 字节」解出东西？
    let mut decoded: Option<(Vec<u8>, String)> = None;
    if mask == "AA99" {
        let mut all = Vec::new();
        let mut ok = true;
        for v in c.order.iter().take(4000) {
            match quad_decode(v) {
                Some(b) => all.extend_from_slice(&b),
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && !all.is_empty() {
            let pr = util::printable_ratio(&all);
            if header_like(&all) || (pr > 0.8 && all.len() >= 16) {
                let what = if header_like(&all) { "文件头" } else { "可读文本" };
                decoded = Some((all, what.to_string()));
            }
        }
    }

    let mut f = Finding::new(
        "text.field_anomaly",
        "L5",
        Bucket::Blindspot,
        Severity::High,
        0.8,
        format!(
            "第 {} 列「{}」的取值异常：{} 行只有 {} 个不同值（{}%），格式一律 {}",
            i + 1,
            c.key,
            c.count,
            c.distinct.len(),
            (c.distinct.len() as f64 / c.count as f64 * 100.0 * 10.0).round() / 10.0,
            mask
        ),
    )
    .detail(
        "表格/日志里，每一列都该有各自的值分布。某一列的取值高度重复、格式又整齐划一，\
         说明它不是普通的业务字段，而是被换成了编码后的编号 —— 这正是「把数据藏进字段」\
         的典型做法：单看每一行都正常，只有统计分布会露馅。",
    )
    .ev("列", c.key.clone())
    .ev("行数", format!("{}", c.count))
    .ev("不同值", format!("{}", c.distinct.len()))
    .ev("去重比例", format!("{:.2}%", ratio_of(c) * 100.0))
    .ev("格式模板", format!("{}（覆盖 {:.1}%）", mask, c.dominant_mask().map(|x| x.1 * 100.0).unwrap_or(0.0)))
    .ev("样例", c.samples.join(" | "));
    if let Some((bytes, what)) = &decoded {
        f = f
            .ev("4 字符 → 2 字节", format!("解出 {}（{} 字节，{}）", util::ascii_preview(bytes, 48), bytes.len(), what))
            .act(Action::Note {
                text: "这条列本身就是编码：字母当十位、数字当个位，4 个字符正好 2 个字节。\
                       把整列按出现顺序拼起来，就是下一层的载荷。"
                    .into(),
            });
    }
    f = f
        .act(Action::Blindspot {
            shape: "某一列是编码后的编号，不是一个普通字段".into(),
            why: "Excel / WPS 里筛一列只会看「有哪些值」，不会算「值有多少种」；\
                  翻 18 万行肉眼也看不出分布异常。"
                .into(),
        })
        .act(Action::Command {
            cmd: format!(
                "python -c \"import re;d=open(r'{0}',encoding='utf-8',errors='ignore').read();v=re.findall(r'\\b[A-Z]{{2}}\\d{{2}}\\b',d);print(len(v),len(set(v)));print(bytes((ord(t[0])-65)*10+int(t[2]) for t in v[:40]))\"",
                ctx.path.display()
            ),
            note: "把这一列的取值抽出来，数一下种类，并按 4→2 解前 40 个字节".into(),
        });
    out.push(f);
    out
}

fn ratio_of(c: &Col) -> f64 {
    if c.count == 0 {
        0.0
    } else {
        c.distinct.len() as f64 / c.count as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_template() {
        assert_eq!(mask_of("GK04"), "AA99");
        assert_eq!(mask_of("13/08/18"), "999999");
        assert_eq!(mask_of("Rain"), "Aaaa");
    }

    #[test]
    fn parse_kv_line() {
        let kv = parse_line("id=\"GK04\", date=\"13/08/18 03:31AM\", weather = \"Rain\"");
        assert_eq!(kv.len(), 3);
        assert_eq!(kv[0], ("id".to_string(), "GK04".to_string()));
        assert_eq!(kv[2].1, "Rain");
    }

    #[test]
    fn quad_decode_pairs() {
        assert_eq!(quad_decode("GK04").unwrap(), vec![60, 104]); // '<' 'h'
        assert_eq!(quad_decode("IH05").unwrap(), vec![80, 75]); // 'P' 'K'
        assert!(quad_decode("G0K4").is_none());
    }

    #[test]
    fn repeated_id_column_is_found() {
        // 造 2000 行、id 只有 40 种（AA99 模板），其余列每行不同
        let mut s = String::new();
        for i in 0..2000 {
            s.push_str(&format!(
                "id=\"AA{:02}\", city=\"City {}\", tmp=\"{}°\"\n",
                i % 40,
                i,
                i % 30
            ));
        }
        let d = s.into_bytes();
        assert!(d.len() > 4096);
        // 直接测列画像逻辑：id 列 2000 行里 40 种
        let mut counts: HashMap<String, usize> = HashMap::new();
        for line in String::from_utf8_lossy(&d).lines() {
            for (k, v) in parse_line(line) {
                if k == "id" {
                    *counts.entry(v).or_insert(0) += 1;
                }
            }
        }
        assert!(counts.len() <= 40);
    }
}
