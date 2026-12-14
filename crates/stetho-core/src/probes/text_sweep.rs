//! 原始字节里的「字面文本」扫描：flag 形态的字符串、PEM 密钥块。
//!
//! 为什么单独一层：很多题根本不走算法隐写，只是把一段文本塞进图片像素、容器尾部、
//! 自定义块、或者解包后的某个文件里。之前的探针只检查「预期位置」——没触发尾随阈值、
//! 不是已知签名、不在 LSB 上，于是整条信息就漏掉了。
//!
//! 这一层只认两种几乎不会误报的形态：
//!   - `前缀{内容}`：字母数字前缀 + 花括号内容（flag{...} / FSCTF{...} / NSSCTF{...} …）
//!   - PEM 块：`-----BEGIN xxx-----`（私钥 / 证书，CTF 里常见的「图里放了把钥匙」）
//!
//! 不是答案解码器：hex/base64/倒序这些仍然只指路，不在这里做。

use crate::ctx::FileCtx;
use crate::model::{Bucket, Finding, Severity};
use crate::util;

const MAX_FINDINGS: usize = 4;
const RUN_MIN: usize = 8;

fn is_printable(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}

/// 在可打印串里找 `token{content}` 形态；token 2..=24 个字母数字下划线，内容不含空白
fn find_flag_like(run: &[u8]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < run.len() {
        if run[i] != b'{' {
            i += 1;
            continue;
        }
        // 往前收 token
        let mut s = i;
        while s > 0 && (run[s - 1].is_ascii_alphanumeric() || run[s - 1] == b'_' || run[s - 1] == b'-')
            && i - s < 24
        {
            s -= 1;
        }
        let token = &run[s..i];
        // token 可以以数字开头（例如 %00xaflag{...}）：只要其中至少有 2 个字母就算；
        // 但长度限制在 2..=20 —— flag 前缀不会长到几十个字符。
        if token.len() < 2
            || token.len() > 20
            || token.iter().filter(|c| c.is_ascii_alphabetic()).count() < 2
        {
            i += 1;
            continue;
        }
        // 常量黑名单：代码里的 `else{`、`try{` 之类
        let low = String::from_utf8_lossy(token).to_ascii_lowercase();
        const SKIP: &[&str] = &[
            "else", "try", "do", "finally", "catch", "switch", "function", "class",
            "struct", "enum", "begin", "end", "if", "for", "while", "match", "macro",
        ];
        if SKIP.contains(&low.as_str()) {
            i += 1;
            continue;
        }
        // 往后找 }
        let mut j = i + 1;
        let mut ok = true;
        while j < run.len() && run[j] != b'}' {
            if !is_printable(run[j]) || j - i > 128 {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok && j < run.len() && j > i + 1 {
            let content = &run[i + 1..j];
            // 内容要像一段载荷，而不是空串/纯标点：
            //   4..=128 个字符、字母数字占比 >= 一半、且不含奇怪符号
            //  （随机像素数据里凑出来的 "Ax~B~|@" 这种要挡掉）
            let alnum = content.iter().filter(|c| c.is_ascii_alphanumeric()).count();
            const EXTRA: &[u8] = b"_-@!? .,:;#$%^&*+=/";
            let clean = content
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || EXTRA.contains(c));
            if (4..=128).contains(&content.len()) && alnum * 2 >= content.len() && clean {
                let mut cand = token.to_vec();
                cand.push(b'{');
                cand.extend_from_slice(content);
                cand.push(b'}');
                out.push((s, String::from_utf8_lossy(&cand).to_string()));
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

pub fn scan(d: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut runs: Vec<(usize, usize)> = Vec::new();
    while i < d.len() {
        if is_printable(d[i]) || d[i] == b'\n' || d[i] == b'\r' || d[i] == b'\t' {
            let s = i;
            while i < d.len() && (is_printable(d[i]) || d[i] == b'\n' || d[i] == b'\r' || d[i] == b'\t') {
                i += 1;
            }
            if i - s >= RUN_MIN {
                runs.push((s, i));
            }
        } else {
            i += 1;
        }
    }
    // 字面 flag
    let mut seen: Vec<String> = Vec::new();
    'runs: for (s, e) in &runs {
        let run = &d[*s..*e];
        for (off, text) in find_flag_like(run) {
            if seen.iter().any(|x| x == &text) {
                continue;
            }
            seen.push(text.clone());
            let abs = *s + off;
            out.push(
                Finding::new(
                    "text.flag_literal",
                    "L0",
                    Bucket::Blindspot,
                    Severity::High,
                    0.9,
                    format!("文件里有字面 flag 文本：{}", truncate(&text, 70)),
                )
                .detail(
                    "原始字节里直接出现了一段「前缀{内容}」形态的字符串。\
                     它不在任何标准的隐写位置（LSB/尾部/元数据）上，之前的规则只看「预期位置」，\
                     所以这类「把文本直接塞进像素/块里」的题会漏。",
                )
                .ev("偏移", format!("0x{:X}", abs))
                .ev("原文", util::ascii_preview(&d[abs.saturating_sub(16)..(*e).min(abs + 160)], 160)),
            );
            if out.len() >= MAX_FINDINGS {
                break 'runs;
            }
        }
    }
    // UTF-16LE 文本（.doc / .xls 的正文、Windows 字符串）：ASCII 字符后跟 0x00
    for align in [0usize, 1usize] {
        let mut k = align;
        while k + 1 < d.len() {
            if d[k + 1] == 0 && is_printable(d[k]) {
                let start = k;
                let mut txt = Vec::new();
                while k + 1 < d.len() && d[k + 1] == 0 && is_printable(d[k]) {
                    txt.push(d[k]);
                    k += 2;
                }
                if txt.len() >= RUN_MIN {
                    let run = String::from_utf8_lossy(&txt).to_string();
                    for (_, t) in find_flag_like(run.as_bytes()) {
                        if seen.iter().any(|x| x == &t) {
                            continue;
                        }
                        seen.push(t.clone());
                        out.push(
                            Finding::new(
                                "text.flag_literal",
                                "L0",
                                Bucket::Blindspot,
                                Severity::High,
                                0.88,
                                format!("文件里有字面 flag 文本（UTF-16LE）：{}", truncate(&t, 70)),
                            )
                            .detail(
                                "Word/Excel 老格式（.doc/.xls）的正文是 UTF-16LE，ASCII 字符后面跟着 0x00，\
                                 按普通字符串扫会看不到。这里按 UTF-16LE 解出来再找一次。",
                            )
                            .ev("偏移", format!("0x{:X}", start))
                            .ev("编码", "UTF-16LE".to_string())
                            .ev("原文", util::ascii_preview(run.as_bytes(), 160)),
                        );
                        if out.len() >= MAX_FINDINGS {
                            break;
                        }
                    }
                }
            } else {
                k += 2;
            }
            if out.len() >= MAX_FINDINGS {
                break;
            }
        }
        if out.len() >= MAX_FINDINGS {
            break;
        }
    }
    // PEM 块
    let text = String::from_utf8_lossy(d);
    let mut search = 0usize;
    while out.len() < MAX_FINDINGS {
        let Some(pos) = text[search..].find("-----BEGIN ") else { break };
        let abs = search + pos;
        let rest = &text[abs..];
        // 跳过开头的 "-----BEGIN "，别再匹配到前 5 个横线
        let Some(nl) = rest[11..].find("-----") else { break };
        let kind = rest[..11 + nl + 5].to_string();
        if kind.len() <= 64 {
            out.push(
                Finding::new(
                    "text.pem_key",
                    "L0",
                    Bucket::Blindspot,
                    Severity::High,
                    0.88,
                    format!("文件里有明文密钥块：{}", kind),
                )
                .detail(
                    "PEM 块（-----BEGIN …-----）是证书/私钥的标准文本格式。\
                     图片像素、容器尾部、压缩包里出现它，通常意味着「找到钥匙」，\
                     下一步是把它切出来保存成 .pem，再看同目录还有没有密文。",
                )
                .ev("偏移", format!("0x{:X}", abs))
                .ev("开头", util::ascii_preview(&d[abs..(abs + 96).min(d.len())], 96)),
            );
        }
        search = abs + 11;
        if search >= text.len() {
            break;
        }
    }
    out
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    scan(ctx.bytes())
}

fn truncate(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        format!("{}…", t)
    } else {
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_flag_found() {
        let d = b"junk flag{i_am_fl@g} junk";
        let f = scan(d);
        assert!(f.iter().any(|x| x.id == "text.flag_literal"));
    }

    #[test]
    fn pem_found() {
        let d = b"\x00\x01-----BEGIN RSA PRIVATE KEY-----\r\nMIIE...\r\n-----END RSA PRIVATE KEY-----\x00";
        let f = scan(d);
        assert!(f.iter().any(|x| x.id == "text.pem_key"));
    }

    #[test]
    fn utf16_flag_found() {
        let mut d = vec![0u8; 4];
        for c in b"flag{utf16_hidden}" {
            d.push(*c);
            d.push(0);
        }
        let f = scan(&d);
        assert!(f.iter().any(|x| x.id == "text.flag_literal"));
    }

    #[test]
    fn random_braces_are_not_flag() {
        let d = b"p8m{Ax~B~|@} qojsqkvrlwokvplwqmxsozrq{sr|sr|ts}";
        let f = scan(d);
        assert!(!f.iter().any(|x| x.id == "text.flag_literal"));
    }

    #[test]
    fn code_keywords_not_flag() {
        let d = b"if (x) { y(); } else { z(); }";
        let f = scan(d);
        assert!(!f.iter().any(|x| x.id == "text.flag_literal"));
    }
}
