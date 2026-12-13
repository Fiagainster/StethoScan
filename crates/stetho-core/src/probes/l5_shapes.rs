//! L5：文本「形状」解码。整段看起来像某种编码的文本，给形状判定和一条复现命令。
//!
//! 三个方向：九键 Multi-Tap、十进制 ASCII 码、`AA00` 四字符令牌。
//! 只做判定与最小解码验证——把「像编码」变成「按这个规则读得出文本」，不做提取。
//! 不引 regex：令牌扫描是手写的单遍字节扫描，只看前 2 MB，凑够令牌数就停。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};

/// 只看文本前 2 MB：形状判定依赖开头，没必要把大文件全扫一遍。
const SCAN_LIMIT: usize = 2 << 20;
/// `AA00` 令牌的判定门槛。20 个已经是正文里几乎不会出现的重复结构。
const QUAD_MIN: usize = 20;

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    // 只处理文本类：魔数判成 TEXT，或规范扩展名是 txt/unknown
    if !(ctx.format == "TEXT" || matches!(ctx.fmt_ext.as_str(), "txt" | "unknown")) {
        return out;
    }
    let d = ctx.bytes();
    let limit = d.len().min(SCAN_LIMIT);
    let text = String::from_utf8_lossy(&d[..limit]).to_string();
    if text.is_empty() {
        return out;
    }
    if let Some(f) = multitap_finding(ctx, &text) {
        out.push(f);
    }
    if let Some(f) = digit_ascii_finding(ctx, &text) {
        out.push(f);
    }
    if let Some(f) = quad_ascii_finding(ctx, &text) {
        out.push(f);
    }
    out
}

// ---------------- 九键 Multi-Tap ----------------

/// 键位 2..9 对应的字母。n 次按键取第 n 个（1 起）。
const KEYPAD: [&str; 10] = ["", "", "ABC", "DEF", "GHI", "JKL", "MNO", "PQRS", "TUV", "WXYZ"];

fn multitap_decode(seg: &str) -> Option<char> {
    let b = seg.as_bytes();
    let first = *b.first()?;
    // 一段必须是同一个键重复 1~4 次；"23" 这种是两段，不该出现
    if b.len() > 4 || !b.iter().all(|&c| c == first) {
        return None;
    }
    let d = (first as char).to_digit(10)? as usize;
    if !(2..=9).contains(&d) {
        return None;
    }
    // 超过该键的字母数（比如 2 按 4 次）就算不上编码
    KEYPAD[d].chars().nth(b.len() - 1)
}

/// 整段只有键位和分隔符时，按九键解成一个词。返回 (词, 段数)。
/// 任何一段不是「同一键重复 1..4 次」就当正文，不猜。
fn multitap(s: &str) -> Option<(String, usize)> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    // 允许的字符只有 2-9 和分隔符 -/空白；混进一个别的字符就按正文处理
    if !t.chars().all(|c| matches!(c, '2'..='9' | '-' | ' ' | '\t' | '\r' | '\n')) {
        return None;
    }
    let segs: Vec<&str> = t
        .split(|c: char| c == '-' || c.is_whitespace())
        .filter(|x| !x.is_empty())
        .collect();
    if segs.len() < 6 {
        return None;
    }
    let mut word = String::with_capacity(segs.len());
    for seg in &segs {
        word.push(multitap_decode(seg)?);
    }
    Some((word, segs.len()))
}

fn multitap_finding(ctx: &FileCtx, text: &str) -> Option<Finding> {
    let (word, segs) = multitap(text)?;
    let shown: String = word.chars().take(40).collect();
    let mut title_word: String = word.chars().take(24).collect();
    if word.chars().count() > 24 {
        title_word.push('…');
    }
    let raw: String = text.trim().chars().take(40).collect();
    let cmd = format!(
        "python -c \"m={{'2':'ABC','3':'DEF','4':'GHI','5':'JKL','6':'MNO','7':'PQRS','8':'TUV','9':'WXYZ'}};t=open(r'{path}',encoding='utf-8',errors='ignore').read().strip().replace('-',' ');print(''.join(m[s[0]][len(s)-1] for s in t.split()))\"",
        path = ctx.path.display()
    );
    Some(
        Finding::new(
            "text.multitap",
            "L5",
            Bucket::Blindspot,
            Severity::High,
            0.75,
            format!("像 Multi-Tap 九键编码：解出 {}", title_word),
        )
        .detail(format!(
            "整段去掉分隔符后只剩 2-9 这些键位，{} 段都是「同一个键重复按」的形状，按旧式手机九键正好读成一个词。正文不会长成按键序列，这是编码的外壳。",
            segs
        ))
        .ev("解出的字符串", shown)
        .ev("原串前 40 字符", raw)
        .ev("段数", format!("{}", segs))
        .act(Action::Command {
            cmd,
            note: "为什么这是编码而不是正文：整段没有任何句子成分，只有键位和分隔符；按段取字母就能读成词。".into(),
        }),
    )
}

// ---------------- 十进制 ASCII 码 ----------------

/// 一次成功读法。
struct DigitRead {
    /// "2" / "3" / "2~3"
    width: &'static str,
    text: String,
    codes: usize,
}

fn decode_fixed(digits: &[u8], width: usize) -> Option<String> {
    let mut out = String::with_capacity(digits.len() / width);
    for ch in digits.chunks(width) {
        let mut v = 0u32;
        for &d in ch {
            v = v * 10 + d as u32;
        }
        // 全部落在 ASCII 可打印区才算按码读得通
        if !(32..=126).contains(&v) {
            return None;
        }
        out.push(v as u8 as char);
    }
    Some(out)
}

/// 2/3 位混合读法：三位可打印码只可能是 100~126，两位是 32~99。
/// 全程走得通才收，任何一位落不进这两个区间就判失败。
fn decode_mixed(digits: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut i = 0usize;
    while i < digits.len() {
        if i + 3 <= digits.len() {
            let v3 = digits[i] as u32 * 100 + digits[i + 1] as u32 * 10 + digits[i + 2] as u32;
            if (100..=126).contains(&v3) {
                out.push(v3 as u8 as char);
                i += 3;
                continue;
            }
        }
        if i + 2 <= digits.len() {
            let v2 = digits[i] as u32 * 10 + digits[i + 1] as u32;
            if (32..=99).contains(&v2) {
                out.push(v2 as u8 as char);
                i += 2;
                continue;
            }
        }
        return None;
    }
    Some(out)
}

/// 显式分隔的读法：每个空白分隔的组就是一个完整的 2~3 位码。
/// 码数下限放到 4：任务样本 "76 101 102 116" 只有 4 个码；它已经是 11 位数字，
/// 满足「整段 6 个以上数字」，而且每个码都显式分隔、全部可打印——这比连续数字串更可信，
/// 连续串仍卡 6 个码，免得把 65656565 这种短数字当文本。
fn decode_delimited(s: &str) -> Option<String> {
    let toks: Vec<&str> = s.split_whitespace().collect();
    if toks.len() < 4 {
        return None;
    }
    let mut out = String::with_capacity(toks.len());
    for t in &toks {
        if !(2..=3).contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u32 = t.parse().ok()?;
        if !(32..=126).contains(&v) {
            return None;
        }
        out.push(v as u8 as char);
    }
    Some(out)
}

/// 整段只有数字和空白时，按 2 位 / 3 位 / 2~3 位切 ASCII 码。
/// 连续数字串卡「码数 >= 6 且全部可打印」，所以 18320401 这种单个大数不会被误报
/// （按 2 位切第一组是 18，落在可打印区之外）；显式分隔的样本走 [`decode_delimited`]。
fn digit_ascii(s: &str) -> Option<DigitRead> {
    if !s.chars().all(|c| c.is_ascii_digit() || c.is_whitespace()) {
        return None;
    }
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if digits.len() < 6 {
        return None;
    }

    for width in [2usize, 3] {
        if digits.len() % width != 0 {
            continue;
        }
        let codes = digits.len() / width;
        if codes < 6 {
            continue;
        }
        if let Some(text) = decode_fixed(&digits, width) {
            return Some(DigitRead {
                width: if width == 2 { "2" } else { "3" },
                text,
                codes,
            });
        }
    }

    // 显式分隔的样本（如 "76 101 102 116"）总长不整除 2，也不整除 3
    if let Some(text) = decode_delimited(s) {
        let codes = text.chars().count();
        return Some(DigitRead { width: "2~3", text, codes });
    }

    // 连续数字的混合宽度：两位码 32~99、三位码 100~126，贪心读完
    let text = decode_mixed(&digits)?;
    let codes = text.chars().count();
    if codes < 6 {
        return None;
    }
    Some(DigitRead { width: "2~3", text, codes })
}

fn digit_ascii_finding(ctx: &FileCtx, text: &str) -> Option<Finding> {
    let r = digit_ascii(text)?;
    let shown: String = r.text.chars().take(40).collect();
    let cmd = if r.width == "2~3" {
        // 三位码 1[0-2][0-6] 优先，否则两位码 [3-9]\d，和上面的贪心规则一致
        format!(
            "python -c \"import re;t=open(r'{path}',encoding='utf-8',errors='ignore').read();d=re.sub(r'\\D','',t);print(re.sub(r'1[0-2][0-6]|[3-9]\\d',lambda m:chr(int(m.group())),d))\"",
            path = ctx.path.display()
        )
    } else {
        format!(
            "python -c \"import re;d=re.sub(r'\\D','',open(r'{path}',encoding='utf-8',errors='ignore').read());n={n};print(''.join(chr(int(d[i:i+n])) for i in range(0,len(d),n)))\"",
            path = ctx.path.display(),
            n = r.width
        )
    };
    Some(
        Finding::new(
            "text.digit_ascii",
            "L5",
            Bucket::Blindspot,
            Severity::High,
            0.75,
            format!("整段数字按每 {} 位 ASCII 读是文本", r.width),
        )
        .detail(format!(
            "整段只有数字和空白，按每 {} 位切出来的 {} 个码全部落在 32~126，连起来是可读文本。正文不会把整段话写成十进制码——这是编码，不是数字本身。",
            r.width, r.codes
        ))
        .ev("解出前 40 字符", shown)
        .ev("码数", format!("{}", r.codes))
        .act(Action::Command {
            cmd,
            note: "为什么这是编码而不是正文：全部码字同时落在可打印 ASCII 区，且码位之间没有数学关系；正文里的数字不会整段满足这个约束。".into(),
        }),
    )
}

// ---------------- AA00 四字符令牌 ----------------

struct QuadHit {
    /// 拼出来的字节（凑够 20 个令牌就停，最多 40 字节）
    bytes: Vec<u8>,
    tokens: usize,
}

/// 手写扫描 `[A-Z]{2}\d{2}`：前两位字母各当十位（A=0），后两位数字各当个位，
/// 一个令牌还原 2 个字节。凑够 20 个就停，扫描量封顶。
fn quad_ascii(s: &str) -> Option<QuadHit> {
    let b = s.as_bytes();
    let n = b.len().min(SCAN_LIMIT);
    let mut bytes = Vec::with_capacity(QUAD_MIN * 2);
    let mut tokens = 0usize;
    let mut i = 0usize;
    while i + 3 < n {
        let (c0, c1, c2, c3) = (b[i], b[i + 1], b[i + 2], b[i + 3]);
        if c0.is_ascii_uppercase()
            && c1.is_ascii_uppercase()
            && c2.is_ascii_digit()
            && c3.is_ascii_digit()
        {
            let v0 = (c0 - b'A') as u16 * 10 + (c2 - b'0') as u16;
            let v1 = (c1 - b'A') as u16 * 10 + (c3 - b'0') as u16;
            // 'Z' + 个位 6~9 会超过 255，按低 8 位取（与 int(x) & 0xFF 一致）
            bytes.push((v0 & 0xFF) as u8);
            bytes.push((v1 & 0xFF) as u8);
            tokens += 1;
            if tokens >= QUAD_MIN {
                break;
            }
            i += 4; // 令牌是 4 字符对齐的，不重叠
        } else {
            i += 1;
        }
    }
    if tokens < QUAD_MIN {
        return None;
    }
    // 前几个字节落在可打印区，或对上常见文件头 → 是按字节打包的文本/载荷
    let head = &bytes[..bytes.len().min(8)];
    let printable = !head.is_empty() && head.iter().all(|&x| (32..=126).contains(&x));
    let magic = bytes.starts_with(b"PK")
        || bytes.starts_with(b"%PDF")
        || bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(b"\xff\xd8");
    if !(printable || magic) {
        return None;
    }
    Some(QuadHit { bytes, tokens })
}

fn quad_ascii_finding(ctx: &FileCtx, text: &str) -> Option<Finding> {
    let hit = quad_ascii(text)?;
    let shown: String = hit
        .bytes
        .iter()
        .take(24)
        .map(|&b| if (32..=126).contains(&b) { b as char } else { '.' })
        .collect();
    let cmd = format!(
        "python -c \"import re;t=open(r'{path}',encoding='utf-8',errors='ignore').read()[:2097152];m=re.findall(r'([A-Z])([A-Z])(\\d)(\\d)',t);d=b''.join(bytes((((ord(c[0])-65)*10+int(c[2]))&255,((ord(c[1])-65)*10+int(c[3]))&255)) for c in m);print(d[:24])\"",
        path = ctx.path.display()
    );
    Some(
        Finding::new(
            "text.quad_ascii",
            "L5",
            Bucket::Blindspot,
            Severity::High,
            0.75,
            "形如 AA00 的令牌像 4 字符 → 2 字节编码",
        )
        .detail(format!(
            "文本里反复出现「两个大写字母 + 两个数字」的四字令牌（至少 {} 个）：字母当十位（A=0），数字当个位，一个令牌刚好还原 2 个字节。正文不会成规模长成这个形状；令牌的字母只覆盖 0~25、数字只覆盖 0~9，四字符精确对应 2 字节，是刻意做的低熵外壳。",
            hit.tokens
        ))
        .ev("拼出的前 24 字节", shown)
        .ev("命中令牌数", format!("≥ {}", hit.tokens))
        .act(Action::Command {
            cmd,
            note: "为什么这是编码而不是正文：四字符精确对应 2 个字节，普通文本不会连续几十次凑出这种令牌；读出的开头还是可打印文本或文件头。".into(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multitap_decodes_cellphone() {
        let (word, segs) = multitap("222-33-555-555-7-44-666-66-33").expect("应识别九键编码");
        assert_eq!(word, "CELLPHONE");
        assert_eq!(segs, 9);
        // 正文不该被当成按键序列
        assert!(multitap("这是一段普通说明文字").is_none());
    }

    #[test]
    fn digit_ascii_decodes_to_text() {
        // 任务样本：76 101 102 116 = "Left"，4 个码，每个都显式分隔
        let r = digit_ascii("76 101 102 116").expect("应识别十进制 ASCII 码");
        assert_eq!(r.text, "Left");
        assert_eq!(r.width, "2~3");
        assert_eq!(r.codes, 4);
    }

    /// 单个大数不该被误报：18320401 按 2 位切第一组是 18，不落在可打印区
    #[test]
    fn digit_ascii_ignores_single_number() {
        assert!(digit_ascii("18320401").is_none());
        assert!(digit_ascii("2024 2025 2026").is_none());
        // 连续串仍卡 6 个码：4 个 "65" 不报
        assert!(digit_ascii("65656565").is_none());
    }

    /// 连续数字的固定宽度读法：18 位 → 每 3 位 6 个码
    #[test]
    fn digit_ascii_fixed_width_stream() {
        let r = digit_ascii("076101102116032076").expect("每 3 位读");
        assert_eq!(r.text, "Left L");
        assert_eq!(r.width, "3");
        assert_eq!(r.codes, 6);
    }

    /// 把明文按「字母=十位、数字=个位」拆成 AA00 令牌，验证扫描与还原
    #[test]
    fn quad_ascii_tokens_decode_to_bytes() {
        fn enc(plain: &[u8]) -> String {
            let mut out = String::new();
            for pair in plain.chunks(2) {
                let b0 = pair[0];
                let b1 = *pair.get(1).unwrap_or(&b0);
                out.push((b'A' + b0 / 10) as char);
                out.push((b'A' + b1 / 10) as char);
                out.push((b'0' + b0 % 10) as char);
                out.push((b'0' + b1 % 10) as char);
            }
            out
        }
        let plain = b"Quad ascii hides this whole text payload inside";
        let encoded = enc(plain);
        assert_eq!(encoded.len(), 24 * 4, "47 字节 → 24 个令牌");

        let hit = quad_ascii(&encoded).expect("应识别 4 字符 → 2 字节令牌");
        assert_eq!(hit.tokens, QUAD_MIN, "凑够 20 个就停");
        assert_eq!(&hit.bytes[..40], &plain[..40]);
        // 正文里的零散令牌不够门槛
        assert!(quad_ascii("只有 AA00 一个令牌，不算形状").is_none());
    }
}
