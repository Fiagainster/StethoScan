//! 提示驱动：把题面里的一句话变成算法候选。
//!
//! 隐写题有一半的决定性信息在题面里：「像素组大小为 2」「加密过程中没有使用密钥」
//! 「只是一个时间问题」「三元深奥语言」。人读到这些词会想起某个算法，这一层让工具也
//! 能 —— 规则表在 `rules/hints_kb.toml`，加一条不用重新编译。
//!
//! 这里刻意不做「自然语言理解」：只做关键词 × 文件类型的加权匹配，并在报告里
//! 把「匹配了哪几个词」列出来，让用户自己能判断这条建议值不值得信。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Exclusion, Finding, Severity};
use crate::rules::find_file;
use serde::Deserialize;

const BUILTIN: &str = include_str!("../../../rules/hints_kb.toml");

#[derive(Deserialize, Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub strong: Vec<String>,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub params: String,
}

#[derive(Deserialize, Default)]
struct Kb {
    #[serde(default)]
    rule: Vec<Rule>,
}

pub fn load() -> Vec<Rule> {
    let text = find_file("hints_kb.toml")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_else(|| BUILTIN.to_string());
    toml::from_str::<Kb>(&text).map(|k| k.rule).unwrap_or_default()
}

/// 文件大类：image / audio / text / binary / other
pub fn kind_of(ctx: &FileCtx) -> &'static str {
    match ctx.fmt_ext.as_str() {
        "png" | "jpg" | "gif" | "bmp" | "tiff" | "webp" | "ppm" | "pgm" => "image",
        "wav" | "mp3" | "flac" | "ogg" | "m4a" | "aiff" | "mp4" | "avi" | "mkv" => "audio",
        "elf" | "exe" => "binary",
        "txt" => "text",
        _ if ctx.format == "TEXT" => "text",
        _ => "other",
    }
}

struct Hit {
    rule: Rule,
    score: i32,
    matched: Vec<String>,
}

fn rank(text: &str, kind: &str) -> Vec<Hit> {
    let t = text.to_lowercase();
    let mut hits = Vec::new();
    for r in load() {
        let mut matched = Vec::new();
        let mut score = 0i32;
        for k in &r.keywords {
            if !k.is_empty() && t.contains(&k.to_lowercase()) {
                matched.push(k.clone());
                score += 1;
            }
        }
        for k in &r.strong {
            if !k.is_empty() && t.contains(&k.to_lowercase()) {
                matched.push(format!("{}（强）", k));
                score += 2;
            }
        }
        if matched.is_empty() {
            continue;
        }
        // 文件类型对不上：降权但保留（提示可能讲的是「下一步」）
        if !r.kind.is_empty() && r.kind != "any" && r.kind != kind {
            score -= 2;
        }
        if score >= 2 {
            hits.push(Hit { rule: r, score, matched });
        }
    }
    hits.sort_by(|a, b| b.score.cmp(&a.score).then(a.rule.id.cmp(&b.rule.id)));
    hits
}

/// 从题面里抠出「消息大小 N 字符/字节」这类数字
fn message_len(text: &str) -> Option<usize> {
    let chars: Vec<char> = text.chars().collect();
    let units = ["个字符", "字符", "个字节", "字节", "characters", "char", "bytes", "byte"];
    for i in 8..chars.len() {
        for u in units {
            let ul: Vec<char> = u.chars().collect();
            if i + ul.len() <= chars.len() && chars[i..i + ul.len()] == ul[..] {
                // 往前找数字
                let mut j = i;
                while j > 0 && chars[j - 1].is_whitespace() {
                    j -= 1;
                }
                let end = j;
                while j > 0 && chars[j - 1].is_ascii_digit() {
                    j -= 1;
                }
                if j < end {
                    let s: String = chars[j..end].iter().collect();
                    if let Ok(n) = s.parse::<usize>() {
                        if (4..=10_000_000).contains(&n) {
                            return Some(n);
                        }
                    }
                }
            }
        }
    }
    None
}

fn capacity(ctx: &FileCtx, n: usize) -> Option<Vec<(String, usize)>> {
    let img = ctx.img.as_ref()?;
    let px = img.w * img.h;
    let mut v = Vec::new();
    v.push(("LSB（RGB 三通道，1 bit/通道）".to_string(), px * 3 / 8));
    v.push(("PIT（指示通道 + 两个数据通道，约 2 bit/像素）".to_string(), px * 2 / 8));
    for n_px in [2usize, 3, 4] {
        let groups = (img.w / n_px) * img.h;
        // 每 3 个 (2n+1) 进制数字 = 1 个字符；按字符算容量
        v.push((format!("EMD n={}（每组一个 {} 进制数字）", n_px, 2 * n_px + 1), groups / 3));
    }
    v.push(("PVD（按差值档位，约 2 bit/像素起）".to_string(), px * 2 / 8));
    // 过滤出装得下的，按余量排序
    let mut fits: Vec<(String, usize)> = v.into_iter().filter(|(_, c)| *c >= n).collect();
    fits.sort_by_key(|(_, c)| *c);
    Some(fits)
}

pub fn apply(ctx: &FileCtx, text: &str, findings: &mut Vec<Finding>, excl: &mut Vec<Exclusion>) {
    let kind = kind_of(ctx);
    let t = text.to_lowercase();

    // 提示里明确排掉的，直接写进「已排除」——这比多报一条更有用
    let no_key = ["无密钥", "没有使用密钥", "没有密钥", "不置乱", "no key", "未使用密钥"]
        .iter()
        .any(|k| t.contains(k));
    if no_key {
        excl.push(Exclusion::new(
            "需要口令/密钥的隐写（steghide、JPHide、加密压缩包）",
            "题面明确说「没有使用密钥」，这一类可以先跳过。注意：尾随数据里出现加密压缩包是容器层，不等于本题的隐写层用了密钥。",
        ));
    }
    if t.contains("灰度") {
        excl.push(Exclusion::new(
            "RGB 三通道类算法（PIT、三通道 LSB）",
            "题面说是灰度图：一个像素只有一个值，「一个通道当指示器」的前提不成立。",
        ));
    }

    let hits = rank(text, kind);
    if hits.is_empty() {
        findings.push(
            Finding::new(
                "hint.no_match",
                "L6",
                Bucket::Visual,
                Severity::Info,
                0.6,
                "题面提示没有匹配到已知算法",
            )
            .detail(
                "规则表里没有命中。这不代表提示没用——也可能是描述太泛。\
                 值得自己追问三件事：消息大概多大？有没有密钥？分组/取样是怎么规定的？\
                 这三条几乎决定了算法族。",
            ),
        );
    } else {
        let mut f = Finding::new(
            "hint.match",
            "L6",
            Bucket::Tool,
            Severity::High,
            (0.55 + 0.1 * hits.len().min(4) as f32).min(0.9),
            format!(
                "题面提示指向：{}（匹配 {} 个词）",
                hits[0].rule.name,
                hits[0].matched.len()
            ),
        )
        .detail(format!(
            "{}\n\n参数：{}\n\n注意：这是「按提示该先试哪个」，不是结论；文件本身的证据优先。",
            hits[0].rule.why, hits[0].rule.params
        ))
        .ev("命中关键词", hits[0].matched.join("、"))
        .ev("规则", hits[0].rule.id.clone())
        .ev("文件类型", format!("{}（规则要求 {}）", kind, if hits[0].rule.kind.is_empty() { "any" } else { &hits[0].rule.kind }));
        for h in hits.iter().skip(1).take(2) {
            f = f.ev(
                format!("备选：{}", h.rule.name),
                format!("{}｜{}", h.matched.join("、"), h.rule.params),
            );
        }
        f = f.act(Action::Note {
            text: if hits[0].rule.kind == "image" && kind == "image" {
                "像素类盲扫（LSB 384 组 / 步长 / PIT / PVD / EMD）会自动跑，先看「命中」里有没有它。"
                    .into()
            } else {
                format!("按 {} 的参数方向手工或外部工具走。", hits[0].rule.name)
            },
        });
        findings.push(f);
    }

    // 消息长度 → 反推算法族
    if let Some(n) = message_len(text) {
        if let Some(fits) = capacity(ctx, n) {
            let mut f = Finding::new(
                "hint.capacity",
                "L6",
                Bucket::Visual,
                Severity::Medium,
                0.8,
                format!("题面说消息约 {} 字节：{} 种算法装得下", n, fits.len()),
            )
            .detail(
                "容量是硬约束：装不下就不可能是它。反过来，如果只有一两种算法刚好装得下，\
                 那就基本能锁定。下面是按这张图的尺寸算的（每字符按 1 字节估）。",
            )
            .ev("题面消息长度", format!("{}", n))
            .ev("图片尺寸", {
                let img = ctx.img.as_ref().unwrap();
                format!("{}×{}", img.w, img.h)
            });
            for (name, cap) in fits.iter().take(5) {
                f = f.ev(name.clone(), format!("约 {} 字节", cap));
            }
            findings.push(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_kb_parses() {
        let rules = load();
        assert!(rules.len() >= 18, "规则表至少 18 条：{}", rules.len());
        assert!(rules.iter().any(|r| r.id == "emd"));
    }

    #[test]
    fn emd_hint_matches() {
        let text = "像素组大小为 2；隐藏消息的大小为 892 个字符；图像必须按 x 轴依次分成包含 2 个像素的组；加密过程中没有使用密钥";
        let hits = rank(text, "image");
        assert!(!hits.is_empty());
        assert_eq!(hits[0].rule.id, "emd", "最高分应当是 EMD，实际 {:?}", hits.iter().map(|h| (&h.rule.id, h.score)).collect::<Vec<_>>());
    }

    #[test]
    fn whitespace_hint_matches() {
        let hits = rank("这是一段三元深奥语言，请运行它", "text");
        assert!(hits.iter().any(|h| h.rule.id == "whitespace"));
    }

    #[test]
    fn message_len_is_parsed() {
        assert_eq!(message_len("隐藏消息的大小为 892 个字符。"), Some(892));
        assert_eq!(message_len("the message is 1024 bytes long"), Some(1024));
        assert_eq!(message_len("没有数字"), None);
    }

    #[test]
    fn kind_mismatch_is_penalized() {
        let img = rank("频谱图里写着字", "image");
        let aud = rank("频谱图里写着字", "audio");
        let s_img = img.first().map(|h| h.score).unwrap_or(0);
        let s_aud = aud.first().map(|h| h.score).unwrap_or(0);
        assert!(s_aud > s_img, "音频提示在图片文件上应当降权");
    }
}
