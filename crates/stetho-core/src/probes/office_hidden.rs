//! Office 文档（docx / xlsx / pptx）里的「看不见的内容」。
//!
//! 一类是 Word 的隐藏文字：`<w:vanish/>`（隐藏属性）或白色字体（与背景同色）。
//! 这些字还在文本层里，Ctrl+A 全选或改字体颜色就能看到——人眼直接看不到，所以常被拿来藏 flag。
//! 一类是 Excel 的隐藏工作表 / 隐藏行列：数据还在，界面上不显示。
//!
//! 只读 OOXML（zip + XML）；.doc/.xls 这类老 OLE 格式不在这里处理。
//! 不猜答案：只把「哪些字是隐藏的 / 哪个表是隐藏的」摆出来。

use crate::ctx::FileCtx;
use crate::descend;
use crate::model::{Bucket, Finding, Severity};
use crate::util;

const MAX_TEXT: usize = 200;

fn extract_wt(run: &str) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while let Some(p) = run[i..].find("<w:t") {
        let s = i + p;
        // <w:t> / <w:t xml:space="preserve">
        let Some(gt) = run[s..].find('>') else { break };
        let content_start = s + gt + 1;
        let Some(close) = run[content_start..].find("</w:t>") else { break };
        out.push_str(&run[content_start..content_start + close]);
        i = content_start + close + 6;
    }
    out
}

/// 从 document.xml / header*.xml 里找隐藏文字 run
fn hidden_runs(xml: &str) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(p) = xml[i..].find("<w:r") {
        let start = i + p;
        let after = xml.as_bytes().get(start + 4).copied();
        // 只认 <w:r> / <w:r …>，不认 <w:rPr>、<w:rFonts>
        if !matches!(after, Some(b'>') | Some(b' ') | Some(b'/')) {
            i = start + 4;
            continue;
        }
        let Some(cp) = xml[start..].find("</w:r>") else { break };
        let end = start + cp;
        let run = &xml[start..end];
        let vanish = run.contains("<w:vanish")
            && !run.contains("w:vanish w:val=\"0\"")
            && !run.contains("w:vanish w:val=\"false\"");
        let white = run.contains("w:color w:val=\"FFFFFF\"")
            || run.contains("w:color w:val=\"ffffff\"")
            || run.contains("w:themeColor=\"background1\"");
        if vanish || white {
            let text = extract_wt(run);
            if !text.trim().is_empty() {
                out.push((
                    text,
                    if vanish { "隐藏属性 w:vanish" } else { "白色字体（与底色相同）" },
                ));
            }
        }
        i = end + 6;
    }
    out
}

fn attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let p = xml.find(tag)?;
    let rest = &xml[p..];
    let a = rest.find(attr)?;
    let after = &rest[a + attr.len()..];
    let q = after.find('"')?;
    let v = &after[q + 1..];
    let e = v.find('"')?;
    Some(v[..e].to_string())
}

fn run_docx(d: &[u8]) -> Vec<Finding> {
    let names = descend::zip_names(d);
    let mut parts: Vec<String> = names
        .iter()
        .filter(|n| {
            *n == "word/document.xml"
                || (n.starts_with("word/header") && n.ends_with(".xml"))
                || (n.starts_with("word/footer") && n.ends_with(".xml"))
                || *n == "word/footnotes.xml"
                || *n == "word/endnotes.xml"
        })
        .cloned()
        .collect();
    parts.sort();
    let mut found: Vec<(String, String, &'static str)> = Vec::new();
    for part in parts {
        let Some(bytes) = descend::zip_read_member(d, &part) else { continue };
        let xml = String::from_utf8_lossy(&bytes);
        for (text, why) in hidden_runs(&xml) {
            found.push((part.clone(), text, why));
        }
    }
    let mut out = Vec::new();
    if !found.is_empty() {
        let first = &found[0];
        let mut f = Finding::new(
            "office.hidden_text",
            "L5",
            Bucket::Blindspot,
            Severity::High,
            0.9,
            format!("Word 里有隐藏文字：{}", truncate(first.1.trim(), 60)),
        )
        .detail(
            "这些字带 <w:vanish/>（隐藏属性）或是白色字体——还在文本层里，人眼看不到。\
             常见的藏 flag 手法。工具把它们摘出来；要复核可以在 Word 里 Ctrl+A 全选改颜色。",
        )
        .ev("位置", first.0.clone())
        .ev("方式", first.2.to_string())
        .ev("隐藏文字", truncate(first.1.trim(), MAX_TEXT));
        if found.len() > 1 {
            f = f.ev(
                "其余",
                format!(
                    "另有 {} 段：{}",
                    found.len() - 1,
                    found
                        .iter()
                        .skip(1)
                        .take(5)
                        .map(|x| truncate(x.1.trim(), 40))
                        .collect::<Vec<_>>()
                        .join(" / ")
                ),
            );
        }
        out.push(f);
    }
    out
}

fn run_xlsx(d: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    // 隐藏工作表
    if let Some(wb) = descend::zip_read_member(d, "xl/workbook.xml") {
        let xml = String::from_utf8_lossy(&wb);
        let mut names = Vec::new();
        let mut i = 0usize;
        while let Some(p) = xml[i..].find("<sheet ") {
            let s = i + p;
            let Some(e) = xml[s..].find('>') else { break };
            let tag = &xml[s..=s + e];
            if tag.contains("state=\"hidden\"") || tag.contains("state=\"veryHidden\"") {
                if let Some(n) = attr(tag, "<sheet", "name") {
                    names.push(n);
                }
            }
            i = s + e + 1;
        }
        if !names.is_empty() {
            out.push(
                Finding::new(
                    "office.xlsx_hidden_sheet",
                    "L1",
                    Bucket::Blindspot,
                    Severity::High,
                    0.92,
                    format!("Excel 有 {} 个隐藏工作表：{}", names.len(), names.join("、")),
                )
                .detail(
                    "隐藏/veryHidden 工作表在界面里不显示，但 XML 里数据完整。\
                     解压后看 xl/workbook.xml 的 state 属性，或直接 7z 解出 xl/worksheets/*.xml。",
                )
                .ev("工作表", names.join("、")),
            );
        }
    }
    // 隐藏行 / 列
    let mut hidden_rows = 0usize;
    let mut hidden_cols = 0usize;
    let names = descend::zip_names(d);
    for n in &names {
        if !(n.starts_with("xl/worksheets/") && n.ends_with(".xml")) {
            continue;
        }
        let Some(b) = descend::zip_read_member(d, n) else { continue };
        let xml = String::from_utf8_lossy(&b);
        let mut i = 0usize;
        while let Some(p) = xml[i..].find("<row ") {
            let s = i + p;
            let Some(e) = xml[s..].find('>') else { break };
            if xml[s..=s + e].contains("hidden=\"1\"") {
                hidden_rows += 1;
            }
            i = s + e + 1;
        }
        let mut i = 0usize;
        while let Some(p) = xml[i..].find("<col ") {
            let s = i + p;
            let Some(e) = xml[s..].find('>') else { break };
            if xml[s..=s + e].contains("hidden=\"1\"") {
                hidden_cols += 1;
            }
            i = s + e + 1;
        }
    }
    if hidden_rows + hidden_cols > 0 {
        out.push(
            Finding::new(
                "office.xlsx_hidden_rows",
                "L1",
                Bucket::Blindspot,
                Severity::Medium,
                0.8,
                format!("Excel 有隐藏{}（行 {} / 列 {}）", if hidden_rows > 0 { "行" } else { "列" }, hidden_rows, hidden_cols),
            )
            .detail(
                "隐藏的行/列数据仍在 XML 里。解压后直接读对应 worksheet，或取消隐藏对照一遍。",
            )
            .ev("隐藏行", hidden_rows.to_string())
            .ev("隐藏列", hidden_cols.to_string()),
        );
    }
    out
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    // 注意：OOXML 的魔数是 ZIP，ctx.fmt_ext 会是 "zip"（扩展名可能被改过、也可能没有）。
    // 所以按包内成员判断是 docx 还是 xlsx，而不是看扩展名。
    let d = ctx.bytes();
    let names = descend::zip_names(d);
    let mut out = Vec::new();
    if names.iter().any(|n| n == "word/document.xml") {
        out.extend(run_docx(d));
    }
    if names.iter().any(|n| n == "xl/workbook.xml") {
        out.extend(run_xlsx(d));
    }
    out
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
    fn detects_vanish_and_white() {
        let xml = "<w:body><w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>flag{hidden}</w:t></w:r>\
                   <w:r><w:rPr><w:color w:val=\"FFFFFF\"/></w:rPr><w:t>secret</w:t></w:r></w:p></w:body>";
        let runs = hidden_runs(xml);
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].0, "flag{hidden}");
        assert_eq!(runs[1].0, "secret");
    }
}
