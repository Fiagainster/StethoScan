//! 报告导出：Markdown / JSON。

use crate::model::{Action, Bucket, Report};
use crate::util;

pub fn to_markdown(r: &Report) -> String {
    let mut s = String::new();
    let name = std::path::Path::new(&r.info.path)
        .file_name()
        .map(|x| x.to_string_lossy().to_string())
        .unwrap_or_else(|| r.info.path.clone());

    s.push_str(&format!("# {} 分诊报告\n\n", name));
    s.push_str(&format!(
        "真实类型：{} ｜ 大小：{}（{} 字节） ｜ 整体熵：{:.3} ｜ 耗时：{} ms\n\n",
        r.info.format,
        util::human_size(r.info.size),
        r.info.size,
        r.info.entropy,
        r.elapsed_ms
    ));
    if let (Some(w), Some(h)) = (r.info.width, r.info.height) {
        s.push_str(&format!("尺寸：{}×{} ｜ SHA-256：{}\n\n", w, h, &r.info.sha256[..r.info.sha256.len().min(32)]));
    } else {
        s.push_str(&format!("SHA-256：{}\n\n", &r.info.sha256[..r.info.sha256.len().min(32)]));
    }
    if r.degraded {
        s.push_str(&format!("\n> 已降级：{}\n\n", r.degraded_reason));
    }

    // 结论
    s.push_str("## 结论\n\n");
    if r.findings.is_empty() {
        s.push_str(
            "结构层、像素层、文本层都跑完了，**没有找到机器能判的形状**。这不等于「干净」——\
             隐写里有相当一部分只能靠人眼和题面，机器只能否证结构。\n\n\
             建议人工按这三步过一遍：\n\n\
             1. **元数据**：`exiftool -a -u -g1 <文件>` —— GPS、注释、Software、缩略图都能夹带\n\
             2. **内容本身**：把图/音频原样看一遍 —— 文字上的小点、字体、图里手写的字、频谱里的字都算载体\n\
             3. **题面**：题目给的参数（像素组大小、消息长度、有没有密钥、语言名）往往直接决定算法\n\n",
        );
    } else {
        let a = r.count_bucket(Bucket::Tool);
        let b = r.count_bucket(Bucket::Visual);
        let c = r.count_bucket(Bucket::Blindspot);
        s.push_str(&format!(
            "命中 {} 项：可直接用工具 {} 项、需要人看 {} 项、工具盲区 {} 项。\n\n",
            r.findings.len(),
            a,
            b,
            c
        ));
        s.push_str("先做这个：\n\n");
        s.push_str(&format!("1. 【{}】{}\n\n", r.findings[0].bucket.tag(), r.findings[0].title));
    }

    s.push_str("## 命中\n\n");
    for (i, f) in r.findings.iter().enumerate() {
        s.push_str(&format!(
            "### {}. [{}] {}\n\n置信度 {:.2} ｜ 严重度 {} ｜ 层 {}\n\n",
            i + 1,
            f.bucket.tag(),
            f.title,
            f.confidence,
            f.severity.label(),
            f.layer
        ));
        if !f.detail.is_empty() {
            s.push_str(&format!("{}\n\n", f.detail));
        }
        if !f.evidence.is_empty() {
            s.push_str("| 证据 | 值 |\n|---|---|\n");
            for e in &f.evidence {
                s.push_str(&format!("| {} | {} |\n", esc(&e.label), esc(&e.value)));
            }
            s.push('\n');
        }
        if !f.actions.is_empty() {
            s.push_str("下一步：\n\n");
            for a in &f.actions {
                match a {
                    Action::Launch { tool, hint, .. } => {
                        s.push_str(&format!("- 启动 `{}`：{}\n", tool, hint))
                    }
                    Action::Command { cmd, note } => {
                        s.push_str(&format!("- 命令：{}\n  ```\n  {}\n  ```\n", note, cmd))
                    }
                    Action::Steps { tool, steps } => {
                        s.push_str(&format!("- 打开 `{}`：\n", tool));
                        for st in steps {
                            s.push_str(&format!("  - {}\n", st));
                        }
                    }
                    Action::Blindspot { shape, why } => {
                        s.push_str(&format!("- 盲区形状：{}（{}）\n", shape, why))
                    }
                    Action::Install { name, url } => {
                        s.push_str(&format!("- 缺工具 {}：{}\n", name, url))
                    }
                    Action::Note { text } => s.push_str(&format!("- {}\n", text)),
                }
            }
            s.push('\n');
        }
    }

    if !r.children.is_empty() {
        s.push_str("## 包内成员\n\n");
        s.push_str("压缩包只是外壳。下面是每个成员用同一套探针跑出来的结论。\n\n");
        for c in &r.children {
            s.push_str(&format!("### {}（{}）\n\n", c.name, util::human_size(c.size)));
            match &c.report {
                Some(cr) if !cr.findings.is_empty() => {
                    for f in cr.findings.iter().take(4) {
                        s.push_str(&format!(
                            "- 【{}】{}（置信 {:.2}）\n",
                            f.bucket.tag(),
                            f.title,
                            f.confidence
                        ));
                        if let Some(a) = f.actions.iter().find_map(|a| match a {
                            Action::Command { cmd, .. } => Some(cmd.clone()),
                            _ => None,
                        }) {
                            let one = a.lines().next().unwrap_or("").trim().to_string();
                            s.push_str(&format!("  ```\n  {}\n  ```\n", one));
                        }
                    }
                    if cr.findings.len() > 4 {
                        s.push_str(&format!("- …另有 {} 条\n", cr.findings.len() - 4));
                    }
                    s.push('\n');
                }
                Some(_) => s.push_str("没有命中机器可判的形状（人眼/题面方向仍要试）。\n\n"),
                None => s.push_str("分析失败。\n\n"),
            }
        }
    }

    if !r.exclusions.is_empty() {
        s.push_str("## 已排除\n\n");
        for e in &r.exclusions {
            s.push_str(&format!("- ✗ **{}** —— {}\n", e.label, e.detail));
        }
        s.push('\n');
    }

    if !r.previews.is_empty() {
        s.push_str("## 位平面\n\n");
        s.push_str(&format!(
            "已生成 {} 张低阶位平面预览：{}。\n\nGUI 里直接显示；命令行用 `--derive` 存成 PNG 再看。\
             自然图片的位平面是噪声，**一旦能看出文字/二维码/线条，那就是人为画进去的**。\n\n",
            r.previews.len(),
            r.previews
                .iter()
                .map(|p| p.name.clone())
                .collect::<Vec<_>>()
                .join("、")
        ));
    }

    s.push_str("---\n\n由 StethoScan 生成。只做检测与指路，不提取、不解码。\n");
    s
}

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
