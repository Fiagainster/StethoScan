use std::path::PathBuf;
use stetho_core::{analyze, model::Bucket, report, util};

fn usage() {
    eprintln!(
        "StethoScan —— 隐写前置分诊\n\n\
         用法:\n  \
         stethoscan-cli <文件|目录> [--md 输出.md] [--json 输出.json] [--hint \"题面原文\"] [--quiet]\n  \
         stethoscan-cli <文件|目录> --derive [--outdir 目录]   生成位平面/频谱/倒放等派生视图\n  \
         stethoscan-cli --tools [--probe]      查看外部工具状态；--probe 逐个自检\n\n\
         只做检测与指路：不提取、不解码、不爆破。"
    );
}

/// 外部工具状态表：GUI 里那个设置面板的命令行版本
fn show_tools(run_probe: bool) {
    let reg = stetho_core::tools::Registry::load();
    let found = reg.tools.iter().filter(|t| t.resolve().is_some()).count();
    println!();
    println!("外部工具  {} / {} 已就位", found, reg.tools.len());
    println!("配置来源  {}", reg.source);
    println!("保存到    {}", reg.target().display());
    println!("{}", "─".repeat(74));
    for t in &reg.tools {
        match t.resolve() {
            Some(p) => {
                println!("[已找到] {:<18} {}", t.name, p);
                if run_probe {
                    let r = stetho_core::tools::probe_tool(t);
                    println!(
                        "         {} {}",
                        if r.ok { "自检通过 │" } else { "自检失败 │" },
                        trunc(&r.line, 96)
                    );
                }
            }
            None => {
                println!("[未找到] {:<18} {}", t.name, t.note);
            }
        }
    }
    println!("{}", "─".repeat(74));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        return;
    }
    let mut target: Option<PathBuf> = None;
    let mut md_out: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut quiet = false;
    let mut tools_mode = false;
    let mut with_probe = false;
    let mut derive_mode = false;
    let mut outdir: Option<PathBuf> = None;
    let mut hint_text: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--md" => {
                i += 1;
                md_out = args.get(i).map(PathBuf::from);
            }
            "--json" => {
                i += 1;
                json_out = args.get(i).map(PathBuf::from);
            }
            "--outdir" => {
                i += 1;
                outdir = args.get(i).map(PathBuf::from);
            }
            "--quiet" | "-q" => quiet = true,
            "--tools" => tools_mode = true,
            "--probe" => with_probe = true,
            "--derive" => derive_mode = true,
            "--hint" => {
                i += 1;
                hint_text = args.get(i).cloned();
            }
            a => {
                if target.is_none() {
                    target = Some(PathBuf::from(a));
                }
            }
        }
        i += 1;
    }

    if tools_mode {
        show_tools(with_probe);
        return;
    }

    let Some(target) = target else {
        usage();
        return;
    };

    let files: Vec<PathBuf> = if target.is_dir() {
        match std::fs::read_dir(&target) {
            Ok(rd) => {
                let mut v: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .collect();
                v.sort();
                v
            }
            Err(e) => {
                eprintln!("目录读取失败：{}", e);
                return;
            }
        }
    } else {
        vec![target.clone()]
    };

    let mut reports = Vec::new();
    for f in &files {
        let r = match &hint_text {
            Some(h) => stetho_core::analyze_with_hint(f, h),
            None => analyze(f),
        };
        match r {
            Ok(r) => reports.push(r),
            Err(e) => eprintln!("分析失败 {}：{}", f.display(), e),
        }
    }

    if reports.is_empty() {
        eprintln!("没有可分析的文件");
        return;
    }

    for r in &reports {
        if !quiet {
            print_report(r);
        }
    }

    if reports.len() > 1 && !quiet {
        print_summary(&reports);
    }

    if let Some(p) = md_out {
        let mut all = String::new();
        for r in &reports {
            all.push_str(&report::to_markdown(r));
            all.push_str("\n\n");
        }
        if let Err(e) = std::fs::write(&p, all) {
            eprintln!("写 Markdown 失败：{}", e);
        } else {
            println!("\n[+] Markdown 已写出：{}", p.display());
        }
    }
    if let Some(p) = json_out {
        let s = serde_json_lite(&reports);
        if let Err(e) = std::fs::write(&p, s) {
            eprintln!("写 JSON 失败：{}", e);
        } else {
            println!("[+] JSON 已写出：{}", p.display());
        }
    }

    if derive_mode {
        println!();
        println!("派生视图（不改原文件）：");
        for f in &files {
            let dir = outdir.clone().unwrap_or_else(|| stetho_core::derive::default_outdir(f));
            derive_file(f, &dir);
        }
    }
}

/// 生成派生视图：位平面、频谱图、倒放/减速音频
fn derive_file(path: &std::path::Path, dir: &std::path::Path) {
    use stetho_core::ctx::FileCtx;
    match FileCtx::open(path) {
        Ok(mut ctx) => {
            ctx.decode();
            let (items, errs) = stetho_core::derive::all(&ctx, dir);
            for d in &items {
                println!("  [+] {:<24} {}", d.what, d.path.display());
            }
            for e in &errs {
                eprintln!("  [!] {}：{}", path.display(), e);
            }
            if items.is_empty() && errs.is_empty() {
                println!("  [-] {} 没有可生成的派生视图（不是图片/音频）", path.display());
            }
        }
        Err(e) => eprintln!("  [!] 打开失败 {}：{}", path.display(), e),
    }
}

/// 批量视图：一堆文件里先看谁。按「最可疑一条」的分数排，附静默文件数。
fn print_summary(reports: &[stetho_core::model::Report]) {
    let mut rows: Vec<(f32, String, String, String, bool)> = reports
        .iter()
        .map(|r| {
            let name = std::path::Path::new(&r.info.path)
                .file_name()
                .map(|x| x.to_string_lossy().to_string())
                .unwrap_or_else(|| r.info.path.clone());
            match r.findings.first() {
                Some(f) => (
                    f.score,
                    name,
                    f.title.clone(),
                    format!("{} · {}", f.bucket.tag(), f.severity.label()),
                    !r.children.is_empty(),
                ),
                None => (0.0, name, "没有机器可判的形状".into(), "—".into(), !r.children.is_empty()),
            }
        })
        .collect();
    rows.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let silent = rows.iter().filter(|r| r.0 == 0.0).count();
    println!();
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("  汇总：{} 个文件，{} 个没有机器可判的形状", rows.len(), silent);
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    for (i, (score, name, title, tag, has_kids)) in rows.iter().take(12).enumerate() {
        println!(
            "{:>2}. {:<26} {:<8} {:.2} {}",
            i + 1,
            trunc(name, 26),
            tag,
            score,
            trunc(title, 62)
        );
        if *has_kids {
            println!("    （含包内成员分析）");
        }
    }
    if rows.len() > 12 {
        println!("    …另有 {} 个文件", rows.len() - 12);
    }
    println!();
}

fn print_report(r: &stetho_core::model::Report) {
    let name = std::path::Path::new(&r.info.path)
        .file_name()
        .map(|x| x.to_string_lossy().to_string())
        .unwrap_or_default();
    println!();
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("  {}  ", name);
    println!(
        "  {} · {} · 熵 {:.2} · {} ms",
        r.info.format,
        util::human_size(r.info.size),
        r.info.entropy,
        r.elapsed_ms
    );
    if let (Some(w), Some(h)) = (r.info.width, r.info.height) {
        println!("  {}×{}", w, h);
    }
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    if r.findings.is_empty() {
        println!("  没有机器能判的形状（结构 / 像素 / 文本三层都跑了）。");
        println!("  建议人工三步：① exiftool -a -u -g1 看元数据 ② 原样看内容本身 ③ 把题面参数当线索");
    }
    for (i, f) in r.findings.iter().enumerate() {
        println!();
        println!(
            "[{}] {}  ({:.2} / {})",
            f.bucket.tag(),
            f.title,
            f.confidence,
            f.severity.label()
        );
        if !f.detail.is_empty() {
            for line in wrap(&f.detail, 74) {
                println!("      {}", line);
            }
        }
        for e in &f.evidence {
            println!("      · {} = {}", e.label, trunc(&e.value, 90));
        }
        for a in &f.actions {
            match a {
                stetho_core::model::Action::Launch { tool, hint, .. } => {
                    println!("      ▶ {}：{}", tool, hint)
                }
                stetho_core::model::Action::Command { cmd, note } => {
                    println!("      $ {}", trunc(&cmd.replace('\n', " ; "), 100));
                    println!("        （{}）", note);
                }
                stetho_core::model::Action::Steps { tool, steps } => {
                    println!("      ▶ 打开 {}：", tool);
                    for s in steps {
                        println!("         - {}", s);
                    }
                }
                stetho_core::model::Action::Blindspot { shape, .. } => {
                    println!("      ! 盲区：{}", shape)
                }
                stetho_core::model::Action::Install { name, url } => {
                    println!("      + 缺工具 {}：{}", name, url)
                }
                stetho_core::model::Action::Note { text } => println!("      - {}", text),
            }
        }
        let _ = i;
    }

    if !r.exclusions.is_empty() {
        println!();
        println!("  已排除：");
        for e in &r.exclusions {
            println!("    ✗ {} —— {}", e.label, trunc(&e.detail, 80));
        }
    }

    if !r.children.is_empty() {
        println!();
        println!("  包内成员（同一套探针逐个跑过）：");
        for c in &r.children {
            match &c.report {
                Some(cr) if !cr.findings.is_empty() => {
                    println!("    ▸ {}（{}）", c.name, util::human_size(c.size));
                    for f in cr.findings.iter().take(3) {
                        println!("        [{}] {}", f.bucket.tag(), trunc(&f.title, 78));
                    }
                }
                Some(_) => println!("    ▸ {}（{}）没有命中", c.name, util::human_size(c.size)),
                None => println!("    ▸ {} 分析失败", c.name),
            }
        }
    }
    let _ = Bucket::Tool;
    println!();
}

fn wrap(s: &str, w: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut width = 0usize;
    for ch in s.chars() {
        let cw = if ch.is_ascii() { 1 } else { 2 };
        if width + cw > w {
            out.push(std::mem::take(&mut cur));
            width = 0;
        }
        cur.push(ch);
        width += cw;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn trunc(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        format!("{}…", t)
    } else {
        t
    }
}

fn findings_json(fs: &[stetho_core::model::Finding]) -> String {
    let mut s = String::from("[");
    for (j, f) in fs.iter().enumerate() {
        if j > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"id\":\"{}\",\"bucket\":\"{}\",\"severity\":\"{}\",\"confidence\":{:.2},\"title\":\"{}\"}}",
            esc(&f.id),
            f.bucket.tag(),
            f.severity.label(),
            f.confidence,
            esc(&f.title)
        ));
    }
    s.push(']');
    s
}

fn serde_json_lite(reports: &[stetho_core::model::Report]) -> String {
    // 手写最小 JSON，避免给 CLI 增加依赖
    let mut s = String::from("[");
    for (i, r) in reports.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str("{\"file\":\"");
        s.push_str(&esc(&r.info.path));
        s.push_str("\",\"format\":\"");
        s.push_str(&esc(&r.info.format));
        s.push_str("\",\"size\":");
        s.push_str(&r.info.size.to_string());
        s.push_str(",\"findings\":");
        s.push_str(&findings_json(&r.findings));
        s.push_str(",\"children\":[");
        for (k, c) in r.children.iter().enumerate() {
            if k > 0 {
                s.push(',');
            }
            let inner = c
                .report
                .as_ref()
                .map(|x| findings_json(&x.findings))
                .unwrap_or_else(|| "[]".to_string());
            s.push_str(&format!(
                "{{\"name\":\"{}\",\"size\":{},\"findings\":{}}}",
                esc(&c.name),
                c.size,
                inner
            ));
        }
        s.push_str("]}");
    }
    s.push(']');
    s
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ")
}
