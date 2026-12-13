//! StethoScan 核心：隐写前置分诊。
//!
//! 只做三件事：判断文件里有没有东西、是什么形状、下一步该按哪个键。
//! 不提取、不解码、不爆破。

pub mod ctx;
pub mod derive;
pub mod descend;
pub mod hint;
pub mod infer;
pub mod model;
pub mod probes;
pub mod report;
pub mod rules;
pub mod tools;
pub mod triage;
pub mod util;

use ctx::FileCtx;
use model::{Exclusion, Finding, Report};
use probes::registry::Sink;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Instant;

/// 超过这个体积就降级：只做字节层与容器层，不做逐像素。
/// 实际值从 rules/probes.toml 的 `[core] degrade_bytes` 读，这里只是默认。
pub fn degrade_bytes() -> u64 {
    rules::th().core.degrade_bytes
}

/// 单文件分析入口。归档会向下钻一层（ZIP 自己解，7z/RAR 走外部 7z）。
pub fn analyze(path: &Path) -> Result<Report, String> {
    analyze_at(path, 0, None)
}

/// 带题面提示的分析：`stethoscan-cli file --hint "题面原文"`
pub fn analyze_with_hint(path: &Path, hint: &str) -> Result<Report, String> {
    analyze_at(path, 0, Some(hint))
}

pub(crate) fn analyze_at(path: &Path, depth: u8, hint: Option<&str>) -> Result<Report, String> {
    let t0 = Instant::now();
    let mut ctx = FileCtx::open(path).map_err(|e| format!("打不开文件：{}", e))?;
    let mut rep = Report::new(path);

    rep.info.size = ctx.size;
    rep.info.ext = ctx.ext.clone();
    rep.info.format = ctx.format.clone();
    rep.info.mime_hint = ctx.fmt_ext.clone();
    rep.info.entropy = util::entropy(ctx.bytes());
    rep.info.sha256 = if ctx.size <= (64 << 20) {
        hex::encode(Sha256::digest(ctx.bytes()))
    } else {
        hex::encode(Sha256::digest(&ctx.bytes()[..(8 << 20)]))
    };

    let mut findings: Vec<Finding> = Vec::new();
    let mut exclusions: Vec<Exclusion> = Vec::new();
    let mut previews = Vec::new();

    // L0 只看原始字节，必须在 decode 之前跑（decode 之后数据布局就变了）。
    // 这也是唯一不进注册表的一层，其余全部由 probes/registry.rs 的表驱动。
    findings.extend(probes::l0_file::run(&ctx));

    // 大文件降级
    let degrade = degrade_bytes();
    if ctx.size > degrade {
        ctx.degraded = true;
        ctx.degraded_reason = format!(
            "文件 {} 超过 {}，已跳过头尾采样与逐像素分析",
            util::human_size(ctx.size),
            util::human_size(degrade)
        );
    } else {
        ctx.decode();
    }
    rep.info.width = ctx.img.as_ref().map(|i| i.w as u32);
    rep.info.height = ctx.img.as_ref().map(|i| i.h as u32);

    // 兜底层 + L1/L2/L3/L5：按注册表跑。
    // 加一个格式支持 = 往表里加一行，不动这里。
    probes::registry::run_all(
        &ctx,
        Sink { findings: &mut findings, exclusions: &mut exclusions, previews: &mut previews },
    );

    // 归档下钻：把成员解到临时目录，逐个跑同一套分析。
    // 真实题目一半以上是「下载下来一个压缩包」，不下钻的话第一层永远是「N 个条目」。
    if !ctx.degraded && depth < 2 && matches!(ctx.fmt_ext.as_str(), "zip" | "7z" | "rar") {
        let (kids, more) = descend::run(&ctx, depth);
        rep.children = kids;
        findings.extend(more);
    }

    // 工具清单：指路时要区分「有按钮」和「得先装」
    let reg = tools::Registry::load();
    rep.tool_status = reg.status.clone();

    // 命令里的裸工具名换成注册表里的真实路径：
    // 装了但没进 PATH 的工具（ffmpeg 最常见）复制粘贴就能直接跑
    for f in findings.iter_mut() {
        for a in f.actions.iter_mut() {
            if let model::Action::Command { cmd, .. } = a {
                *cmd = reg.rewrite_command(cmd);
            }
        }
    }

    // 提示驱动：题面里的一句话 → 算法候选 + 容量反推
    if let Some(h) = hint {
        hint::apply(&ctx, h, &mut findings, &mut exclusions);
    }

    // 推理层：把两组证据连成一句人话（假头 + 内嵌真文件 → 中间是裸密文）
    infer::run(&ctx, &mut findings);

    rep.findings = triage::apply(findings);
    // 文案覆盖放在分诊之后：分诊按 title 去重，先覆盖会把两个不同发现改成同名
    rules::apply_hints(&mut rep.findings);
    rep.exclusions = exclusions;
    rep.previews = previews;
    rep.degraded = ctx.degraded;
    rep.degraded_reason = ctx.degraded_reason.clone();
    rep.sort();
    rep.elapsed_ms = t0.elapsed().as_millis();
    Ok(rep)
}

/// 批量：整个目录
pub fn analyze_dir(dir: &Path) -> Result<Vec<Report>, String> {
    let mut out = Vec::new();
    let rd = std::fs::read_dir(dir).map_err(|e| e.to_string())?;
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file() {
            if let Ok(r) = analyze(&p) {
                out.push(r);
            }
        }
    }
    Ok(out)
}
