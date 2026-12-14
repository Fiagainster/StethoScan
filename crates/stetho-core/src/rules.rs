//! 规则外置：阈值、文案、工具路径。
//!
//! 三张表都是「有就用外部的，没有就用编译进去的默认表」，所以裸 exe 也能跑，
//! 想调参数不必重新编译。
//!
//! 搜索顺序（三张表一致）：
//!   1. 环境变量 STETHOSCAN_RULES 指向的目录
//!   2. exe 同目录 rules/
//!   3. exe 上一级 rules/
//!   4. 当前工作目录 rules/
//!   5. %APPDATA%\StethoScan\
//!
//! 顺序里保留工作目录是为了 `cargo run` 时能直接吃到仓库里的 rules/，
//! 双击运行时 cwd 通常就是 exe 目录，命中的还是第 2 条，不会串。

use crate::model::{Action, Finding};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::OnceLock;

/// 内置默认：没有外部文件时用它，保证零配置可跑
const DEFAULT_THRESHOLDS: &str = include_str!("../../../rules/probes.toml");
const DEFAULT_HINTS: &str = include_str!("../../../rules/hints.toml");

/// 按顺序找一个规则文件
pub fn find_file(name: &str) -> Option<PathBuf> {
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Some(dir) = std::env::var_os("STETHOSCAN_RULES") {
        let p = PathBuf::from(&dir);
        // 两种写法都认：指向目录（放三张表），或直接指向某个文件
        if p.is_file() {
            if p.file_name().map(|f| f == name).unwrap_or(false) {
                cands.push(p);
            }
        } else {
            cands.push(p.join(name));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            cands.push(dir.join("rules").join(name));
            cands.push(dir.join("..").join("rules").join(name));
        }
    }
    cands.push(PathBuf::from("rules").join(name));
    if let Some(app) = std::env::var_os("APPDATA") {
        cands.push(PathBuf::from(app).join("StethoScan").join(name));
    }
    cands.into_iter().find(|c| c.is_file())
}

/// 读一个规则文件；读不到返回内置默认
pub fn load_text(name: &str, builtin: &str) -> (String, Option<PathBuf>) {
    match find_file(name) {
        Some(p) => match std::fs::read_to_string(&p) {
            Ok(t) => (t, Some(p)),
            Err(_) => (builtin.to_string(), None),
        },
        None => (builtin.to_string(), None),
    }
}

// ── 阈值 ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct CoreT {
    /// 超过这个体积只做字节层与容器层，不做逐像素
    pub degrade_bytes: u64,
}

impl Default for CoreT {
    fn default() -> Self {
        Self { degrade_bytes: 160 << 20 }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct GenericT {
    /// 小于这个体积不做通用层扫描（太小没东西可藏）
    pub min_size: usize,
    /// zlib 暴力尝试次数上限
    pub max_zlib_tries: usize,
    /// 解压出来至少这么多字节才算数
    pub zlib_min_out: usize,
    /// 解压输出上限，防止 zlib 炸弹
    pub zlib_max_out: usize,
    /// 尾部填充至少要这么长才提示
    pub pad_min: usize,
}

impl Default for GenericT {
    fn default() -> Self {
        Self { min_size: 1024, max_zlib_tries: 96, zlib_min_out: 512, zlib_max_out: 4 << 20, pad_min: 32 << 10 }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct PixelT {
    /// 超过这个像素数不做逐平面扫描
    pub max_pixels: usize,
    /// 低于这个像素数不值得看
    pub min_pixels: usize,
}

impl Default for PixelT {
    fn default() -> Self {
        Self { max_pixels: 40_000_000, min_pixels: 4096 }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct ScanT {
    /// 每次抽样透传的字节数
    pub probe: usize,
}

impl Default for ScanT {
    fn default() -> Self {
        Self { probe: 4096 }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct TextT {
    /// base64 最多往下解几层，防嵌套炸弹
    pub max_layers: usize,
}

impl Default for TextT {
    fn default() -> Self {
        Self { max_layers: 32 }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default)]
#[serde(default)]
pub struct Thresholds {
    pub core: CoreT,
    pub generic: GenericT,
    pub pixel: PixelT,
    pub scan: ScanT,
    pub text: TextT,
}

static TH: OnceLock<Thresholds> = OnceLock::new();

/// 全局阈值表，第一次调用时加载
pub fn th() -> &'static Thresholds {
    TH.get_or_init(|| {
        let (text, _) = load_text("probes.toml", DEFAULT_THRESHOLDS);
        toml::from_str(&text).unwrap_or_default()
    })
}

// ── 文案覆盖 ─────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Hint {
    /// 覆盖标题
    pub title: Option<String>,
    /// 覆盖说明
    pub detail: Option<String>,
    /// 覆盖动作：每条一行命令，非空时会替换原动作
    pub actions: Option<Vec<String>>,
    /// actions 之外还想保留探针原生的启动/人工动作
    pub keep_actions: bool,
}

pub type HintMap = std::collections::HashMap<String, Hint>;

/// 解析 hints.toml。
///
/// 坑：finding id 里带点（`archive.encrypted`），而 TOML 会把 `[archive.encrypted]`
/// 当成两层嵌套表。所以两种写法都得认——
///   `["archive.encrypted"]`  → 引号包住，直接就是 key
///   `[archive.encrypted]`    → 解析成 {archive:{encrypted:{..}}}，这里摊平回带点的 key
pub fn parse_hints(text: &str) -> HintMap {
    let mut out = HintMap::new();
    let Ok(v) = toml::from_str::<toml::Value>(text) else {
        return out;
    };
    let Some(t) = v.as_table() else { return out };
    for (k, val) in t {
        flatten(k, val, &mut out);
    }
    out
}

fn flatten(prefix: &str, val: &toml::Value, out: &mut HintMap) {
    let Some(t) = val.as_table() else { return };
    // 这一层里有「非表」的值 → 它就是一条 hint
    if t.values().any(|v| !v.is_table()) {
        if let Ok(h) = val.clone().try_into::<Hint>() {
            out.insert(prefix.to_string(), h);
        }
        return;
    }
    // 全是表 → 是点号被拆成的嵌套，继续往下
    for (k, v) in t {
        flatten(&format!("{}.{}", prefix, k), v, out);
    }
}

static HINTS: OnceLock<HintMap> = OnceLock::new();

pub fn hints() -> &'static HintMap {
    HINTS.get_or_init(|| {
        let (text, _) = load_text("hints.toml", DEFAULT_HINTS);
        parse_hints(&text)
    })
}

/// 按 finding.id 覆盖文案。id 是稳定契约，改文案不用碰代码。
pub fn apply_hints(findings: &mut [Finding]) {
    apply_map(hints(), findings)
}

fn apply_map(map: &HintMap, findings: &mut [Finding]) {
    if map.is_empty() {
        return;
    }
    for f in findings.iter_mut() {
        let Some(h) = map.get(&f.id) else { continue };
        if let Some(t) = &h.title {
            f.title = t.clone();
        }
        if let Some(d) = &h.detail {
            f.detail = d.clone();
        }
        if let Some(cmds) = &h.actions {
            if !h.keep_actions {
                f.actions.clear();
            }
            for c in cmds {
                if c.trim().is_empty() {
                    continue;
                }
                f.actions.push(Action::Command { cmd: c.clone(), note: String::new() });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Bucket, Severity};

    #[test]
    fn builtin_thresholds_parse() {
        let t: Thresholds = toml::from_str(DEFAULT_THRESHOLDS).expect("内置 probes.toml 必须能解析");
        assert_eq!(t.text.max_layers, 32);
        assert_eq!(t.pixel.max_pixels, 40_000_000);
        assert!(t.core.degrade_bytes > 0);
    }

    /// 内置表是注释模板，空表也算正常
    #[test]
    fn builtin_hints_parse() {
        parse_hints(DEFAULT_HINTS);
    }

    fn sample(toml_text: &str) -> HintMap {
        parse_hints(toml_text)
    }

    /// id 里的点会被 TOML 当成嵌套，两种写法都必须落到同一个 key 上
    #[test]
    fn dotted_id_works_quoted_and_bare() {
        let quoted = sample("[\"archive.encrypted\"]\ntitle = \"A\"\n");
        let bare = sample("[archive.encrypted]\ntitle = \"A\"\n");
        assert_eq!(quoted.get("archive.encrypted").map(|h| h.title.as_deref()), Some(Some("A")));
        assert_eq!(bare.get("archive.encrypted").map(|h| h.title.as_deref()), Some(Some("A")));
    }

    #[test]
    fn hint_overrides_title_detail_actions() {
        let map = sample(
            r#"
[archive.encrypted]
title = "改过的标题"
detail = "改过的说明"
actions = ["7z l a.rar"]
"#,
        );
        let mut f = Finding::new("archive.encrypted", "L1", Bucket::Tool, Severity::High, 0.9, "原标题")
            .detail("原说明")
            .act(Action::Note { text: "原动作".into() });
        apply_map(&map, std::slice::from_mut(&mut f));
        assert_eq!(f.title, "改过的标题");
        assert_eq!(f.detail, "改过的说明");
        assert_eq!(f.actions.len(), 1, "没写 keep_actions 就该把原动作换掉");
        assert!(matches!(f.actions[0], Action::Command { .. }));
    }

    #[test]
    fn hint_keeps_actions_when_asked() {
        let map = sample(
            r#"
[file.trailing]
actions = ["dd if=a of=b bs=1 skip=100"]
keep_actions = true
"#,
        );
        let mut f = Finding::new("file.trailing", "L0", Bucket::Tool, Severity::High, 0.9, "t")
            .act(Action::Note { text: "原动作".into() });
        apply_map(&map, std::slice::from_mut(&mut f));
        assert_eq!(f.actions.len(), 2);
        assert!(matches!(f.actions[0], Action::Note { .. }));
    }

    #[test]
    fn unknown_id_is_untouched() {
        let map = sample("[no.such.id]\ntitle = \"x\"\n");
        let mut f = Finding::new("file.trailing", "L0", Bucket::Tool, Severity::High, 0.9, "原标题");
        apply_map(&map, std::slice::from_mut(&mut f));
        assert_eq!(f.title, "原标题");
    }
}
