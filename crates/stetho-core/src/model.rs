//! 数据模型：探针输出、指路动作、报告。

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(self) -> f32 {
        match self {
            Severity::Info => 0.15,
            Severity::Low => 0.35,
            Severity::Medium => 0.6,
            Severity::High => 0.85,
            Severity::Critical => 1.0,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "提示",
            Severity::Low => "低",
            Severity::Medium => "中",
            Severity::High => "高",
            Severity::Critical => "严重",
        }
    }
}

/// 三桶：产物给谁用。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Bucket {
    /// A：本地有工具，点一下就跑
    Tool,
    /// B：结论在人眼里，工具只负责打开
    Visual,
    /// C：现有工具不覆盖，得自己写
    Blindspot,
}

impl Bucket {
    pub fn label(self) -> &'static str {
        match self {
            Bucket::Tool => "点一下就有",
            Bucket::Visual => "得你自己看",
            Bucket::Blindspot => "工具盲区",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            Bucket::Tool => "A",
            Bucket::Visual => "B",
            Bucket::Blindspot => "C",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub label: String,
    pub value: String,
}

impl Evidence {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self { label: label.into(), value: value.into() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// 已安装工具，附启动参数（{file} {outdir} 会被替换）
    Launch { tool: String, args: Vec<String>, hint: String },
    /// 复制到终端的命令
    Command { cmd: String, note: String },
    /// 打开工具 + 人工操作路径
    Steps { tool: String, steps: Vec<String> },
    /// 工具盲区：给形状特征
    Blindspot { shape: String, why: String },
    /// 缺工具
    Install { name: String, url: String },
    /// 纯提示
    Note { text: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    /// 稳定 id，用于 hints.toml 覆盖文案
    pub id: String,
    pub layer: String,
    pub bucket: Bucket,
    pub severity: Severity,
    /// 0.0 - 1.0
    pub confidence: f32,
    pub title: String,
    pub detail: String,
    pub evidence: Vec<Evidence>,
    pub actions: Vec<Action>,
    /// 统计类探针（卡方/RS 之类），置信度需要封顶，必须交叉印证才能升高
    #[serde(skip)]
    pub stat: bool,
    #[serde(skip)]
    pub score: f32,
}

impl Finding {
    pub fn new(
        id: &str,
        layer: &str,
        bucket: Bucket,
        severity: Severity,
        confidence: f32,
        title: impl Into<String>,
    ) -> Self {
        let mut f = Self {
            id: id.to_string(),
            layer: layer.to_string(),
            bucket,
            severity,
            confidence,
            title: title.into(),
            detail: String::new(),
            evidence: Vec::new(),
            actions: Vec::new(),
            stat: false,
            score: 0.0,
        };
        f.recalc();
        f
    }

    pub fn statistical(mut self) -> Self {
        self.stat = true;
        self.recalc();
        self
    }

    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }
    pub fn ev(mut self, label: impl Into<String>, value: impl Into<String>) -> Self {
        self.evidence.push(Evidence::new(label, value));
        self
    }
    pub fn act(mut self, a: Action) -> Self {
        self.actions.push(a);
        self
    }
    pub fn conf(mut self, c: f32) -> Self {
        self.confidence = c.clamp(0.0, 1.0);
        self.recalc();
        self
    }

    pub fn recalc(&mut self) {
        // 统计类探针单打独斗封顶 0.7，避免误报；结构性事实不封顶
        if self.stat && self.confidence > 0.7 {
            self.confidence = 0.7;
        }
        self.score = self.severity.weight() * self.confidence;
    }

    pub fn bump(mut self, c: f32) -> Self {
        self.confidence = (self.confidence + c).min(0.95);
        self.score = self.severity.weight() * self.confidence;
        self
    }
}

/// 已排除的方向，带否证证据。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Exclusion {
    pub label: String,
    pub detail: String,
}

impl Exclusion {
    pub fn new(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { label: label.into(), detail: detail.into() }
    }
}

/// 位平面预览（只给被点名的平面）。
#[derive(Clone, Debug)]
pub struct Preview {
    pub name: String,
    pub w: u32,
    pub h: u32,
    /// 灰度 8bit，长度 = w*h
    pub gray: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub size: u64,
    pub ext: String,
    pub format: String,
    pub mime_hint: String,
    pub sha256: String,
    pub entropy: f64,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Child {
    pub name: String,
    pub size: u64,
    pub report: Option<Report>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub info: FileInfo,
    pub findings: Vec<Finding>,
    pub exclusions: Vec<Exclusion>,
    pub elapsed_ms: u128,
    /// 是否因体积降级
    pub degraded: bool,
    pub degraded_reason: String,
    /// 压缩包成员（已逐个分析）。递归结构，序列化时跳过。
    #[serde(skip)]
    pub children: Vec<Child>,
    #[serde(skip)]
    pub previews: Vec<Preview>,
    #[serde(skip)]
    pub tool_status: Vec<(String, String, bool)>,
}

impl Report {
    pub fn new(path: &std::path::Path) -> Self {
        Self {
            info: FileInfo {
                path: path.display().to_string(),
                size: 0,
                ext: String::new(),
                format: "unknown".into(),
                mime_hint: String::new(),
                sha256: String::new(),
                entropy: 0.0,
                width: None,
                height: None,
            },
            findings: Vec::new(),
            exclusions: Vec::new(),
            elapsed_ms: 0,
            degraded: false,
            degraded_reason: String::new(),
            children: Vec::new(),
            previews: Vec::new(),
            tool_status: Vec::new(),
        }
    }

    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    pub fn count_bucket(&self, b: Bucket) -> usize {
        self.findings.iter().filter(|f| f.bucket == b).count()
    }
}

pub fn path_of(p: &str) -> PathBuf {
    PathBuf::from(p)
}
