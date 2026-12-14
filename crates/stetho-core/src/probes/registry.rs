//! 探针注册表：哪个格式该跑哪些探针，全在这张表里。
//!
//! 加一个格式 = 在 [`PROBES`] 里加一行。`lib.rs` 不再有 match，也不再有
//! `matches!(ext, "wav" | "mp3" | ...)` 这种白名单。
//!
//! 表里一行的读法：
//!   exts  触发用的扩展名（`ctx.fmt_ext`，按魔数识别出来的，不是文件名后缀）。
//!         空数组 = 不限格式。
//!   gate  额外的运行前提（要有解码后的位图、不能是降级模式……）。
//!   run   探针函数。签名统一成 `fn(&FileCtx, &mut Sink)`，
//!         返回 (findings + exclusions) 或 (findings + previews) 的差异
//!         由 `mod adapters` 里的薄壳吸收，探针本身不用为进表改签名。
//!
//! 顺序即执行顺序，从上到下。

use crate::ctx::FileCtx;
use crate::model::{Exclusion, Finding, Preview};
use crate::probes;

/// 一个探针能吐的三类东西，集中收口
pub struct Sink<'a> {
    pub findings: &'a mut Vec<Finding>,
    pub exclusions: &'a mut Vec<Exclusion>,
    pub previews: &'a mut Vec<Preview>,
}

/// 运行前提
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gate {
    /// 无条件
    Always,
    /// 需要解码出位图
    Image,
    /// 位图 + 非降级
    ImageNoDegrade,
    /// 非降级
    NoDegrade,
    /// 文本类：扩展名是 txt/unknown，或魔数判定为 TEXT
    TextLike,
}

impl Gate {
    #[allow(dead_code)]
    pub fn ok(self, ctx: &FileCtx) -> bool {
        match self {
            Gate::Always => true,
            Gate::Image => ctx.img.is_some(),
            Gate::ImageNoDegrade => ctx.img.is_some() && !ctx.degraded,
            Gate::NoDegrade => !ctx.degraded,
            Gate::TextLike => {
                matches!(ctx.fmt_ext.as_str(), "txt" | "unknown") || ctx.format == "TEXT"
            }
        }
    }
}

pub struct ProbeSpec {
    pub exts: &'static [&'static str],
    pub gate: Gate,
    pub run: fn(&FileCtx, &mut Sink),
}

/// 全部探针。加一行就能多一个方向。
pub const PROBES: &[ProbeSpec] = &[
    // ── 兜底层：与格式无关，任何文件都过一遍 ──
    ProbeSpec { exts: &[], gate: Gate::Always, run: adapters::generic },
    // ── L1 容器层 ──
    ProbeSpec { exts: &["png"], gate: Gate::Always, run: adapters::png },
    ProbeSpec { exts: &["png", "jpg", "tiff", "webp"], gate: Gate::Always, run: adapters::meta },
    ProbeSpec { exts: &["jpg"], gate: Gate::Always, run: adapters::jpeg },
    // 频域：DCT 系数卡方（JSteg 类）
    ProbeSpec { exts: &["jpg"], gate: Gate::Always, run: adapters::jpeg_dct },
    ProbeSpec { exts: &["gif"], gate: Gate::Always, run: adapters::gif },
    ProbeSpec { exts: &["wav"], gate: Gate::Always, run: adapters::wav },
    // SilentEye 的 WAV 隐写：直接解出消息
    ProbeSpec { exts: &["wav"], gate: Gate::Always, run: adapters::silenteye },
    ProbeSpec { exts: &["mp3"], gate: Gate::Always, run: adapters::mp3 },
    ProbeSpec { exts: &["mp4"], gate: Gate::Always, run: adapters::mp4 },
    // MP4 sample 覆盖区间：mdat 里没人引用的那一段（容器宿主/偏移表被改）
    ProbeSpec { exts: &["mp4", "mov", "m4v"], gate: Gate::Always, run: adapters::mp4cov },
    ProbeSpec { exts: &["pdf"], gate: Gate::Always, run: adapters::pdf },
    ProbeSpec { exts: &["zip"], gate: Gate::Always, run: adapters::zip },
    ProbeSpec { exts: &["rar"], gate: Gate::Always, run: adapters::rar },
    ProbeSpec { exts: &["gz"], gate: Gate::Always, run: adapters::gzip },
    // 二进制层：ELF / PE（指令级隐写方向）
    ProbeSpec { exts: &["elf", "exe"], gate: Gate::Always, run: adapters::binary },
    // ── L2 像素层 ──
    ProbeSpec { exts: &[], gate: Gate::ImageNoDegrade, run: adapters::pixel },
    // 异常雷达：不认算法，只报「哪里不像自然图」
    ProbeSpec { exts: &[], gate: Gate::ImageNoDegrade, run: adapters::anomaly },
    // 打印机隐形点（MIC）：整页扫描件上的孤立黄点
    ProbeSpec { exts: &[], gate: Gate::Image, run: adapters::printer },
    ProbeSpec { exts: &[], gate: Gate::ImageNoDegrade, run: adapters::scan },
    // 字面文本 / PEM：不假设位置，也不假设容器
    ProbeSpec { exts: &[], gate: Gate::Always, run: adapters::text_sweep },
    // Office 隐藏文字：docx 的 vanish/白字、xlsx 的隐藏表/隐藏行列
    ProbeSpec { exts: &["zip", "docx", "docm", "xlsx", "xlsm", "xltx", "pptx"], gate: Gate::Always, run: adapters::office_hidden },
    // ── L3 音频 / L4 视频音轨 ──
    ProbeSpec {
        exts: &["wav", "mp3", "mp4", "avi", "mkv", "flac", "ogg", "m4a", "aiff"],
        gate: Gate::NoDegrade,
        run: adapters::audio,
    },
    // ── L5 文本层 ──
    ProbeSpec { exts: &[], gate: Gate::TextLike, run: adapters::text },
    // 音频信号：摩斯 / DTMF（能直接给出明文的少数几种）
    ProbeSpec {
        exts: &["wav", "mp3", "flac", "ogg", "m4a", "aiff", "mp4", "avi", "mkv"],
        gate: Gate::Always,
        run: adapters::audio_signal,
    },
    // 形状解码：Multi-Tap / 数字→ASCII / 4 字符→2 字节
    ProbeSpec { exts: &[], gate: Gate::TextLike, run: adapters::shapes },
    // 文本结构画像：表格/日志里某一列的分布异常
    ProbeSpec { exts: &[], gate: Gate::TextLike, run: adapters::fields },
];

/// 按表跑一遍。顺序就是表里从上到下的顺序。
pub fn run_all(ctx: &FileCtx, sinks: Sink) {
    run_table(PROBES, ctx, sinks);
}

fn run_table(specs: &[ProbeSpec], ctx: &FileCtx, mut sinks: Sink) {
    for s in specs {
        if !s.exts.is_empty() && !s.exts.contains(&ctx.fmt_ext.as_str()) {
            continue;
        }
        if !s.gate.ok(ctx) {
            continue;
        }
        (s.run)(ctx, &mut sinks);
    }
}

/// 签名适配层：把各家不同的返回值抹平成 Sink。
/// 探针本身不用为了进表而改签名。
mod adapters {
    use super::*;

    /// 只吐 findings 的（大多数）
    macro_rules! plain {
        ($name:ident, $probe:path) => {
            pub fn $name(ctx: &FileCtx, s: &mut Sink) {
                s.findings.extend($probe(ctx));
            }
        };
    }

    plain!(png, probes::l1_png::run);
    plain!(meta, probes::meta::run);
    plain!(jpeg, probes::l1_jpeg::run);
    plain!(jpeg_dct, probes::jpeg_dct::run);
    plain!(gif, probes::l1_media::run_gif);
    plain!(wav, probes::l1_media::run_wav);
    plain!(silenteye, probes::silenteye::run);
    plain!(mp3, probes::l1_media::run_mp3);
    plain!(mp4, probes::l1_media::run_mp4);
    plain!(mp4cov, probes::l4_mp4cov::run);
    plain!(pdf, probes::l1_docs::run_pdf);
    plain!(zip, probes::l1_docs::run_zip);
    plain!(gzip, probes::l1_docs::run_gzip);
    plain!(rar, probes::l1_archive::run_rar);
    plain!(binary, probes::binary::run);
    plain!(printer, probes::printer::run);
    plain!(audio, probes::l3_audio::run);
    plain!(audio_signal, probes::audio_signal::run);
    plain!(text, probes::l5_text::run);
    plain!(shapes, probes::l5_shapes::run);
    plain!(fields, probes::l5_fields::run);
    plain!(text_sweep, probes::text_sweep::run);
    plain!(office_hidden, probes::office_hidden::run);

    /// 还吐否证证据的
    pub fn generic(ctx: &FileCtx, s: &mut Sink) {
        let (f, x) = probes::generic::run(ctx);
        s.findings.extend(f);
        s.exclusions.extend(x);
    }

    pub fn scan(ctx: &FileCtx, s: &mut Sink) {
        let (f, x) = probes::l2_scan::run(ctx);
        s.findings.extend(f);
        s.exclusions.extend(x);
    }

    /// 还吐位平面预览的
    pub fn pixel(ctx: &FileCtx, s: &mut Sink) {
        let (f, v) = probes::l2_pixel::run(ctx);
        s.findings.extend(f);
        s.previews.extend(v);
    }

    /// 异常雷达：同样带位平面预览
    pub fn anomaly(ctx: &FileCtx, s: &mut Sink) {
        let (f, v) = probes::anomaly::run(ctx);
        s.findings.extend(f);
        s.previews.extend(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Bucket, Severity};

    fn dummy(_ctx: &FileCtx, s: &mut Sink) {
        s.findings.push(Finding::new("t", "L0", Bucket::Tool, Severity::Info, 0.1, "t"));
    }

    fn fake_ctx(fmt_ext: &str) -> FileCtx {
        // 拿仓库里现成的 Cargo.toml 造 ctx：不写临时文件（沙盒里可能没权限），
        // 也不用为测试额外给 FileCtx 加构造器
        let p = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let mut c = FileCtx::open(p).unwrap();
        c.fmt_ext = fmt_ext.to_string();
        c
    }

    fn run(specs: &[ProbeSpec], ctx: &FileCtx) -> (usize, usize, usize) {
        let mut f = Vec::new();
        let mut x = Vec::new();
        let mut v = Vec::new();
        run_table(specs, ctx, Sink { findings: &mut f, exclusions: &mut x, previews: &mut v });
        (f.len(), x.len(), v.len())
    }

    #[test]
    fn ext_filter_matches_only_table_entries() {
        let specs = [
            ProbeSpec { exts: &["png"], gate: Gate::Always, run: dummy },
            ProbeSpec { exts: &["jpg"], gate: Gate::Always, run: dummy },
        ];
        let (n, _, _) = run(&specs, &fake_ctx("png"));
        assert_eq!(n, 1, "只有 png 那一行该跑");
    }

    #[test]
    fn empty_exts_means_any_format() {
        let specs = [ProbeSpec { exts: &[], gate: Gate::Always, run: dummy }];
        let (n, _, _) = run(&specs, &fake_ctx("weird"));
        assert_eq!(n, 1);
    }

    #[test]
    fn gate_blocks_image_probes_without_bitmap() {
        let ctx = fake_ctx("png");
        assert!(ctx.img.is_none());
        let specs = [ProbeSpec { exts: &[], gate: Gate::Image, run: dummy }];
        let (n, _, _) = run(&specs, &ctx);
        assert_eq!(n, 0, "没有位图就不该跑像素探针");
    }

    #[test]
    fn text_gate_accepts_txt_and_text_format() {
        let mut c = fake_ctx("bin");
        c.format = "TEXT".into();
        assert!(Gate::TextLike.ok(&c));
        let mut c2 = fake_ctx("txt");
        assert!(Gate::TextLike.ok(&c2));
        c2.fmt_ext = "png".into();
        c2.format = "PNG".into();
        assert!(!Gate::TextLike.ok(&c2));
    }

    #[test]
    fn table_order_is_respected() {
        // 兜底层必须排第一（它要给所有格式托底），文本层必须排最后
        assert!(PROBES.first().unwrap().exts.is_empty());
        assert_eq!(PROBES.last().unwrap().gate, Gate::TextLike);
    }
}
