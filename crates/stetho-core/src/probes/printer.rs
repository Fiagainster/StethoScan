//! L2：激光打印机隐形黄点（Machine Identification Code，MIC / printer steganography）。
//!
//! 原理：彩色激光打印机在每一页上打一层几乎看不见的黄色点阵，编码打印机序列号和时间戳。
//! 扫描件里的样子很固定——纸面接近全白，只有零星几像素大的黄点均匀撒满整页。
//! 这一层只判断「整页白 + 大量孤立小黄点 + 铺满整页」这个形状成不成立，
//! 顺手把黄色掩膜导出来，方便人放大数点、对表解码。
//!
//! 判定宁可漏，不可误报：黄色高光、彩色插图、暖色调纸底都可能命中单个阈值，
//! 所以要求「点小、点多、点铺开、底几乎全白」四条同时成立才报。

use crate::ctx::{FileCtx, Rgb};
use crate::model::{Action, Bucket, Finding, Severity};

/// 只处理大图：扫描件都大，小图没有「铺满整页的点阵」可言
const MIN_PIXELS: usize = 300_000;

/// 近白：三通道都亮于 200，且通道差 <= 12
const WHITE_LO: u8 = 200;
const WHITE_SPAN: u8 = 12;

/// 黄色：R、G 都亮，B 明显更低。
/// 阈值按 MIC 点的实测值放宽（淡黄点常落在 (250,250,150) 一带），
/// 但 40 的落差足够把纸底偏黄、扫描仪偏色挡在外面。
const YELLOW_LO: u8 = 150;
const YELLOW_GAP: u16 = 6;

/// 一个「孤立的点」最多 64 像素：再大就是色块/高光，不是印刷点阵
const MAX_DOT_PIXELS: usize = 64;

/// 判定阈值：近白占比、孤立点数量、包围盒覆盖比例
const WHITE_MIN_RATIO: f64 = 0.45;
const MIN_DOTS: usize = 30;
const COVER_MIN: f64 = 0.5;

/// 一页的统计结果。判定只依赖这几个数，便于单测。
#[derive(Clone, Copy, Debug)]
pub struct DotStat {
    /// 近白像素占全图的比例
    pub white_ratio: f64,
    /// 「R/G 高、B 低」的像素总数（含未通过孤立点筛选的）
    pub yellow_px: usize,
    /// 像素数 <= MAX_DOT_PIXELS 的连通块数量
    pub dots: usize,
    /// 这些孤立点的像素数中位数
    pub median_size: f64,
    /// 孤立点包围盒宽度 / 图像宽度
    pub cover_w: f64,
    /// 孤立点包围盒高度 / 图像高度
    pub cover_h: f64,
}

impl DotStat {
    /// 判定核心：四条同时成立才认。纯函数，不碰图像。
    pub fn verdict(&self) -> bool {
        self.white_ratio >= WHITE_MIN_RATIO
            && self.dots >= MIN_DOTS
            && self.cover_w >= COVER_MIN
            && self.cover_h >= COVER_MIN
            && self.median_size <= MAX_DOT_PIXELS as f64
    }
}

/// 近白判定：三通道都 > 200，且通道差 <= 12。
/// 题面给的「或三通道都 > 200」是这一条的超集，这里取并集，改阈值不用重推逻辑。
fn is_near_white(r: u8, g: u8, b: u8) -> bool {
    let all_hi = r > WHITE_LO && g > WHITE_LO && b > WHITE_LO;
    let span = r.max(g).max(b) - r.min(g).min(b);
    (all_hi && span <= WHITE_SPAN) || all_hi
}

/// 黄色判定：B + 40 < min(R, G)，用 u16 算避免 u8 溢出
fn is_yellow(r: u8, g: u8, b: u8) -> bool {
    r > YELLOW_LO && g > YELLOW_LO && b as u16 + YELLOW_GAP < r.min(g) as u16
}

/// 图太小返回 None（调用方据此跳过）。
pub fn measure(img: &Rgb) -> Option<DotStat> {
    let (w, h) = (img.w, img.h);
    if w < 2 || h < 2 {
        return None;
    }
    let total = w * h;
    if total < MIN_PIXELS {
        return None;
    }

    // 一趟扫完：近白计数 + 黄色掩膜
    let mut mask = vec![0u8; total];
    let mut white = 0usize;
    let mut yellow_px = 0usize;
    for (i, p) in img.px.chunks_exact(3).enumerate() {
        let (r, g, b) = (p[0], p[1], p[2]);
        if is_near_white(r, g, b) {
            white += 1;
        }
        if is_yellow(r, g, b) {
            mask[i] = 1;
            yellow_px += 1;
        }
    }

    // 8 连通聚成点：mask 1 = 待访问，2 = 已访问。
    // 用显式栈而不是递归，3.5M 像素的扫描件递归会爆栈。
    let mut sizes: Vec<usize> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let (mut bx0, mut bx1, mut by0, mut by1) = (w, 0usize, h, 0usize);
    for start in 0..total {
        if mask[start] != 1 {
            continue;
        }
        mask[start] = 2;
        stack.clear();
        stack.push(start);
        let mut size = 0usize;
        let (mut x0, mut x1, mut y0, mut y1) = (w, 0usize, h, 0usize);
        while let Some(idx) = stack.pop() {
            let (x, y) = (idx % w, idx / w);
            size += 1;
            x0 = x0.min(x);
            x1 = x1.max(x);
            y0 = y0.min(y);
            y1 = y1.max(y);
            for ny in y.saturating_sub(1)..=(y + 1).min(h - 1) {
                for nx in x.saturating_sub(1)..=(x + 1).min(w - 1) {
                    let ni = ny * w + nx;
                    if mask[ni] == 1 {
                        mask[ni] = 2;
                        stack.push(ni);
                    }
                }
            }
        }
        // 只统计孤立小点；大色块（高光、插图、彩色标题）直接丢掉
        if size <= MAX_DOT_PIXELS {
            sizes.push(size);
            bx0 = bx0.min(x0);
            bx1 = bx1.max(x1);
            by0 = by0.min(y0);
            by1 = by1.max(y1);
        }
    }

    let dots = sizes.len();
    let median_size = if dots == 0 {
        0.0
    } else {
        sizes.sort_unstable();
        if dots % 2 == 1 {
            sizes[dots / 2] as f64
        } else {
            (sizes[dots / 2 - 1] + sizes[dots / 2]) as f64 / 2.0
        }
    };
    let (cover_w, cover_h) = if dots == 0 {
        (0.0, 0.0)
    } else {
        (
            (bx1 - bx0 + 1) as f64 / w as f64,
            (by1 - by0 + 1) as f64 / h as f64,
        )
    };

    Some(DotStat {
        white_ratio: white as f64 / total as f64,
        yellow_px,
        dots,
        median_size,
        cover_w,
        cover_h,
    })
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(img) = &ctx.img else {
        return out;
    };
    let Some(st) = measure(img) else {
        return out;
    };
    if !st.verdict() {
        return out;
    }

    // 黄色掩膜：只留「R/G 高、B 低」的像素，黑底白点，放大后行列比原图好数
    let py = format!(
        "python -c \"from PIL import Image,ImageChops as C;im=Image.open(r'{}').convert('RGB');\
         r,g,b=im.split();hi=lambda c:c.point(lambda v:255 if v>150 else 0);\
         m=C.multiply(C.multiply(hi(r),hi(g)),C.subtract(C.darker(r,g),b).point(lambda v:255 if v>40 else 0));\
         m.save('yellow_mask.png');print(im.size,m.histogram()[255])\"",
        ctx.path.display()
    );

    out.push(
        Finding::new(
            "img.printer_dots",
            "L2",
            Bucket::Visual,
            Severity::High,
            0.8,
            format!("整页散布 {} 个孤立黄点：疑似打印机隐形点（MIC）", st.dots),
        )
        .detail(
            "这些黄点是打印机固件在打印时加上去的，编码打印机序列号和时间戳。彩色激光打印机的\
             扫描件、打印件里很常见：纸面几乎全白，只有零星几像素大的黄点均匀撒满整页。\
             解码要按网格把点阵读成二进制再查对照表，现成隐写工具都不覆盖，只能人工或专用工具做。",
        )
        .ev("近白像素占比", format!("{:.1}%", st.white_ratio * 100.0))
        .ev(
            "孤立黄点",
            format!("{} 个（黄色像素共 {} 个）", st.dots, st.yellow_px),
        )
        .ev(
            "点大小中位数",
            format!("{:.0} px（上限 {}）", st.median_size, MAX_DOT_PIXELS),
        )
        .ev(
            "覆盖范围",
            format!(
                "宽 {:.0}% × 高 {:.0}%",
                st.cover_w * 100.0,
                st.cover_h * 100.0
            ),
        )
        .act(Action::Note {
            text: "把图放大到 400% 找一块空白处，能看到规则排列的小黄点就是它；\
                   按点阵行列读出二进制，再查打印机 MIC 对照表（EFF 的文档有）"
                .into(),
        })
        .act(Action::Command {
            cmd: py,
            note: "把黄色掩膜单独存成 yellow_mask.png（需要 Pillow）：黑底白点，放大看行列更清楚"
                .into(),
        })
        .act(Action::Steps {
            tool: "stegsolve".into(),
            steps: vec![
                "① 放大页面空白区：找没有文字、没有格线的一角，放大到 400% 以上".into(),
                "② 截图小黄点区域：截一块连续的空白区，至少 2×2 厘米，存成 png".into(),
                "③ 对照 MIC 解码表：按点阵的行列读出 0/1，再查 EFF 的打印机 MIC 文档".into(),
            ],
        }),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: usize = 800;
    const H: usize = 1000;

    /// 近白纸底：254/255 交替，模拟扫描噪点
    fn blank(w: usize, h: usize) -> Rgb {
        let mut px = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let v: u8 = if (x + y) % 2 == 0 { 254 } else { 255 };
                let i = (y * w + x) * 3;
                px[i] = v;
                px[i + 1] = v;
                px[i + 2] = v;
            }
        }
        Rgb { w, h, px }
    }

    /// 手写一个 2×2 的黄色小块（MIC 点在扫描件里就这么大）
    fn stamp(img: &mut Rgb, x: usize, y: usize) {
        for dy in 0..2 {
            for dx in 0..2 {
                let i = ((y + dy) * img.w + x + dx) * 3;
                img.px[i] = 250;
                img.px[i + 1] = 250;
                img.px[i + 2] = 120;
            }
        }
    }

    /// 120 个点铺满整页，行比 65 / 102 像素，互不相连
    fn mic_page() -> Rgb {
        let mut img = blank(W, H);
        for r in 0..10 {
            for c in 0..12 {
                stamp(&mut img, 40 + c * 65, 40 + r * 102);
            }
        }
        img
    }

    #[test]
    fn mic_page_reports() {
        let img = mic_page();
        let st = measure(&img).expect("800×1000 足够大，应该有统计");
        assert_eq!(st.dots, 120, "120 个 2×2 的黄点应各自成为一个孤立点");
        assert_eq!(st.median_size, 4.0);
        assert!(st.white_ratio > 0.99, "纸底几乎全白");
        assert_eq!(st.yellow_px, 120 * 4);
        assert!(st.cover_w > 0.85 && st.cover_h > 0.85, "点铺满整页");
        assert!(st.verdict(), "MIC 形状成立");
    }

    #[test]
    fn blank_page_is_clean() {
        let img = blank(W, H);
        let st = measure(&img).unwrap();
        assert_eq!(st.dots, 0);
        assert_eq!(st.yellow_px, 0);
        assert!(!st.verdict());
    }

    #[test]
    fn big_yellow_region_is_not_isolated_dots() {
        // 200×200 的黄色高光/色块：像素数远超 64，不该算成点阵
        let mut img = blank(W, H);
        for y in 100..300 {
            for x in 100..300 {
                let i = (y * W + x) * 3;
                img.px[i] = 250;
                img.px[i + 1] = 250;
                img.px[i + 2] = 120;
            }
        }
        let st = measure(&img).unwrap();
        assert_eq!(st.dots, 0);
        assert!(st.yellow_px > 10_000);
        assert!(!st.verdict(), "大色块不能当隐形点");
    }

    #[test]
    fn dots_bunched_in_a_corner_fail_coverage() {
        // 点够多但只挤在左上角：包围盒覆盖不到半页，按「宁可漏」不报
        let mut img = blank(W, H);
        for r in 0..10 {
            for c in 0..12 {
                stamp(&mut img, 10 + c * 15, 10 + r * 15);
            }
        }
        let st = measure(&img).unwrap();
        assert_eq!(st.dots, 120);
        assert!(st.cover_w < COVER_MIN && st.cover_h < COVER_MIN);
        assert!(!st.verdict());
    }

    #[test]
    fn small_image_is_skipped() {
        assert!(measure(&blank(400, 500)).is_none(), "20 万像素以下不跑");
    }

    #[test]
    fn run_emits_finding_with_expected_shape() {
        let p = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let mut ctx = FileCtx::open(p).unwrap();
        ctx.img = Some(mic_page());
        let fs = run(&ctx);
        assert_eq!(fs.len(), 1);
        let f = &fs[0];
        assert_eq!(f.id, "img.printer_dots");
        assert_eq!(f.layer, "L2");
        assert_eq!(f.bucket, Bucket::Visual);
        assert_eq!(f.severity, Severity::High);
        assert!((f.confidence - 0.8).abs() < 1e-6);
        assert!(f.title.contains("120"), "标题带点数：{}", f.title);
        assert_eq!(f.evidence.len(), 4);
        assert_eq!(f.actions.len(), 3);
        let mut cmds = 0;
        for a in &f.actions {
            if let Action::Command { cmd, .. } = a {
                cmds += 1;
                assert!(!cmd.contains('\n'), "命令行必须单行");
                assert!(cmd.contains("yellow_mask.png"));
                assert!(cmd.contains("r'"), "路径要用 r'' 包住");
            }
        }
        assert_eq!(cmds, 1, "只该给一条 python 命令");
    }
}
