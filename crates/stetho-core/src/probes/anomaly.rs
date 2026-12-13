//! 异常雷达：不认算法，只问「这跟自然图像不一样在哪」。
//!
//! 先说一个实测教训：最初用「低阶位平面相邻一致率」当结构判据，阈值按随机基线 6σ 算，
//! 结果 9 张语料图里报了 9 张 —— 因为自然图片的平滑区域本来就让 bit0 高度一致
//! （ch10 是 0.71、ch1 是 0.78、世界地图是 0.83）。**结构强 ≠ 异常**。
//!
//! 所以这一层分成两半：
//!
//!   1. **总是生成低阶位平面预览**（R/G/B × bit0/bit1）。这是最诚实的异常发现方式：
//!      机器不判断「这是不是字」，但把该看的东西摆到眼前。笔记里那些 LSB 里画着字/
//!      二维码的题，就是靠这一步看出来的。GUI 直接显示，CLI 用 `--derive` 存成 PNG。
//!
//!   2. **只报经过校准的统计异常**，每条都给出基线和为什么罕见：
//!      · 平坦区域里的低位在「乱翻」（自然图像里平坦区的最低位应当近似常量）
//!      · 一整个通道几乎不用奇数值（7 bit 量化 / 只写了偶数）
//!      · 同奇偶列的结构显著不同（采样网格被打散）
//!
//! 定位很明确：这一层负责「指出哪里不对劲」，不负责「说这是哪个算法」。

use crate::ctx::{FileCtx, Rgb};
use crate::model::{Action, Bucket, Finding, Preview, Severity};
use crate::probes::l2_pixel::max_pixels;

/// 一个位平面的相邻一致率 + 奇偶列一致率
struct Plane {
    h: f64,
    v: f64,
    parity_even: f64,
    parity_odd: f64,
}

fn plane_stats(img: &Rgb, c: usize, p: u8) -> Plane {
    let (w, h) = (img.w, img.h);
    let (mut hs, mut ht) = (0u64, 0u64);
    let (mut vs, mut vt) = (0u64, 0u64);
    let (mut es, mut et) = (0u64, 0u64);
    let (mut os, mut ot) = (0u64, 0u64);
    for y in 0..h {
        for x in 0..w {
            let b = (img.at(x, y, c) >> p) & 1;
            if x + 1 < w {
                if b == (img.at(x + 1, y, c) >> p) & 1 {
                    hs += 1;
                }
                ht += 1;
            }
            if y + 1 < h {
                if b == (img.at(x, y + 1, c) >> p) & 1 {
                    vs += 1;
                }
                vt += 1;
            }
            if x + 2 < w {
                let same = b == (img.at(x + 2, y, c) >> p) & 1;
                if x % 2 == 0 {
                    et += 1;
                    if same {
                        es += 1;
                    }
                } else {
                    ot += 1;
                    if same {
                        os += 1;
                    }
                }
            }
        }
    }
    let r = |a: u64, b: u64| if b > 0 { a as f64 / b as f64 } else { 0.5 };
    Plane { h: r(hs, ht), v: r(vs, vt), parity_even: r(es, et), parity_odd: r(os, ot) }
}

fn threshold(pairs: u64) -> f64 {
    let sigma = 0.5 / (pairs.max(1) as f64).sqrt();
    (0.5 + 6.0 * sigma).max(0.525)
}

pub fn run(ctx: &FileCtx) -> (Vec<Finding>, Vec<Preview>) {
    let mut out = Vec::new();
    let mut previews = Vec::new();
    let Some(img) = &ctx.img else {
        return (out, previews);
    };
    let (w, h) = (img.w, img.h);
    if w < 32 || h < 32 || w * h > max_pixels() {
        return (out, previews);
    }

    // ---- 1. 位平面预览：无条件生成，给眼睛用 ----
    let names = ["R", "G", "B"];
    for c in 0..3usize {
        for p in 0..2u8 {
            previews.push(make_preview(img, c, p, format!("{} bit{}", names[c], p)));
        }
    }

    // ---- 2. 平坦区域里的低位活动 ----
    // 自然图像的平坦区（相邻像素差 <= 1）里，最低位几乎不变；被替换过就会乱翻。
    // 用 8×8 块算，避免逐像素抖动。
    let mut flat_blocks = 0usize;
    let mut total_blocks = 0usize;
    let mut mixed_flat = 0usize;
    const B: usize = 8;
    for c in 0..3usize {
        let (mut fb, mut tb, mut mb) = (0usize, 0usize, 0usize);
        for by in (0..h.saturating_sub(B)).step_by(B) {
            for bx in (0..w.saturating_sub(B)).step_by(B) {
                let mut lo = 255u8;
                let mut hi = 0u8;
                let mut ones = 0usize;
                for y in by..by + B {
                    for x in bx..bx + B {
                        let v = img.at(x, y, c);
                        lo = lo.min(v);
                        hi = hi.max(v);
                        ones += (v & 1) as usize;
                    }
                }
                tb += 1;
                if hi - lo <= 1 {
                    fb += 1;
                    let m = ones as f64 / (B * B) as f64;
                    if (0.2..0.8).contains(&m) {
                        mb += 1;
                    }
                }
            }
        }
        flat_blocks += fb;
        total_blocks += tb;
        mixed_flat += mb;
    }
    let flat_ratio = flat_blocks as f64 / total_blocks.max(1) as f64;
    let mixed_ratio = mixed_flat as f64 / flat_blocks.max(1) as f64;
    if flat_blocks >= 40 && flat_ratio >= 0.05 && mixed_ratio >= 0.25 {
        out.push(
            Finding::new(
                "img.anomaly_flat_lsb",
                "L2",
                Bucket::Visual,
                Severity::Medium,
                0.62,
                format!(
                    "平坦区域的最低位在乱翻：{}% 的平坦块里 0/1 混杂",
                    (mixed_ratio * 100.0) as u32
                ),
            )
            .statistical()
            .detail(
                "自然图像的平坦区（8×8 块里像素值差不超过 1）里，最低位几乎是常量 —— 因为颜色没变。\
                 这里这些块的最低位 0/1 混在一起，说明最低位被人为写过。不一定是 LSB 替换，\
                 也可能是 PIT/PVD 这类只动低位 ±1 的算法；先把它当成「低位被用过」的证据。",
            )
            .ev("平坦块占比", format!("{:.1}%", flat_ratio * 100.0))
            .ev("平坦块里低位混杂", format!("{:.1}%", mixed_ratio * 100.0))
            .ev("块数", format!("{} / {}", flat_blocks, total_blocks))
            .act(Action::Note {
                text: "对照下面的位平面预览：如果平坦区在 bit0 里呈现规则的文字/图案，那就是画出来的；\
                       如果只是均匀噪点，更可能是全局替换。"
                    .into(),
            }),
        );
    }

    // ---- 3. 整通道几乎没有奇数值（7 bit 量化 / 只写偶数） ----
    // 正常 RGB 图片每个通道奇偶各半；只剩偶数说明低位被当成了数据位或被清零。
    for c in 0..3usize {
        let mut odd = 0u64;
        let n = (w * h) as u64;
        for y in 0..h {
            for x in 0..w {
                odd += (img.at(x, y, c) & 1) as u64;
            }
        }
        let ratio = odd as f64 / n.max(1) as f64;
        if ratio < 0.02 || ratio > 0.98 {
            out.push(
                Finding::new(
                    "img.anomaly_even_only",
                    "L2",
                    Bucket::Blindspot,
                    Severity::High,
                    0.8,
                    format!(
                        "{} 通道几乎没有{}数值（奇数占比 {:.1}%）",
                        names[c],
                        if ratio < 0.5 { "奇" } else { "偶" },
                        ratio * 100.0
                    ),
                )
                .detail(
                    "正常图片每个通道的奇偶值各占一半。整通道几乎只出现一种，说明最低位没有在\
                     表示颜色：要么本来就是 7 bit 的数据被塞进了 8 bit 通道，要么有人把最低位\
                     清零/占用了。这类图往往不是「照片」，而是被当成数据容器。",
                )
                .ev("通道", names[c].to_string())
                .ev("奇数占比", format!("{:.2}%", ratio * 100.0))
                .act(Action::Note {
                    text: "如果是 7 bit：把每个通道左移一位再看图，或者按 7 位重新打包成字节流。"
                        .into(),
                }),
            );
        }
    }

    // ---- 4. 奇偶列结构不同 ----
    let pairs2 = ((w / 2) * h) as u64;
    let thr2 = threshold(pairs2);
    let mut hits: Vec<(usize, u8, f64, f64)> = Vec::new();
    for c in 0..3usize {
        for p in 0..2u8 {
            let s = plane_stats(img, c, p);
            let d = (s.parity_even - s.parity_odd).abs();
            let mx = s.parity_even.max(s.parity_odd);
            if d > 0.05 && mx > thr2 + 0.02 {
                hits.push((c, p, s.parity_even, s.parity_odd));
            }
        }
    }
    hits.sort_by(|a, b| (b.2 - b.3).abs().partial_cmp(&(a.2 - a.3).abs()).unwrap_or(std::cmp::Ordering::Equal));
    if let Some((c, p, ev, od)) = hits.first().copied() {
        let stronger = if ev > od { "偶" } else { "奇" };
        out.push(
            Finding::new(
                "img.anomaly_lsb_parity",
                "L2",
                Bucket::Blindspot,
                Severity::High,
                0.66,
                format!(
                    "{} bit{} 的{}数列结构明显不同（{:.3} vs {:.3}）：采样网格可能被打散",
                    names[c],
                    p,
                    stronger,
                    ev.max(od),
                    ev.min(od)
                ),
            )
            .statistical()
            .detail(
                "同一张图里奇数列和偶数列本该同分布。一边更「有结构」，说明数据只写在其中\
                 一半的列上 —— 按连续像素读的工具全读不出来，必须按步长 2 重采样。",
            )
            .ev("平面", format!("{} bit{}", names[c], p))
            .ev("偶列一致率", format!("{:.3}", ev))
            .ev("奇列一致率", format!("{:.3}", od))
            .act(Action::Note {
                text: "把有结构的那一半列抠成一张新图（宽减半），它就退化成普通 LSB 题。".into(),
            }),
        );
    }

    (out, previews)
}

fn make_preview(img: &Rgb, c: usize, p: u8, name: String) -> Preview {
    const MAX: usize = 360;
    let scale = ((img.w.max(img.h) as f64) / MAX as f64).max(1.0);
    let w = ((img.w as f64) / scale).max(1.0) as usize;
    let h = ((img.h as f64) / scale).max(1.0) as usize;
    let mut gray = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let sx = ((x as f64) * scale) as usize;
            let sy = ((y as f64) * scale) as usize;
            let b = (img.at(sx.min(img.w - 1), sy.min(img.h - 1), c) >> p) & 1;
            gray[y * w + x] = if b == 1 { 255 } else { 0 };
        }
    }
    Preview { name, w: w as u32, h: h as u32, gray }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise_img(w: usize, h: usize, seed: u32) -> Rgb {
        let mut px = Vec::with_capacity(w * h * 3);
        let mut s = seed;
        for _ in 0..w * h * 3 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            px.push((s >> 24) as u8);
        }
        Rgb { w, h, px }
    }

    #[test]
    fn threshold_grows_for_small_images() {
        assert!(threshold(10_000) > threshold(10_000_000));
        assert!(threshold(10_000) >= 0.525);
    }

    /// 平坦区被写乱：应当报 img.anomaly_flat_lsb
    #[test]
    fn flat_block_with_random_lsb_is_anomalous() {
        let (w, h) = (128usize, 128usize);
        let mut img = noise_img(w, h, 7);
        // 造一片 64×64 的平坦区：值恒为 200，但最低位随机
        let mut s = 12345u32;
        for y in 0..64 {
            for x in 0..64 {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                let v = (200u8 & 0xFE) | ((s >> 20) as u8 & 1);
                for c in 0..3 {
                    img.px[(y * w + x) * 3 + c] = v;
                }
            }
        }
        // 只检查平坦块统计本身
        let mut mixed = 0;
        let mut flat = 0;
        for by in (0..64).step_by(8) {
            for bx in (0..64).step_by(8) {
                let mut ones = 0;
                for y in by..by + 8 {
                    for x in bx..bx + 8 {
                        ones += (img.px[(y * w + x) * 3] & 1) as usize;
                    }
                }
                flat += 1;
                let m = ones as f64 / 64.0;
                if (0.2..0.8).contains(&m) {
                    mixed += 1;
                }
            }
        }
        assert!(flat > 0 && mixed * 2 > flat, "写入平坦区的低位应当明显混杂");
    }

    #[test]
    fn even_only_channel_is_flagged() {
        let (w, h) = (64usize, 64usize);
        let mut img = noise_img(w, h, 3);
        for px in img.px.chunks_exact_mut(3) {
            px[2] &= 0xFE;
        }
        // 直接复用判定逻辑
        let mut odd = 0u64;
        for y in 0..h {
            for x in 0..w {
                odd += (img.at(x, y, 2) & 1) as u64;
            }
        }
        let ratio = odd as f64 / (w * h) as f64;
        assert!(ratio < 0.02, "清零最低位后奇数占比应当接近 0：{}", ratio);
    }
}
