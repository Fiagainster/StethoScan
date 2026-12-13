//! L2：像素域统计。位平面结构、卡方、调色板。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Preview, Severity};
use crate::util;
use std::collections::HashSet;

/// 逐平面扫描的像素上限，来自 rules/probes.toml 的 [pixel] max_pixels
pub fn max_pixels() -> usize {
    crate::rules::th().pixel.max_pixels
}

pub struct PlaneStat {
    pub channel: usize,
    pub plane: u8,
    pub ones_ratio: f64,
    pub h_adj: f64,
    pub v_adj: f64,
}

pub fn run(ctx: &FileCtx) -> (Vec<Finding>, Vec<Preview>) {
    let mut out = Vec::new();
    let mut previews = Vec::new();
    let Some(img) = &ctx.img else {
        return (out, previews);
    };
    let (w, h) = (img.w, img.h);
    if w * h > max_pixels() {
        out.push(
            Finding::new(
                "img.too_large",
                "L2",
                Bucket::Visual,
                Severity::Info,
                0.9,
                format!("{}×{} 像素，跳过逐像素统计", w, h),
            )
            .detail("像素量太大，位平面统计会拖慢整体响应。改用 StegSolve 手动看。")
            .act(Action::Steps {
                tool: "stegsolve".into(),
                steps: vec![
                    "打开图片".into(),
                    "左右方向键切换位平面".into(),
                    "留意 bit 0 / bit 1 里是否出现文字或二维码".into(),
                ],
            }),
        );
        return (out, previews);
    }

    // ---- 位平面统计（低 5 位足够，高位天然有结构）----
    let mut stats: Vec<PlaneStat> = Vec::new();
    for c in 0..3usize {
        for p in 0..5u8 {
            let mut ones = 0u64;
            let mut hsame = 0u64;
            let mut vsame = 0u64;
            let mut htot = 0u64;
            let mut vtot = 0u64;
            for y in 0..h {
                for x in 0..w {
                    let b = (img.at(x, y, c) >> p) & 1;
                    if b == 1 {
                        ones += 1;
                    }
                    if x + 1 < w {
                        if b == (img.at(x + 1, y, c) >> p) & 1 {
                            hsame += 1;
                        }
                        htot += 1;
                    }
                    if y + 1 < h {
                        if b == (img.at(x, y + 1, c) >> p) & 1 {
                            vsame += 1;
                        }
                        vtot += 1;
                    }
                }
            }
            let n = (w * h) as f64;
            stats.push(PlaneStat {
                channel: c,
                plane: p,
                ones_ratio: ones as f64 / n,
                h_adj: if htot > 0 { hsame as f64 / htot as f64 } else { 0.5 },
                v_adj: if vtot > 0 { vsame as f64 / vtot as f64 } else { 0.5 },
            });
        }
    }

    // ---- 跨通道对比：同一平面里某个通道明显比另两个"有结构" ----
    let names = ["R", "G", "B"];
    let grayscale = img.px.chunks_exact(3).take(2000).all(|p| p[0] == p[1] && p[1] == p[2]);
    if !grayscale && w * h > 4096 {
        for p in 0..4u8 {
            let row: Vec<&PlaneStat> = stats.iter().filter(|s| s.plane == p).collect();
            let adj: Vec<f64> = row.iter().map(|s| (s.h_adj + s.v_adj) / 2.0).collect();
            let mx = adj.iter().cloned().fold(f64::MIN, f64::max);
            let mn = adj.iter().cloned().fold(f64::MAX, f64::min);
            if mx - mn > 0.12 && mx > 0.62 && mn < 0.56 {
                let idx = adj.iter().position(|&v| (v - mx).abs() < 1e-9).unwrap_or(0);
                let s = row[idx];
                let ch = names[s.channel];
                let mut f = Finding::new(
                    "img.plane_structure",
                    "L2",
                    Bucket::Visual,
                    Severity::Critical,
                    0.88,
                    format!("{} 通道 bit{} 平面有明显结构（相邻一致率 {:.2}）", ch, p, mx),
                )
                .detail(format!(
                    "自然图片的位平面接近随机，相邻位一致率应落在 0.50 附近。这里 {} 通道是 {:.3}，\
                     另外两个通道只有 {:.3} / {:.3} —— 有人在 {} 通道的 bit{} 上画了东西。",
                    ch, s.h_adj, row[(idx + 1) % 3].h_adj, row[(idx + 2) % 3].h_adj, ch, p
                ))
                .ev("平面", format!("{} bit{}", ch, p))
                .ev("水平一致率", format!("{:.3}", s.h_adj))
                .ev("垂直一致率", format!("{:.3}", s.v_adj))
                .ev("另两通道", {
                    let o: Vec<String> = row
                        .iter()
                        .filter(|x| x.channel != s.channel)
                        .map(|x| format!("{:.3}", x.h_adj))
                        .collect();
                    o.join(" / ")
                })
                .act(Action::Steps {
                    tool: "stegsolve".into(),
                    steps: vec![
                        format!("打开图片，方向键切到 {} bit{}", ch, p),
                        "如果是二维码，直接截图丢 QR Research".into(),
                        "如果是文字，放大截图".into(),
                    ],
                })
                .act(Action::Note {
                    text: format!(
                        "也可以用 Python 单独导出这个平面：取每像素 {} 通道的第 {} 位，0→黑 1→白。",
                        ch, p
                    ),
                });
                // 预览
                if previews.len() < 6 {
                    previews.push(make_preview(img, s.channel, p, format!("{} bit{}", ch, p)));
                }
                if let Some(qr) = detect_qr_in_plane(img, s.channel, p) {
                    f = f.ev("方形定位图案", format!("{} 个候选", qr));
                }
                out.push(f);
            }
        }
    }

    // ---- 卡方：LSB 是否被拉平 ----
    if w * h >= 20_000 {
        let mut best: Option<(usize, f64, f64)> = None;
        for c in 0..3usize {
            let vals: Vec<u8> = (0..h)
                .flat_map(|y| (0..w).map(move |x| (x, y)))
                .map(|(x, y)| img.at(x, y, c))
                .collect();
            let (p, chi) = util::lsb_chi_square(&vals);
            if best.map(|(_, bp, _)| p > bp).unwrap_or(true) {
                best = Some((c, p, chi));
            }
        }
        if let Some((c, p, chi)) = best {
            if p > 0.98 {
                out.push(
                    Finding::new(
                        "img.lsb_chisq",
                        "L2",
                        Bucket::Visual,
                        Severity::Medium,
                        0.65,
                        format!("{} 通道 LSB 分布异常平（p={:.3}）", names[c], p),
                    )
                    .statistical()
                    .detail(
                        "卡方攻击（Westfeld-Pfitzmann）：如果把最低位换成秘密比特，原本成对的像素值会被拉成等概率。\
                         p 接近 1 说明 LSB 像被替换过。这条只是统计线索，必须和位平面结构、LSB 盲扫互相印证才算数。",
                    )
                    .ev("通道", names[c].to_string())
                    .ev("p 值", format!("{:.4}", p))
                    .ev("卡方统计量", format!("{:.1}（自由度 127）", chi))
                    .act(Action::Steps {
                        tool: "stegsolve".into(),
                        steps: vec![
                            "切到该通道 bit0 看有没有肉眼可见的图案".into(),
                            "再用 Data Extract 试 RGB 全组合".into(),
                        ],
                    }),
                );
            }
        }
    }

    let mut colors: HashSet<u32> = HashSet::new();
    let step = ((w * h) / 20000).max(1);
    let mut i = 0usize;
    for px in img.px.chunks_exact(3) {
        i += 1;
        if i % step != 0 {
            continue;
        }
        let key = ((px[0] as u32) << 16) | ((px[1] as u32) << 8) | px[2] as u32;
        colors.insert(key);
        if colors.len() > 64 {
            break;
        }
    }
    if colors.len() <= 16 && w > 32 && h > 32 && !grayscale {
        out.push(
            Finding::new(
                "img.few_colors",
                "L2",
                Bucket::Visual,
                Severity::Low,
                0.7,
                format!("只用了 {} 种颜色", colors.len()),
            )
            .detail(
                "色块规整的图片可能本身就是一段程序（Piet 这类深奥语言用色块当指令），也可能藏着调色板层面的信息。",
            )
            .ev("采样颜色数", format!("{}", colors.len()))
            .act(Action::Note {
                text: "怀疑是 Piet：把图片丢到 npiet 在线解释器跑一下，输出往往就是密码。".into(),
            }),
        );
    }

    // ---- 颜色正好落在 Piet 的 20 色调色板里 → 图片本身可能是程序 ----
    // Piet 用固定的 20 色：6 组「亮/中/暗」+ 黑白。自然图片几乎不可能只由这 20 种颜色组成。
    if colors.len() <= 20 && w >= 32 && h >= 32 && !grayscale {
        const PIET: [u32; 20] = [
            0xFFC0C0, 0xFF0000, 0xC00000, 0xFFFFC0, 0xFFFF00, 0x808000, 0xC0FFC0, 0x00FF00,
            0x008000, 0xC0FFFF, 0x00FFFF, 0x008080, 0xC0C0FF, 0x0000FF, 0x000080, 0xFFC0FF,
            0xFF00FF, 0x800080, 0x000000, 0xFFFFFF,
        ];
        if colors.iter().all(|c| PIET.contains(c)) {
            out.push(
                Finding::new(
                    "img.piet_candidate",
                    "L2",
                    Bucket::Tool,
                    Severity::High,
                    0.82,
                    format!("用色正好是 Piet 的 20 色调色板（共 {} 色）", colors.len()),
                )
                .detail(
                    "Piet 是一门「图片即程序」的深奥语言：颜色块是指令，黑块是墙，指针在色块间走。\
                     它的调色板是固定的 20 色，自然图片几乎不可能只由这些颜色组成 —— 颜色对上，\
                     这张图就很可能是一段程序而不是一张画。",
                )
                .ev("采样颜色数", format!("{}", colors.len()))
                .ev("调色板", "Piet 20 色子集".to_string())
                .act(Action::Command {
                    cmd: format!("npiet \"{}\"", ctx.path.display()),
                    note: "本地有 npiet 就直接跑；输出往往就是下一个口令".into(),
                })
                .act(Action::Note {
                    text: "没有 npiet 就用在线的：https://www.bertnase.de/npiet/npiet-execute.php".into(),
                }),
            );
        }
    }

    (out, previews)
}

fn make_preview(img: &crate::ctx::Rgb, c: usize, p: u8, name: String) -> Preview {
    const MAX: usize = 420;
    let scale = ((img.w.max(img.h) as f64) / MAX as f64).max(1.0);
    let w = ((img.w as f64) / scale).max(1.0) as usize;
    let h = ((img.h as f64) / scale).max(1.0) as usize;
    let mut gray = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let sx = ((x as f64) * scale) as usize;
            let sy = ((y as f64) * scale) as usize;
            let sx = sx.min(img.w - 1);
            let sy = sy.min(img.h - 1);
            let b = (img.at(sx, sy, c) >> p) & 1;
            gray[y * w + x] = if b == 1 { 255 } else { 0 };
        }
    }
    Preview { name, w: w as u32, h: h as u32, gray }
}

/// 在指定平面里找二维码的三个定位角（1:1:3:1:1 同心方）
pub fn detect_qr_in_plane(img: &crate::ctx::Rgb, c: usize, p: u8) -> Option<usize> {
    const MAXW: usize = 320;
    let scale = (img.w / MAXW).max(1);
    let w = img.w / scale;
    let h = img.h / scale;
    if w < 40 || h < 40 {
        return None;
    }
    let mut bits = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            bits[y * w + x] = (img.at(x * scale, y * scale, c) >> p) & 1;
        }
    }
    let mut centers = Vec::new();
    for y in 0..h {
        let mut x = 0usize;
        while x < w {
            if bits[y * w + x] == 1 {
                let start = x;
                while x < w && bits[y * w + x] == 1 {
                    x += 1;
                }
                let run1 = x - start;
                if run1 < 1 || x >= w {
                    continue;
                }
                let s2 = x;
                while x < w && bits[y * w + x] == 0 {
                    x += 1;
                }
                let run0 = x - s2;
                let s3 = x;
                while x < w && bits[y * w + x] == 1 {
                    x += 1;
                }
                let run2 = x - s3;
                let s4 = x;
                while x < w && bits[y * w + x] == 0 {
                    x += 1;
                }
                let run3 = x - s4;
                let s5 = x;
                while x < w && bits[y * w + x] == 1 {
                    x += 1;
                }
                let run4 = x - s5;
                let total = run1 + run0 + run2 + run3 + run4;
                if total < 7 {
                    continue;
                }
                let unit = total as f64 / 7.0;
                let ok = |r: usize| ((r as f64) - unit).abs() <= unit * 0.6;
                let center_ok = ((run2 as f64) - 3.0 * unit).abs() <= unit * 1.2;
                if ok(run1) && ok(run0) && center_ok && ok(run3) && ok(run4) {
                    let cx = s3 + run2 / 2;
                    // 垂直方向粗略校验
                    let mut vr = 0;
                    let mut yy = y as isize;
                    while yy >= 0 && bits[yy as usize * w + cx] == 1 {
                        vr += 1;
                        yy -= 1;
                    }
                    if vr >= run2 / 2 {
                        centers.push((cx, y));
                    }
                }
            } else {
                x += 1;
            }
        }
    }
    // 去重
    centers.sort();
    centers.dedup_by(|a, b| (a.0 as i64 - b.0 as i64).abs() < 6 && (a.1 as i64 - b.1 as i64).abs() < 6);
    if centers.len() >= 2 {
        Some(centers.len())
    } else {
        None
    }
}
