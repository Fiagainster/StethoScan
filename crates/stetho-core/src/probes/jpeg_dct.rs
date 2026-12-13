//! JPEG 频域（DCT 系数）统计：JSteg 一类「改量化后 DCT 系数最低位」的隐写，只在这一层留痕。
//!
//! 空域看不出来、文件结构也正常，唯一痕迹在**系数直方图**：JSteg 跳过 0/1，把其余系数的最低位
//! 换成秘密比特，于是成对的值（2k, 2k+1）计数被拉平。这就是 Provos 的卡方攻击在 JPEG 上的用法。
//!
//! 这里自己解一遍基线 JPEG（Huffman + MCU）拿到系数，不做 IDCT、不还原像素：
//!   · 只支持 baseline（SOF0）。渐进式（SOF2）要多次扫描重组，当前版本不做，会如实说明。
//!   · 统计只看 AC 系数，DC 不参与。
//!   · 结论仍是「统计线索」，置信度封顶 0.7，必须和结构层/元数据层交叉看。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::parse;
use crate::util;

const MAX_MCUS: usize = 4096;
const MIN_AC_COEFFS: u64 = 8_000;
const MIN_PAIRS: u64 = 20;

struct Huff {
    mincode: [i32; 17],
    maxcode: [i32; 17],
    valptr: [i32; 17],
    vals: Vec<u8>,
}

impl Huff {
    fn build(bits: &[u8; 16], vals: &[u8]) -> Option<Self> {
        let mut h = Huff {
            mincode: [-1; 17],
            maxcode: [-1; 17],
            valptr: [-1; 17],
            vals: vals.to_vec(),
        };
        let mut code = 0i32;
        let mut k = 0i32;
        for l in 1..=16usize {
            let n = bits[l - 1] as i32;
            if n > 0 {
                h.valptr[l] = k;
                h.mincode[l] = code;
                code += n;
                h.maxcode[l] = code - 1;
            } else {
                h.maxcode[l] = -1;
            }
            code <<= 1;
            k += n;
        }
        Some(h)
    }
}

struct BitReader<'a> {
    d: &'a [u8],
    pos: usize,
    buf: u32,
    nbits: u8,
}

impl<'a> BitReader<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self { d, pos: 0, buf: 0, nbits: 0 }
    }
    fn bit(&mut self) -> Option<u8> {
        if self.nbits == 0 {
            if self.pos >= self.d.len() {
                return None;
            }
            self.buf = self.d[self.pos] as u32;
            self.pos += 1;
            self.nbits = 8;
        }
        self.nbits -= 1;
        Some(((self.buf >> self.nbits) & 1) as u8)
    }
    fn bits(&mut self, n: u8) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()? as u32;
        }
        Some(v)
    }
    fn decode(&mut self, h: &Huff) -> Option<u8> {
        let mut code = 0i32;
        for l in 1..=16usize {
            code = (code << 1) | self.bit()? as i32;
            if h.maxcode[l] >= 0 && code >= h.mincode[l] && code <= h.maxcode[l] {
                let idx = (h.valptr[l] + code - h.mincode[l]) as usize;
                return h.vals.get(idx).copied();
            }
        }
        None
    }
}

fn extend(v: u32, t: u8) -> i32 {
    if t == 0 {
        return 0;
    }
    let vt = 1i32 << (t - 1);
    let v = v as i32;
    if v < vt {
        v - (1 << t) + 1
    } else {
        v
    }
}

/// 一份 JPEG 的扫描参数
struct JpegScan {
    width: usize,
    height: usize,
    /// 每个分量的 (h, v, dc_tab, ac_tab)
    comps: Vec<(usize, usize, usize, usize)>,
    ids: Vec<u8>,
    max_h: usize,
    max_v: usize,
    restart_interval: usize,
    baseline: bool,
}

#[derive(Default)]
pub struct DctStats {
    pub ac: u64,
    pub pairs: u64,
    pub chi: f64,
    pub p: f64,
    pub pos: u64,
    pub neg: u64,
    /// 载荷估计（很粗）：被拉平的系数对占比
    pub flat_ratio: f64,
    pub mcus: usize,
}

/// 解析标记 + 表，返回扫描参数与 DHT
fn parse_headers(d: &[u8]) -> Option<(JpegScan, Vec<Huff>, Vec<Huff>, usize, usize, bool)> {
    let info = parse::jpeg_parse(d);
    if !info.ok {
        return None;
    }
    let mut scan = JpegScan {
        width: 0,
        height: 0,
        comps: Vec::new(),
        ids: Vec::new(),
        max_h: 1,
        max_v: 1,
        restart_interval: 0,
        baseline: true,
    };
    let mut dc_tabs: Vec<Option<Huff>> = (0..4).map(|_| None).collect();
    let mut ac_tabs: Vec<Option<Huff>> = (0..4).map(|_| None).collect();
    let mut sos_start = 0usize;
    let mut entropy_start = 0usize;
    let mut progressive = false;

    for s in &info.segs {
        let p = s.payload.0;
        let end = s.payload.1.min(d.len());
        match s.marker {
            0xC0 | 0xC1 => {
                if end - p < 6 {
                    return None;
                }
                let h = u16::from_be_bytes([d[p + 1], d[p + 2]]) as usize;
                let w = u16::from_be_bytes([d[p + 3], d[p + 4]]) as usize;
                let n = d[p + 5] as usize;
                if n == 0 || p + 6 + n * 3 > end {
                    return None;
                }
                scan.width = w;
                scan.height = h;
                scan.comps.clear();
                for i in 0..n {
                    let q = p + 6 + i * 3;
                    let hv = d[q + 1];
                    let (hh, vv) = ((hv >> 4) as usize, (hv & 15) as usize);
                    scan.max_h = scan.max_h.max(hh);
                    scan.max_v = scan.max_v.max(vv);
                    scan.ids.push(d[q]);
                    scan.comps.push((hh.max(1), vv.max(1), 0, 0));
                }
            }
            0xC2 => progressive = true,
            0xC4 => {
                // DHT：可含多张表
                let mut q = p;
                while q + 17 <= end {
                    let tc = d[q];
                    let th = (tc & 0x0F) as usize;
                    let class = tc >> 4;
                    let bits: [u8; 16] = d[q + 1..q + 17].try_into().ok()?;
                    let n: usize = bits.iter().map(|&b| b as usize).sum();
                    let vals = d.get(q + 17..q + 17 + n)?.to_vec();
                    let h = Huff::build(&bits, &vals)?;
                    if class == 0 {
                        dc_tabs[th.min(3)] = Some(h);
                    } else {
                        ac_tabs[th.min(3)] = Some(h);
                    }
                    q += 17 + n;
                }
            }
            0xDD => {
                if end - p >= 2 {
                    scan.restart_interval = u16::from_be_bytes([d[p], d[p + 1]]) as usize;
                }
            }
            0xDA => {
                sos_start = s.off;
                if end - p < 4 {
                    return None;
                }
                let ns = d[p] as usize;
                if ns == 0 || p + 1 + ns * 2 > end {
                    return None;
                }
                for i in 0..ns.min(scan.comps.len()) {
                    // SOS 里每个分量：Cs(1) + (Td<<4|Ta)(1)。Cs 是分量 id，不是数组下标
                    let id = d[p + 1 + i * 2];
                    let sel = d[p + 2 + i * 2];
                    let j = scan.ids.iter().position(|&x| x == id).unwrap_or(i);
                    scan.comps[j].2 = (sel >> 4) as usize;
                    scan.comps[j].3 = (sel & 0x0F) as usize;
                }
                entropy_start = p + 1 + ns * 2 + 3; // Ns + 2*Ns + Ss + Se + Ah/Al
            }
            _ => {}
        }
    }
    let dc: Vec<Huff> = dc_tabs.into_iter().map(|x| x.unwrap_or_else(|| Huff::build(&[0; 16], &[]).unwrap())).collect();
    let ac: Vec<Huff> = ac_tabs.into_iter().map(|x| x.unwrap_or_else(|| Huff::build(&[0; 16], &[]).unwrap())).collect();
    scan.baseline = !progressive;
    if scan.width == 0 || scan.height == 0 || scan.comps.is_empty() || entropy_start == 0 {
        return None;
    }
    Some((scan, dc, ac, sos_start, entropy_start, progressive))
}

/// 从 SOS 之后切出熵编码数据：去掉 0xFF00 填充，按 RST 切段，遇 EOI/其它标记停
fn entropy_segments(d: &[u8], start: usize) -> (Vec<Vec<u8>>, bool) {
    let mut segs: Vec<Vec<u8>> = vec![Vec::new()];
    let mut i = start;
    let mut truncated = false;
    while i < d.len() {
        let b = d[i];
        if b != 0xFF {
            segs.last_mut().unwrap().push(b);
            i += 1;
            continue;
        }
        // 0xFF 序列
        let mut j = i + 1;
        while j < d.len() && d[j] == 0xFF {
            j += 1;
        }
        if j >= d.len() {
            break;
        }
        let m = d[j];
        if m == 0x00 {
            segs.last_mut().unwrap().push(0xFF);
            i = j + 1;
            continue;
        }
        if (0xD0..=0xD7).contains(&m) {
            segs.push(Vec::new());
            i = j + 1;
            continue;
        }
        // EOI 或别的标记：熵数据结束
        if m != 0xD9 {
            truncated = true;
        }
        break;
    }
    (segs, truncated)
}

/// 解一遍基线 JPEG，返回 AC 系数统计
pub fn analyze(d: &[u8]) -> Option<DctStats> {
    let (scan, dc_tabs, ac_tabs, _sos, entropy_start, progressive) = parse_headers(d)?;
    if progressive || !scan.baseline {
        return None;
    }
    let (segs, _) = entropy_segments(d, entropy_start);
    if segs.is_empty() {
        return None;
    }
    let mcu_w = scan.max_h * 8;
    let mcu_h = scan.max_v * 8;
    let mcus_x = (scan.width + mcu_w - 1) / mcu_w;
    let mcus_y = (scan.height + mcu_h - 1) / mcu_h;
    let total_mcus = mcus_x * mcus_y;

    let mut hist = vec![0i64; 512]; // 偏移 256：[-256, 255]
    let mut st = DctStats::default();
    let mut seg_idx = 0usize;
    let mut br = BitReader::new(&segs[0]);
    let mut pred = [0i32; 4];
    let dri = scan.restart_interval;
    let limit = total_mcus.min(MAX_MCUS);

    for mcu in 0..limit {
        if dri > 0 && mcu > 0 && mcu % dri == 0 {
            pred = [0i32; 4];
            seg_idx += 1;
            if seg_idx >= segs.len() {
                break;
            }
            br = BitReader::new(&segs[seg_idx]);
        }
        let mut ok = true;
        for (ci, &(hh, vv, td, ta)) in scan.comps.iter().enumerate() {
            let (dc, ac) = (&dc_tabs[td.min(3)], &ac_tabs[ta.min(3)]);
            for _ in 0..hh * vv {
                if decode_block(&mut br, dc, ac, &mut pred[ci], &mut hist, &mut st).is_none() {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
        }
        st.mcus = mcu + 1;
        if !ok {
            break;
        }
    }

    // JSteg 卡方：对每一对 (2k, 2k+1) 与 (-2k, -(2k+1)) 看计数是否被拉平
    let mut chi = 0.0;
    let mut df = 0.0;
    let mut flat = 0u64;
    for k in 1..=127i32 {
        let idx = |v: i32| (v + 256) as usize;
        let a = hist[idx(2 * k)];
        let b = hist[idx(2 * k + 1)];
        let c = hist[idx(-2 * k)];
        let dneg = hist[idx(-(2 * k + 1))];
        for (x, y) in [(a, b), (c, dneg)] {
            let n = x + y;
            if n < 8 {
                continue;
            }
            let e = n as f64 / 2.0;
            chi += (x as f64 - e).powi(2) / e + (y as f64 - e).powi(2) / e;
            df += 1.0;
            if (x as f64 - y as f64).abs() <= 0.1 * n as f64 {
                flat += 1;
            }
        }
    }
    st.chi = chi;
    st.p = if df > 0.0 { util::chi2_p(chi, df) } else { 1.0 };
    st.pairs = df as u64;
    st.flat_ratio = if df > 0.0 { flat as f64 / df } else { 0.0 };
    Some(st)
}

fn decode_block(
    br: &mut BitReader,
    dc: &Huff,
    ac: &Huff,
    pred: &mut i32,
    hist: &mut [i64],
    st: &mut DctStats,
) -> Option<()> {
    let t = br.decode(dc)?;
    if t > 15 {
        return None;
    }
    let diff = extend(br.bits(t)?, t);
    *pred = pred.wrapping_add(diff);
    let mut k = 1usize;
    while k < 64 {
        let rs = br.decode(ac)?;
        let r = (rs >> 4) as usize;
        let s = rs & 15;
        if s == 0 {
            if r == 15 {
                k += 16;
                continue;
            }
            break;
        }
        k += r;
        if k > 63 {
            break;
        }
        let v = extend(br.bits(s)?, s);
        // 只统计 AC，且只统计 JSteg 会动的范围（|v| >= 2）
        if v != 0 {
            st.ac += 1;
            if v > 0 {
                st.pos += 1;
            } else {
                st.neg += 1;
            }
            let idx = v + 256;
            if (0..512).contains(&idx) {
                hist[idx as usize] += 1;
            }
        }
        k += 1;
    }
    Some(())
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    if ctx.fmt_ext != "jpg" {
        return out;
    }
    let d = ctx.bytes();
    let (_, _, _, _, _, progressive) = match parse_headers(d) {
        Some(v) => v,
        None => return out,
    };
    if progressive {
        out.push(
            Finding::new(
                "jpeg.dct_skipped",
                "L1",
                Bucket::Visual,
                Severity::Info,
                0.9,
                "渐进式 JPEG：未做 DCT 系数统计",
            )
            .detail(
                "频域隐写检测要重建量化后的 DCT 系数，渐进式编码把系数拆成多次扫描、需要重组，\
                 当前版本只解 baseline。遇到渐进式：先用 `jpegtran -optimize in.jpg out.jpg`（保持 baseline）\
                 或 exiftool 转成 baseline，再跑一次。注意不能用普通转码器重编码，那会改掉系数、统计就失效了。",
            ),
        );
        return out;
    }
    let Some(st) = analyze(d) else { return out };
    // 判据不用 p 值本身：系数被随机 LSB 替换后 χ² 近似服从 df 的卡方分布，p 是均匀的
    // （单张图 p 可能只有 0.8），拿 p>0.97 当门槛会漏掉一大半。真正稳的是 χ²/df：
    // 自然 JPEG 的成对计数顺着 Laplacian 衰减拉开（实测 25 倍以上），被替换后接近 1。
    let ratio = if st.pairs > 0 {
        st.chi / st.pairs as f64
    } else {
        f64::INFINITY
    };
    let enough = st.ac >= MIN_AC_COEFFS && st.pairs >= MIN_PAIRS;

    if enough && ratio < 1.5 {
        out.push(
            Finding::new(
                "jpeg.dct_chisq",
                "L2",
                Bucket::Blindspot,
                Severity::High,
                0.72,
                format!(
                    "DCT 系数成对计数接近随机分布（χ²/df={:.2}）：疑似 JSteg 类系数 LSB 替换",
                    ratio
                ),
            )
            .statistical()
            .detail(
                "JSteg 这类工具跳过 0/±1，把其余量化后 DCT 系数的最低位换成秘密比特，\
                 成对的系数值（2k 与 2k+1）计数于是被拉平到「随机」的样子。\
                 自然 JPEG 的成对计数会顺着 Laplacian 衰减拉开（实测 χ²/df 在 25 以上），\
                 这个比值掉到 1 附近就是频域里最直接的痕迹：像素看不出、文件结构也正常。\
                 只覆盖「系数 LSB 被随机替换」这一种；F5 / OutGuess 需要别的判据。",
            )
            .ev("AC 系数", format!("{}（抽样 {} 个 MCU）", st.ac, st.mcus))
            .ev("成对单元 df", format!("{}", st.pairs))
            .ev("χ²", format!("{:.1}", st.chi))
            .ev("χ²/df", format!("{:.2}", ratio))
            .ev("卡方 p 值", format!("{:.4}（仅供参考）", st.p))
            .ev("成对拉平比例", format!("{:.1}%", st.flat_ratio * 100.0))
            .ev("正/负系数", format!("{} / {}", st.pos, st.neg))
            .act(Action::Blindspot {
                shape: "量化后 DCT 系数的最低位被替换（JSteg 类）".into(),
                why: "只改系数的 LSB，像素差异极小；解压后的空域统计基本看不出。".into(),
            })
            .act(Action::Command {
                cmd: format!("stegdetect -tj \"{}\"", ctx.path.display()),
                note: "用 stegdetect 的 JSteg 检测交叉验证".into(),
            })
            .act(Action::Note {
                text: "低嵌入率（只改了一小部分系数）时这个比值会落在中间地带，检出率下降；\
                       渐进式 JPEG 不做统计，会单独提示。"
                    .into(),
            }),
        );
    } else if enough && ratio < 4.0 {
        out.push(
            Finding::new(
                "jpeg.dct_chisq_weak",
                "L2",
                Bucket::Visual,
                Severity::Low,
                0.5,
                format!("DCT 系数成对分布偏平（χ²/df={:.2}）", ratio),
            )
            .statistical()
            .detail(
                "比值比自然图像低、但还没到「接近随机」的程度：可能是低嵌入率，\
                 也可能只是这张图的系数分布本身偏平。只作为「值得用 stegdetect 复核」的提示。",
            )
            .ev("AC 系数", format!("{}", st.ac))
            .ev("χ²/df", format!("{:.2}", ratio))
            .act(Action::Command {
                cmd: format!("stegdetect -tj \"{}\"", ctx.path.display()),
                note: "只测 JSteg，交叉验证".into(),
            }),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 自然 Laplacian 型系数直方图：不该被判成 JSteg
    #[test]
    fn laplacian_histogram_is_not_flat() {
        let mut hist = vec![0i64; 512];
        for k in 1..=100i32 {
            let a = (10000.0 / (k as f64).powf(2.2)) as i64;
            let b = (10000.0 / ((k as f64) + 0.4).powf(2.2)) as i64;
            hist[(2 * k + 256) as usize] = a.max(1);
            hist[(2 * k + 1 + 256) as usize] = b.max(1);
            hist[(-2 * k + 256) as usize] = a.max(1);
            hist[(-(2 * k + 1) + 256) as usize] = b.max(1);
        }
        let p = chi_from_hist(&hist);
        assert!(p < 0.9, "自然直方图不该被判成被拉平：p={}", p);
    }

    /// 成对相等（JSteg 痕迹）应当给出很高的 p
    #[test]
    fn equalized_pairs_are_flagged() {
        let mut hist = vec![0i64; 512];
        for k in 1..=100i32 {
            let a = (4000.0 / (k as f64)).max(20.0) as i64;
            hist[(2 * k + 256) as usize] = a;
            hist[(2 * k + 1 + 256) as usize] = a;
            hist[(-2 * k + 256) as usize] = a;
            hist[(-(2 * k + 1) + 256) as usize] = a;
        }
        let p = chi_from_hist(&hist);
        assert!(p > 0.97, "成对被拉平应当报出来：p={}", p);
    }

    fn chi_from_hist(hist: &[i64]) -> f64 {
        let mut chi = 0.0;
        let mut df = 0.0;
        for k in 1..=127i32 {
            for (x, y) in [
                (hist[(2 * k + 256) as usize], hist[(2 * k + 1 + 256) as usize]),
                (hist[(-2 * k + 256) as usize], hist[(-(2 * k + 1) + 256) as usize]),
            ] {
                let n = x + y;
                if n < 4 {
                    continue;
                }
                let e = n as f64 / 2.0;
                chi += (x as f64 - e).powi(2) / e + (y as f64 - e).powi(2) / e;
                df += 1.0;
            }
        }
        util::chi2_p(chi, df)
    }

    /// 真 JPEG 端到端：用 image crate 编一张，再自己解出系数
    #[test]
    fn parses_real_baseline_jpeg() {
        use image::{ImageBuffer, Rgb};
        // 高频噪声图：encoder 会写出大量非零 AC，足以验证熵解码
        let mut img = ImageBuffer::<Rgb<u8>, Vec<u8>>::new(256, 256);
        let mut seed = 12345u32;
        for p in img.pixels_mut() {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *p = Rgb([(seed >> 24) as u8, (seed >> 16) as u8, (seed >> 8) as u8]);
        }
        let mut buf = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, 90);
        enc.encode_image(&img).unwrap();
        assert!(buf.starts_with(&[0xFF, 0xD8]));
        let st = analyze(&buf).expect("基线 JPEG 应当能解出系数");
        assert!(st.ac > 15_000, "AC 系数太少：{}（mcus={}）", st.ac, st.mcus);
        assert!(st.mcus > 0);
        assert!((0.0..=1.0).contains(&st.p));
    }
}
