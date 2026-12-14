//! L2：已知算法的盲扫。标准 LSB、步长、PIT、PVD。
//!
//! 这一层是「把别人的检测代码搬进来」的部分：步长扫描补的是 zsteg/StegSolve 的缺口，
//! PIT/PVD 直接把 stegopit/stegopvd 的算法复现一遍，这样能在开工具之前就知道该用哪个参数。

use crate::ctx::{FileCtx, Rgb};
use crate::model::{Action, Bucket, Exclusion, Finding, Severity};
use crate::util;

const CHANNEL_SETS: &[(&[usize], &str)] = &[
    (&[0], "R"),
    (&[1], "G"),
    (&[2], "B"),
    (&[0, 1], "RG"),
    (&[0, 2], "RB"),
    (&[1, 2], "GB"),
    (&[0, 1, 2], "RGB"),
    (&[0, 2, 1], "RBG"),
    (&[1, 0, 2], "GRB"),
    (&[1, 2, 0], "GBR"),
    (&[2, 0, 1], "BRG"),
    (&[2, 1, 0], "BGR"),
];

/// 抽样透传字节数，来自 rules/probes.toml 的 [scan] probe
fn probe_len() -> usize {
    crate::rules::th().scan.probe
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Magic(&'static str),
    Text,
}

impl Kind {
    fn label(&self) -> String {
        match self {
            Kind::Magic(m) => format!("文件头 {}", m),
            Kind::Text => "可读文本".into(),
        }
    }
}

fn classify(b: &[u8]) -> Option<Kind> {
    if b.len() < 24 {
        return None;
    }
    const SIGS: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"\xff\xd8\xff", "JPEG"),
        (b"GIF89a", "GIF"),
        (b"GIF87a", "GIF"),
        (b"PK\x03\x04", "ZIP"),
        (b"Rar!\x1a\x07", "RAR"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
        (b"\x1f\x8b\x08", "GZIP"),
        (b"%PDF-", "PDF"),
        (b"SQLite format 3\x00", "SQLite"),
        (b"OggS", "OGG"),
        (b"RIFF", "RIFF"),
    ];
    for (sig, name) in SIGS {
        if b.starts_with(sig) {
            return Some(Kind::Magic(name));
        }
    }
    // base64 判定：zsteg 那类载荷常常是「几个字节头 + base64 + 填充」，整段可打印
    // 但混着填充字符。先按 base64 字符集切段、在第一个 '=' 处截断，再验信息量。
    if b64_evidence(b) {
        return Some(Kind::Text);
    }

    // 文本判定：在窗口里找**最长的可打印段**，而不是只从第 0 字节往后数。
    // 载荷常常带一个前缀：4 字节长度、`45:` 这种 ASCII 长度，或者干脆是别的头。
    // 只看开头会把这类「数据从第 N 字节才开始」的样本全漏掉（zsteg 能扫出来我们却不行，就是这里）。
    // 门槛 20：随机字节里连续 20 个可打印的概率约 1e-6，4 KB 窗口也扛得住。
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < b.len() {
        if util::is_printable(b[i]) {
            let start = i;
            while i < b.len() && util::is_printable(b[i]) {
                i += 1;
            }
            let len = i - start;
            if len >= 12 && best.map(|(_, l)| len > l).unwrap_or(true) {
                best = Some((start, len));
            }
        } else {
            i += 1;
        }
    }
    let (start, run) = best?;
    let seg = &b[start..start + run];
    // 光「可打印」太松：错位的位流里常能凑出 f3f#&3666b&vf66# 这种满是符号的伪文本。
    // 真正的载荷要么是 base64（字母数字 + / =），要么是带空格的自然语言/路径。
    let b64ish = seg
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='));
    let flaglike = seg.windows(4).any(|w| w.eq_ignore_ascii_case(b"flag"));
    let has_space = seg.iter().any(|c| c.is_ascii_whitespace());
    let punct: std::collections::HashSet<u8> = seg
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_alphanumeric() && !c.is_ascii_whitespace())
        .collect();
    if !b64ish && !flaglike && !has_space && punct.len() > 2 {
        return None;
    }
    let alnum = seg.iter().filter(|c| c.is_ascii_alphanumeric()).count();
    if alnum * 2 < seg.len() {
        // 一堆破折号/点号里夹几个字母，不是文本
        return None;
    }
    let letters = seg.iter().filter(|c| c.is_ascii_alphabetic()).count();
    let uniq = seg.iter().collect::<std::collections::HashSet<_>>().len();
    let after = start + run;
    let padded = after >= b.len() || b[after] == 0x00 || b[after] == 0xFF;
    // 单色块会读出 UUUUUUUU / 00000000 这种「可打印但没信息」的长串：
    // 真文本/密文至少有四分之一的字符是不同字节。
    let diverse = uniq >= 8 && uniq * 4 >= run;
    if letters >= 8 && diverse && (run >= 20 || padded) {
        return Some(Kind::Text);
    }
    None
}

/// 窗口里是否存在一段像 base64 的内容（字母数字 + / =，含足够的字符多样性）
fn b64_evidence(b: &[u8]) -> bool {
    let is_b64 = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=');
    let mut i = 0usize;
    while i < b.len() {
        if !is_b64(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && is_b64(b[i]) {
            i += 1;
        }
        let mut seg = &b[start..i];
        if let Some(p) = seg.iter().position(|&c| c == b'=') {
            // '=' 之后是填充或噪声，截到最多两个 '='
            let end = (p + 3).min(seg.len());
            seg = &b[start..start + end];
        }
        if seg.len() >= 16 {
            let letters = seg.iter().filter(|c| c.is_ascii_alphabetic()).count();
            let uniq = seg.iter().collect::<std::collections::HashSet<_>>().len();
            if letters >= 8 && uniq >= 8 && uniq * 4 >= seg.len() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[test]
    fn text_after_a_binary_prefix_is_recognized() {
        // 4 字节长度头 + base64：载荷从第 4 个字节才开始
        let mut b = vec![0u8, 0, 0, 48];
        b.extend_from_slice(b"TGl0Q1RGe2xzYl8xc19mdW5fdzF0aF9iNHMzXzY0");
        assert_eq!(classify(&b), Some(Kind::Text));
    }

    #[test]
    fn base64_with_filler_is_text() {
        let mut b = b"...".to_vec();
        b.extend_from_slice(b"TGl0Q1RGe2xzYl8xc19mdW5fdzF0aF9iNHMzXzY0fQ==");
        b.extend_from_slice(b"UUUUUUUUUUUUUUUUUUUU");
        assert_eq!(classify(&b), Some(Kind::Text));
    }

    #[test]
    fn repeated_char_run_is_not_text() {
        let mut b = b"..".to_vec();
        b.extend_from_slice(b"UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU");
        assert_eq!(classify(&b), None);
    }

    #[test]
    fn symbol_noise_is_not_text() {
        // 错位位流里凑出的伪文本：满是符号、没有空格
        let mut b = b"..".to_vec();
        b.extend_from_slice(b"f3f#&3666b&vf66#f3&vf6vc66fbrgrg\"\"\"\"..");
        assert_eq!(classify(&b), None);
    }

    #[test]
    fn random_window_has_no_text_claim() {
        let mut b = vec![0u8; 4096];
        let mut s = 12345u32;
        for x in b.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        // 随机数据里最长可打印段通常 5~8 字节，不该被当成文本
        assert_eq!(classify(&b), None);
    }
}

// ---------------- 通用比特流读取 ----------------

struct Reader<'a> {
    img: &'a Rgb,
    plane: u8,
    order: Vec<usize>,
    msb_first: bool,
    sx: usize,
    sy: usize,
    row_major: bool,
    acc: u32,
    nbits: u8,
}

impl<'a> Reader<'a> {
    fn new(
        img: &'a Rgb,
        plane: u8,
        order: &[usize],
        msb_first: bool,
        sx: usize,
        sy: usize,
        row_major: bool,
    ) -> Self {
        Self {
            img,
            plane,
            order: order.to_vec(),
            msb_first,
            sx,
            sy,
            row_major,
            acc: 0,
            nbits: 0,
        }
    }

    #[inline]
    fn push(&mut self, bit: u8, out: &mut Vec<u8>) -> bool {
        if self.msb_first {
            self.acc = (self.acc << 1) | bit as u32;
        } else {
            self.acc |= (bit as u32) << self.nbits;
        }
        self.nbits += 1;
        if self.nbits == 8 {
            out.push(self.acc as u8);
            self.acc = 0;
            self.nbits = 0;
            return true;
        }
        false
    }

    fn take(&mut self, need: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(need);
        let (w, h) = (self.img.w, self.img.h);
        if self.row_major {
            let mut y = 0;
            while y < h {
                let mut x = 0;
                while x < w {
                    for i in 0..self.order.len() {
                        let c = self.order[i];
                        let bit = (self.img.at(x, y, c) >> self.plane) & 1;
                        if self.push(bit, &mut out) && out.len() >= need {
                            return out;
                        }
                    }
                    x += self.sx;
                }
                y += self.sy;
            }
        } else {
            let mut x = 0;
            while x < w {
                let mut y = 0;
                while y < h {
                    for i in 0..self.order.len() {
                        let c = self.order[i];
                        let bit = (self.img.at(x, y, c) >> self.plane) & 1;
                        if self.push(bit, &mut out) && out.len() >= need {
                            return out;
                        }
                    }
                    y += self.sy;
                }
                x += self.sx;
            }
        }
        out
    }
}

struct BitSink {
    acc: u32,
    n: u8,
    out: Vec<u8>,
    need: usize,
}

impl BitSink {
    fn new(need: usize) -> Self {
        Self { acc: 0, n: 0, out: Vec::with_capacity(need), need }
    }
    #[inline]
    fn push(&mut self, bit: u8, msb_first: bool) -> bool {
        if msb_first {
            self.acc = (self.acc << 1) | bit as u32;
        } else {
            self.acc |= (bit as u32) << self.n;
        }
        self.n += 1;
        if self.n == 8 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.n = 0;
            return self.out.len() >= self.need;
        }
        false
    }
    fn full(&self) -> bool {
        self.out.len() >= self.need
    }
}

#[derive(Clone)]
struct Hit {
    kind: Kind,
    plane: u8,
    chans: &'static str,
    msb_first: bool,
    row_major: bool,
    sx: usize,
    sy: usize,
    sample: Vec<u8>,
}

pub fn run(ctx: &FileCtx) -> (Vec<Finding>, Vec<Exclusion>) {
    let mut out = Vec::new();
    let mut excl = Vec::new();
    let Some(img) = &ctx.img else {
        return (out, excl);
    };
    let px = img.w * img.h;
    let pth = crate::rules::th().pixel;
    if px > super::l2_pixel::max_pixels() || px < pth.min_pixels {
        return (out, excl);
    }

    // ---------- 标准组合：8 平面 × 12 通道序 × 2 位序 × 行/列 = 384 ----------
    let mut hits: Vec<Hit> = Vec::new();
    for plane in 0..8u8 {
        for (set, cname) in CHANNEL_SETS {
            for msb in [true, false] {
                for row_major in [true, false] {
                    let mut r = Reader::new(img, plane, set, msb, 1, 1, row_major);
                    let sample = r.take(probe_len());
                    if let Some(kind) = classify(&sample) {
                        hits.push(Hit {
                            kind,
                            plane,
                            chans: cname,
                            msb_first: msb,
                            row_major,
                            sx: 1,
                            sy: 1,
                            sample,
                        });
                    }
                }
            }
        }
    }

    if !hits.is_empty() {
        hits.sort_by_key(|h| (h.plane, h.chans.len(), h.sx));
        hits.dedup_by(|a, b| a.plane == b.plane && a.chans == b.chans && a.kind.label() == b.kind.label());
        // 只报第一组。位平面扫描的错位组合很容易在别处凑出「像文本」的片段，
        // 三条并列反而让真正的嵌入参数被噪声淹没。
        let extra = hits.len().saturating_sub(1);
        for (i, h) in hits.iter().take(1).enumerate() {
            let mut f = Finding::new(
                &format!("img.lsb_hit{}", i),
                "L2",
                Bucket::Tool,
                Severity::Critical,
                0.95,
                format!("标准 LSB 命中：{}（bit{} / {}）", h.kind.label(), h.plane, h.chans),
            )
            .detail(format!(
                "按 {} 通道、bit{} 平面、{}、{}优先读出 {} 字节，开头是合法内容。其余组合都是噪声，这一组就是嵌入参数。",
                h.chans,
                h.plane,
                if h.msb_first { "MSB 优先" } else { "LSB 优先" },
                if h.row_major { "行" } else { "列" },
                probe_len()
            ))
            .ev("命中类型", h.kind.label())
            .ev("位平面", format!("bit {}", h.plane))
            .ev("通道", h.chans.to_string())
            .ev("位序", if h.msb_first { "MSB First" } else { "LSB First" }.to_string())
            .ev("遍历", if h.row_major { "行优先" } else { "列优先" }.to_string())
            .ev("样本", util::ascii_preview(&h.sample, 96));

            f = f
                .act(Action::Steps {
                    tool: "stegsolve".into(),
                    steps: vec![
                        "Analyse → Data Extract".into(),
                        format!("勾选 {} 的 bit {}", h.chans, h.plane),
                        format!("Bit Order 选 {}", if h.msb_first { "MSB First" } else { "LSB First" }),
                        format!("{}优先，Save Bin", if h.row_major { "行" } else { "列" }),
                    ],
                })
                .act(Action::Note {
                    text: if extra > 0 {
                        format!(
                            "等价 Python：逐像素取 {} 的第 {} 位，拼成字节。另有 {} 组也读出可打印内容（多为错位噪声），已省略。",
                            h.chans, h.plane, extra
                        )
                    } else {
                        format!(
                            "等价 Python：逐像素取 {} 的第 {} 位，拼成字节。",
                            h.chans, h.plane
                        )
                    },
                });
            out.push(f);
        }
    } else {
        excl.push(Exclusion::new(
            "标准 LSB（384 种组合）",
            format!(
                "8 位平面 × 12 通道序 × 2 位序 × 行/列 = 384 组，{} 字节窗口内均无文件头、无成串可打印字符",
                probe_len()
            ),
        ));
    }

    // ---------- 步长扫描 ----------
    let mut stride_hits: Vec<Hit> = Vec::new();
    for plane in 0..4u8 {
        for (set, cname) in CHANNEL_SETS {
            for axis_row in [true, false] {
                for step in 2..=8usize {
                    if step >= img.w || step >= img.h {
                        continue;
                    }
                    let (sx, sy) = if axis_row { (step, 1) } else { (1, step) };
                    let mut r = Reader::new(img, plane, set, true, sx, sy, axis_row);
                    let sample = r.take(probe_len());
                    if let Some(kind) = classify(&sample) {
                        stride_hits.push(Hit {
                            kind,
                            plane,
                            chans: cname,
                            msb_first: true,
                            row_major: axis_row,
                            sx,
                            sy,
                            sample,
                        });
                    }
                }
            }
        }
    }
    if !stride_hits.is_empty() {
        stride_hits.sort_by_key(|h| (h.sx + h.sy, h.plane));
        stride_hits.dedup_by(|a, b| a.sx == b.sx && a.sy == b.sy && a.chans == b.chans && a.plane == b.plane);
        let h = &stride_hits[0];
        let axis = if h.row_major { "列" } else { "行" };
        let step = if h.row_major { h.sx } else { h.sy };
        out.push(
            Finding::new(
                "img.stride_hit",
                "L2",
                Bucket::Blindspot,
                Severity::Critical,
                0.93,
                format!("步长隐写：每 {} {}取一个像素才读出 {}", step, axis, h.kind.label()),
            )
            .detail(format!(
                "标准逐像素扫描全否证，但每 {} {}采一个就读出了合法内容 —— 出题人把取样网格打散了。\
                 把被选中的{}单独抠成一张新图，它就退化成一道最普通的 LSB 题。",
                step, axis, axis
            ))
            .ev("采样", format!("x 步长 {} / y 步长 {}", h.sx, h.sy))
            .ev("通道", h.chans.to_string())
            .ev("位平面", format!("bit {}", h.plane))
            .ev("样本", util::ascii_preview(&h.sample, 96))
            .act(Action::Blindspot {
                shape: "标准 LSB 全否证，但按固定步长采样能读出结构化内容".into(),
                why: "StegSolve 和 zsteg 都只按连续像素读，没有步长参数。".into(),
            })
            .act(Action::Command {
                cmd: format!(
                    "python -c \"from PIL import Image\nim=Image.open(r'{0}').convert('RGB');w,h=im.size;p=im.load()\no=Image.new('RGB',((w+{1}-1)//{1},(h+{2}-1)//{2}));q=o.load()\nfor j,y in enumerate(range(0,h,{2})):\n for i,x in enumerate(range(0,w,{1})):q[i,j]=p[x,y]\no.save('resampled.png')\"",
                    ctx.path.display(),
                    h.sx,
                    h.sy
                ),
                note: "重采样成小图，之后按普通 LSB 处理".into(),
            }),
        );
    } else {
        excl.push(Exclusion::new(
            "步长采样（x/y 步长 2..8）",
            "标准网格被打散的可能已排除；更复杂的取样规则仍需人判断",
        ));
    }

    // ---------- PIT（严格复现 stegopit 的算法）----------
    let mut pit_hit: Option<(usize, Kind, Vec<u8>)> = None;
    for forced in 0..3usize {
        if let Some(sample) = pit_extract(img, forced, probe_len()) {
            if let Some(kind) = classify(&sample) {
                pit_hit = Some((forced, kind, sample));
                break;
            }
        }
    }
    match pit_hit {
        Some((ind, kind, sample)) => {
            let ch = ["R", "G", "B"][ind];
            out.push(
                Finding::new(
                    "img.pit_hit",
                    "L2",
                    Bucket::Tool,
                    Severity::Critical,
                    0.93,
                    format!("PIT 命中：{} 通道作指示器，读出 {}", ch, kind.label()),
                )
                .detail(
                    "像素指示通道：一个通道只存 2 bit 标记，标记值决定另外两个通道里各取几个比特。\
                     不走标准 LSB，位平面看着像噪声，zsteg 也就扫不出来。注意数据从第二行开始，\
                     第一行前 3 个像素存的是消息长度。",
                )
                .ev("指示通道", ch.to_string())
                .ev("命中类型", kind.label())
                .ev("样本", util::ascii_preview(&sample, 96))
                .act(Action::Launch {
                    tool: "stegopit".into(),
                    args: vec!["-i".into(), ch.into()],
                    hint: format!("stegopit 指定 -i {}", ch),
                })
                .act(Action::Command {
                    cmd: format!(
                        "python D:/SecurityTools/stego/stegopit.py -i {} \"{}\" -v > out.bin",
                        ch,
                        ctx.path.display()
                    ),
                    note: "输出是二进制，用 HxD 或 7z 试开".into(),
                }),
            );
        }
        None => excl.push(Exclusion::new(
            "PIT（R/G/B 三个指示通道）",
            "三种指示通道都试过，读不出文件头或可读文本".to_string(),
        )),
    }

    // ---------- PVD（严格复现 stegopvd 的算法）----------
    let mut pvd_hit: Option<(usize, bool, Kind, Vec<u8>)> = None;
    'pvd: for c in 0..3usize {
        for zigzag in [false, true] {
            let sample = pvd_extract(img, c, zigzag, probe_len());
            if let Some(kind) = classify(&sample) {
                pvd_hit = Some((c, zigzag, kind, sample));
                break 'pvd;
            }
        }
    }
    match pvd_hit {
        Some((c, zigzag, kind, sample)) => {
            let ch = ["R", "G", "B"][c];
            out.push(
                Finding::new(
                    "img.pvd_hit",
                    "L2",
                    Bucket::Tool,
                    Severity::Critical,
                    0.9,
                    format!(
                        "PVD 命中：{} 通道{}，读出 {}",
                        ch,
                        if zigzag { " + 之字形扫描" } else { "" },
                        kind.label()
                    ),
                )
                .detail(
                    "像素差值法：相邻两像素的亮度差决定这一对能藏几位，差值减档位下界就是数据。\
                     灰度图三个通道内容一样，必须只读单通道，否则同一句话会被读三遍。",
                )
                .ev("通道", ch.to_string())
                .ev("扫描", if zigzag { "之字形（奇数行反向）" } else { "蛇形/顺序" }.to_string())
                .ev("命中类型", kind.label())
                .ev("样本", util::ascii_preview(&sample, 96))
                .act(Action::Command {
                    cmd: format!(
                        "python D:/SecurityTools/stego/stegopvd.py extract \"{}\" -c {}{}",
                        ctx.path.display(),
                        ch,
                        if zigzag { " -z" } else { "" }
                    ),
                    note: "stegopvd 提取".into(),
                }),
            );
        }
        None => excl.push(Exclusion::new(
            "PVD（R/G/B × 两种扫描顺序）",
            "六种组合都试过，读不出文件头或可读文本".to_string(),
        )),
    }

    // ---------- EMD（Exploiting Modification Direction）----------
    // 每组 n 个相邻像素携带一个 (2n+1) 进制数字：f = Σ(i+1)·g_i mod (2n+1)。
    // 它不依赖位平面，信息在「哪一组、改了多少」里，所以上面四种扫描全部否证时它仍然可能成立。
    let mut emd_hit: Option<(usize, String, String)> = None;
    for n in 2..=4usize {
        let m = 2 * n + 1;
        // 每 k 个 m 进制数字拼成一个字符。k 要满足 m^k >= 95（可打印 ASCII 的宽度）：
        // 5^3=125、7^3=343、9^3=729 都取 3；不能按 128 卡，5^3=125 < 128 会错取 4 位。
        let k = (1..=4)
            .find(|k| (m as u64).pow(*k as u32) >= 95)
            .unwrap_or(3);
        let digits = emd_digits(img, n, m);
        if digits.len() < 64 {
            continue;
        }
        if let Some(text) = digits_to_ascii(&digits, m, k, 96) {
            emd_hit = Some((
                n,
                text,
                format!("可读文本（n={}，{} 进制，每 {} 位一个字符）", n, m, k),
            ));
            break;
        }
    }
    match emd_hit {
        Some((n, sample, desc)) => {
            out.push(
                Finding::new(
                    "img.emd_hit",
                    "L2",
                    Bucket::Blindspot,
                    Severity::Critical,
                    0.85,
                    format!("EMD 命中：每 {} 个像素一组，读出 {}", n, desc),
                )
                .detail(
                    "EMD（Exploiting Modification Direction）：把每 n 个相邻像素看成一个数，\
                     f = Σ(i+1)·g_i mod (2n+1)，所以一组正好携带一个 (2n+1) 进制数字。\
                     嵌入时只改组里某一个像素 ±1，人眼和直方图都看不出来。\
                     灰度图、无密钥、按 x 轴顺序分组——这几条同时出现就该试它。",
                )
                .ev("组大小", format!("{}", n))
                .ev("进制", format!("{}", 2 * n + 1))
                .ev("样本", util::ascii_preview(sample.as_bytes(), 96))
                .act(Action::Blindspot {
                    shape: "信息在「组内哪个像素被动了 ±1」里，不在最低位".into(),
                    why: "LSB 类工具只读固定位平面，读不到这种按组算模的编码。".into(),
                })
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"from PIL import Image\na=Image.open(r'{0}').convert('L');w,h=a.size;p=a.load();n={1};m={2};d=[]\nfor y in range(h):\n for x in range(0,w-n+1,n):d.append(sum((i+1)*p[x+i,y] for i in range(n))%m)\ns=''.join(str(v) for v in d)\nprint(''.join(chr(int(s[i:i+3],m)) for i in range(0,len(s)-2,3)))\"",
                        ctx.path.display(),
                        n,
                        2 * n + 1
                    ),
                    note: "按同样的分组算每一位，再每 3 位当 m 进制数转字符".into(),
                }),
            );
        }
        None => excl.push(Exclusion::new(
            "EMD（n=2..4）",
            "三种组大小都试过（(2n+1) 进制数字流），读不出文本或文件头".to_string(),
        )),
    }

    if out.is_empty() {
        excl.push(Exclusion::new(
            "「位平面里直接藏文件」这一类",
            "标准 LSB、步长、PIT、PVD、EMD 五种算法全部否证".to_string(),
        ));
    }

    (out, excl)
}

/// PIT 提取，1:1 对齐 stegopit.py
fn pit_extract(img: &Rgb, forced: usize, cap: usize) -> Option<Vec<u8>> {
    if img.w < 4 || img.h < 2 {
        return None;
    }
    // 消息长度：第一行前 3 个像素共 9 个通道值，取前 8 个字节
    let mut lenbuf = [0u8; 8];
    let mut k = 0usize;
    'a: for x in 0..3 {
        for c in 0..3 {
            lenbuf[k] = img.at(x, 0, c);
            k += 1;
            if k == 8 {
                break 'a;
            }
        }
    }
    let rms = lenbuf.iter().fold(0u64, |a, &b| (a << 8) | b as u64);
    if rms == 0 || rms > (img.w * img.h * 2) as u64 {
        return None;
    }
    let par = rms.count_ones() % 2 == 0;
    // seq = 指示通道 + 另外两个通道的顺序，偶数/质数/其它三种分支
    let (ic, c1, c2) = match forced {
        0 => (0usize, if par { 1 } else { 2 }, if par { 2 } else { 1 }),
        2 => (2usize, if par { 1 } else { 0 }, if par { 0 } else { 1 }),
        _ => (1usize, if par { 2 } else { 0 }, if par { 0 } else { 2 }),
    };

    let want = ((cap * 8) as u64).min(rms);
    let mut bits: Vec<u8> = Vec::with_capacity(want as usize);
    let n = img.w * img.h;
    let mut i = img.w; // 从第二行开始
    while (bits.len() as u64) < want && i < n {
        let x = i % img.w;
        let y = i / img.w;
        let lvl = img.at(x, y, ic) & 3;
        match lvl {
            1 => push2(&mut bits, img.at(x, y, c2)),
            2 => push2(&mut bits, img.at(x, y, c1)),
            3 => {
                push2(&mut bits, img.at(x, y, c1));
                push2(&mut bits, img.at(x, y, c2));
            }
            _ => {}
        }
        i += 1;
    }
    Some(pack_msb(&bits))
}

/// 一个字节的低 2 位，先 bit1 再 bit0（对应 get2lsb 的 "10" / "11"，高位在前）
fn push2(bits: &mut Vec<u8>, v: u8) {
    bits.push((v >> 1) & 1);
    bits.push(v & 1);
}

fn pack_msb(bits: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bits.len() / 8);
    let mut acc = 0u32;
    let mut n = 0;
    for &b in bits {
        acc = (acc << 1) | b as u32;
        n += 1;
        if n == 8 {
            out.push(acc as u8);
            acc = 0;
            n = 0;
        }
    }
    out
}

/// PVD 提取，1:1 对齐 stegopvd.py：配对 (x-1, x)，x 从 1 开始步长 2
fn pvd_extract(img: &Rgb, c: usize, zigzag: bool, cap: usize) -> Vec<u8> {
    let mut bits: Vec<u8> = Vec::with_capacity(cap * 8);
    let need = cap * 8;
    'outer: for y in 0..img.h {
        let mut xs: Vec<usize> = (1..img.w).step_by(2).collect();
        if zigzag && y % 2 == 1 {
            xs = xs.iter().map(|&x| (img.w - x) % img.w).collect();
        }
        for x in xs {
            if x == 0 {
                continue;
            }
            let a = img.at(x, y, c) as i32;
            let b = img.at(x - 1, y, c) as i32;
            let d = (a - b).unsigned_abs() as usize;
            let (low, n) = pvd_bin(d);
            let v = d - low;
            for k in (0..n).rev() {
                bits.push(((v >> k) & 1) as u8);
            }
            if bits.len() >= need {
                break 'outer;
            }
        }
    }
    pack_msb(&bits)
}

fn pvd_bin(d: usize) -> (usize, u32) {
    match d {
        0..=7 => (0, 3),
        8..=15 => (8, 3),
        16..=31 => (16, 4),
        32..=63 => (32, 5),
        64..=127 => (64, 6),
        _ => (128, 7),
    }
}

// ---------------- EMD ----------------

/// 按行、每 n 个相邻像素一组，算 EMD 数字：f = Σ(i+1)·g_i mod (2n+1)
fn emd_digits(img: &Rgb, n: usize, m: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for y in 0..img.h {
        let mut x = 0usize;
        while x + n <= img.w {
            let mut s = 0u32;
            for i in 0..n {
                s += ((i + 1) as u32) * img.at(x + i, y, 0) as u32;
            }
            out.push((s % m as u32) as u8);
            x += n;
        }
    }
    out
}

/// m 进制数字流每 k 位拼成一个数，当 ASCII 读。
/// 只认「整段都能读」的情况：混进一个不可打印就整体放弃，避免把噪声凑出来的几个字符当成命中。
fn digits_to_ascii(digits: &[u8], m: usize, k: usize, limit: usize) -> Option<String> {
    let mut s = String::new();
    let mut i = 0usize;
    while i + k <= digits.len() && s.chars().count() < limit {
        let mut v = 0usize;
        for j in 0..k {
            v = v * m + digits[i + j] as usize;
        }
        i += k;
        if !(32..=126).contains(&v) {
            break;
        }
        s.push(char::from_u32(v as u32)?);
    }
    // 载荷之后的像素是填充，会解出一长串同一个字符（常见是 '|' 或 '~'）。
    // 只把尾部「连续 >= 4 个相同字符」当成填充剪掉，避免误伤正常的句末标点。
    let chars: Vec<char> = s.chars().collect();
    let mut end = chars.len();
    if end >= 4 {
        let last = chars[end - 1];
        let run = chars.iter().rev().take_while(|&&c| c == last).count();
        if run >= 4 {
            end -= run;
        }
    }
    let s: String = chars[..end].iter().collect();
    let n = s.chars().count();
    if n < 24 {
        return None;
    }
    // 判「像文字」：字母数字+空格要占绝对多数，且真的有字母。
    // 只算标点不行 —— 平坦区解出一整串 '>' 这类字符也能凑够 24 个。
    let alnum_space = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .count();
    let letters = s.chars().filter(|c| c.is_ascii_alphabetic()).count();
    if (alnum_space as f64 / n as f64) < 0.6 || letters < 8 {
        return None;
    }
    // 中间有长串相同字符（>= 6）也当填充处理
    let mut run = 1usize;
    let mut prev = '\0';
    for c in s.chars() {
        if c == prev {
            run += 1;
            if run >= 6 {
                return None;
            }
        } else {
            run = 1;
            prev = c;
        }
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emd_roundtrip_on_synthetic_image() {
        // 按 EMD n=2 的规则把一段明文「嵌」进合成灰度图，再读回来。
        // 规则：每组 2 个像素携带 1 个五进制数字，(g1 + 2*g2) mod 5 = d。
        let text = b"Le flag est VannesSuchANice";
        let (w, h) = (512usize, 64usize);
        let mut px = vec![128u8; w * h * 3];
        // 字符 -> 3 个五进制数字（5^3 = 125，够放 0..124）
        let mut digits: Vec<u8> = Vec::new();
        for &b in text.iter() {
            let v = b as usize;
            digits.push((v / 25 % 5) as u8);
            digits.push((v / 5 % 5) as u8);
            digits.push((v % 5) as u8);
        }
        let mut di = 0usize;
        'outer: for y in 0..h {
            let mut x = 0usize;
            while x + 2 <= w {
                if di >= digits.len() {
                    break 'outer;
                }
                let d = digits[di];
                let g1 = 100u8;
                let mut g2 = 100u8;
                for cand in 0..=255u8 {
                    if ((g1 as u32 + 2 * cand as u32) % 5) as u8 == d {
                        g2 = cand;
                        break;
                    }
                }
                let i = (y * w + x) * 3;
                for c in 0..3 {
                    px[i + c] = g1;
                    px[i + 3 + c] = g2;
                }
                x += 2;
                di += 1;
            }
        }
        let img = Rgb { w, h, px };
        let ds = emd_digits(&img, 2, 5);
        assert_eq!(&ds[..digits.len()], &digits[..]);
        let back = digits_to_ascii(&ds, 5, 3, 96).expect("应当读回明文");
        assert_eq!(back.as_bytes(), text);
    }

    #[test]
    fn random_digits_are_rejected() {
        // 均匀随机的五进制数字不该被判成文本
        let mut s = 12345u32;
        let mut digits = Vec::new();
        for _ in 0..300 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            digits.push(((s >> 20) % 5) as u8);
        }
        assert!(digits_to_ascii(&digits, 5, 3, 96).is_none());
    }
}
