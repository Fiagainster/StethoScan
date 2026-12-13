//! 底层格式解析：只做结构遍历，不做业务判断。

pub fn be16(d: &[u8], o: usize) -> Option<u16> {
    if o + 2 > d.len() {
        return None;
    }
    Some(u16::from_be_bytes([d[o], d[o + 1]]))
}
pub fn be32(d: &[u8], o: usize) -> Option<u32> {
    if o + 4 > d.len() {
        return None;
    }
    Some(u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]))
}
pub fn le32(d: &[u8], o: usize) -> Option<u32> {
    if o + 4 > d.len() {
        return None;
    }
    Some(u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]))
}

// ---------------- JPEG ----------------

#[derive(Clone, Debug)]
pub struct JpegSeg {
    pub marker: u8,
    pub off: usize,
    pub len: usize,
    /// 载荷范围
    pub payload: (usize, usize),
}

#[derive(Default, Debug)]
pub struct JpegInfo {
    pub segs: Vec<JpegSeg>,
    pub eoi: Vec<usize>,
    pub soi: Vec<usize>,
    /// 主图真实结束位置（第一个位于顶层扫描的 EOI 之后）
    pub end: usize,
    pub ok: bool,
}

pub fn jpeg_parse(d: &[u8]) -> JpegInfo {
    let mut info = JpegInfo::default();
    if d.len() < 4 || d[0] != 0xFF || d[1] != 0xD8 {
        return info;
    }
    info.soi.push(0);
    let mut pos = 2usize;
    let mut guard = 0;
    while pos + 1 < d.len() {
        guard += 1;
        if guard > 200_000 {
            break;
        }
        if d[pos] != 0xFF {
            // 熵编码区外的杂字节，向前找下一个 FF
            match d[pos..].iter().position(|&b| b == 0xFF) {
                Some(p) => pos += p,
                None => break,
            }
            if pos + 1 >= d.len() {
                break;
            }
        }
        let m = d[pos + 1];
        if m == 0x00 {
            pos += 2;
            continue;
        }
        if m == 0xD8 {
            info.soi.push(pos);
            pos += 2;
            continue;
        }
        if (0xD0..=0xD7).contains(&m) || m == 0x01 {
            pos += 2;
            continue;
        }
        if m == 0xD9 {
            info.eoi.push(pos);
            info.end = pos + 2;
            break;
        }
        let Some(len) = be16(d, pos + 2) else { break };
        let len = len as usize;
        if len < 2 || pos + 2 + len > d.len() {
            info.end = d.len();
            break;
        }
        info.segs.push(JpegSeg {
            marker: m,
            off: pos,
            len,
            payload: (pos + 4, pos + 2 + len),
        });
        pos += 2 + len;
        if m == 0xDA {
            // 跳过熵编码数据，直到下一个真正的标记
            while pos + 1 < d.len() {
                if d[pos] == 0xFF && d[pos + 1] != 0x00 && !(0xD0..=0xD7).contains(&d[pos + 1]) {
                    break;
                }
                pos += 1;
            }
        }
    }
    if info.end == 0 {
        info.end = d.len();
    }
    info.ok = !info.segs.is_empty();
    info
}

// ---------------- PNG ----------------

#[derive(Clone, Debug)]
pub struct PngChunk {
    pub typ: [u8; 4],
    pub off: usize,
    pub len: usize,
}

pub fn png_chunks(d: &[u8]) -> Vec<PngChunk> {
    let mut out = Vec::new();
    if d.len() < 8 || &d[..8] != b"\x89PNG\r\n\x1a\n" {
        return out;
    }
    let mut pos = 8usize;
    while pos + 12 <= d.len() && out.len() < 100_000 {
        let Some(len) = be32(d, pos) else { break };
        let len = len as usize;
        if pos + 12 + len > d.len() {
            break;
        }
        let mut typ = [0u8; 4];
        typ.copy_from_slice(&d[pos + 4..pos + 8]);
        out.push(PngChunk { typ, off: pos, len });
        if &typ == b"IEND" {
            break;
        }
        pos += 12 + len;
    }
    out
}

pub fn png_crc_ok(d: &[u8], c: &PngChunk) -> bool {
    let start = c.off + 4;
    let end = c.off + 8 + c.len;
    if end + 4 > d.len() {
        return false;
    }
    let want = be32(d, end).unwrap_or(0);
    let got = crc32fast::hash(&d[start..end]);
    want == got
}

/// IHDR 字段
pub struct Ihdr {
    pub w: u32,
    pub h: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub interlace: u8,
}

pub fn png_ihdr(d: &[u8], c: &PngChunk) -> Option<Ihdr> {
    if &c.typ != b"IHDR" || c.len < 13 {
        return None;
    }
    let p = c.off + 8;
    Some(Ihdr {
        w: be32(d, p)?,
        h: be32(d, p + 4)?,
        bit_depth: d[p + 8],
        color_type: d[p + 9],
        interlace: d[p + 12],
    })
}

pub fn png_channels(color_type: u8) -> usize {
    match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => 3,
    }
}

// ---------------- APNG ----------------

/// 一个 fcTL 帧控制块。延迟分子/分母就是「时间是隐写通道」时被写坏的那几个字节。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FcTl {
    pub seq: u32,
    pub w: u32,
    pub h: u32,
    pub x: u32,
    pub y: u32,
    pub delay_num: u16,
    pub delay_den: u16,
    pub dispose: u8,
    pub blend: u8,
    pub off: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Apng {
    pub num_frames: u32,
    pub num_plays: u32,
    pub frames: Vec<FcTl>,
    /// 有 acTL（标准动画）还是只有 fcTL（伪装成静态 PNG 的动画）
    pub actl: bool,
    pub fdat: usize,
}

/// 解析 APNG 的动画控制块。不是动画就返回 None。
pub fn png_apng(d: &[u8]) -> Option<Apng> {
    let chunks = png_chunks(d);
    if chunks.is_empty() {
        return None;
    }
    let mut out = Apng::default();
    for c in &chunks {
        let p = c.off + 8;
        if &c.typ == b"acTL" && c.len >= 8 {
            out.actl = true;
            out.num_frames = be32(d, p)?;
            out.num_plays = be32(d, p + 4)?;
        } else if &c.typ == b"fcTL" && c.len >= 26 {
            out.frames.push(FcTl {
                seq: be32(d, p)?,
                w: be32(d, p + 4)?,
                h: be32(d, p + 8)?,
                x: be32(d, p + 12)?,
                y: be32(d, p + 16)?,
                delay_num: be16(d, p + 20)?,
                delay_den: be16(d, p + 22)?,
                dispose: d[p + 24],
                blend: d[p + 25],
                off: c.off,
            });
        } else if &c.typ == b"fdAT" {
            out.fdat += 1;
        }
    }
    if !out.actl && out.frames.is_empty() {
        return None;
    }
    Some(out)
}

// ---------------- RIFF (WAV/AVI) ----------------

#[derive(Clone, Debug)]
pub struct RiffChunk {
    pub id: [u8; 4],
    pub off: usize,
    pub len: usize,
}

pub fn riff_chunks(d: &[u8]) -> Vec<RiffChunk> {
    let mut out = Vec::new();
    if d.len() < 12 || &d[..4] != b"RIFF" {
        return out;
    }
    let mut pos = 12usize;
    while pos + 8 <= d.len() && out.len() < 10_000 {
        let mut id = [0u8; 4];
        id.copy_from_slice(&d[pos..pos + 4]);
        let Some(len) = le32(d, pos + 4) else { break };
        let len = len as usize;
        out.push(RiffChunk { id, off: pos, len });
        let adv = 8 + len + (len & 1);
        if adv == 0 {
            break;
        }
        pos = pos.saturating_add(adv);
    }
    out
}

// ---------------- MP4 / ISO BMFF ----------------

#[derive(Clone, Debug)]
pub struct Box4 {
    pub typ: [u8; 4],
    pub off: usize,
    pub size: u64,
    pub hdr: u64,
}

pub fn mp4_boxes(d: &[u8], start: usize, end: usize, depth: u8) -> Vec<Box4> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos + 8 <= end {
        let Some(sz) = be32(d, pos) else { break };
        let mut typ = [0u8; 4];
        typ.copy_from_slice(&d[pos + 4..pos + 8]);
        let (size, hdr) = if sz == 1 {
            if pos + 16 > end {
                break;
            }
            let big = u64::from_be_bytes([
                d[pos + 8], d[pos + 9], d[pos + 10], d[pos + 11],
                d[pos + 12], d[pos + 13], d[pos + 14], d[pos + 15],
            ]);
            (big, 16u64)
        } else if sz == 0 {
            ((end - pos) as u64, 8u64)
        } else {
            (sz as u64, 8u64)
        };
        if size < hdr || pos as u64 + size > end as u64 {
            break;
        }
        out.push(Box4 { typ, off: pos, size, hdr });
        if depth < 4 && matches!(&typ, b"moov" | b"trak" | b"mdia" | b"udta" | b"minf" | b"stbl") {
            let inner = mp4_boxes(d, pos + hdr as usize, pos + size as usize, depth + 1);
            out.extend(inner);
        }
        pos = (pos as u64 + size) as usize;
    }
    out
}

// ---------------- GIF ----------------

pub fn gif_end(d: &[u8]) -> Option<usize> {
    if d.len() < 13 {
        return None;
    }
    let mut pos = 6usize;
    let flags = d[pos + 4];
    let gct = if flags & 0x80 != 0 {
        3 * (1usize << ((flags & 0x07) + 1))
    } else {
        0
    };
    pos += 7 + gct;
    let mut guard = 0;
    while pos < d.len() {
        guard += 1;
        if guard > 100_000 {
            return None;
        }
        match d[pos] {
            0x3B => return Some(pos + 1),
            0x2C => {
                if pos + 10 > d.len() {
                    return None;
                }
                let lf = d[pos + 9];
                let lct = if lf & 0x80 != 0 {
                    3 * (1usize << ((lf & 0x07) + 1))
                } else {
                    0
                };
                pos += 10 + lct;
                if pos >= d.len() {
                    return None;
                }
                pos += 1; // LZW min code size
                pos = skip_sub_blocks(d, pos)?;
            }
            0x21 => {
                pos += 2;
                pos = skip_sub_blocks(d, pos)?;
            }
            _ => return None,
        }
    }
    None
}

fn skip_sub_blocks(d: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= d.len() {
            return None;
        }
        let n = d[pos] as usize;
        pos += 1;
        if n == 0 {
            return Some(pos);
        }
        pos += n;
    }
}

// ---------------- ZIP ----------------

pub fn zip_eocd(d: &[u8]) -> Option<usize> {
    if d.len() < 22 {
        return None;
    }
    let lo = d.len().saturating_sub(66_000);
    let mut i = d.len() - 22;
    loop {
        if d[i] == b'P' && d[i + 1] == b'K' && d[i + 2] == 5 && d[i + 3] == 6 {
            return Some(i);
        }
        if i == lo {
            return None;
        }
        i -= 1;
    }
}

// ---------------- 真实 EOF ----------------

/// 各格式的"真实结尾"：之后的数据都是尾随附加。
pub fn real_eof(data: &[u8]) -> Option<(usize, String)> {
    if data.len() >= 8 && &data[..8] == b"\x89PNG\r\n\x1a\n" {
        let chunks = png_chunks(data);
        if let Some(last) = chunks.last() {
            if &last.typ == b"IEND" {
                return Some((last.off + 12, "PNG IEND".into()));
            }
        }
        return None;
    }
    if data.len() >= 3 && data[0] == 0xFF && data[1] == 0xD8 {
        let info = jpeg_parse(data);
        return Some((info.end, "JPEG EOI".into()));
    }
    if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        return gif_end(data).map(|e| (e, "GIF trailer".into()));
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" {
        let chunks = riff_chunks(data);
        let end = chunks
            .iter()
            .map(|c| c.off + 8 + c.len + (c.len & 1))
            .max()?;
        return Some((end.min(data.len()), "RIFF chunk".into()));
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        let boxes = mp4_boxes(data, 0, data.len(), 0);
        let end = boxes.iter().map(|b| b.off + b.size as usize).max()?;
        return Some((end.min(data.len()), "MP4 box".into()));
    }
    if data.len() >= 8 && &data[..4] == b"%PDF" {
        let text = &data[data.len().saturating_sub(1 << 20)..];
        if let Some(p) = find_last(text, b"%%EOF") {
            let abs = data.len() - text.len() + p + 5;
            return Some((abs.min(data.len()), "PDF %%EOF".into()));
        }
        return None;
    }
    if data.len() >= 4 && (&data[..4] == b"PK\x03\x04" || &data[..4] == b"PK\x05\x06") {
        if let Some(e) = zip_eocd(data) {
            let clen = le16(data, e + 20);
            let end = e + 22 + clen;
            return Some((end.min(data.len()), "ZIP EOCD".into()));
        }
        return None;
    }
    None
}

fn le16(d: &[u8], o: usize) -> usize {
    if o + 2 > d.len() {
        return 0;
    }
    u16::from_le_bytes([d[o], d[o + 1]]) as usize
}

fn find_last(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).rev().find(|&i| &hay[i..i + needle.len()] == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(typ: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(data.len() as u32).to_be_bytes());
        v.extend_from_slice(typ);
        v.extend_from_slice(data);
        v.extend_from_slice(&[0, 0, 0, 0]); // 解析不校验 CRC
        v
    }

    fn tiny_apng(delays: &[(u16, u16)]) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]));
        let mut actl = Vec::new();
        actl.extend_from_slice(&(delays.len() as u32).to_be_bytes());
        actl.extend_from_slice(&0u32.to_be_bytes());
        v.extend(chunk(b"acTL", &actl));
        for (i, (n, den)) in delays.iter().enumerate() {
            let mut fc = Vec::new();
            fc.extend_from_slice(&(i as u32).to_be_bytes());
            for x in [1u32, 1, 0, 0] {
                fc.extend_from_slice(&x.to_be_bytes());
            }
            fc.extend_from_slice(&n.to_be_bytes());
            fc.extend_from_slice(&den.to_be_bytes());
            fc.push(0);
            fc.push(0);
            v.extend(chunk(b"fcTL", &fc));
        }
        v.extend(chunk(b"IEND", &[]));
        v
    }

    #[test]
    fn apng_reads_frame_delays() {
        let d = tiny_apng(&[(70, 10), (76, 10), (65, 10)]);
        let a = png_apng(&d).expect("应当认出 APNG");
        assert!(a.actl);
        assert_eq!(a.num_frames, 3);
        assert_eq!(a.frames.len(), 3);
        assert_eq!(a.frames[0].delay_num, 70);
        assert_eq!(a.frames[1].delay_den, 10);
    }

    #[test]
    fn static_png_is_not_apng() {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]));
        v.extend(chunk(b"IEND", &[]));
        assert!(png_apng(&v).is_none());
    }
}
