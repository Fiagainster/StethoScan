//! 元数据层：EXIF（含 GPS）。
//!
//! 这一层最容易被忽略：图片打开看着完全正常，答案却写在元数据里。
//! PNG 把 EXIF 放在 `eXIf` 块里（PNG 1.5 起），JPEG 放在 APP1，TIFF/WEBP 也有各自的落点。
//! 四处的内层都是同一个 TIFF/IFD 结构，所以只写一次解析。
//!
//! 注意：`jpeg.exif_thumb` 已经负责「嵌套缩略图」，这里只管**标签值**，
//! 尤其是 GPS —— 它给出的不是一个模糊的方向，而是一个能直接定位的坐标。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::parse;

/// 一个 IFD 条目
struct Entry {
    tag: u16,
    typ: u16,
    count: u32,
    raw: Vec<u8>,
}

struct Tiff<'a> {
    d: &'a [u8],
    le: bool,
}

impl<'a> Tiff<'a> {
    fn new(d: &'a [u8]) -> Option<Self> {
        if d.len() < 8 {
            return None;
        }
        let le = match &d[..4] {
            b"II*\x00" => true,
            b"MM\x00*" => false,
            _ => return None,
        };
        let magic = if le {
            u16::from_le_bytes([d[2], d[3]])
        } else {
            u16::from_be_bytes([d[2], d[3]])
        };
        if magic != 42 {
            return None;
        }
        Some(Self { d, le })
    }

    fn u16(&self, o: usize) -> Option<u16> {
        let b = self.d.get(o..o + 2)?;
        Some(if self.le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) })
    }

    fn u32(&self, o: usize) -> Option<u32> {
        let b = self.d.get(o..o + 4)?;
        Some(if self.le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    }

    fn ifd0_offset(&self) -> Option<usize> {
        self.u32(4).map(|v| v as usize)
    }

    fn ifd(&self, off: usize) -> Vec<Entry> {
        let mut out = Vec::new();
        if off == 0 || off + 2 > self.d.len() {
            return out;
        }
        let Some(n) = self.u16(off) else { return out };
        if n as usize > 4096 {
            return out;
        }
        for i in 0..n as usize {
            let e = off + 2 + i * 12;
            if e + 12 > self.d.len() {
                break;
            }
            let (Some(tag), Some(typ), Some(count), Some(val)) =
                (self.u16(e), self.u16(e + 2), self.u32(e + 4), self.u32(e + 8))
            else {
                break;
            };
            let size = type_size(typ) * count as usize;
            let raw = if size <= 4 {
                self.d[e + 8..e + 12].to_vec()
            } else {
                let v = val as usize;
                if v.saturating_add(size) > self.d.len() {
                    continue;
                }
                self.d[v..v + size].to_vec()
            };
            out.push(Entry { tag, typ, count, raw });
        }
        out
    }

    fn ascii(e: &Entry) -> Option<String> {
        if e.typ != 2 || e.raw.is_empty() {
            return None;
        }
        let s: String = e
            .raw
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { ' ' })
            .collect();
        let t = s.trim().to_string();
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    }

    /// LONG/SHORT 内联值是偏移指针
    fn ptr(&self, e: &Entry) -> usize {
        if e.typ == 4 && e.raw.len() >= 4 {
            return if self.le {
                u32::from_le_bytes([e.raw[0], e.raw[1], e.raw[2], e.raw[3]]) as usize
            } else {
                u32::from_be_bytes([e.raw[0], e.raw[1], e.raw[2], e.raw[3]]) as usize
            };
        }
        0
    }

    /// RATIONAL 序列 → f64
    fn rationals(&self, e: &Entry) -> Vec<f64> {
        let mut out = Vec::new();
        if e.typ != 5 {
            return out;
        }
        for i in 0..e.count as usize {
            let o = i * 8;
            if o + 8 > e.raw.len() {
                break;
            }
            let rd = |b: &[u8]| -> u32 {
                if self.le {
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                } else {
                    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
                }
            };
            let n = rd(&e.raw[o..o + 4]) as f64;
            let d = rd(&e.raw[o + 4..o + 8]) as f64;
            out.push(if d == 0.0 { 0.0 } else { n / d });
        }
        out
    }
}

fn type_size(t: u16) -> usize {
    match t {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 => 8,
        _ => 1,
    }
}

pub struct Meta {
    pub make: Option<String>,
    pub model: Option<String>,
    pub software: Option<String>,
    pub datetime: Option<String>,
    pub artist: Option<String>,
    pub description: Option<String>,
    pub user_comment: Option<String>,
    /// (纬度, 经度, "N/W")
    pub gps: Option<(f64, f64, String)>,
}

pub fn parse_meta(tiff: &[u8]) -> Option<Meta> {
    let t = Tiff::new(tiff)?;
    let ifd0 = t.ifd(t.ifd0_offset()?);
    let mut m = Meta {
        make: None,
        model: None,
        software: None,
        datetime: None,
        artist: None,
        description: None,
        user_comment: None,
        gps: None,
    };
    let mut exif_off = 0usize;
    let mut gps_off = 0usize;
    for e in &ifd0 {
        match e.tag {
            0x010f => m.make = Tiff::ascii(e),
            0x0110 => m.model = Tiff::ascii(e),
            0x0131 => m.software = Tiff::ascii(e),
            0x0132 => m.datetime = Tiff::ascii(e),
            0x013b => m.artist = Tiff::ascii(e),
            0x010e => m.description = Tiff::ascii(e),
            0x9286 => m.user_comment = Tiff::ascii(e),
            0x8769 => exif_off = t.ptr(e),
            0x8825 => gps_off = t.ptr(e),
            _ => {}
        }
    }
    if exif_off > 0 {
        for e in t.ifd(exif_off) {
            match e.tag {
                0x9003 => m.datetime = m.datetime.or_else(|| Tiff::ascii(&e)),
                0x9286 => m.user_comment = m.user_comment.or_else(|| Tiff::ascii(&e)),
                _ => {}
            }
        }
    }
    if gps_off > 0 {
        let mut lat: Option<f64> = None;
        let mut lon: Option<f64> = None;
        let mut lat_ref = "N".to_string();
        let mut lon_ref = "E".to_string();
        for e in t.ifd(gps_off) {
            match e.tag {
                0x0001 => {
                    if let Some(s) = Tiff::ascii(&e) {
                        lat_ref = s;
                    }
                }
                0x0002 => {
                    let r = t.rationals(&e);
                    if r.len() >= 3 {
                        lat = Some(r[0] + r[1] / 60.0 + r[2] / 3600.0);
                    }
                }
                0x0003 => {
                    if let Some(s) = Tiff::ascii(&e) {
                        lon_ref = s;
                    }
                }
                0x0004 => {
                    let r = t.rationals(&e);
                    if r.len() >= 3 {
                        lon = Some(r[0] + r[1] / 60.0 + r[2] / 3600.0);
                    }
                }
                _ => {}
            }
        }
        if let (Some(la), Some(lo)) = (lat, lon) {
            let la = if lat_ref.starts_with('S') { -la } else { la };
            let lo = if lon_ref.starts_with('W') { -lo } else { lo };
            m.gps = Some((la, lo, format!("{}{}", lat_ref.chars().next().unwrap_or('N'), lon_ref.chars().next().unwrap_or('E'))));
        }
    }
    Some(m)
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let tiff = match ctx.fmt_ext.as_str() {
        "png" => {
            let chunks = parse::png_chunks(d);
            chunks
                .iter()
                .find(|c| &c.typ == b"eXIf" && c.len >= 8)
                .map(|c| &d[c.off + 8..(c.off + 8 + c.len).min(d.len())])
        }
        "jpg" => {
            let info = parse::jpeg_parse(d);
            info.segs.iter().find_map(|s| {
                let p = &d[s.payload.0..s.payload.1.min(d.len())];
                if s.marker == 0xE1 && p.starts_with(b"Exif\x00\x00") && p.len() > 8 {
                    Some(&p[6..])
                } else {
                    None
                }
            })
        }
        "tiff" => Some(d),
        _ => None,
    };
    let Some(tiff) = tiff else { return out };
    let Some(m) = parse_meta(tiff) else { return out };

    let mut meta = Finding::new("meta.exif", "L0", Bucket::Visual, Severity::Low, 0.85, "");
    meta = add_tags(meta, &m);

    if let Some((lat, lon, hemi)) = m.gps.clone() {
        let coord = format!("{:.6}, {:.6}", lat, lon);
        let mut f = Finding::new(
            "meta.gps",
            "L0",
            Bucket::Tool,
            Severity::Critical,
            0.96,
            format!("图片带 GPS 坐标：{}", coord),
        )
        .detail(
            "手机/相机拍照时会把位置写进 EXIF，看图软件不会显示。坐标经常直接就是答案（地点题），\
             或者指向下一层的口令存放处。",
        )
        .ev("纬度", format!("{:.6}（{}）", lat, hemi.chars().next().unwrap_or('N')))
        .ev("经度", format!("{:.6}（{}）", lon, hemi.chars().nth(1).unwrap_or('E')))
        .ev("换算", coord.clone())
        .act(Action::Command {
            cmd: format!("start https://www.google.com/maps?q={:.6},{:.6}", lat, lon),
            note: "谷歌地图定位".into(),
        })
        .act(Action::Command {
            cmd: format!(
                "start https://www.openstreetmap.org/?mlat={:.6}&mlon={:.6}#map=12/{:.6}/{:.6}",
                lat, lon, lat, lon
            ),
            note: "OSM 定位（谷歌打不开时用这个）".into(),
        })
        .act(Action::Note {
            text: "坐标通常还要反查地名/建筑名；题目问「在哪」时，答案往往是城市或地标名，不是数字。"
                .into(),
        });
        out.push(f);
        if !m.software.is_none() || !m.make.is_none() || !m.model.is_none() || !m.datetime.is_none() {
            meta.title = "EXIF 元数据（含 GPS）".to_string();
            out.push(meta);
        }
        return out;
    }

    let has_any = m.make.is_some()
        || m.model.is_some()
        || m.software.is_some()
        || m.datetime.is_some()
        || m.artist.is_some()
        || m.description.is_some()
        || m.user_comment.is_some();
    if !has_any {
        return out;
    }
    let sev = if m.user_comment.is_some() || m.description.is_some() {
        Severity::High
    } else {
        Severity::Low
    };
    meta.severity = sev;
    meta.title = if let Some(t) = &m.user_comment {
        format!("EXIF 注释里写着：{}", clip(t, 40))
    } else if let Some(t) = &m.description {
        format!("EXIF 图像描述：{}", clip(t, 40))
    } else if let Some(t) = &m.software {
        format!("EXIF 写着用「{}」处理过", clip(t, 30))
    } else {
        format!(
            "EXIF 元数据：{}",
            clip(
                &format!("{} {}", m.make.clone().unwrap_or_default(), m.model.clone().unwrap_or_default()),
                30
            )
        )
    };
    meta = meta
        .act(Action::Command {
            cmd: format!("exiftool -a -u -g1 \"{}\"", ctx.path.display()),
            note: "完整元数据（这里只列了常见的几项）".into(),
        })
        .act(Action::Note {
            text: "注释/描述里经常直接写口令或提示；Software 版本能对上是哪个隐写工具写的。".into(),
        });
    out.push(meta);
    out
}

fn add_tags(mut f: Finding, m: &Meta) -> Finding {
    if let Some(v) = &m.make {
        f = f.ev("厂商", v.clone());
    }
    if let Some(v) = &m.model {
        f = f.ev("机型", v.clone());
    }
    if let Some(v) = &m.software {
        f = f.ev("Software", v.clone());
    }
    if let Some(v) = &m.datetime {
        f = f.ev("时间", v.clone());
    }
    if let Some(v) = &m.artist {
        f = f.ev("作者", v.clone());
    }
    if let Some(v) = &m.description {
        f = f.ev("描述", clip(v, 200));
    }
    if let Some(v) = &m.user_comment {
        f = f.ev("注释", clip(v, 200));
    }
    f
}

fn clip(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        format!("{}…", t)
    } else {
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工拼一个最小 TIFF：IFD0 带 Make + GPS 指针，GPS 子 IFD 带经纬度
    fn build_tiff() -> Vec<u8> {
        let ifd0_off: u32 = 8;
        let gps_off: u32 = 8 + 2 + 2 * 12 + 4; // = 38
        let mut g = Vec::new();
        g.extend_from_slice(&4u16.to_le_bytes());
        let rat_off = gps_off as usize + 2 + 4 * 12 + 4; // 92
        // LatRef "N"
        g.extend_from_slice(&1u16.to_le_bytes());
        g.extend_from_slice(&2u16.to_le_bytes());
        g.extend_from_slice(&2u32.to_le_bytes());
        g.extend_from_slice(b"N\0\0\0");
        // Lat 三个 rational
        g.extend_from_slice(&2u16.to_le_bytes());
        g.extend_from_slice(&5u16.to_le_bytes());
        g.extend_from_slice(&3u32.to_le_bytes());
        g.extend_from_slice(&(rat_off as u32).to_le_bytes());
        // LonRef "E"
        g.extend_from_slice(&3u16.to_le_bytes());
        g.extend_from_slice(&2u16.to_le_bytes());
        g.extend_from_slice(&2u32.to_le_bytes());
        g.extend_from_slice(b"E\0\0\0");
        // Lon 三个 rational
        g.extend_from_slice(&4u16.to_le_bytes());
        g.extend_from_slice(&5u16.to_le_bytes());
        g.extend_from_slice(&3u32.to_le_bytes());
        g.extend_from_slice(&((rat_off + 24) as u32).to_le_bytes());
        g.extend_from_slice(&0u32.to_le_bytes());
        for (n, d) in [(43u32, 1u32), (17, 1), (5627, 100), (5, 1), (22, 1), (4938, 100)] {
            g.extend_from_slice(&n.to_le_bytes());
            g.extend_from_slice(&d.to_le_bytes());
        }
        let make_off = gps_off as usize + g.len(); // 140
        let mut d = Vec::new();
        d.extend_from_slice(b"II*\x00");
        d.extend_from_slice(&ifd0_off.to_le_bytes());
        d.extend_from_slice(&2u16.to_le_bytes());
        // Make
        d.extend_from_slice(&0x010fu16.to_le_bytes());
        d.extend_from_slice(&2u16.to_le_bytes());
        d.extend_from_slice(&5u32.to_le_bytes());
        d.extend_from_slice(&(make_off as u32).to_le_bytes());
        // GPS 指针
        d.extend_from_slice(&0x8825u16.to_le_bytes());
        d.extend_from_slice(&4u16.to_le_bytes());
        d.extend_from_slice(&1u32.to_le_bytes());
        d.extend_from_slice(&gps_off.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&g);
        d.extend_from_slice(b"Canon\0");
        d
    }

    #[test]
    fn gps_is_decoded_from_tiff() {
        let d = build_tiff();
        let m = parse_meta(&d).expect("TIFF 应当能解析");
        assert_eq!(m.make.as_deref(), Some("Canon"));
        let (lat, lon, hemi) = m.gps.expect("应当有 GPS");
        assert!((lat - (43.0 + 17.0 / 60.0 + 56.27 / 3600.0)).abs() < 1e-6, "lat={}", lat);
        assert!((lon - (5.0 + 22.0 / 60.0 + 49.38 / 3600.0)).abs() < 1e-6, "lon={}", lon);
        assert_eq!(hemi, "NE");
    }

    #[test]
    fn plain_png_has_no_meta() {
        let d = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0";
        assert!(parse_meta(d).is_none());
    }
}
