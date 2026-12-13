//! L1：JPEG 容器结构。COM 段、EXIF 缩略图嵌套、多 SOI。

use crate::ctx::{off_str, FileCtx};
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::parse;
use crate::util;

fn rd16(t: &[u8], o: usize, le: bool) -> Option<u16> {
    if o + 2 > t.len() {
        return None;
    }
    Some(if le {
        u16::from_le_bytes([t[o], t[o + 1]])
    } else {
        u16::from_be_bytes([t[o], t[o + 1]])
    })
}
fn rd32(t: &[u8], o: usize, le: bool) -> Option<u32> {
    if o + 4 > t.len() {
        return None;
    }
    Some(if le {
        u32::from_le_bytes([t[o], t[o + 1], t[o + 2], t[o + 3]])
    } else {
        u32::from_be_bytes([t[o], t[o + 1], t[o + 2], t[o + 3]])
    })
}

struct IfdEntry {
    tag: u16,
    value: u32,
}

fn read_ifd(t: &[u8], off: usize, le: bool) -> Option<(Vec<IfdEntry>, u32)> {
    let count = rd16(t, off, le)? as usize;
    if count == 0 || count > 512 {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let e = off + 2 + i * 12;
        let tag = rd16(t, e, le)?;
        let value = rd32(t, e + 8, le)?;
        entries.push(IfdEntry { tag, value });
    }
    let next = rd32(t, off + 2 + count * 12, le).unwrap_or(0);
    Some((entries, next))
}

/// 取 IFD1 里缩略图的 (偏移, 长度)，偏移相对 TIFF 头
fn exif_thumb_range(exif_payload: &[u8]) -> Option<(usize, usize)> {
    if exif_payload.len() < 14 || &exif_payload[..6] != b"Exif\x00\x00" {
        return None;
    }
    let tiff = &exif_payload[6..];
    if tiff.len() < 8 {
        return None;
    }
    let le = match &tiff[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let ifd0_off = rd32(tiff, 4, le).unwrap_or(0) as usize;
    let (_e0, next) = read_ifd(tiff, ifd0_off, le)?;
    if next == 0 {
        return None;
    }
    let (e1, _) = read_ifd(tiff, next as usize, le)?;
    let mut off = 0u32;
    let mut len = 0u32;
    for e in &e1 {
        if e.tag == 0x0201 {
            off = e.value;
        }
        if e.tag == 0x0202 {
            len = e.value;
        }
    }
    if len == 0 || off == 0 {
        return None;
    }
    let start = off as usize;
    let end = (off + len) as usize;
    if end > tiff.len() {
        return None;
    }
    Some((start, len as usize))
}

/// 这张图片里还套着几层 EXIF 缩略图（0 = 到头了）
fn nested_depth(jpeg: &[u8], budget: u8) -> u8 {
    if budget == 0 {
        return 0;
    }
    let info = parse::jpeg_parse(jpeg);
    for s in info.segs.iter().filter(|s| s.marker == 0xE1) {
        if s.payload.1 > jpeg.len() {
            continue;
        }
        let payload = &jpeg[s.payload.0..s.payload.1];
        if let Some((o, l)) = exif_thumb_range(payload) {
            let tiff = &payload[6..];
            let thumb = &tiff[o..o + l];
            return 1 + nested_depth(thumb, budget - 1);
        }
    }
    0
}

/// base64 块形状分析
struct B64Shape {
    blocks: usize,
    padded: usize,
    valid: usize,
    junk_bits: usize,
}

fn analyze_b64_shape(buf: &[u8]) -> B64Shape {
    let mut s = B64Shape { blocks: 0, padded: 0, valid: 0, junk_bits: 0 };
    for line in buf.split(|&b| b == b'\n') {
        let line = trim(line);
        if line.len() < 2 || line.len() > 200 {
            continue;
        }
        let all_b64 = line
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
        if !all_b64 {
            continue;
        }
        s.blocks += 1;
        let pads = line.iter().filter(|&&b| b == b'=').count();
        if pads > 0 {
            s.padded += 1;
            // xx== 浪费 4 bit，xxx= 浪费 2 bit
            s.junk_bits += if pads >= 2 { 4 } else { 2 };
        }
        if line.len() % 4 == 0 {
            s.valid += 1;
        }
    }
    s
}

fn trim(mut b: &[u8]) -> &[u8] {
    while let Some((&f, rest)) = b.split_first() {
        if f == b' ' || f == b'\r' || f == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&l, rest)) = b.split_last() {
        if l == b' ' || l == b'\r' || l == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    b
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let info = parse::jpeg_parse(d);
    if !info.ok {
        return out;
    }

    // 多个 SOI
    if info.soi.len() > 1 {
        let mut f = Finding::new(
            "jpeg.multi_soi",
            "L1",
            Bucket::Tool,
            Severity::High,
            0.9,
            format!("顶层有 {} 个 SOI（含起点）", info.soi.len()),
        )
        .detail("一个 JPEG 只该有一个 SOI。多出来的说明文件里还拼了一张图。");
        for (i, o) in info.soi.iter().enumerate() {
            f = f.ev(format!("SOI #{}", i + 1), off_str(*o as u64));
        }
        f = f.act(Action::Command {
            cmd: format!(
                "python -c \"d=open(r'{0}','rb').read();import re;[open('part%d.jpg'%i,'wb').write(d[o:]) for i,o in enumerate([m.start() for m in re.finditer(b'\\xff\\xd8\\xff',d)])]\"",
                ctx.path.display()
            ),
            note: "按 SOI 切片".into(),
        });
        out.push(f);
    }

    // COM 段
    let coms: Vec<&parse::JpegSeg> = info.segs.iter().filter(|s| s.marker == 0xFE).collect();
    if !coms.is_empty() {
        let mut buf = Vec::new();
        for s in &coms {
            buf.extend_from_slice(&d[s.payload.0..s.payload.1]);
        }
        let total = buf.len();
        let ratio = total as f64 / d.len().max(1) as f64;
        let shape = analyze_b64_shape(&buf);
        let texty = util::printable_ratio(&buf) > 0.8;

        if total > 4096 && shape.blocks > 50 {
            // 大 COM 段 + 大量独立可解的 base64 小块 → padding 隐写
            let pad_ratio = shape.padded as f64 / shape.blocks.max(1) as f64;
            let confidence = if pad_ratio > 0.6 && shape.junk_bits > 800 {
                0.95
            } else if pad_ratio > 0.3 {
                0.8
            } else {
                0.6
            };
            let mut f = Finding::new(
                "jpeg.com_padding",
                "L1",
                Bucket::Blindspot,
                if pad_ratio > 0.6 { Severity::Critical } else { Severity::High },
                confidence,
                format!("COM 段 {} 、{} 个 base64 块，{}% 带 padding", util::human_size(total as u64), shape.blocks, (pad_ratio * 100.0) as u32),
            )
            .detail(format!(
                "base64 每 4 个字符装 3 字节，装不满时用 = 补齐，最后一个有效字符的低位按规范必须填 0 —— 但解码器从不检查。\
                 也就是说每出现一个 =，就有一小撮白送的比特。这里一共 {} 个块、约 {} 个冗余位，{} 字节，够写一整段话。\
                 所有只看「内容」的工具（zsteg / exiftool / binwalk / 随波逐流）对此完全无能为力，因为解出来的正文是真的。",
                shape.blocks, shape.junk_bits, shape.junk_bits / 8
            ))
            .ev("COM 段总长", format!("{} 字节（占文件 {:.1}%）", total, ratio * 100.0))
            .ev("段数", format!("{}", coms.len()))
            .ev("base64 块数", format!("{}", shape.blocks))
            .ev("带 padding 的块", format!("{}（{:.1}%）", shape.padded, pad_ratio * 100.0))
            .ev("冗余位合计", format!("{} bit ≈ {} 字节", shape.junk_bits, shape.junk_bits / 8))
            .ev("可打印比例", format!("{:.1}%", util::printable_ratio(&buf) * 100.0))
            .ev("前 64 字节", util::ascii_preview(&buf, 64))
            .act(Action::Blindspot {
                shape: "每行独立可解 + 行长不齐 + 绝大多数行带 =".into(),
                why: "分水岭不在工具，在你有没有意识到「每行都带等号」这个形状本身就不正常。".into(),
            })
            .act(Action::Note {
                text: "解码思路：逐个块取末位有效字符的索引，抠出低 2 / 低 4 位，按顺序拼成比特流，再每 8 位切一个字节。".into(),
            });
            out.push(f);
        } else if texty && total > 0 {
            let mut f = Finding::new(
                "jpeg.com_text",
                "L1",
                Bucket::Visual,
                Severity::Medium,
                0.9,
                format!("COM 段里有 {} 字节可读文本", total),
            )
            .detail("JPEG 注释段，看图软件不显示，但 byte 级就看得到。")
            .ev("内容", util::ascii_preview(&buf, 300));
            f = f.act(Action::Command {
                cmd: format!("exiftool -a -u -g1 -b -Comment \"{}\"", ctx.path.display()),
                note: "打印注释".into(),
            });
            out.push(f);
        } else if total > 0 {
            out.push(
                Finding::new(
                    "jpeg.com_binary",
                    "L1",
                    Bucket::Tool,
                    Severity::Medium,
                    0.75,
                    format!("COM 段 {} 字节非文本数据", total),
                )
                .detail("注释段里塞二进制，通常是另一层载荷的入口。")
                .ev("前 32 字节", util::hex_preview(&buf, 32))
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"d=open(r'{0}','rb').read();i=0;o=b''\nwhile True:\n i=d.find(b'\\xff\\xfe',i)\n if i<0:break\n n=int.from_bytes(d[i+2:i+4],'big');o+=d[i+4:i+2+n];i+=2+n\nopen('com.bin','wb').write(o)\"",
                        ctx.path.display()
                    ),
                    note: "导出全部 COM 段".into(),
                }),
            );
        }
    }

    // EXIF 缩略图嵌套
    for s in info.segs.iter().filter(|s| s.marker == 0xE1) {
        let payload = &d[s.payload.0..s.payload.1];
        if payload.len() < 8 || &payload[..6] != b"Exif\x00\x00" {
            continue;
        }
        let Some((o, l)) = exif_thumb_range(payload) else { continue };
        let tiff = &payload[6..];
        let thumb = &tiff[o..o + l];
        let depth = 1 + nested_depth(thumb, 6);
        let mut f = Finding::new(
            "jpeg.exif_thumb",
            "L1",
            Bucket::Tool,
            if depth >= 2 { Severity::Critical } else { Severity::Medium },
            if depth >= 2 { 0.97 } else { 0.85 },
            if depth >= 2 {
                format!("EXIF 缩略图套了 {} 层", depth)
            } else {
                "EXIF 里带缩略图".to_string()
            },
        )
        .detail(format!(
            "IFD1 指向一段 {} 字节的缩略图{}。注意：随波逐流这类工具是「重新压一张」，会把嵌套的 IFD1 丢掉；\
             必须用 exiftool -b 原样抽取才留得住下一层。",
            l,
            if depth >= 2 { "，而且这张缩略图自己还带着 EXIF" } else { "" }
        ))
        .ev("APP1 偏移", off_str(s.off as u64))
        .ev("缩略图偏移", format!("{} 字节（相对 TIFF 头）", o))
        .ev("缩略图长度", format!("{} 字节", l))
        .ev("嵌套层数", format!("{}", depth));
        f = f
            .act(Action::Command {
                cmd: format!("exiftool -b -ThumbnailImage -w %f_thumb.jpg \"{}\"", ctx.path.display()),
                note: "无损抽第一层".into(),
            })
            .act(Action::Command {
                cmd: "exiftool -a -u -g1 *_thumb.jpg".to_string(),
                note: "检查抽出来的缩略图还有没有下一层，有就重复上一步".into(),
            });
        out.push(f);
        break;
    }

    // 私有 APPn
    let app_odd: Vec<_> = info
        .segs
        .iter()
        .filter(|s| (0xE0..=0xEF).contains(&s.marker) && !matches!(s.marker, 0xE0 | 0xE1 | 0xE2 | 0xEE))
        .collect();
    if !app_odd.is_empty() {
        let mut f = Finding::new(
            "jpeg.private_app",
            "L1",
            Bucket::Tool,
            Severity::Low,
            0.6,
            format!("{} 个不常见的 APPn 段", app_odd.len()),
        )
        .detail("APP0/APP1/APP2/APP14 是常规段，其余多为厂商私有，也可能被拿来夹带。");
        for s in app_odd.iter().take(6) {
            f = f.ev(
                format!("APP{} @ 0x{:X}", s.marker - 0xE0, s.off),
                format!("{} 字节", s.len),
            );
        }
        f = f.act(Action::Command {
            cmd: format!("exiftool -a -u -g1 \"{}\"", ctx.path.display()),
            note: "看私有段的解析结果".into(),
        });
        out.push(f);
    }

    out
}
