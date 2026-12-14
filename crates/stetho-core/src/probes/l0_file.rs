//! L0：文件本体。真实类型、假头、熵、尾随、内嵌、容量比。

use crate::ctx::{off_str, FileCtx};
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::parse;
use crate::probes::extract;
use crate::util;

const EXT_GROUPS: &[(&str, &[&str])] = &[
    ("png", &["png", "apng"]),
    ("jpg", &["jpg", "jpeg", "jpe", "jfif", "jfif_t"]),
    ("gif", &["gif"]),
    ("bmp", &["bmp", "dib"]),
    ("tiff", &["tif", "tiff"]),
    ("webp", &["webp"]),
    ("wav", &["wav", "wave"]),
    ("mp3", &["mp3", "mp2", "mpa"]),
    ("mp4", &["mp4", "m4a", "m4v", "mov", "3gp", "3g2"]),
    ("zip", &["zip", "docx", "xlsx", "pptx", "apk", "jar", "epub", "odt", "ods"]),
    ("pdf", &["pdf"]),
    ("rar", &["rar"]),
    ("7z", &["7z"]),
    ("gz", &["gz", "tgz"]),
    ("mkv", &["mkv", "webm", "mka"]),
    ("avi", &["avi"]),
    ("txt", &["txt", "md", "html", "htm", "css", "js", "json", "xml", "csv", "log", "py", "c", "cpp", "h", "java", "rs", "go", "php", "yml", "yaml", "toml"]),
    ("bin", &["bin", "dat", "raw", "img", "dump"]),
];

fn ext_matches(fmt_ext: &str, ext: &str) -> bool {
    if ext.is_empty() {
        return true;
    }
    if fmt_ext == ext {
        return true;
    }
    for (k, list) in EXT_GROUPS {
        if *k == fmt_ext {
            return list.contains(&ext);
        }
    }
    false
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();

    if d.is_empty() {
        out.push(
            Finding::new("file.empty", "L0", Bucket::Visual, Severity::Info, 0.9, "空文件")
                .detail("0 字节，没有可分析的内容。"),
        );
        return out;
    }

    // 1. 类型与扩展名
    if !ext_matches(&ctx.fmt_ext, &ctx.ext) {
        out.push(
            Finding::new(
                "file.type_mismatch",
                "L0",
                Bucket::Tool,
                Severity::Medium,
                0.95,
                format!("扩展名与实际类型不符：.{} → 实际 {}", ctx.ext, ctx.format),
            )
            .detail("文件内容按真实类型解析，不看扩展名。很多题目第一层就是把后缀改掉。")
            .ev("扩展名", format!(".{}", ctx.ext))
            .ev("魔数判定", ctx.format.clone())
            .ev("前 16 字节", util::hex_preview(d, 16))
            .act(Action::Launch {
                tool: "die".into(),
                args: vec![],
                hint: "用 Detect It Easy 复核".into(),
            }),
        );
    }

    // 2. 假头 / 头损坏
    if let Some(f) = fake_header(ctx) {
        out.push(f);
    }
    if let Some(f) = broken_magic(ctx) {
        out.push(f);
    }

    // 3. 熵
    let win = 4096usize;
    let (max_h, max_off, avg_h) = util::windowed_entropy(d, win);
    let compressed_fmt = matches!(
        ctx.fmt_ext.as_str(),
        "jpg" | "jpeg" | "mp4" | "zip" | "rar" | "7z" | "gz" | "mkv" | "webp" | "mp3" | "avi"
    );
    if !compressed_fmt && avg_h < 7.2 && max_h > 7.85 && d.len() > win * 2 {
        out.push(
            Finding::new(
                "file.entropy_mixed",
                "L0",
                Bucket::Tool,
                Severity::High,
                0.8,
                format!("混合熵：局部熵 {:.2}，整体仅 {:.2}", max_h, avg_h),
            )
            .detail("高熵段（已压缩/加密载荷）夹在低熵内容里，是「往正常文件里塞了一坨密文」的典型形状。")
            .ev("最高熵", format!("{:.3} @ {}", max_h, off_str(max_off as u64)))
            .ev("平均熵", format!("{:.3}", avg_h))
            .ev("窗口", format!("{} 字节", win))
            .act(Action::Command {
                cmd: format!("binwalk -E \"{}\"", ctx.path.display()),
                note: "看熵曲线在哪个偏移断崖".into(),
            })
            .act(Action::Command {
                cmd: format!("binwalk -e -C out \"{}\"", ctx.path.display()),
                note: "按签名提取内嵌内容".into(),
            }),
        );
    }

    // 4. 尾随数据
    let eof_info = parse::real_eof(d);
    let mut trailing_start: Option<usize> = None;
    if let Some((eof, how)) = eof_info {
        // 短尾随文本：一两个字节的填充不报，但 8 字节以上、主要可打印的尾巴要报
        // （题面常见「IEND 后面跟一句 flag{...}」）。
        let short_tail_text = {
            let tl = d.len().saturating_sub(eof);
            tl >= 8
                && tl < 32
                && {
                    let t = &d[eof..];
                    let p = t
                        .iter()
                        .filter(|&&c| (0x20..=0x7e).contains(&c) || c == b'\n' || c == b'\r' || c == b'\t')
                        .count();
                    p * 10 >= t.len() * 8
                }
        };
        if eof + 32 < d.len() || short_tail_text {
            let tail_len = d.len() - eof;
            let tail = &d[eof..];
            let head = &d[eof..d.len().min(eof + 16)];
            let plan = extract::sniff(tail);
            let magic = if plan.family == extract::Family::Unknown {
                let mut m = String::from("未知");
                for (sig, name) in util::EMBED_SIGS {
                    if head.starts_with(sig) {
                        m = (*name).to_string();
                        break;
                    }
                }
                m
            } else {
                plan.label.to_string()
            };
            let ratio = tail_len as f64 / d.len() as f64;
            trailing_start = Some(eof);
            let mut f = Finding::new(
                "file.trailing",
                "L0",
                Bucket::Tool,
                if magic != "未知" || ratio > 0.05 { Severity::Critical } else { Severity::High },
                0.97,
                format!("真实结尾之后还挂着 {} 数据（{}）", util::human_size(tail_len as u64), magic),
            )
            .detail(format!(
                "结尾判定依据：{}。解析器读到 {} 就认为文件结束，后面挂的东西不影响打开，这正是一图藏一包的原理。{}",
                how,
                off_str(eof as u64),
                match plan.family {
                    extract::Family::Archive => format!(
                        "尾随段本身是一个完整的 {} 归档，下面的 7z 一条命令就能解出第一个包的全部条目，不必先切字节。",
                        plan.label
                    ),
                    extract::Family::Stream => format!(
                        "尾随段是 {} 流，必须从它自己的头开始解，所以得先按偏移切出来。",
                        plan.label
                    ),
                    extract::Family::Image => format!(
                        "尾随段是一张完整的 {} 图（图套图），不是压缩包：切出来直接看，它自己可能还有隐写。",
                        plan.label
                    ),
                    extract::Family::Audio => format!(
                        "尾随段是一段完整的 {} 音频/视频（音套音），切出来直接听、再看频谱。",
                        plan.label
                    ),
                    extract::Family::Text => {
                        "尾随段是可打印文本/编码串，先切出来看内容，通常还要再解一层编码。".to_string()
                    }
                    extract::Family::Unknown => String::new(),
                }
            ))
            .ev("真实 EOF", off_str(eof as u64))
            .ev("文件长度", format!("{} 字节", d.len()))
            .ev("尾随长度", format!("{} 字节（占 {:.1}%）", tail_len, ratio * 100.0))
            .ev("尾随开头", format!("{} | {}", util::hex_preview(head, 16), util::ascii_preview(head, 16)));

            for a in extract::actions(tail, &ctx.path.display().to_string(), eof) {
                f = f.act(a);
            }
            out.push(f);
        }
    }

    // 5. 内嵌签名（offset 0 是文件自己，不算内嵌）
    let limit = if d.len() > 64 << 20 { 24 } else { 48 };
    let cut = trailing_start.unwrap_or(usize::MAX);
    // ZIP 容器里的每个条目本身就以 PK\x03\x04 开头：这些偏移是「正常条目」，不是内嵌文件。
    // 不排掉的话，任何 docx/xlsx/普通 zip 都会被报成「扫到内嵌 ZIP 签名」。
    let zip_locals: Vec<usize> = if ctx.fmt_ext == "zip" {
        crate::descend::zip_local_offsets(d)
    } else {
        Vec::new()
    };
    let mut emb: Vec<(usize, &str, usize)> = util::find_embedded(d, limit)
        .into_iter()
        .filter(|(o, _, _)| *o != 0 && *o < cut)
        .filter(|(o, name, _)| !(zip_locals.contains(o) && matches!(*name, "ZIP" | "ZIP(spanned)")))
        // 音频/随机数据里 FF D8 FF E0 很容易凑出来：JPEG 必须能看到 JFIF/Exif 标记才算数
        .filter(|(o, name, _)| {
            if !name.starts_with("JPEG") {
                return true;
            }
            let end = (*o + 48).min(d.len());
            let win = &d[*o..end];
            win.windows(4).any(|w| w == b"JFIF") || win.windows(4).any(|w| w == b"Exif")
        })
        .collect();
    emb.truncate(24);
    if !emb.is_empty() {
        let weak = emb.len() == 1 && emb[0].2 <= 4;
        let mut f = Finding::new(
            "file.embedded_sig",
            "L0",
            Bucket::Tool,
            if weak { Severity::Low } else { Severity::Medium },
            0.85,
            format!("扫到 {} 处内嵌文件签名", emb.len()),
        )
        .detail(if weak {
            "只有一处、且签名只有 4 字节以内，在压缩/音频数据里凑巧出现的概率不低，先用 binwalk 复核再下结论。"
        } else {
            "签名命中不等于真是独立文件，压缩数据里也可能凑巧出现，需要 binwalk 交叉验证。"
        });
        for (off, name, len) in emb.iter().take(8) {
            f = f.ev(format!("0x{:X}", off), format!("{}（{} 字节签名）", name, len));
        }
        // 内嵌的是整包时，7z 扫到第一个归档头就能列清单，比按签名硬切可靠
        if let Some(&(off, name, _)) = emb
            .iter()
            .find(|(_, n, _)| matches!(*n, "ZIP" | "RAR" | "7-Zip"))
        {
            f = f.act(Action::Command {
                cmd: format!("7z l \"{}\"", ctx.path.display()),
                note: format!(
                    "先看清单：{} 在 0x{:X}，7z 会自己扫到归档头；列得出来就 7z x 直接解，不必按 binwalk 的切法来",
                    name, off
                ),
            });
        }
        f = f.act(Action::Command {
            cmd: format!("binwalk -e -C out \"{}\"", ctx.path.display()),
            note: "以 binwalk 的判定为准".into(),
        });
        out.push(f);
    }

    // 6. 图片容量比
    if let Some(img) = &ctx.img {
        let capacity = img.w as u64 * img.h as u64 * 3;
        if capacity > 0 {
            let ratio = ctx.size as f64 / capacity as f64;
            if ratio > 8.0 && ctx.size > 200_000 {
                out.push(
                    Finding::new(
                        "file.capacity_ratio",
                        "L0",
                        Bucket::Visual,
                        Severity::High,
                        0.85,
                        format!("文件比像素容量大 {:.0} 倍", ratio),
                    )
                    .detail(format!(
                        "{}×{} 像素，未压缩像素数据理论上限 {}；实际文件 {}。大部分字节跟画面没关系，图只是一层壳。",
                        img.w, img.h, util::human_size(capacity), util::human_size(ctx.size)
                    ))
                    .ev("像素容量", util::human_size(capacity))
                    .ev("实际大小", util::human_size(ctx.size))
                    .ev("比值", format!("{:.1}×", ratio)),
                );
            }
        }
    }

    out
}

fn fake_header(ctx: &FileCtx) -> Option<Finding> {
    let d = ctx.bytes();
    let mk = |title: String, detail: String, ev: Vec<(&str, String)>, cmd: String| {
        let mut f = Finding::new("file.fake_header", "L0", Bucket::Blindspot, Severity::Critical, 0.9, title)
            .detail(detail)
            .act(Action::Blindspot {
                shape: "头部合法、结构在第 N 字节断裂".into(),
                why: "所有按格式解析的工具都会在这里失败或静默跳过，正好把真正的载荷挡在后面。".into(),
            });
        for (k, v) in ev {
            f = f.ev(k, v);
        }
        f.act(Action::Command { cmd, note: "按裸数据看，先找真正的文件头偏移".into() })
    };

    // PDF：要求 %PDF-x.y
    if d.len() >= 8 && &d[..5] == b"%PDF-" {
        let ver_ok = d[5].is_ascii_digit() && d[6] == b'.' && d[7].is_ascii_digit();
        if !ver_ok {
            return Some(mk(
                "假 PDF 头：版本号不合法".into(),
                "文件以 %PDF- 开头，但紧接着不是 x.y 版本号。解析器会直接判定不是 PDF 并放弃，而真正的文件往往藏在后面。".into(),
                vec![
                    ("前 16 字节", util::hex_preview(d, 16)),
                    ("按 ASCII", util::ascii_preview(d, 24)),
                ],
                format!("binwalk -e -C out \"{}\"", ctx.path.display()),
            ));
        }
        let head = &d[..d.len().min(4096)];
        let has_startxref = head.windows(10).any(|w| w == b"startxref");
        let has_xref = head.windows(4).any(|w| w == b"xref");
        if !has_startxref && !has_xref {
            return Some(mk(
                "PDF 结构不完整：头 4KB 内无 xref / startxref".into(),
                "正常的 PDF 尾部一定有 startxref。没有的话，要么是增量更新被截断，要么头是伪造的。".into(),
                vec![("文件头", util::ascii_preview(d, 16))],
                format!("strings -n 8 \"{}\" | grep -i -E \"xref|obj|endobj\" | head", ctx.path.display()),
            ));
        }
    }

    // PNG：签名后必须是 IHDR
    if d.len() >= 16 && &d[..8] == b"\x89PNG\r\n\x1a\n" && &d[12..16] != b"IHDR" {
        return Some(mk(
            "假 PNG 头：签名后不是 IHDR".into(),
            "PNG 规范要求签名后紧跟 IHDR。不是的话所有解码器都会报错。".into(),
            vec![("前 16 字节", util::hex_preview(d, 16))],
            format!("binwalk -e -C out \"{}\"", ctx.path.display()),
        ));
    }

    // JPEG：SOI 之后应紧跟合法标记
    if d.len() >= 4 && d[0] == 0xFF && d[1] == 0xD8 && d[2] != 0xFF {
        return Some(mk(
            "假 JPEG 头：SOI 之后不是标记".into(),
            "JPEG 在 FF D8 之后必须紧跟 FF xx 标记段。".into(),
            vec![("前 16 字节", util::hex_preview(d, 16))],
            format!("binwalk -e -C out \"{}\"", ctx.path.display()),
        ));
    }

    // ZIP：有本地头但找不到 EOCD
    if d.len() >= 4 && &d[..4] == b"PK\x03\x04" && parse::zip_eocd(d).is_none() {
        return Some(mk(
            "ZIP 无中央目录：可能是切片或伪头".into(),
            "只有 PK\\x03\\x04 本地头却找不到 EOCD，说明这不是一个完整压缩包，或者被人为切过。".into(),
            vec![("文件长度", format!("{} 字节", d.len()))],
            format!("7z l \"{}\"", ctx.path.display()),
        ));
    }

    // MP4：ftyp 但没有 moov/mdat
    if d.len() >= 12 && &d[4..8] == b"ftyp" {
        let boxes = parse::mp4_boxes(d, 0, d.len(), 0);
        let has_moov = boxes.iter().any(|b| &b.typ == b"moov");
        let has_mdat = boxes.iter().any(|b| &b.typ == b"mdat");
        if !has_moov && !has_mdat {
            return Some(mk(
                "假 MP4 头：无 moov / mdat".into(),
                "只有 ftyp 声明，没有实际媒体数据盒。".into(),
                vec![("盒数量", format!("{}", boxes.len()))],
                format!("binwalk -e -C out \"{}\"", ctx.path.display()),
            ));
        }
    }

    None
}


/// 在一个不认识的容器里找 PNG chunk：类型四字符码出现的位置，按 chunk 结构复核一遍
struct ChunkLook {
    typ: String,
    /// chunk 起点（长度字段的第一个字节）
    off: usize,
    len: u64,
    /// 长度/边界/CRC 三者是否自洽
    ok: bool,
}

fn png_chunks_anywhere(d: &[u8]) -> Vec<ChunkLook> {
    const T: &[&[u8; 4]] = &[
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"tRNS", b"gAMA", b"sRGB",
        b"pHYs",
    ];
    let mut out = Vec::new();
    if d.len() < 16 {
        return out;
    }
    let mut i = 1usize;
    while i + 4 <= d.len() {
        let t = &d[i..i + 4];
        if !T.iter().any(|x| **x == *t) {
            i += 1;
            continue;
        }
        let off = i - 4;
        let len = u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]]) as usize;
        let end = i + 4 + len + 4;
        let ok = if end <= d.len() {
            let want = u32::from_be_bytes([d[end - 4], d[end - 3], d[end - 2], d[end - 1]]);
            want == crc32fast::hash(&d[i..i + 4 + len])
        } else {
            false
        };
        out.push(ChunkLook {
            typ: String::from_utf8_lossy(t).to_string(),
            off,
            len: len as u64,
            ok,
        });
        i += 4;
    }
    out
}

/// 试算「只把前 8 字节换成正确签名」能不能接上第一个 chunk。
/// 返回 (能不能, 试算到的第一块描述)
fn png_sig_fix_works(d: &[u8]) -> (bool, String) {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    if d.len() < 16 {
        return (false, "文件太短".into());
    }
    let mut t = Vec::with_capacity(d.len());
    t.extend_from_slice(SIG);
    t.extend_from_slice(&d[8..]);
    let len = u32::from_be_bytes([t[8], t[9], t[10], t[11]]) as usize;
    let typ = &t[12..16];
    if !typ.iter().all(|b| b.is_ascii_uppercase()) {
        return (false, format!("第一块类型不是四字符码：{}", util::ascii_preview(&t[12..16], 4)));
    }
    let end = 16 + len + 4;
    if end > t.len() {
        return (
            false,
            format!("第一块声明 {} 字节，但文件只剩 {} 字节", len, t.len().saturating_sub(16)),
        );
    }
    let want = u32::from_be_bytes([t[end - 4], t[end - 3], t[end - 2], t[end - 1]]);
    let ok = want == crc32fast::hash(&t[12..16 + len]);
    (
        ok,
        format!(
            "第 1 块 {} / {} 字节 / CRC {}",
            String::from_utf8_lossy(typ),
            len,
            if ok { "吻合" } else { "不吻合" }
        ),
    )
}

/// 13 字节像不像一份 IHDR 数据（宽/高/位深/色彩类型/压缩/滤波/隔行）。
/// IHDR 数据高度结构化，随机数据撞上这套约束的概率可以忽略，
/// 所以在「头部被改」的文件里扫到它，基本就是真的 IHDR 数据。
fn plausible_ihdr(d: &[u8], off: usize) -> Option<(u32, u32, u8, u8)> {
    if off + 13 > d.len() {
        return None;
    }
    let w = u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]]);
    let h = u32::from_be_bytes([d[off + 4], d[off + 5], d[off + 6], d[off + 7]]);
    let bd = d[off + 8];
    let ct = d[off + 9];
    if w == 0 || h == 0 || w > (1 << 24) || h > (1 << 24) {
        return None;
    }
    if !matches!(bd, 1 | 2 | 4 | 8 | 16) || !matches!(ct, 0 | 2 | 3 | 4 | 6) {
        return None;
    }
    if d[off + 10] != 0 || d[off + 11] != 0 || d[off + 12] > 1 {
        return None;
    }
    Some((w, h, bd, ct))
}

fn scan_ihdr_data(d: &[u8]) -> Vec<(usize, u32, u32, u8, u8)> {
    let mut out = Vec::new();
    if d.len() < 13 {
        return out;
    }
    for i in 0..=d.len() - 13 {
        if let Some((w, h, bd, ct)) = plausible_ihdr(d, i) {
            out.push((i, w, h, bd, ct));
            if out.len() >= 3 {
                break;
            }
        }
    }
    out
}

/// 倒推「类型码被压短」的块：区间 [start, end) 应该是一个完整 chunk。
/// 长度字段若完好，那么 类型码字节数 = 区间长 - 4 - 数据长 - 4，
/// 逐个尝试 1..=4 字节 + 标准块名，CRC 按（真实类型名 + 数据）算，对上就是它。
///
/// 实测场景（ch17/altered.bin）：IDAT 区间按 IEND 位置倒推只剩 1 字节类型码 'z'，
/// 但 CRC 按 b"IDAT"+数据 算完全吻合 —— 数据没坏，坏的只是类型码。
fn deduce_type_compression(d: &[u8], start: usize, end: usize) -> Option<(String, char, usize)> {
    const T: &[&[u8; 4]] = &[
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"tRNS", b"gAMA", b"sRGB",
        b"pHYs",
    ];
    if end < start + 10 || end > d.len() {
        return None;
    }
    let len = u32::from_be_bytes([d[start], d[start + 1], d[start + 2], d[start + 3]]) as usize;
    let stored = u32::from_be_bytes([d[end - 4], d[end - 3], d[end - 2], d[end - 1]]);
    for l in 1..=4usize {
        let ds = start + 4 + l;
        let de = end - 4;
        if de < ds || de - ds != len {
            continue;
        }
        for t in T {
            let mut buf = Vec::with_capacity(4 + len);
            buf.extend_from_slice(*t);
            buf.extend_from_slice(&d[ds..de]);
            if crc32fast::hash(&buf) == stored {
                return Some((String::from_utf8_lossy(*t).to_string(), d[start + 4] as char, len));
            }
        }
    }
    None
}

/// 魔数被改 / 头部被截：判断不出类型，但内部有明确的格式骨架
fn broken_magic(ctx: &FileCtx) -> Option<Finding> {
    let d = ctx.bytes();
    if d.len() < 64 {
        return None;
    }
    if ctx.format != "Unknown".to_string() && ctx.format != "TEXT".to_string() {
        return None;
    }
    let win = |pat: &[u8], limit: usize| -> bool {
        let end = d.len().min(limit);
        d[..end].windows(pat.len()).any(|w| w == pat)
    };
    let anywhere = |pat: &[u8]| d.windows(pat.len()).any(|w| w == pat);

    // ── PNG：不能凭一个关键字就说「PLTE/IDAT/IHDR 都在」 ──
    // 之前这里是 `anywhere(PLTE) || IHDR || IDAT` 命中一个就写死一句
    // 「PNG 骨架（PLTE/IDAT/IHDR）」，等于替文件作证。现在按 chunk 结构逐个复核。
    if !d.starts_with(b"\x89PNG") {
        let looks = png_chunks_anywhere(d);
        if !looks.is_empty() {
            let mut types: Vec<String> = Vec::new();
            let mut intact: Vec<String> = Vec::new();
            for c in &looks {
                if !types.contains(&c.typ) {
                    types.push(c.typ.clone());
                }
                if c.ok && !intact.contains(&c.typ) {
                    intact.push(c.typ.clone());
                }
            }
            let (repairable, trial) = png_sig_fix_works(d);

            // 两条结构性倒推：把「坏的到底有多深」说清楚
            // 1. 疑似 IHDR 数据在哪 —— 在，就说明图像参数没被动
            let ihdr_hits = scan_ihdr_data(d);
            // 2. 类型码有没有被压短 —— 用「自洽块结尾 → IEND」之间的区间倒推
            let mut deduced: Option<(String, char, usize)> = None;
            if let (Some(iend), Some(last_end)) = (
                looks.iter().find(|c| c.typ == "IEND" && c.ok).map(|c| c.off),
                looks
                    .iter()
                    .filter(|c| c.ok && c.typ != "IEND")
                    .map(|c| c.off + 12 + c.len as usize)
                    .max(),
            ) {
                deduced = deduce_type_compression(d, last_end, iend);
            }

            let mut f = Finding::new(
                "file.broken_magic",
                "L0",
                Bucket::Blindspot,
                Severity::Critical,
                0.9,
                format!(
                    "头部被改：找到 PNG 块 {}（结构自洽 {}），但签名不对",
                    types.join("、"),
                    if intact.is_empty() { "无".to_string() } else { intact.join("、") }
                ),
            );
            if repairable {
                f = f.detail(
                    "文件内部是 PNG chunk 结构，只有开头 8 字节的签名被换掉了：\
                     补回 \\x89PNG\\r\\n\\x1a\\n 之后第一块的长度、类型、CRC 全部对得上，可以直接当 PNG 打开。",
                );
            } else {
                f = f.detail(format!(
                    "文件内部能认出 PNG 的块类型码（{}），但不止签名被改：\
                     长度字段和块类型大多也坏了，光补前 8 字节接不上第一个块（试算结果：{}）。\
                     先按下面列出的块边界和 CRC 状态，把「哪些块是完整的」认清楚，再谈修。",
                    types.join("、"),
                    trial
                ));
            }
            f = f
                .ev("应有签名", "\\x89PNG\\r\\n\\x1a\\n".to_string())
                .ev("实际开头", util::hex_preview(d, 8))
                .ev("按 ASCII", util::ascii_preview(d, 16))
                .ev(
                    "找到的块",
                    looks
                        .iter()
                        .take(8)
                        .map(|c| {
                            format!(
                                "{}@{:#x}({}{})",
                                c.typ,
                                c.off,
                                c.len,
                                if c.ok { ",CRC 对" } else { ",CRC 不对" }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("  "),
                )
                .ev("只补签名的试算", trial);
            if let Some(&(off, w, h, bd, ct)) = ihdr_hits.first() {
                f = f.ev(
                    format!("疑似 IHDR 数据 @ {:#x}", off),
                    format!(
                        "{}×{} / {}bit / 色彩类型 {} —— 图像参数本身没被动，坏的只是它的块头",
                        w, h, bd, ct
                    ),
                );
            }
            if let Some((typ, ch, len)) = &deduced {
                f = f.ev(
                    "类型码被压短",
                    format!(
                        "{} → '{}'（只剩 1 字节；CRC 按 {} 计算完全吻合，{} 字节数据完好）",
                        typ, ch, typ, len
                    ),
                );
            }
            f = f.act(Action::Blindspot {
                    shape: "魔数不匹配，但文件内部结构符合某个已知格式".into(),
                    why: "file / binwalk / exiftool 全部按魔数或结构入口判断，头部一改就全线失灵。".into(),
                })
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"d=open(r'{0}','rb').read();print([(hex(i-4),d[i:i+4]) for i in range(1,len(d)-8) if d[i:i+4] in (b'IHDR',b'PLTE',b'IDAT',b'IEND')])\"",
                        ctx.path.display()
                    ),
                    note: "把块类型码的位置打出来：偏移 + 类型".into(),
                })
                .act(Action::Note {
                    text: if let Some((typ, ch, _)) = &deduced {
                        format!(
                            "块类型码被压成了单字母（如 {} → '{}'）。这类「改头」题坏的是类型码不是数据：\
                             先把 CRC 能对上的块挑出来，再按「IHDR 数据在哪、类型码缺几个字节」倒推出每个块的真实边界，\
                             把压缩掉的字母补回去即可。",
                            typ, ch
                        )
                    } else {
                        "别急着按「补 8 字节签名」修：这个文件连块头都乱了，硬修出来是一张坏图。\
                         先把 CRC 能对上的块挑出来（那是没被动过的部分），再决定是重建容器还是只挖数据。"
                            .to_string()
                    },
                });
            if repairable {
                f = f.act(Action::Command {
                    cmd: format!(
                        "python -c \"d=open(r'{0}','rb').read();open('fixed.png','wb').write(b'\\x89PNG\\r\\n\\x1a\\n'+d[8:])\"",
                        ctx.path.display()
                    ),
                    note: "只坏在前 8 字节时的快速修复（已试算能接上）".into(),
                });
            }
            return Some(f);
        }
    }

    let mut hits: Vec<&str> = Vec::new();
    let mut expected = "";

    if expected.is_empty() && (win(b"JFIF", 512) || win(b"Exif\x00\x00", 512)) && !d.starts_with(b"\xff\xd8\xff") {
        hits.push("JPEG 元数据（JFIF/Exif）");
        expected = "\\xff\\xd8\\xff";
    }
    if expected.is_empty() && d.len() > 12 && &d[8..12] == b"WAVE" && &d[..4] != b"RIFF" {
        hits.push("WAVE 头");
        expected = "RIFF";
    }
    if expected.is_empty() && anywhere(b"ftyp") && d.len() > 12 && &d[4..8] != b"ftyp" {
        hits.push("ISO BMFF（ftyp）");
        expected = "....ftyp";
    }
    if expected.is_empty() {
        return None;
    }

    let actual = util::hex_preview(d, 8);
    let mut f = Finding::new(
        "file.broken_magic",
        "L0",
        Bucket::Blindspot,
        Severity::Critical,
        0.9,
        format!("头部被改：内部是 {}，但签名不对", hits[0]),
    )
    .detail(format!(
        "文件内部有明确的格式结构（{}），但开头几个字节被改过，所以所有按魔数识别类型的工具都会\
         把它当成未知文件跳过。补回签名之后，问题就回到常规轨道上。",
        hits.join("、")
    ))
    .ev("应有签名", expected.to_string())
    .ev("实际开头", actual)
    .ev("按 ASCII", util::ascii_preview(d, 16))
    .ev("文件长度", format!("{} 字节", d.len()))
    .act(Action::Blindspot {
        shape: "魔数不匹配，但文件内部结构符合某个已知格式".into(),
        why: "file / binwalk / exiftool 全部按魔数或结构入口判断，头部一改就全线失灵。".into(),
    })
    .act(Action::Command {
        cmd: format!(
            "python -c \"d=open(r'{0}','rb').read();print([d[i:i+4] for i in range(0,len(d)-4) if d[i:i+4] in (b'IHDR',b'PLTE',b'IDAT',b'IEND')])\"",
            ctx.path.display()
        ),
        note: "先看内部 chunk / 段 有哪些、顺序如何".into(),
    })
    .act(Action::Note {
        text: "同目录若还有别的文件提到「顺序 / order / 编号」，很可能是在让你重排这些结构块。".into(),
    });
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一份最小 PNG：sig + IHDR(13字节) + IEND，CRC 全部正确
    fn minimal_png() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut push = |v: &mut Vec<u8>, typ: &[u8], data: &[u8]| {
            v.extend_from_slice(&(data.len() as u32).to_be_bytes());
            v.extend_from_slice(typ);
            v.extend_from_slice(data);
            let mut c = Vec::new();
            c.extend_from_slice(typ);
            c.extend_from_slice(data);
            v.extend_from_slice(&crc32fast::hash(&c).to_be_bytes());
        };
        push(&mut v, b"IHDR", &13u32.to_be_bytes());
        push(&mut v, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        push(&mut v, b"IEND", &[]);
        v
    }

    #[test]
    fn sig_fix_works_when_only_signature_is_broken() {
        let mut d = minimal_png();
        d[0] = 0x00; // 只把签名的第一个字节改掉
        let (ok, msg) = png_sig_fix_works(&d);
        assert!(ok, "只坏签名就该能修，实际：{}", msg);
    }

    #[test]
    fn sig_fix_fails_when_chunk_header_is_broken_too() {
        let mut d = minimal_png();
        d[0] = 0x00;
        d[12] = b'x'; // IHDR 的类型字段也改掉
        let (ok, _) = png_sig_fix_works(&d);
        assert!(!ok, "块头也坏了就不该承诺「补 8 字节就能修」");
    }

    #[test]
    fn png_chunks_anywhere_finds_intact_chunks() {
        let mut d = minimal_png();
        d[0] = 0x00;
        let found = png_chunks_anywhere(&d);
        let names: Vec<&str> = found.iter().map(|c| c.typ.as_str()).collect();
        assert!(names.contains(&"IHDR"));
        assert!(names.contains(&"IEND"));
        // 这两个块没被动过，CRC 应该全部自洽
        assert!(found.iter().all(|c| c.ok), "没改过的块 CRC 必须自洽");
    }
}
