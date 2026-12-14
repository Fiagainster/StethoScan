//! L1：PNG 容器结构。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::extract;
use crate::probes::parse;
use crate::util;
use std::io::Read;

const STD_CHUNKS: &[&[u8; 4]] = &[
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP",
    b"sBIT", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME", b"iTXt", b"tEXt", b"zTXt",
    b"eXIf", b"acTL", b"fcTL", b"fdAT", b"cICP", b"mDCv", b"cLLi", b"sTER", b"oFFs",
    b"pCAL", b"sCAL", b"gIFg", b"gIFx", b"dSIG",
];

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let chunks = parse::png_chunks(d);
    if chunks.is_empty() {
        return out;
    }

    // 非标准 chunk
    let unknown: Vec<_> = chunks
        .iter()
        .filter(|c| !STD_CHUNKS.iter().any(|s| *s == &c.typ))
        .collect();
    if !unknown.is_empty() {
        let mut f = Finding::new(
            "png.unknown_chunk",
            "L1",
            Bucket::Blindspot,
            Severity::High,
            0.92,
            format!("发现 {} 个非标准 chunk", unknown.len()),
        )
        .detail(
            "PNG 解码器会跳过不认识的 chunk，所以把数据塞进自定义块既不影响显示，也不进任何工具的默认扫描范围。\
             注意：PIL 会因为 CRC 或未知块直接打不开，能打开不等于没问题。",
        );
        for c in unknown.iter().take(6) {
            let typ = String::from_utf8_lossy(&c.typ).to_string();
            f = f.ev(
                format!("{} @ 0x{:X}", typ, c.off),
                format!("{} 字节｜{}", c.len, util::hex_preview(&d[c.off + 8..c.off + 8 + c.len.min(16)], 16)),
            );
        }
        f = f
            .act(Action::Blindspot {
                shape: "chunk 名不在 PNG 规范白名单里".into(),
                why: "zsteg / stegsolve / exiftool 都不会主动读未知块。".into(),
            })
            .act(Action::Command {
                cmd: format!(
                    "python -c \"import struct;d=open(r'{0}','rb').read();o=8\nwhile o+8<=len(d):\n n=struct.unpack('>I',d[o:o+4])[0];t=d[o+4:o+8];print(t,n);o+=12+n\"",
                    ctx.path.display()
                ),
                note: "列出全部 chunk 及长度".into(),
            });
        out.push(f);
    }

    // 非标准 chunk 里如果是 base64 文本，直接认出来：这是一段要解的消息，不是「未知块」
    for c in unknown.iter().take(6) {
        let typ = String::from_utf8_lossy(&c.typ).to_string();
        let start = c.off + 8;
        let end = (start + c.len).min(d.len());
        if start >= end {
            continue;
        }
        // 自定义块的尾部常带 0x00 填充，先去掉再看是不是 base64
        let mut end = end;
        while end > start && (d[end - 1] == 0x00 || d[end - 1] == 0xFF) {
            end -= 1;
        }
        let body = &d[start..end];
        if !util::is_base64_text(body) {
            continue;
        }
        let Some(dec) = util::b64_decode(body) else { continue };
        let printable = dec
            .iter()
            .filter(|&&x| x == b'\n' || x == b'\r' || x == b'\t' || (0x20..=0x7e).contains(&x))
            .count();
        if dec.len() < 8 || printable * 10 < dec.len() * 8 {
            continue;
        }
        let f = Finding::new(
            "png.chunk_base64",
            "L1",
            Bucket::Blindspot,
            Severity::High,
            0.92,
            format!("{} chunk 里是一段 base64，解出来是文本", typ),
        )
        .detail(
            "非标准 chunk 的内容是 base64 文本，不是图片数据。PNG 解码器会跳过它，\
             常规工具（zsteg / stegsolve / exiftool）也只看标准块，所以它一直躺在这里。",
        )
        .ev(
            format!("{} @ 0x{:X}", typ, c.off),
            format!("{} 字节", c.len),
        )
        .ev(
            "base64 长度",
            format!("{} 字符", body.iter().filter(|c| !c.is_ascii_whitespace()).count()),
        )
        .ev("解码后", format!("{} 字节文本", dec.len()))
        .ev("文本预览", util::ascii_preview(&dec, 160))
        .act(Action::Command {
            cmd: format!(
                "python -c \"import struct,base64;d=open(r'{0}','rb').read();i=d.index(b'{1}');n=struct.unpack('>I',d[i-4:i])[0];print(base64.b64decode(d[i+4:i+4+n]).decode())\"",
                ctx.path.display(),
                typ
            ),
            note: "把这个 chunk 解出来".into(),
        });
        out.push(f);
    }

    // CRC 错
    let fctl_bad: Vec<_> = chunks
        .iter()
        .filter(|c| &c.typ == b"fcTL" && !parse::png_crc_ok(d, c))
        .collect();
    let bad: Vec<_> = chunks
        .iter()
        .filter(|c| &c.typ != b"IEND" && !parse::png_crc_ok(d, c))
        .collect();
    // 全是 fcTL 的 CRC 错，含义和「随便哪个块被改」完全不同：
    // fcTL 是帧控制块，里面就装着每帧的延迟。改延迟不重算 CRC 是 APNG 时间隐写的标准痕迹。
    let only_fctl = !fctl_bad.is_empty() && bad.len() == fctl_bad.len();
    if !bad.is_empty() {
        let (title, detail) = if only_fctl {
            (
                format!("{} 个 fcTL 的 CRC 不符：被改的是帧延迟字段", bad.len()),
                "fcTL 是 APNG 的帧控制块，延迟分子/分母就存在里面。改延迟必须重算 CRC，\
                 一批 fcTL 全错、其它块全对，基本只可能是「逐帧改延迟」留下的痕迹。\
                 这和普通的「chunk 被改」不是一回事：答案就在那几个延迟数字里。"
                    .to_string(),
            )
        } else {
            (
                format!("{} 个 chunk 的 CRC 不匹配", bad.len()),
                "CRC 错通常意味着有人改过 chunk 内容却懒得重算校验，或者改的是图片宽高这类不该动的字段。"
                    .to_string(),
            )
        };
        let mut f = Finding::new("png.crc_mismatch", "L1", Bucket::Blindspot, Severity::High, 0.9, title)
            .detail(detail);
        for c in bad.iter().take(6) {
            let typ = String::from_utf8_lossy(&c.typ).to_string();
            let hint = match &c.typ {
                b"fcTL" => "｜承载帧延迟",
                b"IHDR" => "｜承载宽高/位深",
                b"IDAT" => "｜承载像素数据",
                _ => "",
            };
            f = f.ev(format!("{} @ 0x{:X}", typ, c.off), format!("CRC 校验失败{}", hint));
        }
        if only_fctl {
            f = f.act(Action::Note {
                text: "下面的「APNG」一条会直接把延迟序列读出来；没读到就按「时间隐写」的方向自己数。".into(),
            });
        }
        f = f.act(Action::Blindspot {
            shape: "chunk 内容与 CRC 对不上".into(),
            why: "大部分解码器只警告不报错，图片照常显示，所以肉眼看不出来。".into(),
        });
        out.push(f);
    }

    // ── APNG：帧数 / 帧延迟 ──
    // 延迟是 APNG 里唯一的「时间」字段，也正是一个天然的两态以外通道：
    // 每帧延迟取 32..126 就是可打印 ASCII。这不是猜的，是「把数字当字符读」的一种形状。
    if let Some(a) = parse::png_apng(d) {
        if !a.frames.is_empty() {
            let delays: Vec<u16> = a.frames.iter().map(|f| f.delay_num).collect();
            // 两种读法都要试：
            //   · 直接读 delay_num —— 有些题就是拿分子当数字（分母固定为 10）
            //   · 换算成毫秒 delay_num/delay_den*1000 —— 正常 APNG 写的是 72ms = 9/125，
            //     分子只有 9，但「毫秒」才是 72。Pillow 这类编码器就是这么约分后写进去的。
            let ms: Vec<u32> = a
                .frames
                .iter()
                .map(|f| {
                    if f.delay_den > 0 {
                        (f.delay_num as u32 * 1000 + f.delay_den as u32 / 2) / f.delay_den as u32
                    } else {
                        f.delay_num as u32
                    }
                })
                .collect();
            let printable = delays.iter().filter(|&&n| (32..=126).contains(&n)).count();
            let all_print = printable == delays.len() && delays.len() >= 4;
            let ms_print = ms.len() >= 4 && ms.iter().all(|&v| (32..=126).contains(&v));
            let ascii: String = delays
                .iter()
                .map(|&n| if (32..=126).contains(&n) { n as u8 as char } else { '·' })
                .collect();
            let ascii_ms: String = ms
                .iter()
                .map(|&v| if (32..=126).contains(&v) { v as u8 as char } else { '·' })
                .collect();
            let denses = {
                let mut s: Vec<u16> = delays.iter().copied().filter(|&n| n > 0).collect();
                s.sort_unstable();
                s.dedup();
                s.len()
            };
            let (hit_ascii, unit, text) = if all_print {
                (true, "延迟分子", ascii.clone())
            } else if ms_print {
                (true, "延迟换算成毫秒", ascii_ms.clone())
            } else {
                (false, "", String::new())
            };
            let mut f = if hit_ascii {
                Finding::new(
                    "png.apng_delay_ascii",
                    "L1",
                    Bucket::Tool,
                    Severity::Critical,
                    0.95,
                    format!("APNG {}正好是可打印 ASCII：「{}」", unit, text),
                )
                .detail(
                    "APNG 每帧的显示时长放在 fcTL 的 delay_num/delay_den 里，改它不影响画面。\
                     这里的延迟全部落在可打印 ASCII 区间（32–126），连起来是一句话 —— \
                     时间本身被当成了隐写通道。注意两种读法都成立：直接读分子，或者读「毫秒」\
                     （delay_num/delay_den*1000，正常编码器会把 72ms 约分成 9/125）。",
                )
            } else {
                Finding::new(
                    "png.apng_frames",
                    "L1",
                    Bucket::Visual,
                    Severity::Medium,
                    0.8,
                    format!(
                        "APNG 动画 {} 帧{}",
                        a.frames.len(),
                        if a.actl { "" } else { "（没有 acTL，动画是藏着的）" }
                    ),
                )
                .detail(
                    "动画的每一帧都带延迟、偏移、合成方式。逐帧去看（拆帧、看每帧差异、\
                     把延迟序列当数字读）是这类题的三条主路；如果延迟数值恰好都在 ASCII 区间，\
                     先当字符读一遍最省事。",
                )
            };
            if a.actl && a.num_frames as usize != a.frames.len() {
                f = f.ev(
                    "帧数不符",
                    format!("acTL 声称 {} 帧，实际 {} 个 fcTL", a.num_frames, a.frames.len()),
                );
            }
            f = f
                .ev("帧数", format!("{}（fdAT {} 段）", a.frames.len(), a.fdat))
                .ev(
                    "延迟序列",
                    delays
                        .iter()
                        .take(24)
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(" "),
                )
                .ev(
                    "延迟分母",
                    {
                        let mut s: Vec<u16> = a.frames.iter().map(|x| x.delay_den).collect();
                        s.sort_unstable();
                        s.dedup();
                        s.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("/")
                    },
                )
                .ev("不同延迟值", format!("{} 种 / {} 帧", denses, delays.len()));
            if hit_ascii {
                f = f.ev("按字符读", format!("{}（{}）", text, unit));
            }
            if ms_print && !all_print {
                f = f.ev("延迟(毫秒)", ms.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(" "));
            }
            f = f
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"import struct;d=open(r'{0}','rb').read();o=8;ds=[];ms=[]\nwhile o+12<=len(d):\n n=struct.unpack('>I',d[o:o+4])[0];t=d[o+4:o+8]\n if t==b'fcTL':\n  num,den=struct.unpack('>HH',d[o+28:o+32]);ds.append(num);ms.append(round(num*1000/den) if den else num)\n o+=12+n\nprint(ds);print(ms);print(''.join(chr(x) for x in ds if 32<=x<=126));print(''.join(chr(x) for x in ms if 32<=x<=126))\"",
                        ctx.path.display()
                    ),
                    note: "把每帧延迟读出来：分子一组、毫秒一组，各自按字符拼一遍".into(),
                })
                .act(Action::Note {
                    text: "要拆帧用 APNG Assembler 的 disassemble（GUI）：每帧变成一个 png + 一个 delay=NN/10 的 txt。"
                        .into(),
                });
            out.push(f);
        }
    }

    // IHDR 尺寸 vs IDAT 实际行数
    if let Some(ihdr_chunk) = chunks.iter().find(|c| &c.typ == b"IHDR") {
        if let Some(ih) = parse::png_ihdr(d, ihdr_chunk) {
            if ih.interlace == 0 {
                let mut idat = Vec::new();
                for c in chunks.iter().filter(|c| &c.typ == b"IDAT") {
                    let s = c.off + 8;
                    let e = s + c.len;
                    if e <= d.len() {
                        idat.extend_from_slice(&d[s..e]);
                    }
                }
                if !idat.is_empty() {
                    let mut raw = Vec::new();
                    if flate2::read::ZlibDecoder::new(&idat[..]).read_to_end(&mut raw).is_ok()
                        && !raw.is_empty()
                    {
                        let bpp = parse::png_channels(ih.color_type) * ih.bit_depth as usize;
                        let row = (ih.w as usize * bpp + 7) / 8 + 1;
                        let expected = row * ih.h as usize;
                        if raw.len() > expected + row {
                            let extra_rows = (raw.len() - expected) / row;
                            out.push(
                                Finding::new(
                                    "png.height_truncated",
                                    "L1",
                                    Bucket::Blindspot,
                                    Severity::Critical,
                                    0.95,
                                    format!("IHDR 声明 {} 行，实际有 {} 行", ih.h, ih.h as usize + extra_rows),
                                )
                                .detail(format!(
                                    "IDAT 解压后 {} 字节，按 {}×{} 只该有 {} 字节。多出来的 {} 行整个落在声明高度之外，\
                                     看图的软件根本不会画出来 —— 而答案往往就写在那几行里。",
                                    raw.len(), ih.w, ih.h, expected, extra_rows
                                ))
                                .ev("IHDR", format!("{}×{} 位深 {} 色彩类型 {}", ih.w, ih.h, ih.bit_depth, ih.color_type))
                                .ev("每行字节", format!("{}（含 1 字节滤波标记）", row))
                                .ev("解压长度", format!("{}", raw.len()))
                                .ev("应有长度", format!("{}", expected))
                                .ev("多余行数", format!("{}", extra_rows))
                                .act(Action::Blindspot {
                                    shape: "声明高度 × 宽度 × 通道 ≠ IDAT 解压后字节数".into(),
                                    why: "PNG 解码器只按 IHDR 的行数渲染，多出来的行直接丢弃。".into(),
                                })
                                .act(Action::Command {
                                    cmd: format!(
                                        "python -c \"import struct,zlib\nd=open(r'{0}','rb').read()\no=8;idat=b''\nwhile o+8<=len(d):\n n=struct.unpack('>I',d[o:o+4])[0];t=d[o+4:o+8]\n if t==b'IDAT':idat+=d[o+8:o+8+n]\n o+=12+n\nprint(len(zlib.decompress(idat))//{1})\"",
                                        ctx.path.display(), row
                                    ),
                                    note: "自己数一遍行数".into(),
                                })
                                .act(Action::Note {
                                    text: format!("改 IHDR 高度为 {}、重算 CRC 后重新打开就能看到全部内容。", ih.h as usize + extra_rows),
                                }),
                            );
                        }
                    }
                }
            }
        }
    }

    // 文本 chunk
    let mut texts = Vec::new();
    for c in chunks.iter() {
        let p = c.off + 8;
        if &c.typ == b"tEXt" && c.len > 2 {
            let body = &d[p..p + c.len];
            if let Some(z) = body.iter().position(|&b| b == 0) {
                let kw = String::from_utf8_lossy(&body[..z]).to_string();
                let txt = String::from_utf8_lossy(&body[z + 1..]).to_string();
                texts.push((kw, txt));
            }
        } else if &c.typ == b"iTXt" && c.len > 4 {
            let body = &d[p..p + c.len];
            let parts: Vec<&[u8]> = body.split(|&b| b == 0).collect();
            if parts.len() >= 6 {
                let kw = String::from_utf8_lossy(parts[0]).to_string();
                let txt = String::from_utf8_lossy(parts[5]).to_string();
                if !txt.is_empty() {
                    texts.push((kw, txt));
                }
            }
        } else if &c.typ == b"zTXt" && c.len > 4 {
            let body = &d[p..p + c.len];
            if let Some(z) = body.iter().position(|&b| b == 0) {
                let kw = String::from_utf8_lossy(&body[..z]).to_string();
                let mut dec = Vec::new();
                if flate2::read::ZlibDecoder::new(&body[z + 2..]).read_to_end(&mut dec).is_ok() {
                    texts.push((kw, String::from_utf8_lossy(&dec).to_string()));
                }
            }
        }
    }
    let joined: usize = texts.iter().map(|(_, t)| t.len()).sum();

    // ── 文本块里的序号，是不是正好等于 IDAT 段数？ ──
    // 光说「像重排顺序」不够：PNG 的 IDAT 段是有先后顺序的，
    // 段数对得上、序号又是一个完整排列，那基本就是「把 IDAT 打乱让人还原」。
    let idat_chunks: Vec<_> = chunks.iter().filter(|c| &c.typ == b"IDAT").collect();
    let mut order_hit: Option<Vec<u32>> = None;
    if idat_chunks.len() >= 3 {
        for (_, t) in texts.iter() {
            let toks: Vec<u32> = t
                .split(|c: char| !c.is_ascii_digit())
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse().ok())
                .collect();
            if toks.len() != idat_chunks.len() {
                continue;
            }
            let mut sorted = toks.clone();
            sorted.sort_unstable();
            let perm: Vec<u32> = (1..=idat_chunks.len() as u32).collect();
            if sorted == perm {
                order_hit = Some(toks);
                break;
            }
        }
    }

    if let Some(order) = &order_hit {
        // 只有 IDAT 段连续排列时，才能用「切固定区间再拼」这种简单办法还原
        let first = chunks.iter().position(|c| &c.typ == b"IDAT").unwrap();
        let last = chunks.iter().rposition(|c| &c.typ == b"IDAT").unwrap();
        let contiguous = chunks[first..=last].iter().all(|c| &c.typ == b"IDAT");
        let n = idat_chunks.len();
        let mut f = Finding::new(
            "png.chunk_order",
            "L1",
            Bucket::Tool,
            Severity::High,
            0.95,
            format!("{} 个 IDAT 段被打乱顺序（文本块给了排列）", n),
        )
        .detail(format!(
            "IDAT 段是同一段 zlib 流的连续切片，拼的顺序变了就解压不出来 —— 但每一段的 CRC 都是对的，\
             所以解码器只会报一句「数据错误」，看不出是「顺序」的问题。文本块里的 {} 个数正好是 1..{} 的一个排列，\
             就是还原顺序。按排列拼回去之后，图像才出得来。",
            n, n
        ))
        .ev("IDAT 段数", format!("{}", n))
        .ev(
            "文本块给的顺序",
            order.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" "),
        )
        .ev(
            "重排方式",
            "order[i] = 第 i 段要搬去的目标位置（1 起）".to_string(),
        );
        if contiguous && n <= 64 {
            let segs = idat_chunks
                .iter()
                .map(|c| format!("({},{})", c.off, c.len + 12))
                .collect::<Vec<_>>()
                .join(",");
            let first_off = idat_chunks[0].off;
            let end_off = idat_chunks[n - 1].off + idat_chunks[n - 1].len + 12;
            let order_py = order.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
            f = f
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"d=open(r'{0}','rb').read();seg=[{1}];order=[{3}];new=d[:{2}]+b''.join(d[a:a+l] for a,l in [seg[order.index(i)] for i in range(1,{4}+1)])+d[{5}:];open('rebuilt.png','wb').write(new);print('rebuilt.png',len(new))\"",
                        ctx.path.display(),
                        segs,
                        first_off,
                        order_py,
                        n,
                        end_off
                    ),
                    note: "按排列重拼 IDAT，写出 rebuilt.png（order 是目标位置，已按语义换算）".into(),
                })
                .act(Action::Note {
                    text: "拼完打不开有两种可能：order 语义反了（把每个数当成「这一段要去的槽位」再试一遍），\
                           或者文本块写的是别的含义。逐段 CRC 都对得上，所以坏的一定是顺序而不是数据。"
                        .into(),
                });
        } else {
            f = f.act(Action::Note {
                text: "IDAT 段不连续（中间夹了别的块），不能按区间直拼，得按段逐个搬。".into(),
            });
        }
        out.push(f);
    }

    if !texts.is_empty() {
        let sev = if joined > 2000 { Severity::High } else { Severity::Medium };
        let mut f = Finding::new(
            "png.text_chunk",
            "L1",
            Bucket::Visual,
            sev,
            0.92,
            format!("PNG 文本块 {} 条，共 {} 字符", texts.len(), joined),
        )
        .detail("tEXt/zTXt/iTXt 是规范允许的注释字段，肉眼看不见，但 exiftool 能原样打印。");
        for (k, t) in texts.iter().take(4) {
            f = f.ev(
                format!("[{}]", k),
                format!("{}", if t.len() > 160 { format!("{}…", &t[..160]) } else { t.clone() }),
            );
        }
        let looks_like_order = order_hit.is_none()
            && texts.iter().any(|(_, t)| {
                let toks: Vec<&str> = t.split(|c: char| c == ' ' || c == ',' || c == '-' || c == '_')
                    .filter(|s| !s.is_empty())
                    .collect();
                toks.len() >= 4 && toks.iter().all(|s| s.parse::<u32>().is_ok())
            });
        if looks_like_order {
            f = f
                .detail("文本块内容是一串互不相同的序号 —— 很像在指示某种重排顺序（chunk、文件、列表项）。")
                .act(Action::Note {
                    text: "把同一批文件按这个顺序拼/排一遍，往往就是下一层。".into(),
                });
        }
        f = f.act(Action::Command {
            cmd: format!("exiftool -a -u -g1 \"{}\"", ctx.path.display()),
            note: "完整元数据".into(),
        });
        out.push(f);
    }

    // 多个 IEND / IEND 后仍有 chunk
    let iend_pos = chunks.iter().position(|c| &c.typ == b"IEND");
    if let Some(p) = iend_pos {
        if p + 1 < chunks.len() {
            let eof = parse::real_eof(d).map(|(o, _)| o).unwrap_or(0);
            let tail = &d[eof.min(d.len())..];
            let mut f = Finding::new(
                "png.after_iend",
                "L1",
                Bucket::Tool,
                Severity::High,
                0.95,
                "IEND 之后还有 chunk".to_string(),
            )
            .detail("PNG 规范里 IEND 是最后一个块，后面的内容解码器一律不看。");
            for a in extract::actions(tail, &ctx.path.display().to_string(), eof) {
                f = f.act(a);
            }
            out.push(f);
        }
    }

    out
}
