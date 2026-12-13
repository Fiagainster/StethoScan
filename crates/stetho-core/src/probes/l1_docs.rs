//! L1：PDF 与 ZIP 容器结构。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::parse;
use crate::util;

fn count_ci(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    let lower_needle: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut n = 0;
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if hay[i..i + needle.len()]
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .eq(lower_needle.iter().copied())
        {
            n += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    n
}

pub fn run_pdf(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();

    // 增量更新
    let eof_count = count_ci(d, b"%%EOF");
    if eof_count > 1 {
        out.push(
            Finding::new(
                "pdf.incremental",
                "L1",
                Bucket::Blindspot,
                Severity::Medium,
                0.8,
                format!("{} 个 %%EOF，文档被增量更新过", eof_count),
            )
            .detail("PDF 支持追加式更新：旧内容不删，只往后追加新版本。被删掉的旧对象往往还原封不动躺在文件里。")
            .act(Action::Command {
                cmd: format!("binwalk -e -C out \"{}\"", ctx.path.display()),
                note: "按流对象切".into(),
            })
            .act(Action::Note {
                text: "用 qpdf --qdf 展开对象流后再看，或者直接 grep 旧对象号".into(),
            }),
        );
    }

    // 内嵌附件（含大小写变体）
    let ef = count_ci(d, b"/EmbeddedFiles");
    let js = count_ci(d, b"/JavaScript") + count_ci(d, b"/JS");
    let oa = count_ci(d, b"/OpenAction") + count_ci(d, b"/AA");
    if ef > 0 {
        let mut f = Finding::new(
            "pdf.embedded_files",
            "L1",
            Bucket::Tool,
            Severity::Critical,
            0.92,
            format!("{} 处 /EmbeddedFiles", ef),
        )
        .detail(
            "PDF 可以把任意文件作为附件打包进文档。注意键名大小写被改过的情况（/Embeddedfiles），\
             那样阅读器就不认了，但字节还在。",
        );
        if count_ci(d, b"/Embeddedfiles") > 0 {
            f = f.ev("大小写异常", "存在 /Embeddedfiles（小写 f）—— 阅读器会直接忽略".to_string());
        }
        f = f
            .act(Action::Command {
                cmd: format!(
                    "python -c \"import pikepdf;pdf=pikepdf.open(r'{0}')\nfor k in pdf.Root.Names.keys():\n n=pdf.Root.Names[k]\n if hasattr(n,'Names'):\n  arr=n.Names\n  for i in range(0,len(arr),2):\n   print(arr[i], arr[i+1].EF.F.read_bytes()[:32])\"",
                    ctx.path.display()
                ),
                note: "列出并预览附件流（需要 pikepdf）".into(),
            })
            .act(Action::Command {
                cmd: format!("binwalk -e -C out \"{}\"", ctx.path.display()),
                note: "不装库也能按签名切".into(),
            });
        out.push(f);
    }
    if js > 0 || oa > 0 {
        out.push(
            Finding::new(
                "pdf.active_content",
                "L1",
                Bucket::Visual,
                Severity::Medium,
                0.85,
                format!("含活动内容：JavaScript {} 处，OpenAction/AA {} 处", js, oa),
            )
            .detail("CTF 里可能拿 JS 拼字符串，也可能是恶意样本，看之前先断网。")
            .act(Action::Command {
                cmd: format!("strings -n 6 \"{}\" | grep -i -E \"javascript|eval|unescape\" | head -20", ctx.path.display()),
                note: "抽 JS 片段".into(),
            }),
        );
    }

    // 不可见文字
    let tr3 = count_ci(d, b"3 Tr");
    let tiny = count_tiny_font(d);
    if tr3 > 0 || tiny > 0 {
        let mut f = Finding::new(
            "pdf.invisible_text",
            "L1",
            Bucket::Visual,
            Severity::High,
            0.8,
            format!("疑似不可见文字：渲染模式 3 共 {} 处，字号 <3 的 {} 处", tr3, tiny),
        )
        .detail("字还在文本层里，pdftotext 能直接读出来，人眼看不到。");
        f = f.act(Action::Command {
            cmd: format!("pdftotext \"{}\" - | tail -20", ctx.path.display()),
            note: "抽全部文本，重点看末尾".into(),
        });
        out.push(f);
    }

    out
}

/// 找 "1 Tf" 这类小字号
fn count_tiny_font(d: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i + 2 < d.len() {
        if d[i] == b'T' && d[i + 1] == b'f' {
            // 往前看最多 8 字节的数字
            let start = i.saturating_sub(8);
            let seg = &d[start..i];
            let s = String::from_utf8_lossy(seg);
            let num: String = s
                .trim_end()
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Ok(v) = num.parse::<f64>() {
                if v > 0.0 && v < 3.0 {
                    n += 1;
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    n
}

// ---------------- ZIP ----------------

struct ZipEntry {
    name: String,
    flags: u16,
    csize: u32,
    usize_: u32,
}

pub fn run_zip(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let Some(eocd) = parse::zip_eocd(d) else {
        return out;
    };
    if eocd + 22 > d.len() {
        return out;
    }
    let count = u16::from_le_bytes([d[eocd + 10], d[eocd + 11]]) as usize;
    let cd_off = u32::from_le_bytes([d[eocd + 16], d[eocd + 17], d[eocd + 18], d[eocd + 19]]) as usize;
    let comment_len = u16::from_le_bytes([d[eocd + 20], d[eocd + 21]]) as usize;

    // 注释
    if comment_len > 0 && eocd + 22 + comment_len <= d.len() {
        let c = &d[eocd + 22..eocd + 22 + comment_len];
        let mut f = Finding::new(
            "zip.comment",
            "L1",
            Bucket::Visual,
            Severity::Medium,
            0.85,
            format!("ZIP 注释 {} 字节", comment_len),
        )
        .ev(
            "内容",
            if util::printable_ratio(c) > 0.7 {
                util::ascii_preview(c, 240)
            } else {
                util::hex_preview(c, 64)
            },
        )
        .act(Action::Command {
            cmd: format!("7z l -slt \"{}\"", ctx.path.display()),
            note: "详细列表含注释".into(),
        });
        out.push(f);
    }

    // 条目
    let mut entries = Vec::new();
    let mut p = cd_off;
    for _ in 0..count.min(10_000) {
        if p + 46 > d.len() || &d[p..p + 4] != b"PK\x01\x02" {
            break;
        }
        let flags = u16::from_le_bytes([d[p + 8], d[p + 9]]);
        let csize = u32::from_le_bytes([d[p + 20], d[p + 21], d[p + 22], d[p + 23]]);
        let usize_ = u32::from_le_bytes([d[p + 24], d[p + 25], d[p + 26], d[p + 27]]);
        let nlen = u16::from_le_bytes([d[p + 28], d[p + 29]]) as usize;
        let elen = u16::from_le_bytes([d[p + 30], d[p + 31]]) as usize;
        let clen = u16::from_le_bytes([d[p + 32], d[p + 33]]) as usize;
        if p + 46 + nlen > d.len() {
            break;
        }
        let name = String::from_utf8_lossy(&d[p + 46..p + 46 + nlen]).to_string();
        entries.push(ZipEntry { name, flags, csize, usize_ });
        p += 46 + nlen + elen + clen;
    }

    let enc: Vec<_> = entries.iter().filter(|e| e.flags & 1 != 0).collect();
    if !enc.is_empty() {
        let all_enc = enc.len() == entries.len();
        out.push(
            Finding::new(
                "zip.encrypted",
                "L1",
                Bucket::Tool,
                if all_enc { Severity::Medium } else { Severity::High },
                0.85,
                format!("{} / {} 个条目标了加密位", enc.len(), entries.len()),
            )
            .detail(
                "加密位被置上，数据段就是密文（也可能是「伪加密」：只有标志位、数据没加密，那就把标志位改回去即可）。\
                 口令通常不在这个包里，而是上一层解出来的那串 base64 / hex 明文。",
            )
            .ev("条目", enc.iter().take(6).map(|e| e.name.clone()).collect::<Vec<_>>().join(", "))
            .act(Action::Command {
                cmd: format!("7z l -slt \"{}\"", ctx.path.display()),
                note: "看 Encrypted 字段".into(),
            })
            .act(Action::Command {
                cmd: format!("7z x \"{}\" -p<口令> -oout -y", ctx.path.display()),
                note: "把 <口令> 换成上一层解出来的明文".into(),
            })
            .act(Action::Note {
                text: "不带口令直接 7z x 不会报错，会静默产出 0 字节文件——看到成功提示先检查内容。".into(),
            }),
        );
    }

    if !entries.is_empty() {
        let mut f = Finding::new(
            "zip.entries",
            "L1",
            Bucket::Visual,
            Severity::Info,
            0.9,
            if entries.len() == 1 { "1 个条目".to_string() } else { format!("{} 个条目", entries.len()) },
        );
        for e in entries.iter().take(12) {
            f = f.ev(
                e.name.clone(),
                format!("{} → {} 字节", e.csize, e.usize_),
            );
        }
        f = f.act(Action::Command {
            cmd: format!("7z l \"{}\"", ctx.path.display()),
            note: "列目录".into(),
        });
        out.push(f);
    }

    out
}

// ---------------- 单流压缩容器 ----------------

/// 带计数的读取器：GzDecoder 拿不到 total_in，只能自己数
struct CountR<'a> {
    d: &'a [u8],
    p: usize,
}

impl std::io::Read for CountR<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.d.len().saturating_sub(self.p));
        if n == 0 {
            return Ok(0);
        }
        buf[..n].copy_from_slice(&self.d[self.p..self.p + n]);
        self.p += n;
        Ok(n)
    }
}

impl std::io::BufRead for CountR<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        Ok(&self.d[self.p.min(self.d.len())..])
    }
    fn consume(&mut self, n: usize) {
        self.p = (self.p + n).min(self.d.len());
    }
}

/// gzip：一条流本该结束在文件末尾。结束点之后还有字节，就是挂上去的。
pub fn run_gzip(ctx: &FileCtx) -> Vec<Finding> {
    use flate2::bufread::GzDecoder;
    use std::io::Read;

    let d = ctx.bytes();
    let mut out = Vec::new();
    let src = CountR { d, p: 0 };
    let mut dec = GzDecoder::new(src);
    let mut buf = [0u8; 8192];
    let mut produced = 0usize;
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                produced += n;
                if produced > (256 << 20) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let consumed = dec.into_inner().p;

    if consumed > 0 && produced > 0 {
        out.push(
            Finding::new(
                "archive.gzip_stream",
                "L1 容器",
                Bucket::Tool,
                Severity::Info,
                0.85,
                format!("gzip 单流，解压出 {}", util::human_size(produced as u64)),
            )
            .detail(
                "gzip 只装一个文件，结束标记写死在最后 8 字节。所以「流结束之后还有东西」这件事很容易判定，\
                 很多题目就在这后面接一个 zip 或一段明文。",
            )
            .ev("压缩后", util::human_size(consumed as u64))
            .ev("解压后", util::human_size(produced as u64))
            .ev(
                "压缩比",
                format!("{:.1} : 1", produced as f64 / consumed.max(1) as f64),
            )
            .act(Action::Command {
                cmd: format!("7z l \"{}\"", ctx.path.display()),
                note: "7z 能直接列出 gzip 里的文件名与大小".into(),
            }),
        );
    }

    if consumed > 0 && consumed + 8 < d.len() {
        let tail = d.len() - consumed;
        let head = &d[consumed..(consumed + 4).min(d.len())];
        let mut f = Finding::new(
            "archive.gzip_trailing",
            "L1 容器",
            Bucket::Tool,
            Severity::High,
            0.92,
            format!("gzip 流结束之后还挂着 {}", util::human_size(tail as u64)),
        )
        .detail(format!(
            "第一条流在 {} 就结束了，后面还有 {}。{}",
            crate::ctx::off_str(consumed as u64),
            format!("{}（{} 字节）", util::human_size(tail as u64), tail),
            if head == b"\x1f\x8b" {
                "紧接着又是一个 gzip 头，属于多成员 gzip（cat a.gz b.gz 的效果），不是隐藏。"
            } else {
                "按 gzip 规范这些字节不属于任何成员，是额外的载荷。"
            }
        ))
        .ev("第一条流结束", crate::ctx::off_str(consumed as u64))
        .ev("文件长度", util::human_size(d.len() as u64))
        .ev("附加长度", util::human_size(tail as u64))
        .ev("附加开头", util::hex_preview(&d[consumed..], 16));
        // 多成员 gzip 自己不隐藏东西，直接按普通尾随段给解压路径
        for a in crate::probes::extract::actions(&d[consumed..], &ctx.path.display().to_string(), consumed)
        {
            f = f.act(a);
        }
        out.push(f);
    }
    out
}
