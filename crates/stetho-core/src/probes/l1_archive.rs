//! L1：RAR 归档。只回答两个问题——里面有什么、要不要口令。
//!
//! 起因是一次完整链路评测：题目把几个 RAR5 首尾相接挂在 PNG 后面，其中一段里
//! 嵌了加密 rar、另一段整个是加密的。工具当时对加密包**完全沉默**（"没有命中"），
//! 而口令恰好是另一段里解出来的字符串。指路工具在这里沉默，等于让人原地卡死
//! 或去瞎爆破。
//!
//! 另一个实测坑：**不带口令执行 `7z x` 不报错**，它照样输出 "Everything is Ok"，
//! 然后把文件全部写成 0 字节。所以"能列清单"和"能解"是两件事，必须显式提醒。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub encrypted: bool,
    /// 目录条目不算文件：它没有数据段，也就谈不上"先解没锁的那几个"
    pub is_dir: bool,
}

pub fn run_rar(ctx: &FileCtx) -> Vec<Finding> {
    let d = ctx.bytes();
    let (ver, entries) = if d.starts_with(b"Rar!\x1a\x07\x01\x00") {
        ("RAR5", rar5_entries(d))
    } else if d.starts_with(b"Rar!\x1a\x07\x00") {
        ("RAR4", rar4_entries(d))
    } else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let files: Vec<&Entry> = entries.iter().filter(|e| !e.is_dir).collect();
    let enc = files.iter().filter(|e| e.encrypted).count();

    if !entries.is_empty() {
        let mut f = Finding::new(
            "archive.entries",
            "L1",
            Bucket::Tool,
            Severity::Info,
            0.9,
            format!("{} 个条目", entries.len()),
        )
        .detail(format!(
            "{} 的目录能直接读出来：{}",
            ver,
            entries
                .iter()
                .take(4)
                .map(|e| format!("{}（{}）", e.name, crate::util::human_size(e.size)))
                .collect::<Vec<_>>()
                .join("、")
        ))
        .act(Action::Command {
            cmd: format!("7z l -slt \"{}\"", ctx.path.display()),
            note: "带 -slt 会把每条的加密状态（Encrypted = +）一起列出来".into(),
        });
        for e in entries.iter().take(8) {
            f = f.ev(
                e.name.clone(),
                if e.is_dir {
                    "目录".to_string()
                } else {
                    format!(
                        "{}{}",
                        crate::util::human_size(e.size),
                        if e.encrypted { "（加密）" } else { "" }
                    )
                },
            );
        }
        out.push(f);
    }

    if enc > 0 {
        let mut f = Finding::new(
            "archive.encrypted",
            "L1",
            Bucket::Tool,
            Severity::High,
            0.95,
            format!("{} 个文件加密：解压要口令", enc),
        )
        .detail(
            "加密只保护数据段，头里的文件名通常是明文，所以清单还能读。口令不在包里——它一般来自题目别处的产物\
             （前一步的解码结果、另一个文件、注释或图片元数据）。先去找，别在这个文件上猜或爆破。",
        )
        .ev("格式", ver.to_string())
        .ev("加密条目", format!("{} / {}", enc, files.len()))
        .ev(
            "加密的是",
            entries
                .iter()
                .filter(|e| e.encrypted)
                .take(4)
                .map(|e| e.name.clone())
                .collect::<Vec<_>>()
                .join("、"),
        )
        .act(Action::Command {
            cmd: format!("7z x \"{}\" -p<口令> -oout -y", ctx.path.display()),
            note: "把 <口令> 换成上一层解出来的明文".into(),
        })
        .act(Action::Note {
            text: "不带口令直接 7z x 不会报错：它照样说 Everything is Ok，然后把文件全写成 0 字节（实测）。\
                   看到成功提示先检查文件大小和内容，别急着往下走。"
                .into(),
        });
        if enc < files.len() {
            f = f.ev(
                "注意",
                format!("{}/{} 个文件没加密，可以先解没锁的那几个", files.len() - enc, files.len()),
            );
        }
        out.push(f);
    }

    out
}

// ---------------- RAR5 ----------------

fn vint(d: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn rar5_entries(d: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut pos = 8usize;
    let mut guard = 0;
    while pos + 5 < d.len() && guard < 4096 {
        guard += 1;
        let block_start = pos;
        let mut p = pos + 4; // 跳过 HEAD_CRC
        let Some(hsize) = vint(d, &mut p) else { break };
        let type_start = p;
        let Some(htype) = vint(d, &mut p) else { break };
        let Some(hflags) = vint(d, &mut p) else { break };
        let header_end = type_start + hsize as usize;
        if header_end > d.len() || header_end <= type_start {
            break;
        }
        let mut data_size = 0u64;

        if htype == 1 {
            let _archive_flags = vint(d, &mut p);
        } else if htype == 3 && p < header_end {
            // 服务头（QO / CMT / ACL 之类）是 RAR 自己的内部记录，不是文件条目；
            // 但仍要读 data_size 才能跳到下一块。
            if hflags & 0x0002 != 0 {
                let Some(v) = vint(d, &mut p) else { break };
                data_size = v;
            }
        } else if htype == 2 && p < header_end {
            // 块级 HEAD_FLAGS：bit0 = 有 extra 区，bit1 = 有数据段。
            // （别拿它判目录——目录位在下面的 FILE_FLAGS 里，写成 0x0001 会把普通文件全判成目录。）
            let extra_size = if hflags & 0x0001 != 0 {
                let Some(v) = vint(d, &mut p) else { break };
                v
            } else {
                0
            };
            let dsize = if hflags & 0x0002 != 0 {
                let Some(v) = vint(d, &mut p) else { break };
                v
            } else {
                0
            };
            data_size = dsize;
            let Some(file_flags) = vint(d, &mut p) else { break };
            let _unp_size = vint(d, &mut p);
            let _attr = vint(d, &mut p);
            if file_flags & 0x0002 != 0 {
                p += 4; // mtime
            }
            if file_flags & 0x0004 != 0 {
                p += 4; // data crc32
            }
            let _comp = vint(d, &mut p);
            let _host = vint(d, &mut p);
            let Some(nlen) = vint(d, &mut p) else { break };
            let nlen = nlen as usize;
            if p + nlen > header_end {
                break;
            }
            let name = String::from_utf8_lossy(&d[p..p + nlen]).to_string();
            p += nlen;

            // extra area：整段在 header 末尾，长度 extra_size
            let extra_start = header_end.saturating_sub(extra_size as usize);
            let mut enc = false;
            let mut q = extra_start;
            let mut g2 = 0;
            while q < header_end && g2 < 64 {
                g2 += 1;
                let rec_start = q;
                let Some(rsize) = vint(d, &mut q) else { break };
                let Some(rtype) = vint(d, &mut q) else { break };
                if rtype == 1 {
                    enc = true; // File encryption record
                }
                if rsize == 0 {
                    break;
                }
                q = rec_start + rsize as usize;
            }
            out.push(Entry { name, size: dsize, encrypted: enc, is_dir: file_flags & 0x0001 != 0 });
        }

        pos = header_end + data_size as usize;
        if pos <= block_start {
            break;
        }
    }
    out
}

// ---------------- RAR4 ----------------

fn rar4_entries(d: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut pos = 7usize;
    let mut guard = 0;
    while pos + 7 < d.len() && guard < 4096 {
        guard += 1;
        let htype = d[pos + 2];
        let hflags = u16::from_le_bytes([d[pos + 3], d[pos + 4]]);
        let hsize = u16::from_le_bytes([d[pos + 5], d[pos + 6]]) as usize;
        if hsize < 7 || pos + hsize > d.len() {
            break;
        }
        let mut add = 0u64;
        if hflags & 0x8000 != 0 && pos + hsize + 4 <= d.len() {
            let o = pos + hsize;
            add = u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) as u64;
        }
        if htype == 0x74 {
            // File header：PACK_SIZE(4) UNP_SIZE(4) HOST_OS(1) CRC(4) FTIME(4) UNP_VER(1) METHOD(1) NAME_SIZE(2) ATTR(4)
            let base = pos + 7;
            if base + 25 <= d.len() {
                let pack = u32::from_le_bytes([d[base], d[base + 1], d[base + 2], d[base + 3]]) as u64;
                let unp = u32::from_le_bytes([d[base + 4], d[base + 5], d[base + 6], d[base + 7]]) as u64;
                let nsize = u16::from_le_bytes([d[base + 19], d[base + 20]]) as usize;
                let nstart = base + 25;
                let name = if nstart + nsize <= d.len() {
                    let raw = &d[nstart..nstart + nsize];
                    match std::str::from_utf8(raw) {
                        Ok(s) => s.to_string(),
                        // RAR4 名字在中文 Windows 下多为 GBK，这里只做尽力显示
                        Err(_) => String::from_utf8_lossy(raw).to_string(),
                    }
                } else {
                    String::new()
                };
                out.push(Entry {
                    name,
                    size: if unp > 0 { unp } else { pack },
                    encrypted: hflags & 0x0004 != 0,
                    is_dir: (hflags & 0x00e0) == 0x00e0,
                });
                add = if add > 0 { add } else { pack };
            }
        }
        pos += hsize + add as usize;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 拼一个最小 RAR5 file header：块级 flags 0x3（有 extra、有 data），
    /// extra 区里放一条 type=1 的加密记录。字段顺序照 rar5 的 technote。
    fn rar5_file_block(extra: &[u8], file_flags: u8) -> Vec<u8> {
        let mut body = vec![
            2u8, // header type = file
            0x03, // header flags: bit0 extra 区存在、bit1 数据段存在
            extra.len() as u8,
            0,             // data size = 0
            file_flags,    // file flags：bit0 目录、bit1 mtime、bit2 crc32
            10,            // unp size
            0,             // attributes
        ];
        body.extend_from_slice(&[0, 0, 0, 0]); // data crc32 占位（file_flags bit2）
        body.extend_from_slice(&[0, 0, 3]); // compression info / host os / name length
        body.extend_from_slice(b"a.b");
        body.extend_from_slice(extra);

        let mut b = Vec::new();
        b.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        b.extend_from_slice(&[0, 0, 0, 0]); // header crc
        b.push(body.len() as u8); // header size（从 type 到 header 末尾）
        b.extend_from_slice(&body);
        b
    }

    #[test]
    fn rar5_detects_encrypted_file() {
        // extra record: size=4, type=1（File encryption），后跟 2 字节占位
        let b = rar5_file_block(&[4, 1, 0, 0], 0x04);
        let e = rar5_entries(&b);
        assert_eq!(e.len(), 1);
        assert!(e[0].encrypted, "extra record type 1 应判为加密");
        assert_eq!(e[0].name, "a.b");
        assert!(!e[0].is_dir, "file_flags 没置 bit0，不该判成目录");
    }

    #[test]
    fn rar5_no_extra_is_clear() {
        let b = rar5_file_block(&[], 0x04);
        let e = rar5_entries(&b);
        assert_eq!(e.len(), 1);
        assert!(!e[0].encrypted);
    }

    /// 目录条目：file_flags bit0 —— 不能算进"可先解的文件"
    #[test]
    fn rar5_dir_entry_flagged() {
        let b = rar5_file_block(&[], 0x01);
        let e = rar5_entries(&b);
        assert_eq!(e.len(), 1);
        assert!(e[0].is_dir);
    }

    /// RAR4：file header flag 0x0004
    #[test]
    fn rar4_detects_password_flag() {
        let mut b = Vec::new();
        b.extend_from_slice(b"Rar!\x1a\x07\x00");
        // main header: crc(2) type(1)=0x73 flags(2) size(2)=13 + 6 字节 reserved
        b.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0]);
        b.extend_from_slice(&[0u8; 6]);
        // file header: crc(2) type(1)=0x74 flags(2)=0x0004 size(2)=32
        b.extend_from_slice(&[0, 0, 0x74, 0x04, 0x00, 32, 0]);
        // pack(4) unp(4) host(1) crc(4) ftime(4) unpver(1) method(1) namesize(2) attr(4)
        b.extend_from_slice(&[0, 0, 0, 0]);
        b.extend_from_slice(&[10, 0, 0, 0]);
        b.push(2);
        b.extend_from_slice(&[0, 0, 0, 0]);
        b.extend_from_slice(&[0, 0, 0, 0]);
        b.push(20);
        b.push(0x30);
        b.extend_from_slice(&[3, 0]);
        b.extend_from_slice(&[0, 0, 0, 0]);
        b.extend_from_slice(b"a.b");
        let e = rar4_entries(&b);
        assert_eq!(e.len(), 1);
        assert!(e[0].encrypted);
    }
}
