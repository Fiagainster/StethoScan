//! 二进制层：ELF / PE。
//!
//! 这一层没有「结构线索」可看，但它有一条完全独立的路：**指令级隐写**。
//! steg86 / hydan 不打乱文件结构、不改文件大小、不改程序行为，只是在
//! 「同一条指令有多种等价编码」的位置上二选一，用选哪种来表示 0/1。
//!
//! 关键事实（查过 steg86 源码确认）：头部**不以明文形式**存在文件里。
//! `w` + 版本 + 长度这 32 bit 也是用同样方式编进去的，所以按魔数扫是扫不到的，
//! 必须真反汇编（steg86 自己用 libudis86 + 一份等价指令表）。
//! 因此这里给的是方向而不是结论 —— 硬说「检测到 steg86」就是编造。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};

struct Bin {
    kind: &'static str,
    machine: u16,
    arch: &'static str,
    text_off: Option<usize>,
    text_size: Option<usize>,
    is64: bool,
}

fn u16_at(d: &[u8], o: usize, le: bool) -> Option<u16> {
    let b = d.get(o..o + 2)?;
    Some(if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) })
}
fn u32_at(d: &[u8], o: usize, le: bool) -> Option<u32> {
    let b = d.get(o..o + 4)?;
    Some(if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}
fn u64_at(d: &[u8], o: usize, le: bool) -> Option<u64> {
    let b = d.get(o..o + 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) })
}

fn parse_elf(d: &[u8]) -> Option<Bin> {
    if d.len() < 0x40 || &d[..4] != b"\x7fELF" {
        return None;
    }
    let is64 = d[4] == 2;
    let le = d[5] == 1;
    let machine = u16_at(d, 0x12, le)?;
    let (shoff, shentsize, shnum, shstrndx) = if is64 {
        (
            u64_at(d, 0x28, le)? as usize,
            u16_at(d, 0x3a, le)? as usize,
            u16_at(d, 0x3c, le)? as usize,
            u16_at(d, 0x3e, le)? as usize,
        )
    } else {
        (
            u32_at(d, 0x20, le)? as usize,
            u16_at(d, 0x2e, le)? as usize,
            u16_at(d, 0x30, le)? as usize,
            u16_at(d, 0x32, le)? as usize,
        )
    };
    let mut text = (None, None);
    if shoff > 0 && shentsize >= 40 && shnum > 0 && shnum < 4096 && shoff + shentsize * shnum <= d.len() {
        let sec = |i: usize| -> (usize, usize, usize, usize) {
            let b = shoff + i * shentsize;
            if is64 {
                (
                    u32_at(d, b, le).unwrap_or(0) as usize,
                    u32_at(d, b + 4, le).unwrap_or(0) as usize,
                    u64_at(d, b + 0x18, le).unwrap_or(0) as usize,
                    u64_at(d, b + 0x20, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    u32_at(d, b, le).unwrap_or(0) as usize,
                    u32_at(d, b + 4, le).unwrap_or(0) as usize,
                    u32_at(d, b + 0x10, le).unwrap_or(0) as usize,
                    u32_at(d, b + 0x14, le).unwrap_or(0) as usize,
                )
            }
        };
        // 字符串表
        if shstrndx < shnum {
            let (_, _, str_off, str_size) = sec(shstrndx);
            if str_off + str_size <= d.len() {
                let tab = &d[str_off..str_off + str_size];
                for i in 0..shnum {
                    let (name_off, _, off, size) = sec(i);
                    let name = tab
                        .get(name_off..)
                        .map(|s| {
                            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                            String::from_utf8_lossy(&s[..end]).to_string()
                        })
                        .unwrap_or_default();
                    if name == ".text" {
                        text = (Some(off), Some(size));
                        break;
                    }
                }
            }
        }
    }
    let arch = match machine {
        3 => "x86 (i386)",
        62 => "x86_64",
        40 => "ARM",
        183 => "ARM64",
        _ => "其他架构",
    };
    Some(Bin { kind: "ELF", machine, arch, text_off: text.0, text_size: text.1, is64 })
}

fn parse_pe(d: &[u8]) -> Option<Bin> {
    if d.len() < 0x40 || &d[..2] != b"MZ" {
        return None;
    }
    let pe_off = u32_at(d, 0x3c, true)? as usize;
    if pe_off + 24 > d.len() || &d[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let machine = u16_at(d, coff, true)?;
    let nsects = u16_at(d, coff + 2, true)? as usize;
    let size_opt = u16_at(d, coff + 16, true)? as usize;
    let is64 = machine == 0x8664;
    let sec0 = coff + 20 + size_opt;
    let mut text = (None, None);
    for i in 0..nsects.min(96) {
        let b = sec0 + i * 40;
        if b + 40 > d.len() {
            break;
        }
        let name: Vec<u8> = d[b..b + 8].iter().copied().take_while(|&c| c != 0).collect();
        if name == b".text" {
            let vsize = u32_at(d, b + 8, true)? as usize;
            let rawoff = u32_at(d, b + 20, true)? as usize;
            text = (Some(rawoff), Some(vsize));
            break;
        }
    }
    let arch = match machine {
        0x014c => "x86 (i386)",
        0x8664 => "x86_64",
        0xaa64 => "ARM64",
        _ => "其他架构",
    };
    Some(Bin { kind: "PE", machine, arch, text_off: text.0, text_size: text.1, is64 })
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let Some(b) = parse_elf(d).or_else(|| parse_pe(d)) else { return out };

    let x86 = matches!(b.machine, 3 | 62 | 0x014c | 0x8664);
    let text_desc = match (b.text_off, b.text_size) {
        (Some(o), Some(s)) => format!(".text @ 0x{:X}，{} 字节", o, s),
        _ => "没找到 .text".to_string(),
    };
    let (sev, conf, title) = if x86 {
        (
            Severity::Medium,
            0.7,
            format!("{} 二进制（{}）：指令级隐写是一条独立的路", b.kind, b.arch),
        )
    } else {
        (
            Severity::Low,
            0.5,
            format!("{} 二进制（{}）：steg86/hydan 不适用", b.kind, b.arch),
        )
    };

    let mut f = Finding::new("bin.instruction_stego", "L6", Bucket::Blindspot, sev, conf, title)
        .detail(if x86 {
            "steg86 / hydan 这类工具不改结构、不改大小、不改行为：x86 里很多指令有多种等价编码\
             （`01 D8` 与 `03 C3` 都是「把 ebx 加到 eax」），工具在可替换的位置上二选一，\
             用「选了哪个」表示 0/1。所以字符串、签名、熵、大小全都正常，静态看一眼是干净的。"
        } else {
            "指令级隐写工具（steg86 / hydan）只面向 x86/x86_64，这份文件的架构不是它们的目标。\
             二进制层的其它路：附加数据、节区空洞、符号表残留、资源段。"
        })
        .ev("格式", format!("{}（{} 位）", b.kind, if b.is64 { 64 } else { 32 }))
        .ev("架构", b.arch.to_string())
        .ev(".text", text_desc)
        .act(Action::Blindspot {
            shape: "二进制文件，但载荷在「指令的等价写法」里".into(),
            why: "必须先反汇编才能定位可替换位置，字节层扫描、字符串、熵、签名一律看不到。\
                  注意头部 `w`+版本+长度这 32 bit 也同样是编进去的，不是明文魔数。"
                .into(),
        });
    if x86 {
        f = f
            .act(Action::Command {
                cmd: format!("steg86 profile \"{}\"", ctx.path.display()),
                note: "先看有没有容量、有多少（只有 x86 目标文件能读出数）".into(),
            })
            .act(Action::Command {
                cmd: format!("steg86 extract \"{}\"", ctx.path.display()),
                note: "有 steg86 数据就直接出消息".into(),
            })
            .act(Action::Install {
                name: "steg86".into(),
                url: "https://github.com/woodruffw/steg86".into(),
            })
            .act(Action::Note {
                text: "坑：`extract` 报 `incompatible steg86 version (expected 1, got 0)` 说明检材是 \
                       0.1.x 生成的。把源码里的 STEG86_VERSION 从 1 改成 0 重编即可（issue #84 里确认过）。"
                    .into(),
            });
    }
    out.push(f);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工拼一个 64 位 ELF：一个 .text 节 + 一个 .shstrtab
    fn build_elf() -> Vec<u8> {
        let mut d = vec![0u8; 0x40];
        d[..4].copy_from_slice(b"\x7fELF");
        d[4] = 2; // 64 位
        d[5] = 1; // 小端
        d[0x12..0x14].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        let shoff = 0x100usize;
        d[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        d[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        d[0x3c..0x3e].copy_from_slice(&2u16.to_le_bytes()); // shnum
        d[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes()); // shstrndx
        d.resize(shoff + 128, 0);
        // shstrtab 内容放在 0x80
        let names = b"\0.text\0.shstrtab\0";
        d[0x80..0x80 + names.len()].copy_from_slice(names);
        // section 0: .text
        let s = shoff;
        d[s..s + 4].copy_from_slice(&1u32.to_le_bytes()); // name off = 1
        d[s + 0x18..s + 0x20].copy_from_slice(&0x200u64.to_le_bytes()); // offset
        d[s + 0x20..s + 0x28].copy_from_slice(&0x40u64.to_le_bytes()); // size
        // section 1: .shstrtab
        let s2 = shoff + 64;
        d[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes());
        d[s2 + 0x18..s2 + 0x20].copy_from_slice(&0x80u64.to_le_bytes());
        d[s2 + 0x20..s2 + 0x28].copy_from_slice(&(names.len() as u64).to_le_bytes());
        d.resize(0x240, 0);
        d
    }

    #[test]
    fn elf_text_section_found() {
        let d = build_elf();
        let b = parse_elf(&d).expect("ELF 应当能解析");
        assert_eq!(b.machine, 62);
        assert_eq!(b.arch, "x86_64");
        assert_eq!(b.text_off, Some(0x200));
        assert_eq!(b.text_size, Some(0x40));
    }

    #[test]
    fn garbage_is_not_binary() {
        assert!(parse_elf(&[0u8; 64]).is_none());
        assert!(parse_pe(&[0u8; 64]).is_none());
    }
}
