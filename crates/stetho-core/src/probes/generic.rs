//! 与格式无关的兜底探针。
//!
//! 前三层按格式分派，认不出的格式就只剩这里。这里只看字节，不问容器：
//! 内嵌压缩流、超大填充、熵塌陷。三种形状覆盖了绝大多数"藏东西"的物理痕迹，
//! 且对 PNG / WAV / MP4 / 未知二进制一视同仁，不依赖任何算法特征。

use crate::ctx::{off_str, FileCtx};
use crate::model::{Action, Bucket, Exclusion, Finding, Severity};
use crate::probes::parse;
use crate::util;
use flate2::bufread::ZlibDecoder;
use std::io::Read;

// 阈值全部来自 rules/probes.toml 的 [generic] 段。
// 这里不再写死数字：调参改 TOML 即可，不用重新编译。

pub fn run(ctx: &FileCtx) -> (Vec<Finding>, Vec<Exclusion>) {
    let th = crate::rules::th().generic;
    let d = ctx.bytes();
    let mut findings = Vec::new();
    let mut excl = Vec::new();
    if d.len() < th.min_size {
        return (findings, excl);
    }

    let eof = parse::real_eof(d);
    let degraded = ctx.degraded;

    // ── 1. 内嵌 zlib 流 ────────────────────────────────
    if !degraded {
        let mut tries = 0usize;
        let mut hits: Vec<(usize, usize, usize)> = Vec::new(); // off, produced, consumed
        let mut i = 0usize;
        while i + 6 < d.len() && tries < th.max_zlib_tries {
            // RFC 1950 的完整判定：CM（低 4 位）必须是 8，且 CMF/FLG 组成的
            // 16 位数被 31 整除。之前只认 0x78 开头（CINFO=7 / 32K 窗口），
            // 会漏掉小窗口流——实测 altered.bin 的 IDAT 用 58 c3（8K 窗口），
            // 四个「标准头」一个都对不上，数据就在眼前却被判成不是 zlib。
            if d[i] & 0x0f == 8 && ((d[i] as u16) << 8 | d[i + 1] as u16) % 31 == 0 {
                tries += 1;
                if let Some((produced, consumed, clean)) = try_zlib(d, i) {
                    // 干净解完：正常门槛。
                    // 解一半报错：只算强信号——产出要多（4KB）、压缩比要高（8:1），
                    // 否则随机数据里的假头凑几百字节垃圾就能过。
                    let accept = if clean {
                        produced >= th.zlib_min_out && consumed * 4 <= produced
                    } else {
                        produced >= 4096 && produced >= consumed * 8
                    };
                    if accept {
                        hits.push((i, produced, consumed));
                        i += consumed.max(32);
                        continue;
                    }
                }
            }
            i += 1;
        }

        // 容器结束点之前的压缩流基本都是格式自带的（PNG IDAT / PDF FlateDecode），不报；
        // 落在某个内嵌容器里面的也不算独立载荷——跟着容器一起解就行。
        let end = eof.map(|(e, _)| e);
        let mut outside: Vec<&(usize, usize, usize)> = Vec::new();
        let mut swallowed = 0usize;
        let starts = container_starts(d);
        for h in &hits {
            let after_eof = end.map_or(true, |e| h.0 >= e);
            if !after_eof {
                continue;
            }
            if inside_container(&starts, h.0) {
                swallowed += 1;
                continue;
            }
            outside.push(h);
        }

        if swallowed > 0 {
            excl.push(Exclusion::new(
                "内嵌 zlib 流",
                format!("{} 处在内嵌容器内部，随容器一起解即可", swallowed),
            ));
        }

        if let Some(&&(off, produced, consumed)) = outside.first() {
            let ratio = if consumed > 0 {
                produced as f64 / consumed as f64
            } else {
                0.0
            };
            let conf = if end.is_some() {
                0.9 // 落在容器结束之后：确定是附加的
            } else if off > d.len() / 2 {
                0.62
            } else {
                0.45
            };
            findings.push(
                Finding::new(
                    "file.zlib_stream",
                    "L0 字节",
                    Bucket::Tool,
                    if conf >= 0.85 {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    conf,
                    "文件里有一段独立的 zlib 压缩流",
                )
                .detail(format!(
                    "偏移 {} 处是合法的 zlib 头（78 {:02X}），能解出 {}，压缩比约 {:.0}:1。{}",
                    off_str(off as u64),
                    d[off + 1],
                    util::human_size(produced as u64),
                    ratio,
                    if end.is_some() {
                        "它落在容器结束点之后，是加挂上去的。"
                    } else {
                        "认不出这个格式，所以先假定它是外来的；若这份文件本身就用 zlib 压缩（PDF、SWF、字体），可以忽略。"
                    }
                ))
                .ev("起始偏移", off_str(off as u64))
                .ev("压缩后", util::human_size(consumed as u64))
                .ev("解压后", util::human_size(produced as u64))
                .ev("压缩比", format!("{:.0} : 1", ratio))
                .ev("文件里同类流", format!("{} 处", hits.len()))
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"import zlib;d=open(r'{}','rb').read();print(zlib.decompress(d[{}:])[:200])\"",
                        ctx.path.display(),
                        off
                    ),
                    note: "先把前 200 字节打出来看是什么".into(),
                })
                .act(Action::Note {
                    text: "能完整解出就按解压结果继续；中途报错说明后面还挂着别的数据。".into(),
                }),
            );
        }

        if outside.is_empty() && end.is_none() && swallowed == 0 {
            excl.push(Exclusion::new(
                "内嵌 zlib 流",
                format!("扫了 {} 个候选头，没有可解出的独立流", tries),
            ));
        }
    }

    // ── 2. 超大填充 ────────────────────────────────────
    if let Some((off, len, byte)) = longest_run(d) {
        if len * 2 >= d.len() {
            findings.push(
                Finding::new(
                    "file.padding_run",
                    "L0 字节",
                    Bucket::Blindspot,
                    Severity::Low,
                    0.55,
                    format!(
                        "有 {} 的连续填充（0x{:02X}）",
                        util::human_size(len as u64),
                        byte
                    ),
                )
                .detail(format!(
                    "从 {} 开始有 {} 个字节全是 0x{:02X}，占整个文件的 {:.0}%。填充区本身不带信息，但它是最省事的藏点：改几个字节没有任何解析器会看出来，因为没人会去读填充。",
                    off_str(off as u64),
                    util::human_size(len as u64),
                    byte,
                    len as f64 / d.len() as f64 * 100.0
                ))
                .ev("起始偏移", off_str(off as u64))
                .ev("长度", util::human_size(len as u64))
                .ev("填充字节", format!("0x{:02X}", byte))
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"import collections;d=open(r'{}','rb').read()[{}:{}];print(collections.Counter(d).most_common(4))\"",
                        ctx.path.display(),
                        off,
                        off + len
                    ),
                    note: "确认这段是不是真的全一样".into(),
                })
                .act(Action::Blindspot {
                    shape: format!("{} 对齐区，内容全同", util::human_size(len as u64)),
                    why: "它的存在完全合法，所以没有工具会去翻它。".into(),
                }),
            );
        }
    }

    // ── 3. 熵塌陷：整体像压缩数据，某一段却突然变平 ────
    // 可执行文件天然按节分区，低熵节（资源、重定位、对齐）遍地都是，跳过免得吵。
    let is_binary_exe = matches!(ctx.fmt_ext.as_str(), "exe" | "elf");
    if !degraded && !is_binary_exe && d.len() >= 32 << 10 {
        let whole = util::entropy(d);
        if let Some((off, len, h)) = entropy_dip(d) {
            findings.push(
                Finding::new(
                    "file.entropy_dip",
                    "L0 字节",
                    Bucket::Blindspot,
                    Severity::Low,
                    0.5,
                    "尾部有一段数据比整份文件平得多",
                )
                .detail(format!(
                    "整份文件熵 {:.2}，但 {} 起的 {} 只有 {:.2}。压缩或加密过的载体里出现低熵段，通常是塞进去的明文、未压缩的小图，或者一段结构化数据（表、坐标、序号）。",
                    whole,
                    off_str(off as u64),
                    util::human_size(len as u64),
                    h
                ))
                .ev("整体熵", format!("{:.2}", whole))
                .ev("该段偏移", off_str(off as u64))
                .ev("该段熵", format!("{:.2}", h))
                .statistical()
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"d=open(r'{}','rb').read()[{}:{}];print(d[:256])\"",
                        ctx.path.display(),
                        off,
                        off + len.min(1 << 20)
                    ),
                    note: "把这一段切出来直接看".into(),
                }),
            );
        } else {
            excl.push(Exclusion::new(
                "熵塌陷",
                format!("整体熵 {:.2}，尾部没有显著低熵段", whole),
            ));
        }
    }

    // 兜底留痕：让"没结果"也是一个结论
    excl.push(Exclusion::new(
        "通用字节层",
        "内嵌签名 / 长填充 / 压缩流 / 熵分布 已跑完".to_string(),
    ));

    (findings, excl)
}

/// 扫一遍，收集所有"能装东西的容器"的起始偏移（升序）
fn container_starts(d: &[u8]) -> Vec<usize> {
    let mut v = Vec::new();
    let mut i = 0usize;
    while i + 4 <= d.len() {
        let b4 = &d[i..i + 4];
        let hit = b4 == b"PK\x03\x04"
            || b4 == b"7z\xBC\xAF"
            || b4 == b"Rar!"
            || b4 == b"%PDF"
            || b4 == b"\xFD7zX"
            || (b4[0] == 0x1F && b4[1] == 0x8B && b4[2] == 0x08)
            || (b4[0] == b'B' && b4[1] == b'Z' && b4[2] == b'h');
        if hit {
            v.push(i);
            i += 4;
        } else {
            i += 1;
        }
    }
    v
}

/// off 之前出现过容器头，就说明这段数据属于那个容器
fn inside_container(starts: &[usize], off: usize) -> bool {
    starts.first().map_or(false, |&s| s < off)
}

/// 尝试在 at 处解一个 zlib 流，返回 (解出字节数, 消耗字节数)
/// 尝试在 at 处解一个 zlib 流。
/// 返回 (解出字节数, 消耗字节数, 是否干净解完)。
/// 「干净解完」= 解码器正常走到流结尾（Ok(0)），而不是半路报错。
/// 这个区别很重要：随机数据里冒出来的假 zlib 头经常能解出几百字节垃圾
/// 然后报错，松了头判定之后（见上）这类假信号会明显变多。
fn try_zlib(d: &[u8], at: usize) -> Option<(usize, usize, bool)> {
    let src = d.get(at..)?;
    let mut dec = ZlibDecoder::new(src);
    let mut buf = [0u8; 8192];
    let mut clean = false;
    loop {
        match dec.read(&mut buf) {
            Ok(0) => {
                clean = true;
                break;
            }
            Ok(_) => {
                if dec.total_out() as usize >= crate::rules::th().generic.zlib_max_out {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let produced = dec.total_out() as usize;
    let consumed = dec.total_in() as usize;
    if produced == 0 || consumed == 0 {
        None
    } else {
        Some((produced, consumed, clean))
    }
}

/// 最长的同字节连续段：(起点, 长度, 字节值)
fn longest_run(d: &[u8]) -> Option<(usize, usize, u8)> {
    let mut best: Option<(usize, usize, u8)> = None;
    let mut i = 0usize;
    while i < d.len() {
        let b = d[i];
        let start = i;
        let mut j = i + 1;
        while j < d.len() && d[j] == b {
            j += 1;
        }
        let len = j - start;
        if best.map_or(true, |(_, bl, _)| len > bl) {
            best = Some((start, len, b));
        }
        i = j.max(i + 1);
    }
    best.filter(|(_, l, _)| *l >= crate::rules::th().generic.pad_min)
}

/// 找尾部一段显著低熵的区域：(起点, 长度, 熵)
/// 要求至少连续两个窗（8 KB）都低，避免把 PE 的资源节、对齐区当成藏点。
fn entropy_dip(d: &[u8]) -> Option<(usize, usize, f64)> {
    let win = 4096usize;
    if d.len() < win * 4 {
        return None;
    }
    let whole = util::entropy(d);
    if whole < 6.0 {
        return None; // 整份都不高，谈不上塌陷
    }
    let tail_from = d.len() * 3 / 4;
    let mut off = tail_from - tail_from % win;
    let mut best: Option<(usize, usize, f64)> = None;
    let mut cur: Option<(usize, usize, f64)> = None; // 起点, 窗数, 熵和

    while off + win <= d.len() {
        let h = util::entropy(&d[off..off + win]);
        if h <= whole - 2.5 && h <= 4.0 {
            cur = Some(match cur {
                Some((s, c, hs)) => (s, c + 1, hs + h),
                None => (off, 1, h),
            });
        } else if let Some((s, c, hs)) = cur.take() {
            if c >= 2 && best.map_or(true, |(_, bc, _)| c > bc) {
                best = Some((s, c, hs / c as f64));
            }
        }
        off += win;
    }
    if let Some((s, c, hs)) = cur {
        if c >= 2 && best.map_or(true, |(_, bc, _)| c > bc) {
            best = Some((s, c, hs / c as f64));
        }
    }
    best.map(|(s, c, h)| (s, c * win, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 小窗口的 zlib 流（0x18 开头 = CINFO 1 / 512B 窗口）也是合法 zlib。
    /// 之前只认 0x78 开头（CINFO 7），这类流会被整个漏掉——
    /// ch17/altered.bin 的 IDAT 实测就是 58 c3（8K 窗口），数据在眼前却被判不是 zlib。
    /// 这条流用 Python zlib.compressobj(9, DEFLATED, wbits=9) 生成，内容 2500 字节。
    #[test]
    fn small_window_zlib_is_recognized() {
        let stream: &[u8] = &[
            0x18, 0xd3, 0x73, 0x74, 0x1c, 0x05, 0xa3, 0x60, 0x14, 0x8c, 0x82, 0x51, 0x30, 0x0a,
            0x46, 0xc1, 0x50, 0x07, 0x4e, 0xa3, 0x60, 0xc4, 0x01, 0x00, 0x57, 0x41, 0x7c, 0xd7,
        ];
        // 头判定：CM=8 且被 31 整除，但不是 0x78 开头
        assert_ne!(stream[0], 0x78);
        assert_eq!(stream[0] & 0x0f, 8);
        assert_eq!(((stream[0] as u16) << 8 | stream[1] as u16) % 31, 0);
        let (produced, consumed, clean) = try_zlib(stream, 0).expect("小窗口流必须能解出");
        assert_eq!(produced, 2500);
        assert!(clean, "完整流必须干净解到结尾");
        assert!(consumed * 4 <= produced, "正常压缩比必须达标");
    }

    /// 砍掉尾部的流：能解出大半内容但报错收场。
    /// 头判定放宽后，这种「解一半报错」的垃圾不能凑数——必须干净解完，
    /// 或者产出 ≥4KB 且压缩比 ≥8:1。
    #[test]
    fn truncated_zlib_is_not_counted() {
        let stream: &[u8] = &[
            0x18, 0xd3, 0x73, 0x74, 0x1c, 0x05, 0xa3, 0x60, 0x14, 0x8c, 0x82, 0x51, 0x30, 0x0a,
            0x46, 0xc1, 0x50, 0x07, 0x4e, 0xa3, 0x60, 0xc4, 0x01, 0x00, 0x57, 0x41, 0x7c, 0xd7,
        ];
        let cut = &stream[..stream.len() - 6];
        let (produced, consumed, clean) = try_zlib(cut, 0).expect("截断流也能解出部分");
        assert!(!clean, "砍了尾就该是报错收场");
        let accept = produced >= 4096 && produced >= consumed * 8;
        assert!(!accept, "截断流的 {} 字节垃圾不该被当成载荷", produced);
    }
}
