//! L4：MP4 的 mdat 里有多少字节没有被 sample table 引用。
//!
//! 播放器取画面/声音只认 moov 里那套偏移表（stsz / stsc / stco），
//! 表里没提到的 mdat 字节不显示、也不报错 —— 所以「表」和「字节」对不上
//! 是唯一能看出来的矛盾。整文件被当加密卷宿主时就是长这个样子。

use crate::ctx::{off_str, FileCtx};
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::parse;
use crate::util;

/// 无主区间至少这么长才报（256 KiB）。
/// 再小就分不清是交错留白还是真东西，报了只会把真信号盖掉。
const MIN_UNREF: u64 = 256 * 1024;

/// 算熵只看最大那一段的前 8 MiB：几 MB 的密文熵已经稳定，不必整段读一遍
const ENTROPY_CAP: u64 = 8 << 20;

// ---------------- 纯算法 ----------------

/// 从 mdat 载荷里减掉样本区间，得到「没人引用」的区间。
///
/// `mdat` 是载荷的半开区间 `(起点, 终点)`；`samples` 是各样本的 `[off, off+size)`，
/// 可以乱序、可以互相重叠，超出 mdat 的部分会被裁掉。返回按起点升序。
pub fn unreferenced_ranges(mdat: (u64, u64), samples: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let (mstart, mend) = mdat;
    if mend <= mstart {
        return Vec::new();
    }
    // 裁到 mdat 里再排序合并
    let mut cov: Vec<(u64, u64)> = samples
        .iter()
        .map(|&(a, b)| (a.max(mstart), b.min(mend)))
        .filter(|&(a, b)| b > a)
        .collect();
    cov.sort_unstable();
    let mut out = Vec::new();
    let mut cur = mstart;
    for (a, b) in cov {
        if a > cur {
            out.push((cur, a));
        }
        cur = cur.max(b);
    }
    if cur < mend {
        out.push((cur, mend));
    }
    out
}

/// 按 stsc 把 chunk 展开成样本区间。
///
/// - `sizes`：stsz 给的每个样本大小（sample_size 固定时就是重复值）
/// - `stsc`：`(first_chunk, samples_per_chunk)`，chunk 编号从 1 开始，
///   一项管到下一项 first_chunk - 1 为止
/// - `chunk_offs`：stco / co64 给的 chunk 起始偏移
fn track_samples(sizes: &[u64], stsc: &[(u32, u32)], chunk_offs: &[u64]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if sizes.is_empty() || stsc.is_empty() || chunk_offs.is_empty() {
        return out;
    }
    let mut entries: Vec<(u32, u32)> = stsc.iter().copied().filter(|e| e.0 >= 1).collect();
    entries.sort_unstable_by_key(|e| e.0);
    if entries.is_empty() {
        return out;
    }

    let mut next_sample = 0usize;
    for (ci, &chunk_off) in chunk_offs.iter().enumerate() {
        let chunk_no = (ci + 1) as u32;
        // 当前 chunk 归哪一项管：编号不大于它的最后一项
        let Some(e) = entries.iter().rposition(|e| e.0 <= chunk_no) else {
            continue;
        };
        let spc = entries[e].1 as usize;
        let mut off = chunk_off;
        for _ in 0..spc {
            if next_sample >= sizes.len() {
                return out;
            }
            let sz = sizes[next_sample];
            next_sample += 1;
            out.push((off, off + sz));
            off += sz;
        }
    }
    out
}

// ---------------- 表解析 ----------------

/// stsz：sample_size != 0 时全部样本同大小，否则逐个读
fn read_stsz(d: &[u8], b: &parse::Box4) -> Option<Vec<u64>> {
    let p = b.off + b.hdr as usize;
    let fixed = parse::be32(d, p + 4)? as u64;
    let count = parse::be32(d, p + 8)? as usize;
    if count > (1 << 24) {
        // 明显不对的表，宁可不报
        return None;
    }
    let mut out = Vec::with_capacity(count.min(4096));
    if fixed > 0 {
        out.resize(count, fixed);
        return Some(out);
    }
    let mut q = p + 12;
    for _ in 0..count {
        out.push(parse::be32(d, q)? as u64);
        q += 4;
    }
    Some(out)
}

/// stsc：每项 12 字节，只要前两个字段（first_chunk / samples_per_chunk）
fn read_stsc(d: &[u8], b: &parse::Box4) -> Vec<(u32, u32)> {
    let p = b.off + b.hdr as usize;
    let Some(count) = parse::be32(d, p + 4) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut q = p + 8;
    for _ in 0..count {
        let (Some(first), Some(spc)) = (parse::be32(d, q), parse::be32(d, q + 4)) else {
            break;
        };
        out.push((first, spc));
        q += 12;
    }
    out
}

/// stco（宽 4 字节）/ co64（宽 8 字节）
fn read_chunks(d: &[u8], b: &parse::Box4, wide: bool) -> Vec<u64> {
    let p = b.off + b.hdr as usize;
    let Some(count) = parse::be32(d, p + 4) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut q = p + 8;
    for _ in 0..count {
        if wide {
            if q + 8 > d.len() {
                break;
            }
            out.push(u64::from_be_bytes([
                d[q],
                d[q + 1],
                d[q + 2],
                d[q + 3],
                d[q + 4],
                d[q + 5],
                d[q + 6],
                d[q + 7],
            ]));
            q += 8;
        } else {
            let Some(v) = parse::be32(d, q) else {
                break;
            };
            out.push(v as u64);
            q += 4;
        }
    }
    out
}

/// 全文件的样本覆盖 + 最小的 chunk 偏移
#[derive(Default)]
struct Scan {
    samples: Vec<(u64, u64)>,
    /// stco / co64 里最小的那个偏移。它比 mdat 载荷起点晚，说明偏移表整体往后挪过
    min_chunk_off: Option<u64>,
}

fn inside(parent: &parse::Box4, child: &parse::Box4) -> bool {
    let ps = parent.off as u64;
    let pe = ps + parent.size;
    child.off as u64 >= ps && child.off as u64 + child.size <= pe
}

/// 把每条 trak 的 stbl 解出来，重建成文件偏移区间。
/// 时间信息（stts）不碰：这里只问字节在哪，不问第几秒。
fn scan(d: &[u8], boxes: &[parse::Box4]) -> Scan {
    let mut out = Scan::default();
    for trak in boxes.iter().filter(|b| &b.typ == b"trak") {
        let Some(stbl) = boxes.iter().find(|b| &b.typ == b"stbl" && inside(trak, b)) else {
            continue;
        };
        // stbl 的直接子盒：这些表不会再嵌表，一次调用就够（parse 只往下钻已知的容器盒）
        let start = stbl.off + stbl.hdr as usize;
        let end = (stbl.off as u64 + stbl.size) as usize;
        let tbls = parse::mp4_boxes(d, start, end, 0);

        let Some(sizes) = tbls
            .iter()
            .find(|b| &b.typ == b"stsz")
            .and_then(|b| read_stsz(d, b))
        else {
            continue;
        };
        let stsc = tbls
            .iter()
            .find(|b| &b.typ == b"stsc")
            .map(|b| read_stsc(d, b))
            .unwrap_or_default();
        let mut chunk_offs = Vec::new();
        for b in tbls.iter() {
            if &b.typ == b"stco" {
                chunk_offs.extend(read_chunks(d, b, false));
            } else if &b.typ == b"co64" {
                chunk_offs.extend(read_chunks(d, b, true));
            }
        }
        for &o in &chunk_offs {
            out.min_chunk_off = Some(out.min_chunk_off.map_or(o, |m: u64| m.min(o)));
        }
        out.samples.extend(track_samples(&sizes, &stsc, &chunk_offs));
    }
    out
}

// ---------------- 探针 ----------------

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let boxes = parse::mp4_boxes(d, 0, d.len(), 0);
    if boxes.is_empty() {
        return out;
    }
    // 多 mdat 少见；取最大的一个，证据里的「被引用总长」也只算这个
    let Some(mdat) = boxes
        .iter()
        .filter(|b| &b.typ == b"mdat")
        .max_by_key(|b| b.size)
    else {
        return out;
    };
    let mstart = mdat.off as u64 + mdat.hdr;
    let mend = (mdat.off as u64 + mdat.size).min(d.len() as u64);
    if mend <= mstart {
        return out;
    }

    let tab = scan(d, &boxes);
    // 一个样本都没重建出来（fMP4 用 moof/trun，或者表被清空）：
    // 没有偏移表就谈不上「引用」，报「整个 mdat 没人要」只会误报，不如不报
    if tab.samples.is_empty() {
        return out;
    }

    let unref = unreferenced_ranges((mstart, mend), &tab.samples);
    let total: u64 = unref.iter().map(|r| r.1 - r.0).sum();
    if total < MIN_UNREF {
        return out;
    }
    let Some(seg) = unref.iter().max_by_key(|r| r.1 - r.0).copied() else {
        return out;
    };
    let seg_len = seg.1 - seg.0;
    let payload_len = mend - mstart;
    let referenced = payload_len - total;
    let pct = total as f64 * 100.0 / payload_len as f64;

    // 熵只看最大一段的前 ENTROPY_CAP 字节
    let cap = seg_len.min(ENTROPY_CAP);
    let ent = util::entropy(&d[seg.0 as usize..(seg.0 + cap) as usize]);
    let ent_label = if cap < seg_len {
        "熵（最大段前 8 MB）"
    } else {
        "熵（最大段）"
    };
    let aligned = seg.0 % 512 == 0 && seg_len % 512 == 0;

    let mut f = Finding::new(
        "mp4.unreferenced_mdat",
        "L4",
        Bucket::Blindspot,
        Severity::High,
        0.85,
        format!("mdat 里有 {} 没有样本引用", util::human_size(total)),
    )
    .detail(
        "moov 说这些字节是样本，可样本表只覆盖了 mdat 的一段：\
         偏移表整体平移/伪造时，真数据会被留在原地没人引用；\
         整文件被当成加密卷宿主时也会这样 —— 容器把 mp4 当壳，\
         播放要用的样本被挪到后面，前面那一大块密文谁都不碰。\
         播放器不会因此报错，画面/声音照常，矛盾只在这张表和实际字节之间。",
    )
    .ev(
        "无主区间总长",
        format!(
            "{}（{} 字节），占 mdat 载荷 {:.1}%，共 {} 段",
            util::human_size(total),
            total,
            pct,
            unref.len()
        ),
    )
    .ev(
        "mdat 载荷",
        format!("{} .. {} 共 {} 字节", off_str(mstart), off_str(mend), payload_len),
    )
    .ev(
        "最大一段",
        format!("{}（{} 字节）@ {}", util::human_size(seg_len), seg_len, off_str(seg.0)),
    )
    .ev(ent_label, format!("{:.2}（满值 8）", ent))
    .ev(
        "512 字节对齐",
        if aligned {
            "是（起点和长度都是 512 的倍数）".to_string()
        } else {
            format!("否（起点 %512={}，长度 %512={}）", seg.0 % 512, seg_len % 512)
        },
    )
    .ev("被引用总长", format!("{} 字节", referenced));

    // 偏移表整体后移：chunk 最小偏移比 mdat 载荷还晚，那 mdat 开头天然没人认领
    if let Some(min) = tab.min_chunk_off {
        if min > mstart {
            f = f.ev(
                "stco 最小偏移",
                format!("{}（比 mdat 载荷起点晚 {} 字节）", off_str(min), min - mstart),
            );
        }
    }

    f = f.act(Action::Blindspot {
        shape: "moov 的偏移表只认领了 mdat 的一段，剩下的字节没人引用".into(),
        why: "结构声明的和字节实际摆放的不一致".into(),
    });
    f = f.act(Action::Command {
        cmd: format!(
            "python -c \"d=open(r'{0}','rb').read();open('carve.bin','wb').write(d[{1}:{2}])\"",
            ctx.path.display(),
            seg.0,
            seg.1
        ),
        note: "切出来先看熵/魔数，再决定是不是容器".into(),
    });
    f = f.act(Action::Note {
        text: "也可能是容器（VeraCrypt/TrueCrypt 等）的宿主，直接用容器工具挂载整个文件，\
               不要只切一段 —— 隐藏卷头通常在偏移 0x10000，切段会把它切掉"
            .into(),
    });

    out.push(f);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::Bytes;
    use std::path::PathBuf;

    // ---------------- 手工拼一个最小 MP4 ----------------

    fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(8 + payload.len());
        v.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        v.extend_from_slice(typ);
        v.extend_from_slice(payload);
        v
    }

    fn be(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }

    /// 一条轨：trak/mdia/minf/stbl/{stsz,stsc,stco}
    ///
    /// 3 个样本：100 / 200 / 300 字节。stsc 两项：
    /// chunk 1 起每 chunk 2 个样本，chunk 2 起每 chunk 1 个 —— 正好把
    /// 「从 first_chunk 管到下一项 first_chunk - 1」这段语义测到。
    fn moov(chunk1: u32, chunk2: u32) -> Vec<u8> {
        let mut stsz = Vec::new();
        stsz.extend_from_slice(&0u32.to_be_bytes()); // version/flags
        stsz.extend_from_slice(&0u32.to_be_bytes()); // sample_size = 0 → 逐个给
        stsz.extend_from_slice(&3u32.to_be_bytes());
        for s in [100u32, 200, 300] {
            stsz.extend_from_slice(&s.to_be_bytes());
        }

        let mut stsc = Vec::new();
        stsc.extend_from_slice(&0u32.to_be_bytes());
        stsc.extend_from_slice(&2u32.to_be_bytes());
        for (first, spc) in [(1u32, 2u32), (2u32, 1u32)] {
            stsc.extend_from_slice(&first.to_be_bytes());
            stsc.extend_from_slice(&spc.to_be_bytes());
            stsc.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index
        }

        let mut stco = Vec::new();
        stco.extend_from_slice(&0u32.to_be_bytes());
        stco.extend_from_slice(&2u32.to_be_bytes());
        stco.extend_from_slice(&be(chunk1));
        stco.extend_from_slice(&be(chunk2));

        let stbl = bx(
            b"stbl",
            &[bx(b"stsz", &stsz), bx(b"stsc", &stsc), bx(b"stco", &stco)].concat(),
        );
        bx(b"moov", &bx(b"trak", &bx(b"mdia", &bx(b"minf", &stbl))))
    }

    /// 造文件。返回 (字节, mdat 载荷起点, chunk 1 起点)。
    /// mdat 载荷 = `unref_head` 字节无主数据 + 600 字节被引用的样本。
    fn sample_file(unref_head: usize) -> (Vec<u8>, usize, usize) {
        let ftyp = bx(b"ftyp", b"isom\x00\x00\x02\x00isom");
        // 先拿占位偏移算长度：chunk 偏移是定长字段，改值不改长度
        let m0 = moov(0, 0);
        let payload_start = ftyp.len() + m0.len() + 8;
        let chunk1 = payload_start + unref_head;
        let chunk2 = chunk1 + 300;
        let m = moov(chunk1 as u32, chunk2 as u32);
        assert_eq!(m.len(), m0.len(), "改偏移不能改变 moov 长度");

        let payload: Vec<u8> = std::iter::repeat(0xA5)
            .take(unref_head)
            .chain(std::iter::repeat(0x5A).take(600))
            .collect();
        let mut file = ftyp;
        file.extend(m);
        file.extend(bx(b"mdat", &payload));
        (file, payload_start, chunk1)
    }

    fn fake_ctx(data: Vec<u8>) -> FileCtx {
        FileCtx {
            path: PathBuf::from("sample.mp4"),
            size: data.len() as u64,
            data: Bytes::Owned(data),
            ext: "mp4".into(),
            format: "MP4".into(),
            fmt_ext: "mp4".into(),
            img: None,
            degraded: false,
            degraded_reason: String::new(),
        }
    }

    #[test]
    fn stsc_maps_chunks_to_samples_and_head_stays_unreferenced() {
        let (mp4, payload_start, c1) = sample_file(1000);
        let boxes = parse::mp4_boxes(&mp4, 0, mp4.len(), 0);
        let t = scan(&mp4, &boxes);

        let c1 = c1 as u64;
        assert_eq!(
            t.samples,
            vec![(c1, c1 + 100), (c1 + 100, c1 + 300), (c1 + 300, c1 + 600)],
            "chunk 1 装 2 个样本（100+200），chunk 2 装 1 个（300）"
        );
        assert_eq!(t.min_chunk_off, Some(c1));

        let unref = unreferenced_ranges(
            (payload_start as u64, (payload_start + 1000 + 600) as u64),
            &t.samples,
        );
        assert_eq!(
            unref,
            vec![(payload_start as u64, (payload_start + 1000) as u64)],
            "mdat 头部 1000 字节没人引用"
        );
    }

    #[test]
    fn overlapping_and_out_of_order_samples_are_merged() {
        let r = unreferenced_ranges(
            (100, 500),
            &[(300, 400), (100, 200), (150, 250), (900, 1000)],
        );
        // 100..250 被两个样本叠着盖住，剩下 250..300 和 400..500
        assert_eq!(r, vec![(250, 300), (400, 500)], "超出 mdat 的样本要被裁掉");
    }

    #[test]
    fn big_unreferenced_head_is_reported() {
        let (mp4, _, _) = sample_file(300_000);
        let found = run(&fake_ctx(mp4));
        assert_eq!(found.len(), 1, "只报一条");
        let f = &found[0];
        assert_eq!(f.id, "mp4.unreferenced_mdat");
        assert_eq!(f.layer, "L4");
        assert_eq!(f.bucket, Bucket::Blindspot);
        assert_eq!(f.severity, Severity::High);
        assert!((f.confidence - 0.85).abs() < 1e-6);
        assert!(f.title.contains("mdat 里有"), "标题：{}", f.title);

        let labels: Vec<&str> = f.evidence.iter().map(|e| e.label.as_str()).collect();
        for want in [
            "无主区间总长",
            "mdat 载荷",
            "最大一段",
            "熵（最大段）",
            "512 字节对齐",
            "被引用总长",
            "stco 最小偏移",
        ] {
            assert!(labels.contains(&want), "缺证据「{}」：{:?}", want, labels);
        }

        assert_eq!(f.actions.len(), 3);
        assert!(matches!(&f.actions[0], Action::Blindspot { .. }));
        assert!(matches!(&f.actions[1], Action::Command { .. }));
        assert!(matches!(&f.actions[2], Action::Note { .. }));
        if let Action::Command { cmd, .. } = &f.actions[1] {
            assert!(cmd.starts_with("python -c "), "一条 python 单行：{}", cmd);
            assert!(!cmd.contains('\n'));
        }
    }

    #[test]
    fn small_gap_stays_quiet() {
        let (mp4, _, _) = sample_file(1000);
        assert!(run(&fake_ctx(mp4)).is_empty(), "1000 字节不够格，不报");
    }

    #[test]
    fn no_sample_table_means_no_report() {
        // 没有 moov / stco 就谈不上「引用」，别把整个 mdat 当无主区硬报
        let mut f = bx(b"ftyp", b"isom\x00\x00\x02\x00isom");
        f.extend(bx(b"mdat", &vec![0u8; 400_000]));
        assert!(run(&fake_ctx(f)).is_empty());
    }
}
