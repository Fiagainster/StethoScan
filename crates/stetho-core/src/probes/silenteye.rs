//! SilentEye（WAV 模块）解码。
//!
//! SilentEye 是 CTF 音频题里最常见的一类工具：把数据切成 bit，按「均匀分布」写进
//! 每个采样值的低位，长度头放在文件尾（或开头）。它的 WAV 模块有三个预设：
//!
//!   low    5 bit / 2 声道 / 头在开头
//!   normal 3 bit / 2 声道 / 头在结尾      ← 绝大多数题用的是这个
//!   high   1 bit / 1 声道 / 头在结尾
//!
//! 坑有两个：
//!   1. 它按 **字节交换** 的方式读写 16 位采样，所以数据实际落在大端视角的低位 ——
//!      对 little-endian 的 WAV 来说就是「高字节的低 b 位」。两种读法都试一遍最省事。
//!   2. 载荷是 Qt 的 qCompress：4 字节大端「原始长度」+ zlib 流；解开后第一个字节是
//!      Data 格式（'0'..'5'），FILE 格式还要再切出「文件名 + '<' + 内容」。
//!
//! 这里只做「识别 + 解码」，不做任何猜测：解不出来就不报，解出来就如实给消息。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::l1_media::{wav_info, wav_is_pcm};
use std::io::Read;

const MAX_PAYLOAD: usize = 4 << 20;

pub struct SilentEyeMsg {
    pub preset: &'static str,
    pub bits: u32,
    pub channels: usize,
    pub shift: u32,
    pub header_end: bool,
    pub size: usize,
    pub step: usize,
    pub format: u8,
    pub name: String,
    pub text: String,
}

fn wav_frames<'a>(d: &'a [u8], off: usize, len: usize, ch: usize, bps: usize) -> Option<Vec<Vec<u32>>> {
    if ch == 0 || bps == 0 {
        return None;
    }
    let end = off.checked_add(len)?.min(d.len());
    let frame_bytes = bps * ch;
    let nf = end.saturating_sub(off) / frame_bytes;
    let mut frames = Vec::with_capacity(nf.min(200_000));
    for i in 0..nf {
        let base = off + i * frame_bytes;
        let mut row = Vec::with_capacity(ch);
        for c in 0..ch {
            let o = base + c * bps;
            let v = if bps == 1 { d[o] as u32 } else { u16::from_le_bytes([d[o], d[o + 1]]) as u32 };
            row.push(v);
        }
        frames.push(row);
    }
    Some(frames)
}

/// LSB-first 拼字节
fn pack(vals: &[u32], bits: u32, mask: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * bits as usize / 8 + 1);
    let mut acc: u32 = 0;
    let mut n = 0u32;
    for v in vals {
        acc |= (v & mask) << n;
        n += bits;
        while n >= 8 {
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
            n -= 8;
        }
    }
    out
}

fn q_uncompress(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < 5 {
        return None;
    }
    let mut out = Vec::new();
    let mut z = flate2::read::ZlibDecoder::new(&payload[4..]);
    let mut buf = [0u8; 8192];
    loop {
        match z.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > MAX_PAYLOAD {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// 解开 Data 包装：格式字节 + 内容；FILE 还有「名字<内容」
fn parse_data(raw: &[u8]) -> Option<(u8, String, String)> {
    if raw.is_empty() {
        return None;
    }
    let b = raw[0];
    if !(0x30..=0x35).contains(&b) {
        return None;
    }
    let fmt = b - 0x30;
    let body = &raw[1..];
    let (name, content) = if fmt == 5 {
        let i = body.iter().position(|&x| x == b'<')?;
        (String::from_utf8_lossy(&body[..i]).to_string(), &body[i + 1..])
    } else {
        (String::new(), body)
    };
    // 只接受「像文本」的内容；二进制文件不在这里展开
    let printable = content
        .iter()
        .filter(|&&c| (0x20..=0x7e).contains(&c) || c == b'\n' || c == b'\r' || c == b'\t' || c >= 0x80)
        .count();
    if content.is_empty() || printable * 10 < content.len() * 9 {
        return None;
    }
    let text = match fmt {
        2 | 3 | 4 => String::from_utf8_lossy(content).to_string(),
        _ => {
            // BYTES / UINT32 / FILE：给可打印预览
            content
                .iter()
                .take(200)
                .map(|&c| if (0x20..=0x7e).contains(&c) { c as char } else { '.' })
                .collect()
        }
    };
    Some((fmt, name, text))
}

fn try_one(
    frames: &[Vec<u32>],
    bits: u32,
    channels: usize,
    shift: u32,
    header_end: bool,
    preset: &'static str,
) -> Option<SilentEyeMsg> {
    let nf = frames.len();
    let ch = frame_ch(frames);
    if channels == 0 || channels > ch || bits == 0 || bits > 16 {
        return None;
    }
    let mask = (1u32 << bits) - 1;
    let hdr_frames = ((32 + channels as u32 * bits - 1) / (channels as u32 * bits)) as usize;
    if nf <= hdr_frames + 8 {
        return None;
    }
    let read_vals = |idx: &[usize]| -> Vec<u32> {
        let mut v = Vec::with_capacity(idx.len() * channels);
        for &i in idx {
            for c in 0..channels {
                v.push((frames[i][c] >> shift) & mask);
            }
        }
        v
    };
    let header_idx: Vec<usize> = if header_end {
        (nf - hdr_frames..nf).collect()
    } else {
        (0..hdr_frames).collect()
    };
    let hb = pack(&read_vals(&header_idx), bits, mask);
    if hb.len() < 4 {
        return None;
    }
    let size = u32::from_le_bytes([hb[0], hb[1], hb[2], hb[3]]) as usize;
    let cap = nf * channels * bits as usize / 8;
    if size < 8 || size > cap || size > MAX_PAYLOAD {
        return None;
    }
    let need = (size * 8 + channels * bits as usize - 1) / (channels * bits as usize);
    if need == 0 || need > nf {
        return None;
    }
    let step = nf / need;
    if step == 0 {
        return None;
    }
    let start = if header_end { 0 } else { hdr_frames };
    let idx: Vec<usize> = (0..nf).step_by(step).filter(|&i| i >= start).take(need).collect();
    let payload = pack(&read_vals(&idx), bits, mask);
    if payload.len() < size {
        return None;
    }
    let raw = q_uncompress(&payload[..size])?;
    let (format, name, text) = parse_data(&raw)?;
    Some(SilentEyeMsg {
        preset,
        bits,
        channels,
        shift,
        header_end,
        size,
        step,
        format,
        name,
        text,
    })
}

fn frame_ch(frames: &[Vec<u32>]) -> usize {
    frames.first().map(|r| r.len()).unwrap_or(0)
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    if ctx.fmt_ext != "wav" {
        return Vec::new();
    }
    let d = ctx.bytes();
    let Some(info) = wav_info(d) else { return Vec::new() };
    if !wav_is_pcm(info.tag) || (info.bits != 8 && info.bits != 16) {
        return Vec::new();
    }
    let ch = info.channels as usize;
    let bps = (info.bits / 8) as usize;
    let Some(frames) = wav_frames(d, info.data_off, info.data_len, ch, bps) else {
        return Vec::new();
    };
    // 预设优先；再兜底扫其它 bit 宽度
    let presets: [(&str, u32, usize, bool); 3] = [
        ("normal", 3, ch.min(2), true),
        ("low", 5, ch.min(2), false),
        ("high", 1, 1, true),
    ];
    let shifts: &[u32] = if info.bits == 16 { &[8, 0] } else { &[0] };
    let mut hit: Option<SilentEyeMsg> = None;
    'outer: for (name, bits, channels, header_end) in presets {
        for &shift in shifts {
            if let Some(m) = try_one(&frames, bits, channels, shift, header_end, name) {
                hit = Some(m);
                break 'outer;
            }
        }
    }
    if hit.is_none() {
        // 兜底：其它参数组合（有些题会手动改 bit 数）
        for bits in [2u32, 4, 6, 7] {
            for &shift in shifts {
                for header_end in [true, false] {
                    if let Some(m) = try_one(&frames, bits, ch.min(2), shift, header_end, "custom") {
                        hit = Some(m);
                        break;
                    }
                }
                if hit.is_some() {
                    break;
                }
            }
            if hit.is_some() {
                break;
            }
        }
    }
    let Some(m) = hit else { return Vec::new() };

    // 定位：识别 + 指路，不代替 SilentEye 本身。
    // 结构证据（固定步长写入 + 尾部长度头 + qCompress 载荷）足以确认方法；
    // 明文只做「能不能解」的自检，不在这里铺开。
    let mut f = Finding::new(
        "audio.silenteye",
        "L3",
        Bucket::Tool,
        Severity::Critical,
        0.9,
        format!("识别到 SilentEye 隐写（{} 预设）", m.preset),
    )
    .detail(
        "采样值的低位在固定步长上被改写，文件尾有一段 32 bit 长度头，载荷是 qCompress\
         （4 字节大端长度 + zlib）——这组结构是 SilentEye 的 WAV 模块特征，不是自然音频。\
         工具只做识别与指路：提取交给 SilentEye 自己（Decode 面板选同一预设）。",
    )
    .ev("方法", format!("SilentEye / WAV / {} 预设", m.preset))
    .ev(
        "参数",
        format!(
            "{} bit × {} 声道，头在{}",
            m.bits,
            m.channels,
            if m.header_end { "文件尾" } else { "文件头" }
        ),
    )
    .ev("写入步长", format!("每 {} 帧一次（共 {} 字节载荷）", m.step, m.size))
    .ev(
        "读法",
        if m.shift == 0 {
            "采样低 b 位".to_string()
        } else {
            format!("高字节低 {} 位（SilentEye 的字节序怪癖）", m.bits)
        },
    )
    .ev("载荷", format!("qCompress + Data 格式 {}", m.format))
    .ev(
        "自检",
        format!(
            "载荷可解，{} 字符{}",
            m.text.chars().count(),
            if m.name.is_empty() {
                String::new()
            } else {
                format!("，内嵌文件 {}", m.name)
            }
        ),
    );
    f = f.act(Action::Note {
        text: format!(
            "用 SilentEye 的 Decode 打开：Sound quality 选 {}（= {} bit × {} 声道），头位置在{}；\
             解出来的数据格式是 {}。",
            m.preset,
            m.bits,
            m.channels,
            if m.header_end { "文件尾" } else { "文件头" },
            m.format
        )
        .into(),
    });
    vec![f]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 用 SilentEye 的算法造一段载密 WAV，再解回来
    fn encode(message: &str, bits: u32, channels: usize, shift: u32, header_end: bool) -> Vec<u8> {
        let nf = 200_000usize;
        let ch = 2usize;
        // qCompress：4 字节大端原始长度 + zlib
        let data = {
            let mut v = vec![b'2'];
            v.extend_from_slice(message.as_bytes());
            v
        };
        let mut payload = (data.len() as u32).to_be_bytes().to_vec();
        {
            use flate2::write::ZlibEncoder;
            use std::io::Write;
            let mut e = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&data).unwrap();
            payload.extend_from_slice(&e.finish().unwrap());
        }
        let size = payload.len();
        let need = (size * 8 + channels * bits as usize - 1) / (channels * bits as usize);
        let step = nf / need;
        // 帧数据（模拟音乐：高字节有值）
        let mut frames = vec![vec![0u32; ch]; nf];
        for (i, row) in frames.iter_mut().enumerate() {
            for (c, v) in row.iter_mut().enumerate() {
                *v = (((i * 7 + c * 3) % 20000) + 1000) as u32;
            }
        }
        let mask = (1u32 << bits) - 1;
        let put = |frames: &mut Vec<Vec<u32>>, idx: &[usize], vals: &[u8]| {
            let mut bit_i = 0usize;
            for &i in idx {
                for c in 0..channels {
                    let mut v = 0u32;
                    for k in 0..bits as usize {
                        let byte = vals.get(bit_i / 8).copied().unwrap_or(0);
                        let bit = (byte >> (bit_i % 8)) & 1;
                        v |= (bit as u32) << k;
                        bit_i += 1;
                    }
                    frames[i][c] = (frames[i][c] & !(mask << shift)) | ((v & mask) << shift);
                }
            }
        };
        let hdr_frames = (32 + channels as u32 * bits - 1) / (channels as u32 * bits) as u32;
        let hdr_idx: Vec<usize> = if header_end {
            (nf - hdr_frames as usize..nf).collect()
        } else {
            (0..hdr_frames as usize).collect()
        };
        let mut hdr_bytes = size.to_le_bytes().to_vec();
        hdr_bytes.resize(hdr_frames as usize * channels * bits as usize / 8 + 4, 0);
        put(&mut frames, &hdr_idx, &hdr_bytes);
        let start = if header_end { 0 } else { hdr_frames as usize };
        let idx: Vec<usize> = (0..nf).step_by(step).filter(|&i| i >= start).take(need).collect();
        put(&mut frames, &idx, &payload);
        // 写 WAV
        let mut body = Vec::new();
        let data_bytes = frames.len() * ch * 2;
        body.extend_from_slice(b"RIFF");
        body.extend_from_slice(&((36 + data_bytes) as u32).to_le_bytes());
        body.extend_from_slice(b"WAVEfmt ");
        body.extend_from_slice(&16u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&(ch as u16).to_le_bytes());
        body.extend_from_slice(&44100u32.to_le_bytes());
        body.extend_from_slice(&(44100u32 * ch as u32 * 2).to_le_bytes());
        body.extend_from_slice(&((ch * 2) as u16).to_le_bytes());
        body.extend_from_slice(&16u16.to_le_bytes());
        body.extend_from_slice(b"data");
        body.extend_from_slice(&(data_bytes as u32).to_le_bytes());
        for row in &frames {
            for v in row {
                body.extend_from_slice(&(*v as u16).to_le_bytes());
            }
        }
        body
    }

    #[test]
    fn decodes_normal_preset() {
        let wav = encode("flag{test_silenteye}", 3, 2, 8, true);
        let frames = {
            let info = wav_info(&wav).unwrap();
            wav_frames(&wav, info.data_off, info.data_len, 2, 2).unwrap()
        };
        let m = try_one(&frames, 3, 2, 8, true, "normal").expect("应当解出");
        assert_eq!(m.format, 2);
        assert_eq!(m.text, "flag{test_silenteye}");
    }

    #[test]
    fn rejects_plain_wav() {
        let mut wav = encode("x", 3, 2, 8, true);
        // 把数据区清零：解不出东西
        for b in wav.iter_mut().skip(44) {
            *b = 0;
        }
        let info = wav_info(&wav).unwrap();
        let frames = wav_frames(&wav, info.data_off, info.data_len, 2, 2).unwrap();
        assert!(try_one(&frames, 3, 2, 8, true, "normal").is_none());
    }
}
