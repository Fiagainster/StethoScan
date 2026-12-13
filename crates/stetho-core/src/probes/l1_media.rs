//! L1：GIF / WAV / MP3 / MP4 容器结构。

use crate::ctx::{off_str, FileCtx};
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::extract;
use crate::probes::parse;
use crate::util;

// ---------------- GIF ----------------

pub fn run_gif(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    if d.len() < 13 {
        return out;
    }
    let mut comments: Vec<Vec<u8>> = Vec::new();
    let mut apps: Vec<String> = Vec::new();
    let mut frames = 0usize;
    let mut pos = 6usize;
    let flags = d[pos + 4];
    let gct = if flags & 0x80 != 0 { 3 * (1usize << ((flags & 0x07) + 1)) } else { 0 };
    pos += 7 + gct;
    let mut guard = 0;
    while pos < d.len() {
        guard += 1;
        if guard > 200_000 {
            break;
        }
        match d[pos] {
            0x3B => break,
            0x2C => {
                frames += 1;
                if pos + 10 > d.len() {
                    break;
                }
                let lf = d[pos + 9];
                let lct = if lf & 0x80 != 0 { 3 * (1usize << ((lf & 0x07) + 1)) } else { 0 };
                pos += 10 + lct;
                if pos >= d.len() {
                    break;
                }
                pos += 1;
                match skip_blocks(d, pos) {
                    Some(p) => pos = p,
                    None => break,
                }
            }
            0x21 => {
                if pos + 2 >= d.len() {
                    break;
                }
                let label = d[pos + 1];
                let start = pos + 2;
                match skip_blocks(d, start) {
                    Some(p) => {
                        if label == 0xFE {
                            comments.push(d[start..p.saturating_sub(1)].to_vec());
                        } else if label == 0xFF && p > start {
                            let n = d[start] as usize;
                            if start + 1 + n <= d.len() {
                                apps.push(String::from_utf8_lossy(&d[start + 1..start + 1 + n]).to_string());
                            }
                        }
                        pos = p;
                    }
                    None => break,
                }
            }
            _ => break,
        }
    }

    if let Some(e) = parse::gif_end(d) {
        if e + 8 < d.len() {
            let tail = &d[e..];
            let mut f = Finding::new(
                "gif.trailing",
                "L1",
                Bucket::Tool,
                Severity::High,
                0.95,
                format!("GIF trailer 之后还有 {} 字节", d.len() - e),
            )
            .detail("GIF 以单字节 0x3B 结束，后面挂什么都无所谓。")
            .ev("trailer", off_str(e as u64));
            for a in extract::actions(tail, &ctx.path.display().to_string(), e) {
                f = f.act(a);
            }
            out.push(f);
        }
    }

    if !comments.is_empty() {
        let total: usize = comments.iter().map(|c| c.len()).sum();
        let mut f = Finding::new(
            "gif.comment",
            "L1",
            Bucket::Visual,
            Severity::Medium,
            0.9,
            format!("GIF 注释扩展 {} 条，共 {} 字节", comments.len(), total),
        )
        .detail("注释扩展块不属于画面，看图的软件不显示。");
        for c in comments.iter().take(3) {
            f = f.ev(
                "内容",
                if util::printable_ratio(c) > 0.8 {
                    util::ascii_preview(c, 200)
                } else {
                    util::hex_preview(c, 48)
                },
            );
        }
        f = f.act(Action::Command {
            cmd: format!("exiftool -a -u -g1 \"{}\"", ctx.path.display()),
            note: "看注释与扩展".into(),
        });
        out.push(f);
    }

    if frames > 1 {
        out.push(
            Finding::new(
                "gif.frames",
                "L1",
                Bucket::Visual,
                Severity::Info,
                0.9,
                format!("{} 帧动画", frames),
            )
            .detail("多帧 GIF 要逐帧看，帧间差异里可能藏着东西。")
            .act(Action::Command {
                cmd: format!("magick \"{}\" -coalesce frame_%03d.png", ctx.path.display()),
                note: "拆帧（需要 ImageMagick）；没有就 StegSolve 的 Frame Browser".into(),
            })
            .act(Action::Steps {
                tool: "stegsolve".into(),
                steps: vec!["打开 GIF".into(), "Frame Browser 逐帧翻".into()],
            }),
        );
    }

    if !apps.is_empty() {
        let odd: Vec<_> = apps
            .iter()
            .filter(|a| !a.starts_with("NETSCAPE") && !a.starts_with("XMP Data"))
            .collect();
        if !odd.is_empty() {
            out.push(
                Finding::new(
                    "gif.app_ext",
                    "L1",
                    Bucket::Tool,
                    Severity::Low,
                    0.6,
                    format!("{} 个应用扩展块", odd.len()),
                )
                .detail("NETSCAPE 是循环播放控制，XMP 是元数据，其余少见。")
                .ev("标识", odd.iter().take(5).map(|s| s.to_string()).collect::<Vec<_>>().join(" | ")),
            );
        }
    }

    out
}

fn skip_blocks(d: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= d.len() {
            return None;
        }
        let n = d[pos] as usize;
        pos += 1;
        if n == 0 {
            return Some(pos);
        }
        pos += n;
    }
}

// ---------------- WAV ----------------

pub struct WavInfo {
    pub channels: u16,
    pub sample_rate: u32,
    pub bits: u16,
    /// fmt 块的 wFormatTag。1 = PCM，0xFFFE = EXTENSIBLE，0xFF = AAC 塞在 WAV 里，
    /// 0x55 = MP3 塞在 WAV 里。不是 1/0xFFFE 就说明这不是一份能直接听/直接看的 PCM。
    pub tag: u16,
    pub data_off: usize,
    pub data_len: usize,
}

/// 采样格式是不是可以直接按 PCM 处理
pub fn wav_is_pcm(tag: u16) -> bool {
    matches!(tag, 1 | 0xFFFE)
}

/// WAV 里 fmt 标签的名字。认不出的返回 "0x??"
pub fn wav_tag_name(tag: u16) -> String {
    match tag {
        1 => "PCM".into(),
        2 => "ADPCM".into(),
        3 => "IEEE float".into(),
        6 => "A-law".into(),
        7 => "μ-law".into(),
        0x11 => "IMA ADPCM".into(),
        0x55 => "MP3（MPEG Layer 3）".into(),
        0xFF => "AAC（MPEG-4 Audio）".into(),
        0xFFFE => "EXTENSIBLE".into(),
        t => format!("0x{:04X}", t),
    }
}

pub fn wav_info(d: &[u8]) -> Option<WavInfo> {
    let chunks = parse::riff_chunks(d);
    let fmt = chunks.iter().find(|c| &c.id == b"fmt ")?;
    let p = fmt.off + 8;
    if p + 16 > d.len() {
        return None;
    }
    let tag = u16::from_le_bytes([d[p], d[p + 1]]);
    let channels = u16::from_le_bytes([d[p + 2], d[p + 3]]);
    let sample_rate = u32::from_le_bytes([d[p + 4], d[p + 5], d[p + 6], d[p + 7]]);
    let bits = u16::from_le_bytes([d[p + 14], d[p + 15]]);
    let data = chunks.iter().find(|c| &c.id == b"data")?;
    Some(WavInfo {
        channels,
        sample_rate,
        bits,
        tag,
        data_off: data.off + 8,
        data_len: data.len.min(d.len().saturating_sub(data.off + 8)),
    })
}

// ---------------- MP4 音轨编码 ----------------

/// MP4 里音频轨的采样格式（stsd 的第一个 sample entry 四字符码）。
/// `mp4a` = AAC，`sowt`/`twos`/`lpcm` = PCM，其余见 [`sample_format_name`]。
///
/// 一个 MP4 有几条轨就有几个 stsd（视频轨也有），所以不能拿第一个就完事：
/// 要扫全部 stsd，优先认音频格式，全都不是音频才退回第一个。
pub fn mp4_sample_format(d: &[u8]) -> Option<[u8; 4]> {
    const AUDIO: &[&[u8; 4]] = &[
        b"mp4a", b"alac", b"Opus", b"mp3 ", b"sowt", b"twos", b"lpcm", b"in24", b"in32", b"fl32",
        b"fl64", b"ac-3", b"ec-3", b"samr",
    ];
    let mut first: Option<[u8; 4]> = None;
    let mut i = 0usize;
    while i + 20 <= d.len() {
        if &d[i..i + 4] == b"stsd" {
            // stsd 盒子：size(4) 'stsd'(4) version+flags(4) entry_count(4)
            // entry_size(4) format(4) → format 落在 type 字段之后 16 字节
            let p = i + 16;
            if p + 4 <= d.len() {
                let mut f = [0u8; 4];
                f.copy_from_slice(&d[p..p + 4]);
                if f.iter().all(|b| b.is_ascii_graphic()) {
                    if first.is_none() {
                        first = Some(f);
                    }
                    if AUDIO.iter().any(|a| **a == f) {
                        return Some(f);
                    }
                }
            }
        }
        i += 1;
    }
    first
}

/// 采样格式 → (名字, 是不是 PCM)
pub fn sample_format_name(f: &[u8; 4]) -> (String, bool) {
    match f {
        b"mp4a" => ("AAC".into(), false),
        b"alac" => ("ALAC".into(), false),
        b"Opus" => ("Opus".into(), false),
        b"mp3 " | b".mp3" => ("MP3".into(), false),
        b"sowt" => ("PCM（小端）".into(), true),
        b"twos" => ("PCM（大端）".into(), true),
        b"lpcm" | b"in24" | b"in32" | b"fl32" | b"fl64" => ("PCM".into(), true),
        b"ac-3" => ("AC-3".into(), false),
        b"ec-3" => ("E-AC-3".into(), false),
        b"samr" => ("AMR".into(), false),
        b"avc1" | b"hvc1" | b"hev1" | b"mp4v" => ("视频轨（非音频）".into(), false),
        _ => (String::from_utf8_lossy(f).to_string(), false),
    }
}

/// 剥音轨命令：按音轨编码决定 copy 还是转码。
/// 返回 (命令, 编码名, 是否 PCM)
///
/// 为什么不能一律 `-acodec copy` 到 .wav：AAC 这类有损流 copy 进 WAV 时
/// ffmpeg 不报错、退出码 0，产出的文件 fmt 标签是 0x00FF，任何播放器都按
/// PCM 去读那段压缩流 —— 数据其实在，但没人打得开。
pub fn strip_audio_cmd(path: &str, d: &[u8]) -> (String, String, bool) {
    let (name, is_pcm) = mp4_sample_format(d)
        .map(|f| sample_format_name(&f))
        .unwrap_or_else(|| ("未识别".to_string(), false));
    let cmd = if is_pcm {
        format!("ffmpeg -i \"{}\" -vn -c:a copy out.wav", path)
    } else {
        format!("ffmpeg -i \"{}\" -vn -c:a pcm_s16le -ar 44100 out.wav", path)
    };
    (cmd, name, is_pcm)
}

pub fn run_wav(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let chunks = parse::riff_chunks(d);
    if chunks.is_empty() {
        return out;
    }
    let Some(info) = wav_info(d) else {
        out.push(
            Finding::new(
                "wav.no_fmt",
                "L1",
                Bucket::Blindspot,
                Severity::High,
                0.8,
                "WAV 缺 fmt 或 data 块".to_string(),
            )
            .detail("结构不完整，可能被人为改过。".to_string()),
        );
        return out;
    };

    // fmt 里装的不是 PCM：这是个「壳对了、货不对」的 WAV
    if !wav_is_pcm(info.tag) {
        out.push(
            Finding::new(
                "wav.non_pcm",
                "L1",
                Bucket::Tool,
                Severity::High,
                0.92,
                format!("这不是 PCM：fmt 标签 0x{:04X} = {}", info.tag, wav_tag_name(info.tag)),
            )
            .detail(
                "RIFF/WAVE 只是外壳，fmt 里的 wFormatTag 才说明里面装的是什么。\
                 标签不是 1（PCM）时，播放器、Audacity、Sonic Visualiser 都会按「16 位整数样本」去读那段压缩流，\
                 听到的是噪声、看到的是雪花 —— 数据可能完好，只是没人按对的编解码器打开它。\
                 最常见来源是 `ffmpeg -acodec copy out.wav`：退出码 0、文件也生成了，但里面装的是 AAC。\
                 先转成 PCM 再做后面的频谱/倒放/听节奏。",
            )
            .ev("wFormatTag", format!("0x{:04X}", info.tag))
            .ev("声称的编码", wav_tag_name(info.tag))
            .ev("声道 / 采样率", format!("{} / {} Hz", info.channels, info.sample_rate))
            .ev("fmt 里的位深", format!("{} 位（对压缩编码无意义）", info.bits))
            .act(Action::Command {
                cmd: format!(
                    "ffmpeg -i \"{}\" -c:a pcm_s16le -y pcm_fixed.wav",
                    ctx.path.display()
                ),
                note: "把里面真正的流解成 PCM；转完再分析 pcm_fixed.wav".into(),
            })
            .act(Action::Command {
                cmd: format!(
                    "ffmpeg -hide_banner -i \"{}\" -f null - 2>&1 | findstr /i \"Audio\"",
                    ctx.path.display()
                ),
                note: "先确认 ffmpeg 认出了什么编码（第一行 Audio: 后面就是）".into(),
            }),
        );
    }

    // data 之后的 chunk
    let data_end = info.data_off + info.data_len;
    let after: Vec<_> = chunks.iter().filter(|c| c.off >= data_end).collect();
    if !after.is_empty() {
        let mut f = Finding::new(
            "wav.chunk_after_data",
            "L1",
            Bucket::Tool,
            Severity::High,
            0.9,
            format!("data 块之后还有 {} 个 chunk", after.len()),
        )
        .detail("正常 WAV 在 data 之后就结束了，后面挂东西播放器照放不误。");
        for c in after.iter().take(6) {
            f = f.ev(
                String::from_utf8_lossy(&c.id).to_string(),
                format!("{} 字节 @ {}", c.len, off_str(c.off as u64)),
            );
        }
        f = f.act(Action::Command {
            cmd: format!(
                "python -c \"d=open(r'{0}','rb').read();open('after_data.bin','wb').write(d[{1}:])\"",
                ctx.path.display(),
                data_end
            ),
            note: "切出 data 之后的内容".into(),
        });
        out.push(f);
    }

    // LIST/INFO
    for c in chunks.iter().filter(|c| &c.id == b"LIST") {
        if c.off + 12 <= d.len() && &d[c.off + 8..c.off + 12] == b"INFO" {
            let body = &d[c.off + 12..(c.off + 8 + c.len).min(d.len())];
            let txt: String = body
                .iter()
                .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
                .collect();
            let mut f = Finding::new(
                "wav.list_info",
                "L1",
                Bucket::Visual,
                Severity::Low,
                0.85,
                "WAV 带 INFO 元数据".to_string(),
            )
            .ev("内容", txt.chars().take(240).collect::<String>());
            f = f.act(Action::Command {
                cmd: format!("exiftool -a -u -g1 \"{}\"", ctx.path.display()),
                note: "完整元数据".into(),
            });
            out.push(f);
        }
    }

    // 时长与容量
    let bytes_per_sample = (info.bits as usize / 8).max(1);
    let frames = info.data_len / (bytes_per_sample * info.channels.max(1) as usize);
    let dur = frames as f64 / info.sample_rate.max(1) as f64;
    if info.data_len + 44 + 4096 < d.len() {
        out.push(
            Finding::new(
                "wav.size_mismatch",
                "L1",
                Bucket::Tool,
                Severity::Medium,
                0.75,
                format!("声明音频 {} 字节，文件却有 {} 字节", info.data_len, d.len()),
            )
            .detail(format!("{} Hz / {} 声道 / {} bit / 约 {:.2} 秒", info.sample_rate, info.channels, info.bits, dur))
            .act(Action::Command {
                cmd: format!("binwalk -e -C out \"{}\"", ctx.path.display()),
                note: "按签名提取".into(),
            }),
        );
    }

    out
}

// ---------------- MP3 ----------------

pub fn run_mp3(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    if d.len() < 10 {
        return out;
    }
    if &d[..3] == b"ID3" {
        let ver = d[3];
        let flags = d[5];
        let size = ((d[6] as usize & 0x7f) << 21)
            | ((d[7] as usize & 0x7f) << 14)
            | ((d[8] as usize & 0x7f) << 7)
            | (d[9] as usize & 0x7f);
        let mut f = Finding::new(
            "mp3.id3v2",
            "L1",
            Bucket::Visual,
            Severity::Low,
            0.85,
            format!("ID3v2.{} 标签，{} 字节（占 {:.1}%）", ver, size, size as f64 / d.len() as f64 * 100.0),
        )
        .detail("ID3 标签可以放封面、私有帧，是最容易夹带的地方。");
        if flags & 0x80 != 0 {
            f = f.ev("同步安全", "开了（unsynchronisation）");
        }
        f = f.ev("标签区", format!("{} .. {}", 10, 10 + size))
            .act(Action::Command {
                cmd: format!("exiftool -a -u -g1 \"{}\"", ctx.path.display()),
                note: "列出全部帧".into(),
            });
        if size > 100_000 {
            f = f.act(Action::Command {
                cmd: format!(
                    "python -c \"d=open(r'{0}','rb').read();open('id3.bin','wb').write(d[10:{1}])\"",
                    ctx.path.display(),
                    10 + size
                ),
                note: "把标签区单独切出来".into(),
            });
        }
        out.push(f);
    }
    if d.len() > 128 && &d[d.len() - 128..d.len() - 125] == b"TAG" {
        let s = &d[d.len() - 125..];
        let title: String = s[..30].iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect();
        out.push(
            Finding::new(
                "mp3.id3v1",
                "L1",
                Bucket::Visual,
                Severity::Info,
                0.85,
                "文件末尾有 ID3v1 标签".to_string(),
            )
            .ev("标题", title.trim_matches('.').trim().to_string()),
        );
    }
    if let Some(p) = find_from_end(d, b"APETAGEX", 4096) {
        out.push(
            Finding::new(
                "mp3.ape_tag",
                "L1",
                Bucket::Tool,
                Severity::Medium,
                0.85,
                format!("末尾 {} 处有 APEv2 标签", off_str(p as u64)),
            )
            .detail("APE 标签可以带二进制附件。")
            .act(Action::Command {
                cmd: format!("exiftool -a -u -g1 \"{}\"", ctx.path.display()),
                note: "解析 APE 标签".into(),
            }),
        );
    }
    out
}

fn find_from_end(d: &[u8], needle: &[u8], window: usize) -> Option<usize> {
    let start = d.len().saturating_sub(window);
    d[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| start + p)
}

// ---------------- MP4 ----------------

pub fn run_mp4(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let boxes = parse::mp4_boxes(d, 0, d.len(), 0);
    if boxes.is_empty() {
        return out;
    }

    // 轨道
    let mut tracks: Vec<String> = Vec::new();
    for b in boxes.iter() {
        if &b.typ == b"hdlr" {
            let p = b.off + b.hdr as usize + 8;
            if p + 4 <= d.len() {
                let t = &d[p..p + 4];
                tracks.push(match t {
                    b"vide" => "视频".into(),
                    b"soun" => "音频".into(),
                    b"text" | b"sbtl" => "字幕".into(),
                    b"meta" => "元数据".into(),
                    _ => String::from_utf8_lossy(t).to_string(),
                });
            }
        }
    }
    if !tracks.is_empty() {
        let (strip_cmd, codec_name, _is_pcm) = strip_audio_cmd(&ctx.path.display().to_string(), d);
        out.push(
            Finding::new(
                "mp4.tracks",
                "L1",
                Bucket::Visual,
                Severity::Info,
                0.9,
                format!("{} 条轨道：{}", tracks.len(), tracks.join(" + ")),
            )
            .detail("多余的字幕轨/数据轨常常是夹带入口；有音轨就先剥出来单独过音频流程。")
            .ev("采样格式", codec_name)
            .act(Action::Command { cmd: strip_cmd, note: "剥离音轨（已按编码选好 copy 还是转码）".into() }),
        );
    }

    // 可疑盒
    let odd: Vec<_> = boxes
        .iter()
        .filter(|b| matches!(&b.typ, b"free" | b"skip" | b"uuid" | b"udta") && b.size > 1024)
        .collect();
    if !odd.is_empty() {
        let mut f = Finding::new(
            "mp4.odd_box",
            "L1",
            Bucket::Tool,
            Severity::High,
            0.85,
            format!("{} 个可疑盒子（free/skip/uuid/udta）", odd.len()),
        )
        .detail("free/skip 是填充盒，正常几字节；大到 KB 级就值得看看里面是什么。");
        for b in odd.iter().take(6) {
            f = f.ev(
                String::from_utf8_lossy(&b.typ).to_string(),
                format!("{} 字节 @ {}", b.size, off_str(b.off as u64)),
            );
        }
        f = f.act(Action::Command {
            cmd: format!("binwalk -e -C out \"{}\"", ctx.path.display()),
            note: "按签名提取盒内内容".into(),
        });
        out.push(f);
    }

    // mdat 之后还有盒子
    if let Some(mdat) = boxes.iter().rfind(|b| &b.typ == b"mdat") {
        let end = mdat.off + mdat.size as usize;
        // moov / free 等盒子排在 mdat 之后是正常的（非 faststart 编码），
        // 只有当剩余字节解析不成盒子链时才算尾随
        let tail_boxes = parse::mp4_boxes(d, end, d.len(), 0);
        let covered = tail_boxes
            .iter()
            .map(|b| b.off + b.size as usize)
            .max()
            .unwrap_or(end);
        let normal_layout = covered + 8 >= d.len();
        if end + 8 < d.len() && !normal_layout {
            out.push(
                Finding::new(
                    "mp4.after_mdat",
                    "L1",
                    Bucket::Tool,
                    Severity::High,
                    0.9,
                    format!("mdat 之后还有 {} 字节", d.len() - end),
                )
                .detail("媒体数据之后挂的东西播放器不看。")
                .ev("mdat 结束", off_str(end as u64))
                .act(Action::Command {
                    cmd: format!("binwalk -e -C out \"{}\"", ctx.path.display()),
                    note: "提取".into(),
                }),
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一个 MP4 里有两个 stsd：视频轨的 avc1 排在前面，音频轨的 mp4a 在后面。
    /// 取音轨编码必须取 mp4a，不能拿第一个 stsd 交差。
    #[test]
    fn sample_format_prefers_audio_stsd() {
        let mut d = Vec::new();
        // 头部随便垫一点，让视频 stsd 不在偏移 0
        d.extend_from_slice(b"\x00\x00\x00\x10ftypisom");
        // 视频 stsd：entry 是 avc1
        let vstsd = b"\x00\x00\x00\x1cstsd\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x14avc1";
        d.extend_from_slice(vstsd);
        // 音频 stsd：entry 是 mp4a
        let astsd = b"\x00\x00\x00\x1cstsd\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x14mp4a";
        d.extend_from_slice(astsd);
        let f = mp4_sample_format(&d).expect("必须找到一个 sample format");
        assert_eq!(&f, b"mp4a");
        let (name, pcm) = sample_format_name(&f);
        assert_eq!(name, "AAC");
        assert!(!pcm);
    }

    #[test]
    fn wav_tag_classification() {
        assert!(wav_is_pcm(1));
        assert!(wav_is_pcm(0xFFFE));
        assert!(!wav_is_pcm(0xFF));
        assert!(!wav_is_pcm(0x55));
        assert_eq!(wav_tag_name(0xFF), "AAC（MPEG-4 Audio）");
        assert_eq!(wav_tag_name(0x1234), "0x1234");
    }

    /// 命令分派：PCM 轨可以 copy，AAC 轨必须转码
    #[test]
    fn strip_audio_cmd_picks_transcode_for_aac() {
        let mut d = Vec::new();
        let astsd = b"\x00\x00\x00\x1cstsd\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x14mp4a";
        d.extend_from_slice(astsd);
        let (cmd, name, is_pcm) = strip_audio_cmd("x.mp4", &d);
        assert_eq!(name, "AAC");
        assert!(!is_pcm);
        assert!(cmd.contains("pcm_s16le"), "AAC 必须给转码命令");
        assert!(!cmd.contains("-acodec copy"), "AAC 不能给 copy 命令");

        let mut d2 = Vec::new();
        let pcm = b"\x00\x00\x00\x1cstsd\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x14twos";
        d2.extend_from_slice(pcm);
        let (cmd2, _, is_pcm2) = strip_audio_cmd("x.mov", &d2);
        assert!(is_pcm2);
        assert!(cmd2.contains("-c:a copy"));
        assert!(!cmd2.contains("pcm_s16le"));
    }
}
