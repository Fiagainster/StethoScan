//! 音频信号层：摩斯与 DTMF 的自动识别。
//!
//! 音频题里有两类结论其实机器能直接给，不用人听：
//!   1. **摩斯**：滴滴答答的长短音。判据是包络的开关时长比值（点 / 划 ≈ 1:3），
//!      解出来就是明文字母。这是「听感」里唯一可以稳定自动化的。
//!   2. **DTMF**：电话拨号音，8 个固定频率两两组合。用 Goertzel 逐帧测能量就行。
//!
//! 其余的音频隐写（频谱写字、倒放、变速）仍归人眼/人耳，工具只生成派生视图。
//!
//! 输入统一成单声道 f32：WAV PCM 直接读；其它格式有 ffmpeg 就转一份临时的 8 kHz 单声道。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::l1_media::{wav_info, wav_is_pcm};
use crate::tools::{self, Registry};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// 一段单声道音频
pub struct Mono {
    pub sr: u32,
    pub data: Vec<f32>,
}

/// 从 WAV 的 data 块读 PCM（8/16 bit，任意声道，混成单声道）
fn from_wav(d: &[u8]) -> Option<Mono> {
    let info = wav_info(d)?;
    if !wav_is_pcm(info.tag) || (info.bits != 8 && info.bits != 16) {
        return None;
    }
    let start = info.data_off;
    let end = (info.data_off + info.data_len).min(d.len());
    if end <= start + 16 {
        return None;
    }
    let ch = info.channels.max(1) as usize;
    let bps = (info.bits / 8) as usize;
    let mut out = Vec::with_capacity((end - start) / (bps * ch));
    let mut i = start;
    while i + bps * ch <= end {
        let mut acc = 0f32;
        for c in 0..ch {
            let o = i + c * bps;
            let v = if bps == 1 {
                (d[o] as f32 - 128.0) / 128.0
            } else {
                i16::from_le_bytes([d[o], d[o + 1]]) as f32 / 32768.0
            };
            acc += v;
        }
        out.push(acc / ch as f32);
        i += bps * ch;
    }
    if out.len() < 4000 {
        return None;
    }
    Some(Mono { sr: info.sample_rate.max(1000), data: out })
}

/// 非 PCM：用 ffmpeg 转一份 8 kHz 单声道临时 WAV
fn via_ffmpeg(path: &std::path::Path) -> Option<Mono> {
    let exe = Registry::load().path_of("ffmpeg")?;
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp: PathBuf = std::env::temp_dir().join(format!("stethoscan-audio-{}.wav", ns));
    let mut cmd = Command::new(exe);
    cmd.args(["-hide_banner", "-loglevel", "error", "-y", "-i"])
        .arg(path)
        .args(["-vn", "-ac", "1", "-ar", "8000", "-c:a", "pcm_s16le"])
        .arg(&tmp)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    tools::no_window(&mut cmd);
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    if !ok {
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    let bytes = std::fs::read(&tmp).ok();
    let _ = std::fs::remove_file(&tmp);
    let mono = bytes.as_deref().and_then(from_wav);
    // 8k 采样时点数阈值同步缩小：至少 0.5 秒
    mono.filter(|m| m.data.len() >= 4000)
}

fn load(ctx: &FileCtx) -> Option<Mono> {
    // 大文件不转码：一条 64 MB 的音频/视频转成 PCM 要几百 MB 临时空间，不划算
    if ctx.size > 64 << 20 {
        return None;
    }
    let ext = ctx.fmt_ext.as_str();
    let is_audio = matches!(ext, "wav" | "mp3" | "flac" | "ogg" | "m4a" | "aiff");
    let is_video = matches!(ext, "mp4" | "avi" | "mkv");
    if !is_audio && !is_video {
        return None;
    }
    if ext == "wav" {
        if let Some(m) = from_wav(ctx.bytes()) {
            return Some(m);
        }
    }
    via_ffmpeg(&ctx.path)
}

// ---------------- 摩斯 ----------------

const MORSE: &[(&str, char)] = &[
    (".-", 'A'), ("-...", 'B'), ("-.-.", 'C'), ("-..", 'D'), (".", 'E'), ("..-.", 'F'),
    ("--.", 'G'), ("....", 'H'), ("..", 'I'), (".---", 'J'), ("-.-", 'K'), (".-..", 'L'),
    ("--", 'M'), ("-.", 'N'), ("---", 'O'), (".--.", 'P'), ("--.-", 'Q'), (".-.", 'R'),
    ("...", 'S'), ("-", 'T'), ("..-", 'U'), ("...-", 'V'), (".--", 'W'), ("-..-", 'X'),
    ("-.--", 'Y'), ("--..", 'Z'), ("-----", '0'), (".----", '1'), ("..---", '2'),
    ("...--", '3'), ("....-", '4'), (".....", '5'), ("-....", '6'), ("--...", '7'),
    ("---..", '8'), ("----.", '9'), (".-.-.-", '.'), ("--..--", ','), ("..--..", '?'),
    ("-..-.", '/'), ("-....-", '-'), (".----.", '\''), ("-.-.--", '!'),
];

pub struct MorseResult {
    pub text: String,
    pub symbols: usize,
    pub dot_ms: f64,
    pub ratio: f64,
}

/// 短时 RMS 包络
fn envelope(m: &Mono, frame_ms: f64) -> Vec<f32> {
    let win = ((m.sr as f64) * frame_ms / 1000.0).round().max(1.0) as usize;
    let mut out = Vec::with_capacity(m.data.len() / win + 1);
    let mut i = 0;
    while i + win <= m.data.len() {
        let mut s = 0f64;
        for v in &m.data[i..i + win] {
            s += (*v as f64) * (*v as f64);
        }
        out.push((s / win as f64).sqrt() as f32);
        i += win;
    }
    out
}

fn percentile(v: &[f32], p: f64) -> f32 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((s.len() - 1) as f64 * p).round() as usize;
    s[idx.min(s.len() - 1)]
}

pub fn decode_morse(m: &Mono) -> Option<MorseResult> {
    let frames = envelope(m, 8.0);
    if frames.len() < 20 {
        return None;
    }
    let floor = percentile(&frames, 0.10);
    let peak = percentile(&frames, 0.95);
    if peak < 0.005 || peak < floor * 3.0 {
        return None;
    }
    let thr = floor + (peak - floor) * 0.35;

    // 开关游程（单位：8 ms 帧）
    let mut runs: Vec<(bool, usize)> = Vec::new();
    for &v in &frames {
        let on = v > thr;
        match runs.last_mut() {
            Some((b, n)) if *b == on => *n += 1,
            _ => runs.push((on, 1)),
        }
    }
    // 去掉首尾的关（静音前后沿）
    while runs.first().map(|r| !r.0).unwrap_or(false) {
        runs.remove(0);
    }
    while runs.last().map(|r| !r.0).unwrap_or(false) {
        runs.pop();
    }
    let ons: Vec<f64> = runs.iter().filter(|r| r.0).map(|r| r.1 as f64 * 8.0).collect();
    let offs: Vec<f64> = runs.iter().filter(|r| !r.0).map(|r| r.1 as f64 * 8.0).collect();
    if ons.len() < 4 || ons.len() > 600 {
        return None;
    }
    let mut sorted = ons.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    // 点 / 划靠「排序后最大的那个间隙」分开：短音的分布和长音差 2~3 倍，
    // 用 25/75 分位会失败 —— SOS 里 6 个点 3 个划，75 分位仍然落在点上。
    let mut split = 0usize;
    let mut best_gap = 0.0f64;
    for i in 1..sorted.len() {
        let g = sorted[i] / sorted[i - 1].max(1e-9);
        if g > best_gap {
            best_gap = g;
            split = i;
        }
    }
    if split == 0 || split >= sorted.len() || best_gap < 1.8 {
        return None;
    }
    let dot = sorted[..split].iter().sum::<f64>() / split as f64;
    let dash = sorted[split..].iter().sum::<f64>() / (sorted.len() - split) as f64;
    let dot = dot.max(8.0);
    if dash / dot < 1.8 {
        return None;
    }
    // 规整性校验：真摩斯里每个码元都贴近 dot 或 3·dot，每个间隔贴近 dot / 3·dot / 7·dot。
    // 语音和噪声的包络也能切出开关，但时长是散的 —— 这一步把误报挡掉（ch7 那种频谱噪声）。
    let nearest = |r: f64, targets: &[f64]| -> f64 {
        targets
            .iter()
            .cloned()
            .min_by(|a, b| (r - a).abs().partial_cmp(&(r - b).abs()).unwrap())
            .unwrap_or(1.0)
    };
    let on_err: f64 = ons
        .iter()
        .map(|&d| {
            let r = d / dot;
            let t = nearest(r, &[1.0, 3.0]);
            (r - t).abs() / t
        })
        .sum::<f64>()
        / ons.len() as f64;
    let off_err: f64 = if offs.is_empty() {
        1.0
    } else {
        offs.iter()
            .map(|&d| {
                let r = d / dot;
                let t = nearest(r, &[1.0, 3.0, 7.0]);
                (r - t).abs() / t
            })
            .sum::<f64>()
            / offs.len() as f64
    };
    if on_err > 0.45 || off_err > 0.5 || offs.len() < 3 {
        return None;
    }

    // 逐段解码
    let mut text = String::new();
    let mut cur = String::new();
    let mut symbols = 0usize;
    for (on, n) in &runs {
        let dur = *n as f64 * 8.0;
        if *on {
            symbols += 1;
            if dur < dot * 2.0 {
                cur.push('.');
            } else {
                cur.push('-');
            }
        } else {
            // 段内间隔 / 字母间隔 / 词间隔
            if dur >= dot * 5.0 {
                flush(&mut cur, &mut text);
                if !text.ends_with(' ') {
                    text.push(' ');
                }
            } else if dur >= dot * 2.2 {
                flush(&mut cur, &mut text);
            }
        }
    }
    flush(&mut cur, &mut text);
    let text = text.trim().to_string();
    if text.chars().filter(|c| c.is_ascii_alphanumeric()).count() < 3 {
        return None;
    }
    Some(MorseResult { text, symbols, dot_ms: dot, ratio: dash / dot })
}

fn flush(cur: &mut String, out: &mut String) {
    if cur.is_empty() {
        return;
    }
    if let Some((_, c)) = MORSE.iter().find(|(k, _)| *k == cur.as_str()) {
        out.push(*c);
    } else {
        out.push('?');
    }
    cur.clear();
}

// ---------------- DTMF ----------------

const DTMF_ROWS: [(f64, char); 4] = [(697.0, '1'), (770.0, '4'), (852.0, '7'), (941.0, '*')];
const DTMF_COLS: [(f64, char); 4] = [(1209.0, '1'), (1336.0, '2'), (1477.0, '3'), (1633.0, 'A')];

/// Goertzel：单个频率的能量
fn goertzel(data: &[f32], sr: u32, freq: f64) -> f64 {
    let n = data.len();
    if n == 0 {
        return 0.0;
    }
    let k = (freq * n as f64 / sr as f64).round();
    let w = 2.0 * std::f64::consts::PI * k / n as f64;
    let coeff = 2.0 * w.cos();
    let (mut s0, mut s1, mut s2) = (0.0f64, 0.0f64, 0.0f64);
    for v in data {
        s0 = *v as f64 + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    (s1 * s1 + s2 * s2 - coeff * s1 * s2).max(0.0)
}

pub fn decode_dtmf(m: &Mono) -> Option<(String, usize)> {
    let win = (m.sr as f64 * 0.04) as usize;
    let hop = (m.sr as f64 * 0.02) as usize;
    if win < 64 || hop < 32 || m.data.len() < win {
        return None;
    }
    // 事件：起始时间、持续时长、数字。一次「按键」至少 60 ms，太短的不算。
    let mut events: Vec<(f64, f64, char)> = Vec::new();
    let mut run_digit = '\0';
    let mut run_start = 0.0f64;
    let mut run_frames = 0usize;
    let mut tones = 0usize;
    let mut i = 0usize;
    let flush = |events: &mut Vec<(f64, f64, char)>, d: char, st: f64, n: usize| {
        if d != '\0' && n >= 3 {
            events.push((st, n as f64 * hop as f64 / m.sr as f64, d));
        }
    };
    while i + win <= m.data.len() {
        let frame = &m.data[i..i + win];
        let total: f64 = frame.iter().map(|v| (*v as f64) * (*v as f64)).sum::<f64>() / win as f64;
        if total < 1e-6 {
            flush(&mut events, run_digit, run_start, run_frames);
            run_digit = '\0';
            run_frames = 0;
            i += hop;
            continue;
        }
        let rows: Vec<f64> = DTMF_ROWS.iter().map(|(f, _)| goertzel(frame, m.sr, *f)).collect();
        let cols: Vec<f64> = DTMF_COLS.iter().map(|(f, _)| goertzel(frame, m.sr, *f)).collect();
        let sum_rows: f64 = rows.iter().sum();
        let sum_cols: f64 = cols.iter().sum();
        let (ri, re) = rows
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
            .map(|(i, v)| (i, *v))
            .unwrap();
        let (ci, ce) = cols
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
            .map(|(i, v)| (i, *v))
            .unwrap();
        let pure = re > sum_rows * 0.55
            && ce > sum_cols * 0.55
            && (re + ce) > (sum_rows + sum_cols) * 0.75
            && re.max(ce) < re.min(ce) * 6.0;
        let loud = (re + ce) / win as f64 > total * 8.0;
        if pure && loud {
            let digit = match (ri, ci) {
                (0, 0) => '1', (0, 1) => '2', (0, 2) => '3', (0, 3) => 'A',
                (1, 0) => '4', (1, 1) => '5', (1, 2) => '6', (1, 3) => 'B',
                (2, 0) => '7', (2, 1) => '8', (2, 2) => '9', (2, 3) => 'C',
                (3, 0) => '*', (3, 1) => '0', (3, 2) => '#', _ => 'D',
            };
            if digit == run_digit {
                run_frames += 1;
            } else {
                flush(&mut events, run_digit, run_start, run_frames);
                run_digit = digit;
                run_start = i as f64 / m.sr as f64;
                run_frames = 1;
            }
            tones += 1;
        } else {
            flush(&mut events, run_digit, run_start, run_frames);
            run_digit = '\0';
            run_frames = 0;
        }
        i += hop;
    }
    flush(&mut events, run_digit, run_start, run_frames);
    if events.is_empty() {
        return None;
    }
    // 真 DTMF 是「一次拨号」：6~20 个键、整段不超过 6 秒、中间间隔不超过 0.5 秒。
    // 音乐里也会零星命中这 8 个频点，但它们是散在几分钟里的，凑不成一段拨号。
    events.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
    let mut best: Vec<char> = Vec::new();
    let mut cur: Vec<(f64, f64, char)> = Vec::new();
    let mut close = |cur: &mut Vec<(f64, f64, char)>, best: &mut Vec<char>| {
        if (6..=20).contains(&cur.len()) {
            let span = cur.last().unwrap().0 - cur.first().unwrap().0;
            if span <= 6.0 && cur.len() > best.len() {
                *best = cur.iter().map(|e| e.2).collect();
            }
        }
        cur.clear();
    };
    for ev in events {
        if let Some(last) = cur.last() {
            if ev.0 - (last.0 + last.1) > 0.5 {
                close(&mut cur, &mut best);
            }
        }
        cur.push(ev);
    }
    close(&mut cur, &mut best);
    if best.len() >= 6 {
        Some((best.into_iter().collect(), tones))
    } else {
        None
    }
}

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(m) = load(ctx) else { return out };

    if let Some(r) = decode_morse(&m) {
        out.push(
            Finding::new(
                "audio.morse",
                "L3",
                Bucket::Tool,
                Severity::High,
                0.82,
                format!("摩斯电码：解出「{}」", r.text.chars().take(60).collect::<String>()),
            )
            .statistical()
            .detail(format!(
                "包络里的开关时长比约 1 : {:.1}（点 {:.0} ms），是典型的长短音节奏。\
                 摩斯是音频里少数能稳定自动解出来的东西：其它（频谱文字、倒放、变速）仍要人听人看。",
                r.ratio, r.dot_ms
            ))
            .ev("解出文本", r.text.clone())
            .ev("码元数", format!("{}", r.symbols))
            .ev("点长", format!("{:.0} ms", r.dot_ms))
            .ev("划/点", format!("{:.1}", r.ratio))
            .act(Action::Note {
                text: "如果解出来有 ? 号，多半是点划判界卡在中间：把 3:1 的分界调一下（例如把短音当点、\
                       长音当划），或者用 Audacity 看波形人工核对。"
                    .into(),
            })
            .act(Action::Command {
                cmd: format!(
                    "ffmpeg -i \"{}\" -af \"silencedetect=noise=-40dB:d=0.05\" -f null -",
                    ctx.path.display()
                ),
                note: "打印静音边界，对照波形核对点划".into(),
            }),
        );
    }

    if let Some((digits, tones)) = decode_dtmf(&m) {
        out.push(
            Finding::new(
                "audio.dtmf",
                "L3",
                Bucket::Tool,
                Severity::High,
                0.8,
                format!("DTMF 拨号音：{}", digits.chars().take(40).collect::<String>()),
            )
            .statistical()
            .detail(
                "8 个固定频率两两组合（低频 697/770/852/941、高频 1209/1336/1477/1633），\
                 是电话拨号的标准音。数字串后面常接手机九键（Multi-Tap）或当作下一层的口令。",
            )
            .ev("数字串", digits.clone())
            .ev("检出音段", format!("{}", tones))
            .act(Action::Note {
                text: "拿到数字串先当 Multi-Tap 九键读一遍（2-9 重复 1-4 次 → 字母），再当纯数字用。"
                    .into(),
            }),
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(freq: f64, ms: f64, sr: u32, amp: f32) -> Vec<f32> {
        let n = (sr as f64 * ms / 1000.0) as usize;
        (0..n)
            .map(|i| {
                amp * (2.0 * std::f32::consts::PI * freq as f32 * i as f32 / sr as f32).sin()
            })
            .collect()
    }

    fn silence(ms: f64, sr: u32) -> Vec<f32> {
        vec![0.0; (sr as f64 * ms / 1000.0) as usize]
    }

    #[test]
    fn morse_sos_is_decoded() {
        let sr = 8000;
        let mut data = Vec::new();
        let dot = 60.0;
        // S O S，字母间隔 = 3 点，词间隔 = 7 点
        for (letter, gap_after) in [("...", 3.0), ("---", 3.0), ("...", 7.0)] {
            for (i, sym) in letter.chars().enumerate() {
                let dur = if sym == '.' { dot } else { dot * 3.0 };
                data.extend(tone(700.0, dur, sr, 0.6));
                let gap = if i + 1 < letter.len() { dot } else { dot * gap_after };
                data.extend(silence(gap, sr));
            }
        }
        let m = Mono { sr, data };
        let r = decode_morse(&m).expect("应当解出摩斯");
        assert_eq!(r.text.replace(' ', ""), "SOS");
        assert!(r.ratio > 1.8);
    }

    #[test]
    fn silence_is_not_morse() {        let m = Mono { sr: 8000, data: silence(2000.0, 8000) };
        assert!(decode_morse(&m).is_none());
    }

    #[test]
    fn dtmf_digits_are_decoded() {
        let sr = 8000;
        let mut data = Vec::new();
        for d in "123456".chars() {
            let (r, c) = match d {
                '1' => (697.0, 1209.0),
                '2' => (697.0, 1336.0),
                '3' => (697.0, 1477.0),
                '4' => (770.0, 1209.0),
                '5' => (770.0, 1336.0),
                '6' => (770.0, 1477.0),
                _ => unreachable!(),
            };
            // 两路正弦叠加，各 80 ms，间隔 40 ms
            let t = tone(r, 80.0, sr, 0.35);
            let u = tone(c, 80.0, sr, 0.35);
            data.extend(t.iter().zip(u.iter()).map(|(a, b)| a + b));
            data.extend(silence(40.0, sr));
        }
        let m = Mono { sr, data };
        let (digits, _) = decode_dtmf(&m).expect("应当解出 DTMF");
        assert_eq!(digits, "123456");
    }

    #[test]
    fn plain_tone_is_not_dtmf() {
        let m = Mono { sr: 8000, data: tone(440.0, 1000.0, 8000, 0.5) };
        assert!(decode_dtmf(&m).is_none());
    }
}
