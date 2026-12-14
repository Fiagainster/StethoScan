//! 基础工具：熵、可打印判定、卡方、加权平均等。

/// 香农熵（bit/byte），0..8
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

/// 分窗熵，返回 (最大熵, 该窗起始偏移, 平均熵)
pub fn windowed_entropy(data: &[u8], win: usize) -> (f64, usize, f64) {
    if data.len() < win {
        return (entropy(data), 0, entropy(data));
    }
    let mut max_h = 0.0;
    let mut max_off = 0;
    let mut sum = 0.0;
    let mut cnt = 0;
    let mut off = 0;
    while off + win <= data.len() {
        let h = entropy(&data[off..off + win]);
        if h > max_h {
            max_h = h;
            max_off = off;
        }
        sum += h;
        cnt += 1;
        off += win;
    }
    (max_h, max_off, if cnt > 0 { sum / cnt as f64 } else { 0.0 })
}

pub fn is_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t'
}

pub fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let n = data.iter().filter(|&&b| is_printable(b)).count();
    n as f64 / data.len() as f64
}

/// 看起来像文本：可打印比例高，且含有一定数量的字母
pub fn looks_like_text(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    if printable_ratio(data) < 0.85 {
        return false;
    }
    let letters = data
        .iter()
        .filter(|b| b.is_ascii_alphabetic())
        .count();
    letters as f64 / data.len() as f64 > 0.4
}

/// UTF-8 文本判定：编码合法、无 NUL、控制字符少。
///
/// 只看 ASCII 可打印率会把中文文本判成 Unknown —— 中文 UTF-8 每个字符 3 字节，
/// 全部 >= 0x80，`printable_ratio` 直接掉到 0。结果是一个正常的 .txt 被报成
/// 「后缀造假」。带 BOM 或不带都能认。
pub fn utf8_text_ratio(data: &[u8]) -> Option<f64> {
    if data.is_empty() {
        return None;
    }
    let head = &data[..data.len().min(16 << 10)];
    // 末尾可能正好切在多字节序列中间，往前退几个字节再试
    let mut end = head.len();
    let mut decoded = None;
    for _ in 0..4 {
        if let Ok(s) = std::str::from_utf8(&head[..end]) {
            decoded = Some(s);
            break;
        }
        if end == 0 {
            break;
        }
        end -= 1;
    }
    let s = decoded?;
    if s.contains('\0') {
        return None;
    }
    let n = s.chars().count();
    if n < 16 {
        return None;
    }
    let ok = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    Some(ok as f64 / n as f64)
}

pub fn hex_preview(data: &[u8], n: usize) -> String {    let take = data.len().min(n);
    hex::encode_upper(&data[..take])
}

pub fn ascii_preview(data: &[u8], n: usize) -> String {
    let take = data.len().min(n);
    data[..take]
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

pub fn human_size(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", n, U[0])
    } else {
        format!("{:.1} {}", v, U[i])
    }
}

// ---------- 卡方 ----------

fn gser(a: f64, x: f64) -> f64 {
    // 级数展开，返回 P(a,x)
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut del = sum;
    for _ in 0..1000 {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * 1e-12 {
            break;
        }
    }
    sum * (-x + a * x.ln() - ln_gamma(a)).exp()
}

fn gcf(a: f64, x: f64) -> f64 {
    // 连分式，返回 Q(a,x)
    const TINY: f64 = 1e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..1000 {
        let an = -(i as f64) * (i as f64 - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < 1e-12 {
            break;
        }
    }
    (-x + a * x.ln() - ln_gamma(a)).exp() * h
}

fn ln_gamma(x: f64) -> f64 {
    // Lanczos
    const G: [f64; 9] = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];
    if x < 0.5 {
        return (std::f64::consts::PI / (std::f64::consts::PI * x).sin()).ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut a = G[0];
    let t = x + 7.5;
    for (i, &g) in G.iter().enumerate().skip(1) {
        a += g / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

/// 上尾概率 Q(a,x) = 1 - P(a,x)
pub fn gammq(a: f64, x: f64) -> f64 {
    if x < 0.0 || a <= 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        (1.0 - gser(a, x)).clamp(0.0, 1.0)
    } else {
        gcf(a, x).clamp(0.0, 1.0)
    }
}

/// 卡方检验 p 值（自由度 df 的上尾）
pub fn chi2_p(chi: f64, df: f64) -> f64 {
    gammq(df / 2.0, chi / 2.0)
}

/// LSB 卡方攻击（Westfeld-Pfitzmann PoV）
/// 返回 (p 值, 卡方统计量)。p 越大越像"LSB 被替换过"。
pub fn lsb_chi_square(values: &[u8]) -> (f64, f64) {
    let mut counts = [0f64; 256];
    for &v in values {
        counts[v as usize] += 1.0;
    }
    let mut chi = 0.0;
    for i in 0..128 {
        let a = counts[2 * i];
        let b = counts[2 * i + 1];
        let e = (a + b) / 2.0;
        if e > 0.0 {
            chi += (a - e) * (a - e) / e;
            chi += (b - e) * (b - e) / e;
        }
    }
    (chi2_p(chi, 127.0), chi)
}

/// 位平面相邻一致率：随机 0.5，有结构偏高
pub fn bitplane_adjacency(bits: &[u8], w: usize, h: usize, column: bool) -> f64 {
    let mut same = 0u64;
    let mut total = 0u64;
    if column {
        for x in 0..w.saturating_sub(1) {
            for y in 0..h {
                let a = bits[y * w + x];
                let b = bits[y * w + x + 1];
                if a == b {
                    same += 1;
                }
                total += 1;
            }
        }
    } else {
        for y in 0..h.saturating_sub(1) {
            for x in 0..w {
                let a = bits[y * w + x];
                let b = bits[(y + 1) * w + x];
                if a == b {
                    same += 1;
                }
                total += 1;
            }
        }
    }
    if total == 0 {
        0.5
    } else {
        same as f64 / total as f64
    }
}

/// 常见文件头签名
pub const MAGICS: &[(&[u8], &str, &str)] = &[
    (b"\x89PNG\r\n\x1a\n", "PNG", "png"),
    (b"\xff\xd8\xff", "JPEG", "jpg"),
    (b"GIF87a", "GIF", "gif"),
    (b"GIF89a", "GIF", "gif"),
    (b"BM", "BMP", "bmp"),
    (b"II*\x00", "TIFF", "tiff"),
    (b"MM\x00*", "TIFF", "tiff"),
    (b"RIFF", "RIFF", "riff"),
    (b"%PDF", "PDF", "pdf"),
    (b"PK\x03\x04", "ZIP", "zip"),
    (b"PK\x05\x06", "ZIP(empty)", "zip"),
    (b"PK\x07\x08", "ZIP(spanned)", "zip"),
    (b"Rar!\x1a\x07\x00", "RAR4", "rar"),
    (b"Rar!\x1a\x07\x01\x00", "RAR5", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip", "7z"),
    (b"\x1f\x8b", "GZIP", "gz"),
    (b"BZh", "BZIP2", "bz2"),
    (b"\xfd7zXZ\x00", "XZ", "xz"),
    (b"\x28\xb5\x2f\xfd", "ZSTD", "zst"),
    (b"OggS", "OGG", "ogg"),
    (b"fLaC", "FLAC", "flac"),
    (b"ID3", "MP3(ID3)", "mp3"),
    (b"\x00\x00\x00", "MP4?", "mp4"),
    (b"\x1a\x45\xdf\xa3", "Matroska", "mkv"),
    (b"\x7fELF", "ELF", "elf"),
    (b"MZ", "PE", "exe"),
    (b"SQLite format 3\x00", "SQLite", "db"),
    (b"ustar", "TAR", "tar"),
    (b"dex\n", "DEX", "dex"),
    (b"\xca\xfe\xba\xbe", "JavaClass", "class"),
    (b"-----BEGIN ", "PEM", "pem"),
];

pub fn detect_format(data: &[u8]) -> (String, String) {
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return ("MP4".into(), "mp4".into());
    }
    if data.len() >= 8 && &data[0..4] == b"RIFF" {
        let sub = &data[8..12.min(data.len())];
        return match sub {
            b"WAVE" => ("WAV".into(), "wav".into()),
            b"AVI " => ("AVI".into(), "avi".into()),
            b"WEBP" => ("WEBP".into(), "webp".into()),
            _ => ("RIFF".into(), "riff".into()),
        };
    }
    if data.len() >= 12 && &data[0..4] == b"\x00\x00\x00\x00" {
        // 少见，交给后面
    }
    for (sig, name, ext) in MAGICS {
        if *sig == b"\x00\x00\x00" {
            continue;
        }
        if data.len() >= sig.len() && &data[..sig.len()] == *sig {
            // RIFF / MZ / BM 这类短签名需要额外确认
            if *sig == b"BM" && data.len() < 14 {
                continue;
            }
            if *sig == b"MZ" && data.len() < 64 {
                continue;
            }
            if *sig == b"RIFF" {
                continue;
            }
            return (name.to_string(), ext.to_string());
        }
    }
    // MP3 无 ID3 帧同步
    if data.len() >= 2 && data[0] == 0xff && (data[1] & 0xe0) == 0xe0 {
        return ("MPEG Audio".into(), "mp3".into());
    }
    // 文本判定
    let head = &data[..data.len().min(4096)];
    if printable_ratio(head) > 0.92 {
        return ("TEXT".into(), "txt".into());
    }
    // 非 ASCII 的文本（中文/日文/俄文…）：按 UTF-8 编码合法性判，而不是按 ASCII 可打印率
    if utf8_text_ratio(data).map(|r| r > 0.98).unwrap_or(false) {
        return ("TEXT".into(), "txt".into());
    }
    ("Unknown".into(), "bin".into())
}

/// 内嵌文件签名（比 MAGICS 精简，去掉容易误报的）
pub const EMBED_SIGS: &[(&[u8], &str)] = &[
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff\xe0", "JPEG/JFIF"),
    (b"\xff\xd8\xff\xe1", "JPEG/EXIF"),
    (b"GIF89a", "GIF"),
    (b"PK\x03\x04", "ZIP"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"\x1f\x8b\x08", "GZIP"),
    (b"BZh9", "BZIP2"),
    (b"\xfd7zXZ\x00", "XZ"),
    (b"\x28\xb5\x2f\xfd", "ZSTD"),
    (b"%PDF-", "PDF"),
    (b"OggS", "OGG"),
    (b"fLaC", "FLAC"),
    (b"RIFF", "RIFF"),
    (b"\x7fELF", "ELF"),
    (b"SQLite format 3", "SQLite"),
    (b"\x1a\x45\xdf\xa3", "Matroska"),
];

/// 全量扫描内嵌签名，返回 (偏移, 名称)。单遍扫描，按首字节预筛。
pub fn find_embedded(data: &[u8], limit: usize) -> Vec<(usize, &'static str, usize)> {
    let mut out = Vec::new();
    for i in 0..data.len() {
        let b0 = data[i];
        for (sig, name) in EMBED_SIGS {
            if sig[0] != b0 {
                continue;
            }
            if i + sig.len() <= data.len() && &data[i..i + sig.len()] == *sig {
                out.push((i, *name, sig.len()));
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chinese_txt_is_text_not_binary() {
        // 曾经被报成「.txt → 实际 Unknown」的反例
        let s = "这是一段普通的中文说明，用来测试编码判定。".repeat(4);
        let (fmt, ext) = detect_format(s.as_bytes());
        assert_eq!(fmt, "TEXT");
        assert_eq!(ext, "txt");
        assert!(utf8_text_ratio(s.as_bytes()).unwrap() > 0.98);
    }

    #[test]
    fn binary_with_nul_is_not_text() {
        let mut b = vec![0u8; 64];
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i * 37 % 251) as u8;
        }
        assert!(utf8_text_ratio(&b).is_none() || utf8_text_ratio(&b).unwrap() < 0.98);
        assert_ne!(detect_format(&b).0, "TEXT");
    }

    #[test]
    fn truncated_utf8_tail_still_text() {
        let mut s = "中文文本判定测试".repeat(8).into_bytes();
        s.push(0xe4); // 一个被切断的三字节序列的开头
        assert!(utf8_text_ratio(&s).is_some());
    }
}


/// 标准 base64 解码。允许含空白；非法字符返回 None。
pub fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut pad = 0usize;
    for &c in s {
        if c.is_ascii_whitespace() {
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                continue;
            }
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if pad > 2 || bits >= 6 {
        return None;
    }
    Some(out)
}

/// 看起来是「一整块 base64 文本」：只含字母数字 + / = 和空白，且至少 16 个字符
pub fn is_base64_text(b: &[u8]) -> bool {
    let mut n = 0usize;
    for &c in b {
        if c.is_ascii_whitespace() {
            continue;
        }
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=') {
            return false;
        }
        n += 1;
    }
    n >= 16 && n % 4 == 0
}
