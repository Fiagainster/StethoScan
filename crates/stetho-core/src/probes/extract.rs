//! 尾随段的「下一步」：按真实类型分派，给一条真能出结果的命令。
//!
//! 起因是 MISC-神奇的二维码-BitcoinPay.png：尾随段是 RAR5，当时只推
//! `binwalk -e`，而 binwalk 能认出签名、提取却全部失败，还把一个包拆成 4 段
//! 假归档（RAR5 块头本身长得像归档头）。实测一次成功的是 `7z x 图片名`：
//! 7z 会跳过 PNG 前缀，直接定位到偏移 28932 的 RAR5 头并解出 encode.txt。
//!
//! 但只针对 RAR5 打补丁是不够的，所以这里做成「先认族，再选模板」：
//!
//! | 族 | 典型尾随段 | 首选动作 |
//! |---|---|---|
//! | Archive | ZIP / RAR4 / RAR5 / 7z | `7z x 整个文件`（跳过前缀） |
//! | Stream  | gzip / bzip2 / xz / zstd / PDF | 先按偏移切，再解切出的那段 |
//! | Image   | PNG / JPEG / GIF / BMP / WEBP / TIFF | 切出来直接看，图套图 |
//! | Text    | base64 / hex / 明文 | 切出来，顺带认出编码并给解一层的命令 |
//! | Unknown | 认不出 | 切出来 + binwalk |
//!
//! 多包首尾相接时额外提示：7z 只解第一个，剩下的要靠 binwalk 或按偏移逐个切。

use crate::model::Action;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    /// 7z 能从任意偏移起解（有中央目录/块链，能跳过前缀）
    Archive,
    /// 单流压缩，必须从头的魔数开始解
    Stream,
    /// 本身就是一张图
    Image,
    /// 本身就是一段音频/视频
    Audio,
    /// 可打印文本 / base64 / hex
    Text,
    Unknown,
}

pub struct Plan {
    pub label: &'static str,
    /// 切出尾随段时该用的后缀
    pub ext: &'static str,
    pub family: Family,
    /// Archive 族给 7z 那条命令的说明
    note: &'static str,
    /// 额外的坑，单独一行
    warn: Option<&'static str>,
}

pub fn sniff(tail: &[u8]) -> Plan {
    let mk = |label, ext, family, note, warn| Plan { label, ext, family, note, warn };

    // ---- Archive ----
    if tail.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return mk(
            "RAR5",
            "rar",
            Family::Archive,
            "7z 会跳过图片头直接定位到 RAR5 头，解出第一个包的全部条目，不用先切字节",
            Some(
                "binwalk 只负责定位；提取要 spawn 外部 unrar。没装 unrar 就 program not found、零产物；装了能提未加密的段，但加密段仍失败，整次分析从几十毫秒拖到 15 秒（实测）。所以解压默认交给 7z。",
            ),
        );
    }
    if tail.starts_with(b"Rar!\x1a\x07\x00") {
        return mk("RAR4", "rar", Family::Archive, "7z 会跳过图片头直接解出第一个包的全部条目", None);
    }
    if tail.starts_with(b"PK\x03\x04") || tail.starts_with(b"PK\x05\x06") || tail.starts_with(b"PK\x07\x08") {
        return mk(
            "ZIP",
            "zip",
            Family::Archive,
            "7z 会自动找到 ZIP 中央目录并解出第一个包，不用先切字节",
            None,
        );
    }
    if tail.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return mk("7-Zip", "7z", Family::Archive, "7z 会跳过图片头直接解出第一个包的全部条目", None);
    }

    // ---- Stream ----
    if tail.starts_with(b"\x1f\x8b\x08") {
        return mk("GZIP", "gz", Family::Stream, "", None);
    }
    if tail.starts_with(b"BZh") {
        return mk("BZIP2", "bz2", Family::Stream, "", None);
    }
    if tail.starts_with(b"\xfd7zXZ\x00") {
        return mk("XZ", "xz", Family::Stream, "", None);
    }
    if tail.starts_with(b"\x28\xb5\x2f\xfd") {
        return mk("ZSTD", "zst", Family::Stream, "", None);
    }
    if tail.starts_with(b"%PDF-") {
        return mk("PDF", "pdf", Family::Stream, "", None);
    }

    // ---- Image：图套图，切出来看 ----
    if tail.starts_with(b"\x89PNG\r\n\x1a\n") {
        return mk("PNG", "png", Family::Image, "", None);
    }
    if tail.starts_with(b"\xff\xd8\xff") {
        return mk("JPEG", "jpg", Family::Image, "", None);
    }
    if tail.starts_with(b"GIF8") {
        return mk("GIF", "gif", Family::Image, "", None);
    }
    if tail.starts_with(b"BM") && tail.len() > 14 && tail[6..10] == [0, 0, 0, 0] {
        return mk("BMP", "bmp", Family::Image, "", None);
    }
    if tail.len() > 12 && tail.starts_with(b"RIFF") && &tail[8..12] == b"WEBP" {
        return mk("WEBP", "webp", Family::Image, "", None);
    }
    if tail.starts_with(b"II*\x00") || tail.starts_with(b"MM\x00*") {
        return mk("TIFF", "tif", Family::Image, "", None);
    }

    // ---- Audio：音套音，切出来听 ----
    if tail.len() > 12 && tail.starts_with(b"RIFF") && &tail[8..12] == b"WAVE" {
        return mk("WAV", "wav", Family::Audio, "", None);
    }
    if tail.starts_with(b"fLaC") {
        return mk("FLAC", "flac", Family::Audio, "", None);
    }
    if tail.starts_with(b"OggS") {
        return mk("OGG", "ogg", Family::Audio, "", None);
    }
    if tail.starts_with(b"ID3") {
        return mk("MP3(ID3)", "mp3", Family::Audio, "", None);
    }
    // MP3 帧同步：11 位全 1 + 合法版本/层组合
    if tail.len() > 4 && tail[0] == 0xFF && (tail[1] & 0xE0) == 0xE0 && (tail[1] & 0x06) != 0 {
        return mk("MP3", "mp3", Family::Audio, "", None);
    }
    if tail.len() > 12 && &tail[4..8] == b"ftyp" {
        return mk("MP4/M4A", "m4a", Family::Audio, "", None);
    }

    // ---- Text ----
    if looks_text(tail) {
        return mk("文本", "txt", Family::Text, "", None);
    }

    mk("未知", "bin", Family::Unknown, "", None)
}

/// 尾随段在 `offset` 处（绝对偏移）的提取动作，按推荐顺序排列。
pub fn actions(tail: &[u8], path: &str, offset: usize) -> Vec<Action> {
    let p = sniff(tail);
    let ext = p.ext;
    let cut = Action::Command {
        cmd: format!(
            "python -c \"d=open(r'{0}','rb').read();open('tail.{2}','wb').write(d[{1}:])\"",
            path, offset, ext
        ),
        note: String::new(),
    };
    let with_note = |a: Action, note: String| match a {
        Action::Command { cmd, .. } => Action::Command { cmd, note },
        other => other,
    };

    let mut v = Vec::new();
    match p.family {
        Family::Archive => {
            v.push(Action::Command {
                cmd: format!("7z x \"{}\" -oout -y", path),
                note: p.note.to_string(),
            });
            let n = count_archives(tail);
            if n >= 2 {
                v.push(Action::Note {
                    text: format!(
                        "尾随段里像是好几个归档首尾相接（至少扫到 {} 个归档尾标记），7z 只会解第一个，后面的会静默丢掉。",
                        n
                    ),
                });
                // RAR/7z 按签名切得出干净的分段；ZIP 的签名遍布每个条目，只能交给 binwalk 按结构切
                let sig = match p.label {
                    "RAR5" => Some(("Rar!\\x1a\\x07\\x01\\x00", "rar")),
                    "RAR4" => Some(("Rar!\\x1a\\x07", "rar")),
                    "7-Zip" => Some(("7z\\xbc\\xaf\\x27\\x1c", "7z")),
                    _ => None,
                };
                match sig {
                    Some((sig, segext)) => v.push(Action::Command {
                        cmd: format!(
                            "python -c \"import re,os;d=open(r'{0}','rb').read();o=[m.start() for m in re.finditer(b'{1}',d)];os.makedirs('seg',exist_ok=True);[open('seg/%d.{2}'%i,'wb').write(d[s:e]) for i,(s,e) in enumerate(zip(o,o[1:]+[len(d)]))];print([hex(x) for x in o])\"",
                            path, sig, segext
                        ),
                        note: format!(
                            "按签名把每段切出来（seg/0.{0}、seg/1.{0}…），再逐个 7z x；binwalk -e 在 RAR5 上切不出文件",
                            segext
                        ),
                    }),
                    None => v.push(Action::Command {
                        cmd: format!("binwalk -e -C out \"{}\"", path),
                        note: "ZIP 多包用 binwalk 按中央目录切开".into(),
                    }),
                }
            }
            v.push(with_note(
                cut,
                format!("备用：切出尾随段存成 tail.{0}，再 7z x tail.{0}", ext),
            ));
            if let Some(w) = p.warn {
                v.push(Action::Note { text: w.to_string() });
            }
        }
        Family::Stream => {
            v.push(with_note(
                cut,
                format!(
                    "先切出尾随段存成 tail.{0}（{1} 是单流格式，带前缀 7z 认不出），再解它",
                    ext, p.label
                ),
            ));
            v.push(Action::Command {
                cmd: format!("7z x tail.{} -oout -y", ext),
                note: "解切出来的那一段".into(),
            });
            v.push(Action::Command {
                cmd: format!("binwalk -e -C out \"{}\"", path),
                note: "或者让 binwalk 自己按签名切开".into(),
            });
        }
        Family::Image => {
            v.push(with_note(cut, format!("按偏移切出内层 {}，存成 tail.{}", p.label, ext)));
            v.push(Action::Note {
                text: format!(
                    "尾随段本身是一张完整的 {} 图，不是压缩包：切出来直接看图、丢进 StegSolve 翻位平面。它自己可能也有隐写，值得单独再跑一遍 StethoScan。",
                    p.label
                ),
            });
        }
        Family::Audio => {
            v.push(with_note(
                cut,
                format!("按偏移切出内层 {}，存成 tail.{}", p.label, ext),
            ));
            v.push(Action::Note {
                text: format!(
                    "尾随段是一段完整的 {} 音频/视频：切出来直接播一遍，再用 Audacity / Sonic Visualiser 看频谱（某几个频率上出现规则亮点或直线，就是频域隐写）。",
                    p.label
                ),
            });
        }
        Family::Text => {
            v.push(with_note(cut, format!("切出尾随段存成 tail.{}", ext)));
            let body = trim_bytes(tail);
            if looks_base64(body) {
                v.push(Action::Command {
                    cmd: "python -c \"import base64;print(base64.b64decode(open('tail.txt').read().strip()).decode())\""
                        .into(),
                    note: "内容看着是 base64，解一层看明文".into(),
                });
            } else if looks_hex(body) {
                v.push(Action::Command {
                    cmd: "python -c \"import binascii;print(binascii.unhexlify(''.join(open('tail.txt').read().split())))\""
                        .into(),
                    note: "内容看着是十六进制，转成原始字节".into(),
                });
            } else {
                v.push(Action::Command {
                    cmd: "type tail.txt".into(),
                    note: "纯文本，直接看".into(),
                });
            }
        }
        Family::Unknown => {
            v.push(with_note(cut, "签名没认出来，先切出来看看它究竟是什么".into()));
            v.push(Action::Command {
                cmd: format!("binwalk -e -C out \"{}\"", path),
                note: "按签名切开".into(),
            });
        }
    }
    v
}

// ---------------- 判定辅助 ----------------

fn trim_bytes(b: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = b.len();
    while s < e && (b[s] as char).is_ascii_whitespace() {
        s += 1;
    }
    while e > s && (b[e - 1] as char).is_ascii_whitespace() {
        e -= 1;
    }
    &b[s..e]
}

/// 可打印文本：ASCII 可打印占绝对多数，或整段是合法 UTF-8 且几乎没有控制字符
fn looks_text(b: &[u8]) -> bool {
    if b.len() < 12 {
        return false;
    }
    let s = &b[..b.len().min(8192)];
    if s.contains(&0) {
        return false;
    }
    let printable = s
        .iter()
        .filter(|&&c| c.is_ascii_graphic() || c == b' ' || c == b'\r' || c == b'\n' || c == b'\t')
        .count();
    if printable as f64 / s.len() as f64 >= 0.98 {
        return true;
    }
    // 中文等非 ASCII 文本：合法 UTF-8，且控制字符极少
    std::str::from_utf8(s).is_ok()
        && s.iter()
            .filter(|&&c| c < 0x20 && c != b'\n' && c != b'\r' && c != b'\t')
            .count()
            <= s.len() / 100
}

fn looks_base64(b: &[u8]) -> bool {
    b.len() >= 16
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
        && b.iter().filter(|&&c| c == b'=').count() <= 2
}

fn looks_hex(b: &[u8]) -> bool {
    b.len() >= 16 && b.len() % 2 == 0 && b.iter().all(|c| c.is_ascii_hexdigit())
}

fn count_pat(hay: &[u8], pat: &[u8], cap: usize) -> usize {
    if hay.len() < pat.len() {
        return 0;
    }
    hay.windows(pat.len()).filter(|w| *w == pat).take(cap).count()
}

/// 数尾随段里首尾相接的归档个数（够判断"是不是多个"就行，数到 2 停）。
/// ZIP 数 EOCD（每个包恰好一个），RAR/7z 数归档签名。
fn count_archives(tail: &[u8]) -> usize {
    if tail.starts_with(b"PK\x03\x04") || tail.starts_with(b"PK\x05\x06") {
        count_pat(tail, b"PK\x05\x06", 2)
    } else if tail.starts_with(b"Rar!\x1a\x07") {
        count_pat(tail, b"Rar!\x1a\x07", 2)
    } else if tail.starts_with(b"7z\xbc\xaf\x27\x1c") {
        count_pat(tail, b"7z\xbc\xaf\x27\x1c", 2)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_cmd(a: &[Action]) -> &str {
        match &a[0] {
            Action::Command { cmd, .. } => cmd,
            _ => panic!("第一条不是命令"),
        }
    }

    #[test]
    fn rar5_prefers_7z() {
        let tail = b"Rar!\x1a\x07\x01\x00\x33\x92\xb5\xe5";
        let a = actions(tail, "x.png", 28932);
        assert!(first_cmd(&a).starts_with("7z x"));
        // RAR5 不再推 binwalk
        assert!(!a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("binwalk"))));
        // 切字节用 .rar 后缀
        assert!(a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("tail.rar"))));
    }

    #[test]
    fn zip_prefers_7z() {
        let tail = b"PK\x03\x04rest of the archive";
        let a = actions(tail, "x.jpg", 7265);
        assert!(first_cmd(&a).starts_with("7z x"));
        assert!(a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("tail.zip"))));
    }

    #[test]
    fn gzip_cuts_first() {
        let tail = b"\x1f\x8b\x08\x00rest";
        let a = actions(tail, "x.png", 100);
        let c = first_cmd(&a);
        assert!(c.contains("tail.gz"), "{c}");
        assert!(a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("binwalk"))));
    }

    /// 图套图：断成 Image 族，别再推 binwalk，也别再喊「签名没认出来」
    #[test]
    fn image_tail_is_not_binwalk() {
        let mut tail = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        tail.extend_from_slice(&[0u8; 64]);
        let p = sniff(&tail);
        assert_eq!(p.family, Family::Image);
        assert_eq!(p.ext, "png");
        let a = actions(&tail, "x.png", 94);
        assert!(first_cmd(&a).contains("tail.png"));
        assert!(!a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("binwalk"))));
    }

    /// base64 尾随：认出文本，并直接给解一层的命令
    #[test]
    fn text_tail_recognizes_base64() {
        let tail = b"ZmxhZ3t0aGlzX2lzX3RoZV9zZWNvbmRfbGF5ZXJfcGF5bG9hZH0=";
        let p = sniff(tail);
        assert_eq!(p.family, Family::Text);
        let a = actions(tail, "x.png", 94);
        assert!(first_cmd(&a).contains("tail.txt"));
        assert!(a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("b64decode"))));
    }

    /// 随机字节不该被当成文本
    #[test]
    fn random_is_not_text() {
        let mut tail = Vec::new();
        let mut x: u32 = 0x1234_5678;
        for _ in 0..300 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            tail.push((x >> 24) as u8);
        }
        assert_eq!(sniff(&tail).family, Family::Unknown);
    }

    /// 两个 ZIP 首尾相接：要提示 7z 只解第一个
    #[test]
    fn double_zip_warns() {
        let mut tail = b"PK\x03\x04".to_vec();
        tail.extend_from_slice(b"PK\x05\x06\x00\x00");
        tail.extend_from_slice(b"PK\x03\x04more");
        tail.extend_from_slice(b"PK\x05\x06\x00\x00");
        let a = actions(&tail, "x.png", 94);
        assert!(a.iter().any(|x| matches!(x, Action::Note { text } if text.contains("7z 只会解第一个"))));
    }

    /// 音套音：断成 Audio 族，切出来听频谱，别去解压缩包
    #[test]
    fn audio_tail_is_audio_family() {
        let mut tail = b"RIFF\x00\x10\x00\x00WAVEfmt ".to_vec();
        tail.extend_from_slice(&[0u8; 64]);
        let p = sniff(&tail);
        assert_eq!(p.family, Family::Audio);
        assert_eq!(p.ext, "wav");
        let a = actions(&tail, "x.png", 94);
        assert!(first_cmd(&a).contains("tail.wav"));
    }

    #[test]
    fn unknown_gets_binwalk() {
        let a = actions(
            b"\xde\xad\xbe\xef\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c",
            "x.png",
            10,
        );
        assert!(a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("tail.bin"))));
        assert!(a.iter().any(|x| matches!(x, Action::Command { cmd, .. } if cmd.contains("binwalk"))));
    }
}
