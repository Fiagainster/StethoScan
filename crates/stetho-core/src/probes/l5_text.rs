//! L5：文本 / 文档层。零宽、全半角、大小写、空白、base-N 冗余位。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::util;

const ZERO_WIDTH: &[char] = &[
    '\u{200b}', '\u{200c}', '\u{200d}', '\u{feff}', '\u{2060}', '\u{2061}', '\u{2062}',
    '\u{2063}', '\u{2064}', '\u{180e}',
];
const CYRILLIC_LOOKALIKE: &[char] = &[
    'а', 'е', 'о', 'р', 'с', 'у', 'х', 'А', 'Е', 'О', 'Р', 'С', 'У', 'Х',
];

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();
    let limit = d.len().min(16 << 20);
    let text = String::from_utf8_lossy(&d[..limit]).to_string();
    if text.is_empty() {
        return out;
    }

    let mut zw = 0usize;
    let mut fw = 0usize;
    let mut cy = 0usize;
    for c in text.chars() {
        if ZERO_WIDTH.contains(&c) {
            zw += 1;
        } else if ('\u{ff21}'..='\u{ff3a}').contains(&c) || ('\u{ff41}'..='\u{ff5a}').contains(&c) {
            fw += 1;
        } else if CYRILLIC_LOOKALIKE.contains(&c) {
            cy += 1;
        }
    }

    // 整个文件就是一段编码串：这跟「正文里夹了一长串」是两回事，必须分开说
    let whole_hit = match whole_encoded(ctx, &text) {
        Some(f) => {
            out.push(f);
            true
        }
        None => false,
    };

    if zw >= 8 {
        let bits = if zw >= 4000 { format!("约 {} bit ≈ {} 字节", zw, zw / 8) } else { format!("{} 个字符", zw) };
        out.push(
            Finding::new(
                "text.zero_width",
                "L5",
                Bucket::Blindspot,
                Severity::Critical,
                0.93,
                format!("发现 {} 个零宽字符", zw),
            )
            .detail(
                "零宽字符在渲染时不占位，肉眼完全看不出来。两类字符刚好能当 0 和 1，\
                 一段话就能装下整条消息。编辑器里全选也看不出来，只能靠统计。",
            )
            .ev("零宽字符数", bits)
            .act(Action::Blindspot {
                shape: "文本里混入大量 U+200B / U+200C / U+FEFF".into(),
                why: "任何文本编辑器都看不见，截图、复制粘贴到普通输入框都会被剥掉。".into(),
            })
            .act(Action::Note {
                text: "按出现顺序把两类零宽映射成 0/1，每 8 位一个字节，先看开头是不是可打印。".into(),
            }),
        );
    }

    if fw >= 8 {
        out.push(
            Finding::new(
                "text.fullwidth",
                "L5",
                Bucket::Visual,
                Severity::Critical,
                0.9,
                format!("发现 {} 个全角字母", fw),
            )
            .detail(
                "半角 e 和全角 ｅ 长得几乎一样，用它们当 0 和 1 就能在正常句子里藏比特流。\
                 有些编辑器会把全角字符标成不同颜色，一眼能看出来。",
            )
            .ev("全角字母数", format!("{}", fw))
            .act(Action::Note {
                text: "半角=0、全角=1，按顺序取比特流；在线工具 holloway.nz/steg 也能直接解。".into(),
            }),
        );
    }

    if cy >= 6 && cy as f64 / text.chars().count().max(1) as f64 > 0.002 {
        out.push(
            Finding::new(
                "text.homoglyph",
                "L5",
                Bucket::Visual,
                Severity::High,
                0.75,
                format!("发现 {} 个西里尔同形字", cy),
            )
            .detail("а/е/о 这些西里尔字母和拉丁字母长得一模一样，是经典的「看起来没错」隐写。")
            .act(Action::Command {
                cmd: format!(
                    "python -c \"import unicodedata,collections\ns=open(r'{0}',encoding='utf-8',errors='ignore').read()\nprint(collections.Counter('西里尔' if 0x400<=ord(c)<=0x4ff else ('全角' if 0xff00<=ord(c)<=0xffef else ('零宽' if ord(c) in (0x200b,0x200c,0x200d,0xfeff) else '')) for c in s))\"",
                    ctx.path.display()
                ),
                note: "统计异常字符分布".into(),
            }),
        );
    }

    // HTML 标签大小写
    let (tags, mixed) = html_tag_case(&text);
    if tags > 20 && mixed > 5 {
        out.push(
            Finding::new(
                "text.case_bitstream",
                "L5",
                Bucket::Blindspot,
                Severity::Critical,
                0.88,
                format!("{} 个标签里有 {} 个大小写不规范", tags, mixed),
            )
            .detail(
                "HTML 标签大小写不敏感，<dIv> 和 <div> 效果一样。把大写当 0、小写当 1，\
                 整个文档就是一条比特流，而浏览器渲染毫无差异。",
            )
            .ev("标签总数", format!("{}", tags))
            .ev("大小写混用", format!("{}", mixed))
            .act(Action::Blindspot {
                shape: "同一份 HTML 里标签名大小写随机".into(),
                why: "任何 HTML 工具都会归一化成小写，比特在这步就丢了。".into(),
            })
            .act(Action::Note {
                text: "正则抠出所有标签名，逐字母转 0/1，再看总位数能否被 8 整除。".into(),
            }),
        );
    }

    // 行尾空白：先判骨架像哪种「语言」（Whitespace 程序 / SNOW 字节流），再决定说多具体
    let (lines, ws_lines, tabs) = whitespace_lines(&text);
    if lines > 10 && ws_lines > lines / 2 && has_visible_text(&text) {
        if let Some(kind) = trailing_ws_program(&text) {
            let prof = ws_profile(&text);
            out.push(trailing_ws_finding(ctx, &prof, kind, lines, ws_lines, tabs));
        }
    }

    // base-N 冗余位（文本形态）
    let shape = b64_shape(&text);
    if shape.blocks > 50 && shape.padded as f64 / shape.blocks as f64 > 0.5 {
        out.push(
            Finding::new(
                "text.base_padding",
                "L5",
                Bucket::Blindspot,
                Severity::Critical,
                0.9,
                format!(
                    "{} 个独立 base64 块，{}% 带 padding",
                    shape.blocks,
                    (shape.padded as f64 / shape.blocks as f64 * 100.0) as u32
                ),
            )
            .detail(
                "每行都能单独解、行长不齐、几乎每行带 = —— 这三条同时出现，基本就是拿 base64 的补齐位当信道。\
                 直接整体解码会失败，逐块解码得到的是真文档（诱饵），真正的信息在那些「白送」的位里。",
            )
            .ev("块数", format!("{}", shape.blocks))
            .ev("带 padding", format!("{}", shape.padded))
            .ev("冗余位合计", format!("{} bit ≈ {} 字节", shape.junk_bits, shape.junk_bits / 8))
            .act(Action::Blindspot {
                shape: "每行独立可解 + 行长不齐 + 绝大多数行带 =".into(),
                why: "工具只看解出来的内容，不看 padding 里剩了什么。".into(),
            }),
        );
    }

    // 长 base64 / hex 串（整文件都是编码串时上面已经说清楚了，这里不重复）
    let runs = long_runs(&text);
    if (runs.0 > 0 || runs.1 > 0) && !whole_hit {
        let mut f = Finding::new(
            "text.encoded_run",
            "L5",
            Bucket::Visual,
            Severity::Low,
            0.8,
            format!("长编码串：base64 {} 处，hex {} 处", runs.0, runs.1),
        )
        .detail("单段长串多半是正文本身，不必过度解读；但如果它解码后立刻出现文件头，那就是载荷。");
        if !runs.2.is_empty() {
            f = f.ev("最长一段", runs.2);
        }
        f = f.act(Action::Note {
            text: "要确认的话把最长那段单独取出来解一次：解出可打印文本多半是正文，解出文件头就是载荷。多段嵌套编码用 CyberChef 的 Magic 最省事。".into(),
        });
        out.push(f);
    }

    let _ = util::human_size(0);
    out
}

fn html_tag_case(s: &str) -> (usize, usize) {    let mut tags = 0;
    let mut mixed = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
            }
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j > start {
                tags += 1;
                let name = &s[start..j];
                let has_up = name.chars().any(|c| c.is_ascii_uppercase());
                let has_low = name.chars().any(|c| c.is_ascii_lowercase());
                if has_up && has_low {
                    mixed += 1;
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    (tags, mixed)
}

fn whitespace_lines(s: &str) -> (usize, usize, usize) {
    let mut lines = 0;
    let mut ws = 0;
    let mut tabs = 0;
    for l in s.lines() {
        lines += 1;
        if l.ends_with(' ') || l.ends_with('\t') {
            ws += 1;
        }
        if l.contains('\t') {
            tabs += 1;
        }
    }
    (lines, ws, tabs)
}

// ---------------- 行尾空白骨架 ----------------

/// 行尾空白骨架判出来的「语言」。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WsKind {
    /// 变长指令流：空格/制表符/换行本身就是 Whitespace 的指令
    Whitespace,
    /// 定长字节流：SNOW 这类按 8 bit 打包、加密后铺回行尾的工具
    Snow,
    /// 有行尾空白，但形态不足以说明问题
    Unknown,
}

/// 行尾空白骨架的统计量。骨架 = 每行的行尾空白 + 换行，其余字符全部丢掉。
struct WsProfile {
    bits: usize,
    spaces: usize,
    tabs: usize,
    newlines: usize,
    ws_lines: usize,
    /// 行尾空白 1~7 个的行数（Whitespace 的一条指令通常就这么长）
    short_lines: usize,
    /// 行尾空白超过 7 个的行数
    long_lines: usize,
    min_len: usize,
    max_len: usize,
    /// 出现过的不同长度种数（>32 的合并成一类）：Whitespace 长短不一，SNOW 常见固定上限
    distinct_lens: usize,
    /// 骨架里最长的连续换行串（Whitespace 的 End 指令是 LF LF LF）
    max_nl_run: usize,
    /// 最长的那串连续换行是否落在骨架末尾（文末排版空行也会造出这个形状）
    nl_at_tail: bool,
}

/// 只保留每行的行尾空白和换行。骨架里除了空格、制表符、换行不会有别的字符——
/// 这是构造方式决定的，不是判据；真正的判据在 [`classify_ws`] 里。
fn ws_profile(s: &str) -> WsProfile {
    let mut p = WsProfile {
        bits: 0,
        spaces: 0,
        tabs: 0,
        newlines: 0,
        ws_lines: 0,
        short_lines: 0,
        long_lines: 0,
        min_len: 0,
        max_len: 0,
        distinct_lens: 0,
        max_nl_run: 0,
        nl_at_tail: false,
    };
    // 行尾空白长度 1..=32 是否出现过；>32 的归到 32 一类，够用就行
    let mut lens = [false; 33];
    let mut cur_nl = 0usize;

    let mut it = s.split('\n').peekable();
    while let Some(raw) = it.next() {
        let last = it.peek().is_none();
        // CRLF 的 \r 不属于行尾空白，先剥掉再看
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let body = line.trim_end_matches(|c| c == ' ' || c == '\t');
        let ws = &line[body.len()..];

        if !ws.is_empty() {
            let n = ws.len(); // 全是 ASCII 空格/制表符，字节数 = 字符数
            p.bits += n;
            p.spaces += ws.bytes().filter(|&b| b == b' ').count();
            p.tabs += ws.bytes().filter(|&b| b == b'\t').count();
            p.ws_lines += 1;
            if n <= 7 {
                p.short_lines += 1;
            } else {
                p.long_lines += 1;
            }
            if p.min_len == 0 || n < p.min_len {
                p.min_len = n;
            }
            if n > p.max_len {
                p.max_len = n;
            }
            let slot = n.min(32);
            if !lens[slot] {
                lens[slot] = true;
                p.distinct_lens += 1;
            }
            cur_nl = 0;
        }
        if !last {
            // 每行的分隔换行都进骨架。空行（没有行尾空白）只贡献换行，
            // 于是连续空行 = 骨架里的连续换行。
            p.newlines += 1;
            cur_nl += 1;
            if cur_nl > p.max_nl_run {
                p.max_nl_run = cur_nl;
            }
        }
    }
    // 收尾时 cur_nl 就是骨架末尾那一串连续换行的长度
    p.nl_at_tail = p.max_nl_run >= 3 && cur_nl == p.max_nl_run;
    p
}

/// 行尾空白像哪种东西。`None` = 根本没有行尾空白。
fn trailing_ws_program(s: &str) -> Option<WsKind> {
    let p = ws_profile(s);
    if p.bits == 0 {
        return None;
    }
    Some(classify_ws(&p))
}

/// 判据。空格=0、制表符=1，比特数 = 空格数 + 制表符数，换行只当指令分隔。
fn classify_ws(p: &WsProfile) -> WsKind {
    // 1) 不整除 8：Whitespace 的指令是「空白长度 + 换行」，操作数变长，
    //    没有理由刚好凑成整字节；能凑成整字节的更像 SNOW 这类按字节打包的工具。
    if p.bits % 8 != 0 && p.bits >= 32 {
        return WsKind::Whitespace;
    }
    // 2) 整除 8、空格和制表符都出现、且够 8 个字节：SNOW 的典型形状。
    //    两种空白都有，说明 0/1 是混着写进去的，而不是某处排版多打了空格。
    if p.bits % 8 == 0 && p.spaces > 0 && p.tabs > 0 && p.bits >= 64 {
        return WsKind::Snow;
    }
    // 3) 分布辅助：Whitespace 常见每行 1~7 个、长短不一；SNOW 常见固定上限。
    //    只在上两条没定论时用（位数太少，或只出现一种空白字符）。
    let varied = p.distinct_lens >= 3 && p.short_lines * 10 >= p.ws_lines * 9;
    // 4) 骨架里连续 3 个以上换行可能是 Whitespace 的 End（LF LF LF）。
    //    文末排版空行也能造出同样形状，所以只当辅助线索，报里会点明。
    let end_like = p.max_nl_run >= 3;
    if p.bits >= 32 && (varied || end_like) {
        return WsKind::Whitespace;
    }
    WsKind::Unknown
}

/// 纯空白文件（没有任何可见文本行）不报：那只是排版垃圾，不是文本隐写。
fn has_visible_text(s: &str) -> bool {
    s.split('\n').any(|l| l.chars().any(|c| !c.is_whitespace()))
}

fn trailing_ws_finding(
    ctx: &FileCtx,
    prof: &WsProfile,
    kind: WsKind,
    lines: usize,
    ws_lines: usize,
    tabs: usize,
) -> Finding {
    let lo = if prof.ws_lines > 0 { prof.min_len } else { 0 };
    let dist = format!(
        "{}~{} 个，{} 种长度；1~7 个的有 {} 行，更长的 {} 行",
        lo, prof.max_len, prof.distinct_lens, prof.short_lines, prof.long_lines
    );
    let nl = if prof.max_nl_run >= 3 {
        format!(
            "最长 {} 个{}",
            prof.max_nl_run,
            if prof.nl_at_tail {
                "（位于文末，也可能只是排版空行）"
            } else {
                ""
            }
        )
    } else {
        format!("最长 {} 个", prof.max_nl_run)
    };

    match kind {
        // 变长指令流：给生成 .ws 的命令 + 在线解释器
        WsKind::Whitespace => Finding::new(
            "text.trailing_space",
            "L5",
            Bucket::Blindspot,
            Severity::High,
            0.85,
            format!("行尾空白像一段 Whitespace 程序（{} bit，不整除 8）", prof.bits),
        )
        .detail(format!(
            "{} 行里有 {} 行带行尾空白，把这些空白按顺序拼起来只剩空格、制表符和换行——正好是 Whitespace 的指令集：空白长度是操作数，换行是指令分隔。总位数 {} 不整除 8，说明它是变长指令流而不是按字节打包的数据，SNOW 那类按 8 bit 切字节的工具解它必然出错。正常排版不会每行都留 1~7 个长短不一的行尾空白，诗歌只是掩护。",
            lines, ws_lines, prof.bits
        ))
        .ev("总位数（空格=0，制表符=1）", format!("{} bit", prof.bits))
        .ev("空格 / 制表符 / 换行", format!("{} / {} / {}", prof.spaces, prof.tabs, prof.newlines))
        .ev("行尾空白长度", dist)
        .ev("连续换行", nl)
        .ev("含制表符行", format!("{}", tabs))
        .act(Action::Command {
            cmd: format!(
                "python -c \"p=r'{path}';s=open(p,encoding='utf-8',errors='ignore').read().replace('\\r\\n','\\n').replace('\\r','\\n');skel='\\n'.join(x[len(x.rstrip(' \\t')):] for x in s.split('\\n'));i=skel.find('\\n\\n\\n');w=skel[:i+3] if i>=0 else skel;open('ws_program.ws','w',encoding='utf-8',newline='').write(w);print(len(w),'chars -> ws_program.ws')\"",
                path = ctx.path.display()
            ),
            note: "从行尾刮出骨架，按三个连续换行截到 End，写成 ws_program.ws（只读原文件）".into(),
        })
        .act(Action::Note {
            text: "把 ws_program.ws 丢进在线解释器 https://vii5ard.github.io/whitespace/ 直接跑：能跑出东西就证实它是程序，而不是排版噪音。".into(),
        }),

        // 定长字节流：口令 + snow
        WsKind::Snow => Finding::new(
            "text.trailing_space",
            "L5",
            Bucket::Blindspot,
            Severity::High,
            0.85,
            format!("行尾空白像 SNOW 编码（{} bit，正好整除 8）", prof.bits),
        )
        .detail(format!(
            "行尾空白总位数 {} 正好是 8 的倍数，空格和制表符都出现——这是 SNOW 那类工具的形状：把加密后的比特流按字节铺回每行行尾，正文本身读起来毫无异常。它要口令才能解，口令不对只会得到乱码，所以「解不出来」不等于「没有东西」。",
            prof.bits
        ))
        .ev("总位数（空格=0，制表符=1）", format!("{} bit", prof.bits))
        .ev("空格 / 制表符 / 换行", format!("{} / {} / {}", prof.spaces, prof.tabs, prof.newlines))
        .ev("行尾空白长度", dist)
        .ev("连续换行", nl)
        .ev("含制表符行", format!("{}", tabs))
        .act(Action::Command {
            cmd: format!("snow -C -p \"口令\" \"{}\"", ctx.path.display()),
            note: "需要口令。没有 snow 先去 darkside.com.au/snow 编译一个，再拿文件名、标题、题记首词这些候选逐个试".into(),
        })
        .act(Action::Note {
            text: "先按字节摊平行尾空白（空格=0，制表符=1），每 8 位一个字节；开头出现 PK / %PDF / 89 50 4E 47，口令就对了。".into(),
        }),

        // 形态不够：保持原来的泛化说法
        WsKind::Unknown => Finding::new(
            "text.trailing_space",
            "L5",
            Bucket::Blindspot,
            Severity::Medium,
            0.7,
            format!("{} / {} 行末尾带空白", ws_lines, lines),
        )
        .detail("行尾空格/制表符数量可以编码信息（SNOW 这类工具就是干这个的）。编辑器一般会自动清理，所以可疑。")
        .ev("含制表符行", format!("{}", tabs))
        .ev("总位数（空格=0，制表符=1）", format!("{} bit", prof.bits))
        .act(Action::Blindspot {
            shape: "绝大多数行以不定量空白结尾".into(),
            why: "复制粘贴、格式化都会把这些空白吃掉。".into(),
        }),
    }
}

struct Shape {
    blocks: usize,
    padded: usize,
    junk_bits: usize,
}

fn b64_shape(s: &str) -> Shape {
    let mut sh = Shape { blocks: 0, padded: 0, junk_bits: 0 };
    for line in s.lines() {
        let l = line.trim();
        if l.len() < 2 || l.len() > 200 {
            continue;
        }
        let ok = l
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
        if !ok || !l.bytes().any(|b| b == b'=') && l.len() % 4 != 0 {
            continue;
        }
        sh.blocks += 1;
        let pads = l.bytes().filter(|&b| b == b'=').count();
        if pads > 0 {
            sh.padded += 1;
            sh.junk_bits += if pads >= 2 { 4 } else { 2 };
        }
    }
    sh
}

fn long_runs(s: &str) -> (usize, usize, String) {
    let mut b64 = 0;
    let mut hexr = 0;
    let mut longest = String::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            cur.push(c);
        } else {
            if cur.len() >= 64 {
                if cur.chars().all(|c| c.is_ascii_hexdigit()) {
                    hexr += 1;
                } else {
                    b64 += 1;
                }
                if cur.len() > longest.len() {
                    longest = cur.clone();
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 64 {
        b64 += 1;
        if cur.len() > longest.len() {
            longest = cur;
        }
    }
    (b64, hexr, longest.chars().take(80).collect())
}

// ---------------- 整文件编码 ----------------

fn b64_val(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

/// 严格 base64 解码：长度 4 的倍数，`=` 只出现在末尾，末尾最多两个
fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 4 != 0 {
        return None;
    }
    let first_eq = s.iter().position(|&c| c == b'=').unwrap_or(s.len());
    if first_eq < s.len().saturating_sub(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for ch in s.chunks(4) {
        let pad = ch.iter().filter(|&&c| c == b'=').count();
        let a = b64_val(ch[0])? as u32;
        let b = b64_val(ch[1])? as u32;
        let c = if ch[2] == b'=' { 0 } else { b64_val(ch[2])? as u32 };
        let d = if ch[3] == b'=' { 0 } else { b64_val(ch[3])? as u32 };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((n >> 16) as u8);
        if pad < 2 && ch[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if pad < 1 && ch[3] != b'=' {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn only_b64(s: &[u8]) -> bool {
    s.iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
}

/// 嵌套层数探测上限。超过就报「≥ N」，不假装数得清。
/// 数值来自 rules/probes.toml 的 [text] max_layers
fn max_layers() -> usize {
    crate::rules::th().text.max_layers
}

/// 整段 base64 的嵌套层数；`None` 表示整个文件不是一段规范 base64。
/// 只数层数，不返回任何解码内容——这是分诊该给的东西。
fn b64_layers(text: &str) -> Option<usize> {
    // 正文里带「词间空格」的行不可能是整文件 base64：
    // base64 只会整行折行，不会在词之间留空格。否则一段普通英文去掉空白后
    // 全是字母数字，会被误判成「整个文件是一段 base64」。
    if text.lines().any(|l| l.trim().contains(' ')) {
        return None;
    }
    let t = strip_ws(text.as_bytes());
    if t.len() < 16 || t.len() % 4 != 0 || !only_b64(&t) {
        return None;
    }
    // 纯十六进制整文件不按 base64 处理：hex 字符集是 base64 的子集，硬解只会得到乱码。
    if t.len() % 2 == 0 && t.iter().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // 累计解出的字节数上限，防止大文件被一层层膨胀拖死
    const BUDGET: usize = 32 << 20;

    let mut cur = b64_decode(&t)?;
    if cur.is_empty() {
        return None;
    }
    let mut layers = 1usize;
    let mut total = cur.len();
    // 继续往下探的条件：解出来的还够长、还是规范 base64。
    // 长度门槛 32 是刻意的——口令/flag 这类终点一般很短，避免把明文再当 base64 解成乱码。
    while layers < max_layers() {
        let n = strip_ws(&cur);
        if n.len() < 32 || n.len() % 4 != 0 || !only_b64(&n) {
            break;
        }
        match b64_decode(&n) {
            Some(v) if !v.is_empty() && v != cur => {
                // 解出来是乱码，说明上一层其实不是 base64（比如明文刚好都由字母数字组成），
                // 必须回退，不能再加一层——否则会把单层文件报成"套了两层"。
                if util::printable_ratio(&v) < 0.6 {
                    break;
                }
                total += v.len();
                if total > BUDGET {
                    break;
                }
                cur = v;
                layers += 1;
            }
            _ => break,
        }
    }
    Some(layers)
}

fn strip_ws(b: &[u8]) -> Vec<u8> {
    b.iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

/// 整个文件（去掉空白）就是一段编码串 —— 不是「正文里夹了一长串」。
/// 判定和解码都真做，但**只报层数这一个结构事实**：不报解出来的内容，不报长度、可打印率
/// 这类内容性质——那是分析，不是分诊。解码这一步交给使用者自己跑。
fn whole_encoded(ctx: &FileCtx, text: &str) -> Option<Finding> {
    let layers = b64_layers(text)?;


    let single = format!(
        "python -c \"import base64;print(base64.b64decode(open(r'{}','rb').read()).decode('utf-8','replace'))\"",
        ctx.path.display()
    );
    let looped = format!(
        "d=$(cat \"{0}\"); while echo \"$d\" | base64 -d >/dev/null 2>&1; do d=$(echo \"$d\" | base64 -d); done; echo \"$d\"",
        ctx.path.display()
    );

    let mut f = Finding::new(
        "text.whole_encoded",
        "L5",
        Bucket::Tool,
        if layers > 1 { Severity::Critical } else { Severity::High },
        0.9,
        if layers > 1 {
            format!("整个文件是 base64，套了 {} 层", layers)
        } else {
            "整个文件就是一段 base64".to_string()
        },
    )
    .detail(if layers > 1 {
        "通篇是 base64，解一层出来还是 base64 —— 嵌套是刻意做的，只解一层看不到东西。层数只是结构特征，解到底要自己跑（命令在下面）。".to_string()
    } else {
        "去掉空白后整个文件就是一段规范 base64，没有别的正文。它是个编码容器，内容要解码之后才知道，这一步不由工具代劳。".to_string()
    })
    .ev(
        "嵌套层数",
        if layers >= max_layers() { format!("≥ {}", layers) } else { layers.to_string() },
    )
    .act(Action::Command {
        cmd: single,
        note: "解一层".into(),
    });
    if layers > 1 {
        f = f.act(Action::Command {
            cmd: looped,
            note: "在 Git Bash 里解到解不动为止（不改原文件）；没有 Git Bash 就用上面那条反复执行".into(),
        });
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_layer_with_wrapping() {
        // 64 字符换行的单层 base64 —— 曾经被误报成「套了 2 层」
        let s = base64_encode(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let wrapped: String = s
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8_lossy(c).to_string() + "\n")
            .collect();
        assert_eq!(b64_layers(&wrapped), Some(1));
    }

    /// hex 字符集是 base64 的子集，不能硬当 base64 解
    #[test]
    fn hex_is_not_base64() {
        let hex = "1f2e3d4c".repeat(20);
        assert_eq!(b64_layers(&hex), None);
    }

    #[test]
    fn plain_text_is_not_base64() {
        let t = "这是一段普通说明文字，讲的是隐写工具能看哪些方向。".repeat(10);
        assert_eq!(b64_layers(&t), None);
        assert_eq!(b64_layers("hello world, this is just a sentence."), None);
    }

    /// 真嵌套：从明文往上包 N 层
    #[test]
    fn nested_layers_counted() {
        let mut cur = b"a_short_plaintext_secret".to_vec();
        for _ in 0..20 {
            cur = base64_encode(&cur).into_bytes();
        }
        // 从明文往上包 20 次 = 20 层
        assert_eq!(b64_layers(&String::from_utf8(cur).unwrap()), Some(20));
    }

    /// 短口令不该被当成 base64 再解一层
    #[test]
    fn short_plaintext_stops() {
        assert_eq!(b64_layers(&base64_encode(b"asdfghjkl1234567890")), Some(1));
    }

    /// Whitespace 形态：60 行文字，行尾空白 1~7 个、长短不一，总 bit 不整除 8
    #[test]
    fn trailing_ws_looks_like_whitespace_program() {
        let mut s = String::new();
        let mut bits = 0usize;
        for i in 0..60 {
            s.push_str(&format!("第 {} 行是一句看着很正常的话", i));
            let n = (i % 7) + 1; // 1..=7，长短不一
            for k in 0..n {
                // 混入制表符，但整体仍是不定长指令流
                s.push(if i % 3 == 0 && k == 0 { '\t' } else { ' ' });
            }
            s.push('\n');
            bits += n;
        }
        assert_eq!(bits, 234);
        assert_ne!(bits % 8, 0, "这篇样本按设计不整除 8");
        assert_eq!(trailing_ws_program(&s), Some(WsKind::Whitespace));
    }

    /// SNOW 形态：64 行，每行一个空白，空格/制表符交替 —— 总 bit 正好是 8 的倍数
    #[test]
    fn trailing_ws_looks_like_snow_bytes() {
        let mut s = String::new();
        for i in 0..64 {
            s.push_str(&format!("verse {}", i));
            s.push(if i % 2 == 0 { ' ' } else { '\t' });
            s.push('\n');
        }
        let prof = ws_profile(&s);
        assert_eq!(prof.bits, 64);
        assert_eq!(prof.bits % 8, 0);
        assert!(prof.spaces > 0 && prof.tabs > 0);
        assert_eq!(trailing_ws_program(&s), Some(WsKind::Snow));
    }

    /// 没有行尾空白就不该返回任何类别
    #[test]
    fn no_trailing_ws_is_none() {
        let s = "普通正文，每行都干干净净收尾。\n".repeat(20);
        assert_eq!(trailing_ws_program(&s), None);
    }

    /// 位数太少（<32）不足以判成程序
    #[test]
    fn short_ws_is_unknown() {
        let mut s = String::new();
        for i in 0..11 {
            s.push_str(&format!("line {}", i));
            s.push(' ');
            s.push('\n');
        }
        s.push_str("line 11\t\n"); // 12 bit：不整除 8，但不够 32
        let prof = ws_profile(&s);
        assert_eq!(prof.bits, 12);
        assert_eq!(trailing_ws_program(&s), Some(WsKind::Unknown));
    }

    /// 纯空白文件没有可见文本行，不该报
    #[test]
    fn pure_whitespace_file_is_not_reported() {
        assert!(!has_visible_text("   \n\t\n  \n"));
        assert!(has_visible_text("诗\n  \n"));
    }

    fn base64_encode(d: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in d.chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
        }
        out
    }
}
