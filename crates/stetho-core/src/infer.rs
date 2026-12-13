//! 推理层：把两条各自成立的证据连成一句人话。
//!
//! 单个探针只会说「头是假的」和「0x183F2 处有个 PDF 签名」。这两条并排放着，人还得自己
//! 想通「那么前 99314 字节就是裸密文」。这一步是笔记里最花时间的地方，也正是机器最该替
//! 人做的：不增加新事实，只把已有事实连起来。
//!
//! 规则刻意写得少而准：只在两条证据都成立、且连接关系能算出来的时候才报。

use crate::ctx::FileCtx;
use crate::model::{Action, Bucket, Finding, Severity};
use crate::util;

pub fn run(ctx: &FileCtx, findings: &mut Vec<Finding>) {
    let has = |id: &str| findings.iter().any(|f| f.id == id);
    let d = ctx.bytes();

    // 假头 + 内嵌真文件 → 中间那段是裸数据（多半是密文）
    if has("file.fake_header") {
        let first = util::find_embedded(d, 24).into_iter().find(|(off, _, _)| *off >= 16);
        if let Some((abs, name, _)) = first {
            let seg = abs;
            if seg > 64 && seg < d.len() {
                let block_ok = seg % 16 == 0;
                let tail = d[seg..].len();
                let mut f = Finding::new(
                    "infer.cipher_then_file",
                    "L0",
                    Bucket::Blindspot,
                    Severity::Critical,
                    0.9,
                    format!(
                        "前 {} 字节像是裸数据，偏移 0x{:X} 起才是真正的 {}",
                        util::human_size(seg as u64),
                        abs,
                        name
                    ),
                )
                .detail(format!(
                    "头部是伪造的（%PDF- 后面直接跟 0x00），所以所有按格式解析的工具都会在这里\
                     失败 —— 而真正能打开的文件被扔在偏移 0x{:X}（{} 字节之后）。\
                     中间这 {} 字节没有格式头，{}{}",
                    abs,
                    util::human_size(seg as u64),
                    util::human_size(seg as u64),
                    if block_ok { "长度正好是 16 的倍数 —— " } else { "" },
                    if block_ok {
                        "AES/CBC 这类分组密码的典型形态。"
                    } else {
                        "更像是 XOR / 流密码，或者被截断过。"
                    }
                ))
                .ev("真实文件偏移", format!("0x{:X}（{}）", abs, abs))
                .ev("真实文件类型", name.to_string())
                .ev("可疑区间", format!("0 .. 0x{:X}", abs))
                .ev("区间长度", format!("{} 字节{}", seg, if block_ok { "（16 的倍数）" } else { "" }))
                .ev("之后还有", format!("{} 字节", tail))
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"from Crypto.Cipher import AES;d=open(r'{0}','rb').read();p=AES.new(b'<KEY>',AES.MODE_CBC,bytes.fromhex('<IV>')).decrypt(d[:{1}]);open('plain.bin','wb').write(p[:-p[-1]])\"",
                        ctx.path.display(),
                        seg
                    ),
                    note: "把 <KEY>/<IV> 换成题目给的参数：解出来通常是图片/PDF/压缩包".into(),
                })
                .act(Action::Note {
                    text: "IV 不一定在题面里：密文紧跟在某个 16 字节头部之后时，那 16 字节本身就常被当作 IV（自引用 IV）。\
                          另外注意：只解一个分组、或者从错的偏移开始，都会得到「前半句通、后半句乱码」——所以要以文件头对不对为准。"
                        .into(),
                })
                .act(Action::Command {
                    cmd: format!(
                        "python -c \"d=open(r'{0}','rb').read();open('cipher.bin','wb').write(d[:{1}]);open('decoy.'+'{2}','wb').write(d[{1}:]);print('split ok')\"",
                        ctx.path.display(),
                        seg,
                        name.to_lowercase()
                    ),
                    note: "先切开：密文一段、诱饵文件一段（诱饵能正常打开，用于确认切点对不对）".into(),
                });
                f = f.act(Action::Blindspot {
                    shape: "文件头合法，但结构在第 N 字节就断了，真文件在后面".into(),
                    why: "所有按魔数判类型的工具都只看头 4~8 字节，后面那段永远不会被打开。".into(),
                });
                findings.push(f);
            }
        }
    }
}
