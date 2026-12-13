//! L3：音频。不自己画频谱，只判断值不值得开工具。

use crate::ctx::{FileCtx, Rgb};
use crate::model::{Action, Bucket, Finding, Severity};
use crate::probes::l1_media::{strip_audio_cmd, wav_info, wav_is_pcm};
use crate::util;

pub fn run(ctx: &FileCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    let d = ctx.bytes();

    // WAV 样本 LSB 卡方。只在真 PCM 上算：压缩流（AAC/MP3 塞在 WAV 里）
    // 的字节分布本来就近随机，算出来的 p 值没有任何意义。
    if let Some(info) = wav_info(d) {
        if wav_is_pcm(info.tag) && (info.bits == 8 || info.bits == 16) {
            let step = (info.bits / 8) as usize;
            let start = info.data_off;
            let end = (info.data_off + info.data_len).min(d.len());
            if end > start + 4096 {
                let vals: Vec<u8> = (start..end)
                    .step_by(step.max(1) * info.channels.max(1) as usize)
                    .map(|i| d[i])
                    .collect();
                if vals.len() > 10_000 {
                    let (p, chi) = util::lsb_chi_square(&vals);
                    if p > 0.98 {
                        out.push(
                            Finding::new(
                                "audio.lsb_chisq",
                                "L3",
                                Bucket::Tool,
                                Severity::Medium,
                                0.6,
                                format!("WAV 样本 LSB 分布异常平（p={:.3}）", p),
                            )
                            .statistical()
                            .detail(
                                "steghide 往 WAV 里塞东西时会用加密比特替换样本最低位，分布就被拉平了。\
                                 但自然录音的最低位也接近随机，这条只能作为线索，不能单独下结论。",
                            )
                            .ev("采样数", format!("{}", vals.len()))
                            .ev("p 值", format!("{:.4}", p))
                            .ev("卡方", format!("{:.1}", chi))
                            .act(Action::Command {
                                cmd: format!("D:/SecurityTools/steghide/steghide.exe info \"{}\"", ctx.path.display()),
                                note: "steghide 自己会告诉你有没有嵌入数据（不需要口令）".into(),
                            })
                            .act(Action::Command {
                                cmd: format!("steghide extract -sf \"{}\"", ctx.path.display()),
                                note: "试空口令".into(),
                            }),
                        );
                    }
                }
            }
        }
    }

    // 视频里的音轨：先剥出来，再走音频四件事
    if matches!(ctx.fmt_ext.as_str(), "mp4" | "avi" | "mkv") {
        // 有损音轨（AAC/AC-3/Opus…）不能 copy 进 WAV：
        // ffmpeg 会照写不误、退出码 0，产出 fmt 标签 0x00FF 的「假 WAV」，
        // 之后 Audacity / Sonic Visualiser 一律打不开。所以命令要按编码分派。
        let (strip_cmd, codec_name, is_pcm) = strip_audio_cmd(&ctx.path.display().to_string(), d);
        let strip_note = if is_pcm {
            "PCM 音轨：copy 到 WAV 无损，可以直接分析".to_string()
        } else {
            format!(
                "音轨是 {}：必须转成 PCM。`-acodec copy out.wav` 会成功退出、生成一个 fmt 标签 0x00FF 的假 WAV，打不开",
                codec_name
            )
        };

        let mut f = Finding::new(
            "video.audio_track",
            "L4",
            Bucket::Visual,
            Severity::High,
            0.9,
            "视频带音轨：先剥音轨看频谱".to_string(),
        )
        .detail(
            "视频题目十有八九不在画面里。把音轨单独剥出来再按音频四件事走一遍，成本比逐帧分析低得多。\
             注意剥音轨的命令不是固定的：PCM 轨可以直接 copy，有损轨必须先转码。",
        )
        .ev("音轨编码", codec_name.clone())
        .act(Action::Command { cmd: strip_cmd, note: strip_note })
        .act(Action::Command {
            cmd: format!(
                "ffmpeg -i \"{}\" -lavfi showspectrumpic=s=1600x900 spec.png",
                ctx.path.display()
            ),
            note: "直接出频谱图，先看一眼".into(),
        })
        .act(Action::Steps {
            tool: "audacity".into(),
            steps: vec![
                "① 频谱图看有没有写字".into(),
                "② 效果 → 特殊 → 反向，再听一遍".into(),
                "③ 效果 → 音高和节奏 → 滑动拉伸".into(),
            ],
        });
        if !is_pcm {
            f = f.act(Action::Note {
                text: format!(
                    "{} 不是 PCM。别用 `-acodec copy` 加 .wav 后缀：那会得到一个「RIFF 头 + 压缩流」的假 WAV。",
                    codec_name
                ),
            });
        }
        out.push(f);
    }

    // 音频必做四件事：这类结论只在人耳/人眼里
    if matches!(ctx.fmt_ext.as_str(), "wav" | "mp3" | "flac" | "ogg" | "m4a") {
        out.push(
            Finding::new(
                "audio.manual_checks",
                "L3",
                Bucket::Visual,
                Severity::Info,
                0.99,
                "音频四件事：先听节奏、频谱图、倒放、变速变调",
            )
            .detail(
                "自动化在这一层帮不上忙——结论只在耳朵和眼睛里。第一步别急着看频谱：\
                 整段是规律的滴答声、长短音、滴滴答答，那多半就是摩斯，短音=点、长音=划，\
                 短间隔分字母、长间隔分词。听不出来再按后面三步走。",
            )
            .act(Action::Launch {
                tool: "audacity".into(),
                args: vec![],
                hint: "用 Audacity 打开".into(),
            })
            .act(Action::Command {
                cmd: format!(
                    "ffmpeg -hide_banner -i \"{}\" -af \"silencedetect=noise=-40dB:d=0.05\" -f null -",
                    ctx.path.display()
                ),
                note: "把所有有声/静音边界打出来：短的间隔是点划间隔，长的（≥0.3s）是字母或词的分隔，照着波形转成 . 和 -"
                    .into(),
            })
            .act(Action::Steps {
                tool: "audacity".into(),
                steps: vec![
                    "① 整段播放一遍：滴滴答答的长短音 → 摩斯，先按节奏记点划".into(),
                    "② 轨道左侧点箭头 → 频谱图（Spectrogram），看有没有写字或规则亮点".into(),
                    "③ 效果 → 特殊 → 反向，再听一遍".into(),
                    "④ 效果 → 音高和节奏 → 滑动拉伸，边听边降".into(),
                ],
            })
            .act(Action::Command {
                cmd: format!(
                    "ffmpeg -i \"{}\" -lavfi showspectrumpic=s=1600x900 spec.png",
                    ctx.path.display()
                ),
                note: "要出图存档时用这个（需 ffmpeg）".into(),
            }),
        );
    }

    out
}

/// 视频抽帧后，用同一套像素逻辑再过一遍
pub fn frame_hint(ctx: &FileCtx, _img: &Rgb) -> Option<Finding> {
    if !matches!(ctx.fmt_ext.as_str(), "mp4" | "avi" | "mkv") {
        return None;
    }
    Some(
        Finding::new(
            "video.frame_lsb",
            "L4",
            Bucket::Visual,
            Severity::Info,
            0.9,
            "逐帧位平面也是常见方向",
        )
        .detail("视频容器层没线索时，抽帧后按图片处理。")
        .act(Action::Command {
            cmd: format!(
                "ffmpeg -i \"{}\" -vf \"select='not(mod(n\\,30))'\" -vsync 0 frame_%03d.png",
                ctx.path.display()
            ),
            note: "每 30 帧抽一张".into(),
        }),
    )
}
