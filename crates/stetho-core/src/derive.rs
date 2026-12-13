//! 派生视图：把「换一种方式看同一个文件」的产物落到磁盘。
//!
//! 这不是提取载荷。位平面、频谱图、倒放/变速音频，都是同一份数据的另一种呈现，
//! 目的是让眼睛和耳朵能判断 —— 隐写里很大一部分结论只存在于人的视觉/听觉里。
//!
//! 两条规矩：
//!   1. 只写到指定目录，不改原文件；
//!   2. 生成失败要说清为什么（缺 ffmpeg、音轨不是 PCM 等），不静默。

use crate::ctx::FileCtx;
use crate::tools::Registry;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct Derived {
    pub path: PathBuf,
    pub what: String,
}

/// 默认输出目录：`<文件所在目录>/<文件名>_stetho/`
pub fn default_outdir(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "stetho".into());
    path.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{}_stetho", stem))
}

pub fn ensure_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// 位平面：R/G/B × bit0/bit1 各写一张灰度 PNG
pub fn planes(ctx: &FileCtx, outdir: &Path) -> Vec<Derived> {
    let mut out = Vec::new();
    let Some(img) = &ctx.img else { return out };
    if ensure_dir(outdir).is_err() {
        return out;
    }
    let names = ["R", "G", "B"];
    for c in 0..3usize {
        for p in 0..2u8 {
            let mut buf = Vec::with_capacity(img.w * img.h);
            for y in 0..img.h {
                for x in 0..img.w {
                    buf.push(if (img.at(x, y, c) >> p) & 1 == 1 { 255 } else { 0 });
                }
            }
            let file = outdir.join(format!("plane_{}_bit{}.png", names[c], p));
            if image::save_buffer(&file, &buf, img.w as u32, img.h as u32, image::ColorType::L8).is_ok() {
                out.push(Derived { path: file, what: format!("{} bit{} 位平面", names[c], p) });
            }
        }
    }
    out
}

/// 音频派生：频谱图 + 倒放 + 减速 + 减速倒放
pub fn audio(ctx: &FileCtx, outdir: &Path) -> (Vec<Derived>, Vec<String>) {
    let mut out = Vec::new();
    let mut errs = Vec::new();
    let ext = ctx.fmt_ext.as_str();
    let is_audio = matches!(ext, "wav" | "mp3" | "flac" | "ogg" | "m4a" | "aiff");
    let is_video = matches!(ext, "mp4" | "avi" | "mkv");
    if !is_audio && !is_video {
        return (out, errs);
    }
    let reg = Registry::load();
    let Some(ff) = reg.path_of("ffmpeg") else {
        errs.push("没找到 ffmpeg：频谱图和倒放/变速都靠它。装好后重跑（stethoscan-cli --tools 看状态）。".into());
        return (out, errs);
    };
    if ensure_dir(outdir).is_err() {
        return (out, errs);
    }
    let input = ctx.path.to_string_lossy().to_string();

    // 视频先剥音轨，后面的派生都基于剥出来的 PCM：视频里的 AAC 直接变速会得到假 WAV
    let mut base = input.clone();
    let mut base_is_temp = false;
    if is_video {
        let wav = outdir.join("audio.wav");
        let mut cmd = Command::new(&ff);
        cmd.args(["-hide_banner", "-loglevel", "error", "-y", "-i", &input, "-vn", "-c:a", "pcm_s16le", "-ar", "44100"])
            .arg(&wav)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        crate::tools::no_window(&mut cmd);
        match cmd.output() {
            Ok(o) if o.status.success() => {
                base = wav.to_string_lossy().to_string();
                base_is_temp = true;
                out.push(Derived { path: wav, what: "剥出来的音轨（PCM）".into() });
            }
            Ok(o) => errs.push(format!("剥音轨失败：{}", String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or(""))),
            Err(e) => errs.push(format!("ffmpeg 启动失败：{}", e)),
        }
    }
    if base_is_temp && out.is_empty() {
        return (out, errs);
    }

    let jobs: [(&str, String, &str); 4] = [
        (
            "spec.png",
            format!("showspectrumpic=s=1600x900"),
            "频谱图（看有没有写字）",
        ),
        ("rev.wav", "areverse".to_string(), "倒放"),
        ("slow.wav", "atempo=0.55".to_string(), "减速 0.55×"),
        (
            "slow_rev.wav",
            "atempo=0.55,areverse".to_string(),
            "减速 + 倒放",
        ),
    ];
    for (name, filter, what) in jobs {
        let dst = outdir.join(name);
        let mut cmd = Command::new(&ff);
        cmd.args(["-hide_banner", "-loglevel", "error", "-y", "-i", &base]);
        if name.ends_with(".png") {
            cmd.args(["-lavfi", &filter]);
        } else {
            cmd.args(["-af", &filter, "-c:a", "pcm_s16le"]);
        }
        cmd.arg(&dst).stdout(Stdio::null()).stderr(Stdio::piped());
        crate::tools::no_window(&mut cmd);
        match cmd.output() {
            Ok(o) if o.status.success() => out.push(Derived { path: dst, what: what.into() }),
            Ok(o) => errs.push(format!(
                "{} 生成失败：{}",
                what,
                String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or("").trim()
            )),
            Err(e) => errs.push(format!("{} 启动失败：{}", what, e)),
        }
    }
    (out, errs)
}

/// 一次性把所有能生成的都生成
pub fn all(ctx: &FileCtx, outdir: &Path) -> (Vec<Derived>, Vec<String>) {
    let mut d = planes(ctx, outdir);
    let (a, e) = audio(ctx, outdir);
    d.extend(a);
    (d, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_outdir_is_sibling_dir() {
        let p = Path::new(r"D:\samples\a.png");
        let o = default_outdir(p);
        assert!(o.ends_with("a_stetho"));
    }
}
