//! 输入上下文：内存映射、格式判定、解码缓存。

use crate::util;
use memmap2::Mmap;
use std::fs::File;
use std::ops::Deref;
use std::path::{Path, PathBuf};

pub enum Bytes {
    Owned(Vec<u8>),
    Mapped(Mmap),
}

impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Bytes::Owned(v) => v,
            Bytes::Mapped(m) => m,
        }
    }
}

/// 解码后的 RGB 位图（统一成 RGB8，丢掉 alpha）
#[derive(Clone)]
pub struct Rgb {
    pub w: usize,
    pub h: usize,
    /// 长度 = w*h*3
    pub px: Vec<u8>,
}

impl Rgb {
    #[inline]
    pub fn at(&self, x: usize, y: usize, c: usize) -> u8 {
        self.px[(y * self.w + x) * 3 + c]
    }
}

pub struct FileCtx {
    pub path: PathBuf,
    pub data: Bytes,
    pub size: u64,
    pub ext: String,
    /// 实际格式名（大写），如 PNG
    pub format: String,
    /// 实际格式对应的规范扩展名
    pub fmt_ext: String,
    pub img: Option<Rgb>,
    /// 大文件降级标记
    pub degraded: bool,
    pub degraded_reason: String,
}

impl FileCtx {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let f = File::open(path)?;
        let size = f.metadata()?.len();
        let data = if size == 0 {
            Bytes::Owned(Vec::new())
        } else {
            match unsafe { Mmap::map(&f) } {
                Ok(m) => Bytes::Mapped(m),
                Err(_) => Bytes::Owned(std::fs::read(path)?),
            }
        };
        let (format, fmt_ext) = util::detect_format(&data);
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        Ok(Self {
            path: path.to_path_buf(),
            data,
            size,
            ext,
            format,
            fmt_ext,
            img: None,
            degraded: false,
            degraded_reason: String::new(),
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn is_image(&self) -> bool {
        matches!(
            self.fmt_ext.as_str(),
            "png" | "jpg" | "gif" | "bmp" | "tiff" | "webp"
        )
    }

    /// 解码一次，像素探针共用
    pub fn decode(&mut self) {
        if self.img.is_some() || !self.is_image() {
            return;
        }
        let Ok(dynimg) = image::load_from_memory(&self.data) else {
            return;
        };
        let rgb = dynimg.to_rgb8();
        let (w, h) = (rgb.width() as usize, rgb.height() as usize);
        self.img = Some(Rgb { w, h, px: rgb.into_raw() });
    }

    pub fn file_name(&self) -> String {
        self.path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| self.path.display().to_string())
    }
}

/// 把字节偏移格式化成 0xXXXX (十进制)
pub fn off_str(o: u64) -> String {
    format!("0x{:X} ({})", o, o)
}
