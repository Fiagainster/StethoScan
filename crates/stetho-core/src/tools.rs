//! 外部工具注册表：探测本机有什么，指路才有意义。
//!
//! 原则：不捆绑、不下载、不静默安装。这里只回答两个问题——
//! 本机装没装、装在哪。装法写在 README 里，路径由使用者指定。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Tool {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub paths: Vec<String>,
    /// 启动命令模板，{file} / {outdir} 由调用方替换；第一项必须是可执行文件
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub site: String,
    #[serde(default)]
    pub note: String,
    /// 自检命令。{self} 换成解析到的可执行文件，{cmd0} 换成 cmd 的第一项
    /// （脚本类工具用它跟随解释器，别写死 python）。留空只校验文件存在。
    #[serde(default)]
    pub probe: Vec<String>,
}

impl Tool {
    /// 解析出实际可执行的路径；找不到返回 None
    pub fn resolve(&self) -> Option<String> {
        for p in &self.paths {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(p.clone());
            }
            if !p.contains('/') && !p.contains('\\') {
                if let Some(found) = which(p) {
                    return Some(found);
                }
            }
        }
        None
    }

    pub fn command(&self, file: &str, outdir: &str) -> Vec<String> {
        let real = self.resolve().unwrap_or_default();
        self.cmd
            .iter()
            .map(|s| {
                s.replace("{self}", &real)
                    .replace("{file}", file)
                    .replace("{outdir}", outdir)
            })
            .collect()
    }
}

/// 子进程不弹控制台窗口。GUI 程序点一下「启动 7z」如果闪黑框，
/// 就是这里没加 CREATE_NO_WINDOW。
pub fn no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
}

/// 把用户手填的路径设为首选：反斜杠归一到正斜杠（TOML 里不用转义）、去重、插到最前。
/// 空串表示「不改」，交回原来的候选顺序。
/// 手填路径归一：反斜杠转正斜杠、合并重复斜杠（保留 UNC 的 `//` 前缀）
fn norm_slashes(raw: &str) -> String {
    let p = raw.trim().replace('\\', "/");
    let (prefix, rest) = match p.strip_prefix("//") {
        Some(r) => ("//", r),
        None => ("", p.as_str()),
    };
    let mut s = String::with_capacity(p.len());
    let mut prev = false;
    for ch in rest.chars() {
        if ch == '/' {
            if !prev {
                s.push(ch);
            }
            prev = true;
        } else {
            s.push(ch);
            prev = false;
        }
    }
    format!("{}{}", prefix, s)
}

pub fn apply_preferred_path(t: &mut Tool, raw: &str) {
    let p = raw.trim();
    if p.is_empty() {
        return;
    }
    let norm = norm_slashes(p);
    if t.paths.first().map(|x| x == &norm).unwrap_or(false) {
        return;
    }
    t.paths.retain(|x| x != &norm && x != p && norm_slashes(x) != norm);
    t.paths.insert(0, norm);
}

fn which(name: &str) -> Option<String> {
    let exts = ["", ".exe", ".bat", ".cmd"];
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for e in exts {
            let cand = dir.join(format!("{}{}", name, e));
            if cand.is_file() {
                return Some(cand.to_string_lossy().to_string());
            }
        }
    }
    None
}

const DEFAULT_TOOLS: &str = include_str!("../../../rules/tools.toml");

/// 去掉 Windows 的 \\?\ 长路径前缀，只为了显示和写盘都好看
fn clean_path(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{}", rest));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    p
}

const SAVE_HEADER: &str = "\
# StethoScan 外部工具配置（由程序保存生成）
# 改动会覆盖整个文件；字段说明见 README.md。
";

#[derive(Debug)]
pub struct Registry {
    pub tools: Vec<Tool>,
    /// id -> 名称 -> 是否找到
    pub status: Vec<(String, String, bool)>,
    /// 配置来源描述（给人看的）
    pub source: String,
    /// 配置文件真实路径；内置默认表时为 None
    pub file: Option<PathBuf>,
}

impl Registry {
    /// 把命令开头的裸工具名换成注册表里解析到的真实路径。
    ///
    /// 为什么需要：注册表知道 ffmpeg 装在 `D:/System/ffmpeg-*/bin/ffmpeg.exe`，
    /// 但它不进 PATH —— 报告里给一条 `ffmpeg -i ...`，复制粘贴就是
    /// `'ffmpeg' 不是内部或外部命令`。指路指到一半断了。
    ///
    /// 只在「PATH 里确实找不到这个命令」时才替换，能跑的就不动它。
    pub fn rewrite_command(&self, cmd: &str) -> String {
        let head_end = cmd.find(char::is_whitespace).unwrap_or(cmd.len());
        let (head, rest) = cmd.split_at(head_end);
        if head.is_empty() || head.contains('/') || head.contains('\\') || head.starts_with('"') {
            return cmd.to_string();
        }
        if which(head).is_some() {
            return cmd.to_string();
        }
        let want = head.to_ascii_lowercase();
        for t in &self.tools {
            let Some(p) = t.resolve() else { continue };
            let stem = Path::new(&p)
                .file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if stem == want {
                let shown = if p.contains(' ') { format!("\"{}\"", p) } else { p };
                return format!("{}{}", shown, rest);
            }
        }
        cmd.to_string()
    }

    /// 外部配置的搜索顺序交给 rules::find_file（三张表共用一套），
    /// 找不到任何一个才退回到编译进程序的默认表。
    fn external() -> Option<(String, PathBuf)> {
        let c = crate::rules::find_file("tools.toml")?;
        let t = std::fs::read_to_string(&c).ok()?;
        let abs = clean_path(c.canonicalize().unwrap_or_else(|_| c.clone()));
        Some((t, abs))
    }

    pub fn load() -> Self {
        let (text, file, source) = match Self::external() {
            Some((t, p)) => {
                let shown = p.display().to_string();
                (t, Some(p), shown)
            }
            None => (DEFAULT_TOOLS.to_string(), None, "内置默认表".to_string()),
        };
        let parsed: ToolFile = toml::from_str(&text).unwrap_or(ToolFile { tools: vec![] });
        let tools = parsed.tools;
        let mut status = Vec::new();
        for t in &tools {
            let ok = t.resolve().is_some();
            status.push((t.id.clone(), t.name.clone(), ok));
        }
        Self { tools, status, source, file }
    }

    /// 保存到哪个文件：先改现有配置；没有就在 exe 旁建一份，写不进去再退 %APPDATA%
    pub fn target(&self) -> PathBuf {
        if let Some(p) = &self.file {
            return p.clone();
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let p = dir.join("rules").join("tools.toml");
                if std::fs::create_dir_all(p.parent().unwrap_or(dir)).is_ok() {
                    return p;
                }
            }
        }
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("StethoScan").join("tools.toml")
    }

    /// 把当前工具表写盘，返回写入路径
    pub fn save(&self) -> std::io::Result<PathBuf> {
        let target = self.target();
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let body = toml::to_string_pretty(&ToolFile { tools: self.tools.clone() })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        // 尽量保留原文件顶部的说明注释，别把用户写的东西冲掉
        let mut out = match std::fs::read_to_string(&target) {
            Ok(old) => old.lines().take_while(|l| l.starts_with('#') || l.trim().is_empty()).collect::<Vec<_>>().join("\n"),
            Err(_) => SAVE_HEADER.trim_end().to_string(),
        };
        if out.trim().is_empty() {
            out.push_str(SAVE_HEADER.trim_end());
        }
        out.push('\n');
        out.push_str(&body);
        std::fs::write(&target, out)?;
        Ok(target)
    }

    pub fn get(&self, id: &str) -> Option<&Tool> {
        self.tools.iter().find(|t| t.id == id)
    }

    pub fn path_of(&self, id: &str) -> Option<String> {
        self.get(id).and_then(|t| t.resolve())
    }

    pub fn has(&self, id: &str) -> bool {
        self.path_of(id).is_some()
    }

    pub fn missing(&self) -> Vec<String> {
        self.status
            .iter()
            .filter(|t| !t.2)
            .map(|t| t.1.clone())
            .collect()
    }

    pub fn launch(&self, id: &str, file: &str) -> std::io::Result<()> {
        let t = self
            .get(id)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "tool not registered"))?;
        let mut argv = t.command(file, "");
        if argv.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "no cmd"));
        }
        let exe = argv.remove(0);
        let mut c = Command::new(&exe);
        c.args(&argv);
        no_window(&mut c);
        c.spawn()?;
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
struct ToolFile {
    #[serde(default)]
    tools: Vec<Tool>,
}

// ---------------- 自检 ----------------

pub struct ProbeResult {
    pub ok: bool,
    /// 一句话结论：版本号 / 报错原因
    pub line: String,
}

/// 跑一次自检。没配 probe 的工具只校验文件存在；
/// GUI 类程序（Audacity / HxD 之类）不要配 probe，否则会弹窗。
pub fn probe_tool(t: &Tool) -> ProbeResult {
    let Some(real) = t.resolve() else {
        return ProbeResult { ok: false, line: "找不到可执行文件".into() };
    };
    if t.probe.is_empty() {
        return ProbeResult { ok: true, line: format!("已定位（未自检）{}", real) };
    }
    let cmd0 = t.cmd.first().cloned().unwrap_or_default();
    let argv: Vec<String> = t
        .probe
        .iter()
        .map(|s| s.replace("{self}", &real).replace("{cmd0}", &cmd0))
        .collect();
    if argv.is_empty() {
        return ProbeResult { ok: true, line: "已定位（未自检）".into() };
    }

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    no_window(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ProbeResult { ok: false, line: format!("启动失败：{}", e) };
        }
    };

    // 3 秒超时：自检命令都该秒回，超时按卡住处理
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed().as_secs() >= 3 {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ProbeResult {
                        ok: false,
                        line: "超时（3 秒无响应，可能是 GUI 程序）".into(),
                    };
                }
                std::thread::sleep(std::time::Duration::from_millis(40));
            }
            Err(e) => {
                return ProbeResult { ok: false, line: format!("等待进程失败：{}", e) };
            }
        }
    }

    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(_) => {
            return ProbeResult { ok: true, line: format!("已定位 {}", real) };
        }
    };
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    let line = text
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(110).collect::<String>())
        .unwrap_or_default();

    let ok = out.status.success();
    if !ok {
        // 失败时第一行往往只是 "Traceback (most recent call last):"，末行才是原因
        let last = text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .last()
            .map(|l| l.chars().take(110).collect::<String>())
            .unwrap_or_default();
        return ProbeResult {
            ok: false,
            line: if last.is_empty() {
                format!("退出码 {}", out.status.code().unwrap_or(-1))
            } else {
                last
            },
        };
    }
    if line.is_empty() {
        ProbeResult { ok: true, line: "无输出（视为可用）".into() }
    } else {
        ProbeResult { ok: true, line }
    }
}

/// 打开资源管理器定位文件
pub fn reveal(path: &Path) -> std::io::Result<()> {
    let mut c = Command::new("explorer");
    c.arg(format!("/select,{}", path.display()));
    no_window(&mut c);
    c.spawn()?;
    Ok(())
}

/// 打开一个目录
pub fn open_dir(path: &Path) -> std::io::Result<()> {
    let mut c = Command::new("explorer");
    c.arg(path);
    no_window(&mut c);
    c.spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 存盘再读回来：字段不能丢，probe 必须还在
    #[test]
    fn save_and_reload_roundtrip() {
        let dir = std::env::temp_dir().join("stethoscan_rules_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("tools.toml");

        let mut reg = Registry::load();
        reg.file = Some(f.clone());
        let n = reg.tools.len();
        let probes = reg.tools.iter().filter(|t| !t.probe.is_empty()).count();
        assert!(n > 0, "默认表不该是空的");

        let written = reg.save().expect("save failed");
        assert_eq!(written, f);

        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains("[[tools]]"));
        assert!(text.contains("probe"));

        std::env::set_var("STETHOSCAN_RULES", &f);
        let again = Registry::load();
        assert_eq!(again.tools.len(), n, "工具条数对不上");
        assert_eq!(
            again.tools.iter().filter(|t| !t.probe.is_empty()).count(),
            probes,
            "probe 丢了"
        );
        assert!(again.tools.iter().any(|t| t.id == "exiftool"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 手填路径：归一反斜杠、去重、置顶、空串不动
    #[test]
    fn preferred_path_normalizes() {
        let mut t = Tool {
            id: "x".into(),
            name: "x".into(),
            paths: vec!["a.exe".into(), "b.exe".into()],
            cmd: vec![],
            site: String::new(),
            note: String::new(),
            probe: vec![],
        };
        apply_preferred_path(&mut t, r"D://Tools//ffmpeg.exe");
        assert_eq!(t.paths[0], "D:/Tools/ffmpeg.exe");
        assert_eq!(t.paths.len(), 3);

        // 再填一次同样的路径，不该重复插入
        apply_preferred_path(&mut t, "D:/Tools/ffmpeg.exe");
        assert_eq!(t.paths.len(), 3);

        // 指定一个已在列表里的候选，应该被提到最前而不是新增
        apply_preferred_path(&mut t, "b.exe");
        assert_eq!(t.paths[0], "b.exe");
        assert_eq!(t.paths.len(), 3);

        // 空串表示不改
        apply_preferred_path(&mut t, "   ");
        assert_eq!(t.paths[0], "b.exe");
    }

    /// 路径解析：绝对路径命中、命令名走 PATH
    #[test]
    fn resolve_both_ways() {
        let t = Tool {
            id: "x".into(),
            name: "x".into(),
            paths: vec!["C:/no/such/file.exe".into(), "cmd".into()],
            cmd: vec![],
            site: String::new(),
            note: String::new(),
            probe: vec![],
        };
        assert!(t.resolve().is_some(), "应当能在 PATH 里找到 cmd");
    }

    /// 装了但没进 PATH 的工具（ffmpeg 最典型）：命令开头的裸名要换成真实路径
    #[test]
    fn rewrite_command_uses_registry_path() {
        // 在 target 下造一个真实存在的假 exe，模拟「装了、但不在 PATH」
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("testtmp");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("zzfakeffmpeg.exe");
        std::fs::write(&exe, b"fake").unwrap();

        let reg = Registry {
            tools: vec![Tool {
                id: "ffmpeg".into(),
                name: "FFmpeg".into(),
                paths: vec![exe.to_string_lossy().replace('\\', "/")],
                cmd: vec![],
                site: String::new(),
                note: String::new(),
                probe: vec![],
            }],
            status: vec![],
            source: "test".into(),
            file: None,
        };

        let out = reg.rewrite_command("zzfakeffmpeg -i a.mp4 out.wav");
        assert!(
            out.starts_with(&exe.to_string_lossy().to_string().replace('\\', "/")),
            "裸工具名应换成注册表里的路径，实际：{}",
            out
        );
        assert!(out.ends_with(" -i a.mp4 out.wav"), "参数部分不能动");
    }

    /// 带路径的命令和 PATH 里已有的命令都不该被改写
    #[test]
    fn rewrite_command_leaves_good_commands_alone() {
        let reg = Registry {
            tools: vec![],
            status: vec![],
            source: "test".into(),
            file: None,
        };
        let cmd = r#""C:/Program Files/x/x.exe" -i a"#;
        assert_eq!(reg.rewrite_command(cmd), cmd, "已经是全路径的命令不动");
        let cmd2 = "cmd /c echo hi"; // cmd 一定在 PATH 里
        assert_eq!(reg.rewrite_command(cmd2), cmd2, "PATH 里能找到的命令不动");
    }
}
