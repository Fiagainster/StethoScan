#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! StethoScan —— 隐写前置分诊（GUI）
//!
//! 视觉原则：只有一档底色、一档面板色、一条发丝线、一个强调色。
//! 层级靠字号与灰度，不靠色块和描边。

use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use stetho_core::model::{Action, Bucket, Finding, Report};
use stetho_core::tools::{self, ProbeResult, Registry, Tool};
use stetho_core::{analyze, report, util};

// ── 色板 ────────────────────────────────────────────────
const BG: egui::Color32 = egui::Color32::from_rgb(15, 16, 19);
const PANEL: egui::Color32 = egui::Color32::from_rgb(18, 19, 23);
const SEL: egui::Color32 = egui::Color32::from_rgb(26, 28, 34);
const HOVER: egui::Color32 = egui::Color32::from_rgb(21, 23, 28);
const HAIR: egui::Color32 = egui::Color32::from_rgb(32, 34, 40);
const CODE: egui::Color32 = egui::Color32::from_rgb(22, 24, 29);

const T1: egui::Color32 = egui::Color32::from_rgb(230, 232, 236);
const T2: egui::Color32 = egui::Color32::from_rgb(147, 152, 162);
const T3: egui::Color32 = egui::Color32::from_rgb(99, 104, 114);

const ACCENT: egui::Color32 = egui::Color32::from_rgb(216, 171, 94);
const BAD: egui::Color32 = egui::Color32::from_rgb(198, 118, 108);

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 730.0])
        .with_min_inner_size([860.0, 560.0]);
    if let Some(icon) = make_icon() {
        viewport = viewport.with_icon(icon);
    }
    eframe::run_native(
        "StethoScan",
        eframe::NativeOptions {
            viewport,
            persist_window: false,
            ..Default::default()
        },
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(App::new(cc)))
        }),
    )
}

fn make_icon() -> Option<egui::IconData> {
    let n = 64usize;
    let mut rgba = vec![0u8; n * n * 4];
    for y in 0..n {
        for x in 0..n {
            let i = (y * n + x) * 4;
            let dx = x as f32 - 26.0;
            let dy = y as f32 - 26.0;
            let d = (dx * dx + dy * dy).sqrt();
            let ring = (d - 15.0).abs() < 3.5;
            let hx = x as f32 - 37.0;
            let hy = y as f32 - 37.0;
            let handle = hx > -1.0 && hy > -1.0 && (hx - hy).abs() < 4.5 && hx < 19.0;
            let (r, g, b) = if ring || handle {
                (216, 171, 94)
            } else {
                (18, 19, 23)
            };
            rgba[i] = r;
            rgba[i + 1] = g;
            rgba[i + 2] = b;
            rgba[i + 3] = 255;
        }
    }
    Some(egui::IconData { rgba, width: n as u32, height: n as u32 })
}

enum Ev {
    Pick,
    Export,
    Reveal,
    Launch(String),
    Copy(String),
    Open(String),
    Settings,
    /// 题面提示改过，带提示重跑
    Rehint,
    /// 生成位平面 / 频谱 / 倒放等派生视图
    Derive,
}

struct App {
    report: Option<Report>,
    textures: Vec<(String, egui::TextureHandle)>,
    selected: usize,
    status: String,
    pending: Option<Receiver<Result<Report, String>>>,
    registry: Registry,
    last_file: Option<PathBuf>,
    show_excluded: bool,
    /// 题面提示（可选）：把题目描述粘进来，工具会按关键词给算法候选
    hint: String,
    // ── 设置面板 ──
    show_settings: bool,
    draft: Vec<Tool>,
    path_edit: Vec<String>,
    probe_msg: Vec<Option<(bool, String)>>,
    probe_busy: Vec<bool>,
    probe_rx: Option<Receiver<(usize, ProbeResult)>>,
    settings_msg: String,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        setup_style(&cc.egui_ctx);
        let mut app = Self {
            report: None,
            textures: Vec::new(),
            selected: 0,
            status: String::new(),
            pending: None,
            registry: Registry::load(),
            last_file: None,
            show_excluded: false,
            hint: String::new(),
            show_settings: false,
            draft: Vec::new(),
            path_edit: Vec::new(),
            probe_msg: Vec::new(),
            probe_busy: Vec::new(),
            probe_rx: None,
            settings_msg: String::new(),
        };
        if let Some(arg) = std::env::args().nth(1) {
            if arg == "--settings" {
                // 双击快捷方式也能直接进设置，专门用来配工具
                app.open_settings();
            } else {
                let p = PathBuf::from(arg);
                if p.is_file() {
                    app.start(p, &cc.egui_ctx);
                }
            }
        }
        app
    }

    fn start(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.status = "分析中".into();
        self.last_file = Some(path.clone());
        self.report = None;
        self.textures.clear();
        self.selected = 0;
        let (tx, rx) = channel();
        self.pending = Some(rx);
        let c = ctx.clone();
        let hint = self.hint.trim().to_string();
        std::thread::spawn(move || {
            let r = if hint.is_empty() {
                analyze(&path)
            } else {
                stetho_core::analyze_with_hint(&path, &hint)
            };
            let _ = tx.send(r);
            c.request_repaint();
        });
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.pending else { return };
        match rx.try_recv() {
            Ok(Ok(rep)) => {
                self.status = format!("{} 项命中 · {} ms", rep.findings.len(), rep.elapsed_ms);
                self.textures = rep
                    .previews
                    .iter()
                    .map(|p| {
                        let mut rgb = Vec::with_capacity(p.gray.len() * 3);
                        for &g in &p.gray {
                            rgb.extend_from_slice(&[g, g, g]);
                        }
                        let img = egui::ColorImage::from_rgb([p.w as usize, p.h as usize], &rgb);
                        let h = ctx.load_texture(
                            format!("prev-{}", p.name),
                            img,
                            egui::TextureOptions::NEAREST,
                        );
                        (p.name.clone(), h)
                    })
                    .collect();
                self.report = Some(rep);
                self.pending = None;
            }
            Ok(Err(e)) => {
                self.status = format!("失败：{}", e);
                self.pending = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
            Err(_) => self.pending = None,
        }
    }

    fn handle(&mut self, ev: Ev, ctx: &egui::Context) {
        match ev {
            Ev::Pick => {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    self.start(p, ctx);
                }
            }
            Ev::Export => {
                if let Some(r) = &self.report {
                    let default = self
                        .last_file
                        .as_ref()
                        .and_then(|p| p.file_stem())
                        .map(|s| format!("{}-分诊.md", s.to_string_lossy()))
                        .unwrap_or_else(|| "分诊报告.md".to_string());
                    if let Some(out) = rfd::FileDialog::new().set_file_name(default).save_file() {
                        if std::fs::write(&out, report::to_markdown(r)).is_ok() {
                            self.status = format!("已导出 {}", out.display());
                        }
                    }
                }
            }
            Ev::Reveal => {
                if let Some(p) = &self.last_file {
                    let _ = tools::reveal(p);
                }
            }
            Ev::Launch(id) => {
                if let Some(p) = &self.last_file {
                    if let Err(e) = self.registry.launch(&id, &p.to_string_lossy()) {
                        self.status = format!("启动失败：{}", e);
                    }
                }
            }
            Ev::Copy(s) => {
                ctx.copy_text(s);
                self.status = "已复制".into();
            }
            Ev::Settings => self.open_settings(),
            Ev::Rehint => {
                if let Some(p) = self.last_file.clone() {
                    self.start(p, ctx);
                }
            }
            Ev::Derive => {
                if let Some(p) = self.last_file.clone() {
                    let dir = stetho_core::derive::default_outdir(&p);
                    match stetho_core::ctx::FileCtx::open(&p) {
                        Ok(mut c) => {
                            c.decode();
                            let (items, errs) = stetho_core::derive::all(&c, &dir);
                            self.status = if items.is_empty() {
                                format!(
                                    "没有可生成的派生视图{}",
                                    errs.first().map(|e| format!("：{}", e)).unwrap_or_default()
                                )
                            } else {
                                format!("派生 {} 个文件 → {}", items.len(), dir.display())
                            };
                            if !items.is_empty() {
                                let _ = tools::reveal(&dir);
                            }
                        }
                        Err(e) => self.status = format!("派生失败：{}", e),
                    }
                }
            }
            Ev::Open(url) => {
                let mut c = std::process::Command::new("cmd");
                c.args(["/C", "start", "", &url]);
                tools::no_window(&mut c);
                let _ = c.spawn();
            }
        }
    }
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for path in [
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/Deng.ttf",
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simsun.ttc",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(bytes).into());
            if let Some(f) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                f.insert(0, "cjk".to_owned());
            }
            if let Some(f) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                f.push("cjk".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn setup_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.extreme_bg_color = CODE;
    v.faint_bg_color = PANEL;
    v.override_text_color = Some(T1);
    v.selection.bg_fill = egui::Color32::from_rgb(52, 44, 30);
    v.selection.stroke = egui::Stroke::new(1.0_f32, ACCENT);

    // 一律去掉描边与底色，只留 hover 反馈——这是"简洁"的关键
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.bg_stroke = egui::Stroke::NONE;
        w.bg_fill = egui::Color32::TRANSPARENT;
        w.weak_bg_fill = egui::Color32::TRANSPARENT;
        w.rounding = egui::Rounding::ZERO;
    }
    v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, T2);
    v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, T2);
    v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0_f32, T1);
    v.widgets.hovered.weak_bg_fill = HOVER;
    v.widgets.active.fg_stroke = egui::Stroke::new(1.0_f32, T1);
    v.widgets.active.weak_bg_fill = SEL;

    style.visuals = v;
    style.spacing.item_spacing = egui::vec2(7.0, 5.0);
    style.spacing.button_padding = egui::vec2(5.0, 2.0);
    style.spacing.scroll = egui::style::ScrollStyle::thin();
    style.text_styles = [
        (egui::TextStyle::Heading, egui::FontId::proportional(20.0)),
        (egui::TextStyle::Body, egui::FontId::proportional(13.0)),
        (egui::TextStyle::Button, egui::FontId::proportional(12.5)),
        (egui::TextStyle::Small, egui::FontId::proportional(11.0)),
        (egui::TextStyle::Monospace, egui::FontId::monospace(11.5)),
    ]
    .into();
    ctx.set_style(style);
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);

        let dropped: Option<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .find(|p| p.is_file())
        });
        if let Some(p) = dropped {
            self.start(p, ctx);
        }

        let mut evs: Vec<Ev> = Vec::new();
        self.top_bar(ctx, &mut evs);

        let mut sel = self.selected;
        let mut show_ex = self.show_excluded;
        if let Some(r) = &self.report {
            self.list_panel(ctx, r, &mut sel, &mut show_ex);
            self.detail_panel(ctx, r, &mut sel, &mut evs);
        } else {
            self.drop_panel(ctx);
        }
        self.selected = sel;
        self.show_excluded = show_ex;

        for e in evs {
            self.handle(e, ctx);
        }

        self.poll_probe(ctx);
        self.settings_window(ctx);
    }
}

impl App {
    fn top_bar(&mut self, ctx: &egui::Context, evs: &mut Vec<Ev>) {
        let name = self
            .last_file
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "未选择文件".to_string());
        let has_report = self.report.is_some();
        let status = self.status.clone();
        let mut want_rehint = false;
        let frame = egui::Frame::none()
            .fill(BG)
            .inner_margin(egui::Margin {
                left: 20.0,
                right: 20.0,
                top: 1.0,
                bottom: 0.0,
            });
        egui::TopBottomPanel::top("bar")
            .frame(frame)
            .exact_height(46.0)
            .show(ctx, |ui| {
                let full = ui.max_rect();
                ui.painter()
                    .hline(full.x_range(), full.bottom() - 0.5, egui::Stroke::new(1.0_f32, HAIR));
                ui.horizontal_centered(|ui| {
                    ui.label(
                        egui::RichText::new("StethoScan")
                            .size(13.0)
                            .color(T2)
                            .extra_letter_spacing(0.4),
                    );
                    ui.add_space(2.0);
                    ui.label(egui::RichText::new("·").size(12.0).color(HAIR));
                    ui.add_space(2.0);
                    ui.label(egui::RichText::new(name).size(13.0).color(T1));
                    ui.add_space(10.0);

                    // 题面提示：隐写题的关键信息常常不在文件里，而在题目描述里
                    let te = ui.add(
                        egui::TextEdit::singleline(&mut self.hint)
                            .hint_text("题面提示（可选，回车重跑）")
                            .desired_width(300.0)
                            .font(egui::FontId::proportional(12.0)),
                    );
                    if te.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        want_rehint = true;
                    }
                    if !self.hint.trim().is_empty() && link(ui, "重跑", T3).clicked() {
                        want_rehint = true;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if link(ui, "打开", T2).clicked() {
                            evs.push(Ev::Pick);
                        }
                        if has_report {
                            if link(ui, "定位", T3).clicked() {
                                evs.push(Ev::Reveal);
                            }
                            if link(ui, "导出", T3).clicked() {
                                evs.push(Ev::Export);
                            }
                            if link(ui, "派生", T3).clicked() {
                                evs.push(Ev::Derive);
                            }
                        }
                        ui.add_space(16.0);
                        if link(ui, "设置", T3).clicked() {
                            evs.push(Ev::Settings);
                        }
                        if !status.is_empty() {
                            ui.add_space(18.0);
                            ui.label(egui::RichText::new(&status).size(11.0).color(T3));
                        }
                    });
                });
            });
        if want_rehint {
            evs.push(Ev::Rehint);
        }
    }

    fn drop_panel(&self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                let c = rect.center();
                let p = ui.painter();
                p.text(
                    c - egui::vec2(0.0, 14.0),
                    egui::Align2::CENTER_CENTER,
                    if self.pending.is_some() { "分析中" } else { "拖入文件" },
                    egui::FontId::proportional(24.0),
                    T2,
                );
                p.text(
                    c + egui::vec2(0.0, 20.0),
                    egui::Align2::CENTER_CENTER,
                    "图片 · 音频 · 视频 · PDF · 压缩包 · 文本",
                    egui::FontId::proportional(12.0),
                    T3,
                );
                p.text(
                    c + egui::vec2(0.0, 52.0),
                    egui::Align2::CENTER_CENTER,
                    "只说下一步按哪个键，不替你解",
                    egui::FontId::proportional(11.5),
                    HAIR,
                );
            });
    }

    fn list_panel(&self, ctx: &egui::Context, r: &Report, sel: &mut usize, show_ex: &mut bool) {
        let frame = egui::Frame::none()
            .fill(PANEL)
            .inner_margin(egui::Margin {
                left: 14.0,
                right: 12.0,
                top: 19.0,
                bottom: 8.0,
            });
        egui::SidePanel::left("list")
            .frame(frame)
            .resizable(true)
            .default_width(392.0)
            .width_range(300.0..=560.0)
            .show(ctx, |ui| {
                // 元信息
                let mut meta = vec![r.info.format.clone(), util::human_size(r.info.size)];
                if let (Some(w), Some(h)) = (r.info.width, r.info.height) {
                    meta.push(format!("{}×{}", w, h));
                }
                meta.push(format!("熵 {:.2}", r.info.entropy));
                ui.label(
                    egui::RichText::new(meta.join("   "))
                        .size(11.0)
                        .color(T3),
                );
                if r.degraded {
                    ui.label(
                        egui::RichText::new(format!("{}（仅结构层）", r.degraded_reason))
                            .size(11.0)
                            .color(ACCENT),
                    );
                }
                ui.add_space(10.0);
                let x = ui.max_rect();
                ui.painter()
                    .hline(x.x_range(), ui.cursor().top() - 6.0, egui::Stroke::new(1.0_f32, HAIR));
                ui.add_space(2.0);

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if r.findings.is_empty() {
                            ui.add_space(18.0);
                            ui.label(egui::RichText::new("没有命中").size(13.0).color(T2));
                            ui.label(
                                egui::RichText::new("要么真干净，要么藏在本工具不认识的形状里。")
                                    .size(11.5)
                                    .color(T3),
                            );
                            ui.add_space(8.0);
                        }
                        for (i, f) in r.findings.iter().enumerate() {
                            if row(ui, f, i == *sel) {
                                *sel = i;
                            }
                        }

                        // 包内成员：压缩包下钻的结果。这是「拖一个 zip 进来就完事」的关键。
                        if !r.children.is_empty() {
                            ui.add_space(14.0);
                            ui.label(
                                egui::RichText::new(format!("包内成员（{}）", r.children.len()))
                                    .size(11.5)
                                    .color(T2),
                            );
                            for c in &r.children {
                                ui.horizontal_wrapped(|ui| {
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new(&c.name).size(11.0).color(T2),
                                    );
                                    match &c.report {
                                        Some(cr) if !cr.findings.is_empty() => {
                                            ui.label(
                                                egui::RichText::new(&cr.findings[0].title)
                                                    .size(11.0)
                                                    .color(ACCENT),
                                            );
                                        }
                                        Some(_) => {
                                            ui.label(
                                                egui::RichText::new("无命中").size(11.0).color(T3),
                                            );
                                        }
                                        None => {}
                                    }
                                });
                            }
                        }

                        ui.add_space(14.0);
                        let missing: Vec<String> = r
                            .tool_status
                            .iter()
                            .filter(|t| !t.2)
                            .map(|t| t.1.clone())
                            .collect();
                        let head = format!(
                            "已排除 {}   ·   外部工具缺 {}",
                            r.exclusions.len(),
                            missing.len()
                        );
                        let chev = if *show_ex { "－ " } else { "＋ " };
                        if link(ui, &format!("{}{}", chev, head), T3).clicked() {
                            *show_ex = !*show_ex;
                        }
                        if *show_ex {
                            for e in &r.exclusions {
                                ui.horizontal_wrapped(|ui| {
                                    ui.add_space(14.0);
                                    ui.label(egui::RichText::new(&e.label).size(11.0).color(T2));
                                    ui.label(egui::RichText::new(&e.detail).size(11.0).color(T3));
                                });
                            }
                            if !missing.is_empty() {
                                ui.add_space(6.0);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "未配置：{}  ——  装法见 README，路径写进 rules/tools.toml",
                                        missing.join("、")
                                    ))
                                    .size(11.0)
                                    .color(T3),
                                );
                            }
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(format!("工具表：{}", self.registry.source))
                                    .size(10.5)
                                    .color(HAIR),
                            );
                        }
                        ui.add_space(6.0);
                    });
            });
    }

    fn detail_panel(&self, ctx: &egui::Context, r: &Report, sel: &mut usize, evs: &mut Vec<Ev>) {
        let idx = (*sel).min(r.findings.len().saturating_sub(1));
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin {
                left: 26.0,
                right: 22.0,
                top: 20.0,
                bottom: 12.0,
            }))
            .show(ctx, |ui| {
                let Some(f) = r.findings.get(idx) else {
                    ui.label(egui::RichText::new("左侧选一项").size(12.5).color(T3));
                    return;
                };
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let w = ui.available_width().min(900.0);
                        ui.set_max_width(w);
                        ui.label(egui::RichText::new(&f.title).size(19.0).color(T1));
                        ui.add_space(6.0);

                        let (code, word) = bucket_word(f.bucket);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(code)
                                    .size(11.0)
                                    .color(bucket_color(f.bucket))
                                    .monospace(),
                            );
                            ui.label(egui::RichText::new(word).size(11.0).color(T3));
                            dot(ui);
                            ui.label(
                                egui::RichText::new(format!("置信 {:.2}", f.confidence))
                                    .size(11.0)
                                    .color(T2)
                                    .monospace(),
                            );
                            dot(ui);
                            ui.label(
                                egui::RichText::new(f.severity.label())
                                    .size(11.0)
                                    .color(T3),
                            );
                            dot(ui);
                            ui.label(egui::RichText::new(&f.layer).size(11.0).color(T3));
                        });

                        if !f.detail.is_empty() {
                            ui.add_space(12.0);
                            ui.label(
                                egui::RichText::new(&f.detail).size(12.5).color(T2),
                            );
                        }

                        if !f.evidence.is_empty() {
                            ui.add_space(16.0);
                            section(ui, "证据");
                            egui::Grid::new("ev")
                                .num_columns(2)
                                .spacing([18.0, 5.0])
                                .show(ui, |ui| {
                                    for e in &f.evidence {
                                        ui.label(
                                            egui::RichText::new(&e.label).size(11.5).color(T3),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&e.value)
                                                    .size(11.5)
                                                    .color(T2)
                                                    .monospace(),
                                            )
                                            .wrap(),
                                        );
                                        ui.end_row();
                                    }
                                });
                        }

                        ui.add_space(16.0);
                        section(ui, "下一步");
                        ui.add_space(2.0);
                        for a in &f.actions {
                            self.render_action(ui, a, evs);
                            ui.add_space(7.0);
                        }

                        if !self.textures.is_empty() {
                            ui.add_space(8.0);
                            section(ui, "位平面");
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                for (name, tex) in &self.textures {
                                    let size = tex.size_vec2();
                                    let sc = (192.0 / size.x.max(1.0)).clamp(0.5, 3.0);
                                    ui.vertical(|ui| {
                                        ui.add(
                                            egui::Image::new(tex)
                                                .fit_to_exact_size(size * sc)
                                                .rounding(0.0),
                                        );
                                        ui.label(
                                            egui::RichText::new(name).size(10.5).color(T3),
                                        );
                                    });
                                    ui.add_space(6.0);
                                }
                            });
                        }

                        ui.add_space(20.0);
                        ui.horizontal(|ui| {
                            if link(ui, "复制 SHA-256", T3).clicked() {
                                evs.push(Ev::Copy(r.info.sha256.clone()));
                            }
                            ui.add_space(10.0);
                            if link(ui, "资源管理器", T3).clicked() {
                                evs.push(Ev::Reveal);
                            }
                        });
                        ui.add_space(24.0);
                    });
            });
    }

    fn render_action(&self, ui: &mut egui::Ui, a: &Action, evs: &mut Vec<Ev>) {
        match a {
            Action::Launch { tool, hint, .. } => {
                let name = self
                    .registry
                    .get(tool)
                    .map(|t| t.name.clone())
                    .unwrap_or_else(|| tool.clone());
                if self.registry.has(tool) {
                    if link(ui, &format!("启动 {}", name), ACCENT).clicked() {
                        evs.push(Ev::Launch(tool.clone()));
                    }
                    ui.label(egui::RichText::new(hint.as_str()).size(11.0).color(T3));
                } else {
                    self.missing_tool(ui, tool, &name, evs);
                    ui.label(egui::RichText::new(hint.as_str()).size(11.0).color(T3));
                }
            }
            Action::Steps { tool, steps } => {
                let name = self
                    .registry
                    .get(tool)
                    .map(|t| t.name.clone())
                    .unwrap_or_else(|| tool.clone());
                if self.registry.has(tool) {
                    if link(ui, &format!("启动 {}", name), ACCENT).clicked() {
                        evs.push(Ev::Launch(tool.clone()));
                    }
                } else {
                    self.missing_tool(ui, tool, &name, evs);
                }
                for s in steps {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(2.0);
                        ui.label(egui::RichText::new("·").size(11.5).color(HAIR));
                        ui.label(egui::RichText::new(s.as_str()).size(11.5).color(T2));
                    });
                }
            }
            Action::Command { cmd, note } => {
                egui::Frame::none()
                    .fill(CODE)
                    .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(cmd.as_str())
                                    .size(11.0)
                                    .monospace()
                                    .color(egui::Color32::from_rgb(154, 190, 164)),
                            );
                        });
                    });
                ui.horizontal_wrapped(|ui| {
                    if link(ui, "复制", T3).clicked() {
                        evs.push(Ev::Copy(cmd.clone()));
                    }
                    ui.label(egui::RichText::new(note.as_str()).size(11.0).color(T3));
                });
            }
            Action::Blindspot { shape, why } => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new("工具盲区")
                            .size(11.0)
                            .color(bucket_color(Bucket::Blindspot)),
                    );
                    ui.label(egui::RichText::new(shape.as_str()).size(11.5).color(T2));
                });
                ui.label(egui::RichText::new(why.as_str()).size(11.0).color(T3));
            }
            Action::Install { name, url } => {
                if url.is_empty() {
                    ui.label(egui::RichText::new(format!("需要 {}", name)).size(11.5).color(T3));
                } else if link(ui, &format!("{}：安装方法", name), T3).clicked() {
                    evs.push(Ev::Open(url.clone()));
                }
            }
            Action::Note { text } => {
                ui.label(egui::RichText::new(text.as_str()).size(11.5).color(T2));
            }
        }
    }

    fn missing_tool(&self, ui: &mut egui::Ui, id: &str, name: &str, evs: &mut Vec<Ev>) {
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new(format!("未配置 {}", name)).size(11.5).color(T3));
            let t = self.registry.get(id);
            let site = t.map(|t| t.site.clone()).unwrap_or_default();
            if !site.is_empty() && link(ui, "安装方法", HAIR).clicked() {
                evs.push(Ev::Open(site));
            }
            if link(ui, "复制配置块", HAIR).clicked() {
                // 直接把这段贴进 tools.toml 就能用，省得对着文档抄字段
                let cmd = t
                    .map(|t| t.cmd.clone())
                    .unwrap_or_else(|| vec!["{self}".into(), "{file}".into()]);
                let cmd_toml = cmd
                    .iter()
                    .map(|c| format!("\"{}\"", c.replace('\\', "\\\\").replace('"', "\\\"")))
                    .collect::<Vec<_>>()
                    .join(", ");
                let snippet = format!(
                    "[[tools]]\nid = \"{}\"\nname = \"{}\"\npaths = [\"C:/换成实际路径/{}.exe\"]\ncmd = [{}]\nsite = \"{}\"\nnote = \"{}\"\n",
                    id,
                    name,
                    id,
                    cmd_toml,
                    t.map(|t| t.site.clone()).unwrap_or_default(),
                    t.map(|t| t.note.clone()).unwrap_or_default(),
                );
                evs.push(Ev::Copy(snippet));
            }
        });
    }

    // ── 设置面板 ────────────────────────────────────────

    fn open_settings(&mut self) {
        self.draft = self.registry.tools.clone();
        self.path_edit = self
            .draft
            .iter()
            .map(|t| t.paths.first().cloned().unwrap_or_default())
            .collect();
        self.probe_msg = vec![None; self.draft.len()];
        self.probe_busy = vec![false; self.draft.len()];
        self.settings_msg.clear();
        self.show_settings = true;
    }

    fn poll_probe(&mut self, ctx: &egui::Context) {
        let mut got: Vec<(usize, ProbeResult)> = Vec::new();
        let mut done = false;
        if let Some(rx) = &self.probe_rx {
            loop {
                match rx.try_recv() {
                    Ok(v) => got.push(v),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(_) => {
                        done = true;
                        break;
                    }
                }
            }
        }
        if !got.is_empty() {
            for (i, r) in got {
                if i < self.probe_msg.len() {
                    self.probe_msg[i] = Some((r.ok, r.line));
                }
                if i < self.probe_busy.len() {
                    self.probe_busy[i] = false;
                }
            }
            ctx.request_repaint();
        }
        if done {
            self.probe_rx = None;
        }
    }

    /// only = Some(i) 只测一个；None 测全部（在后台顺序跑，最坏 3 秒/个）
    fn run_probes(&mut self, only: Option<usize>, ctx: &egui::Context) {
        let jobs: Vec<(usize, Tool)> = match only {
            Some(i) => self
                .draft
                .get(i)
                .map(|t| vec![(i, t.clone())])
                .unwrap_or_default(),
            None => self.draft.iter().cloned().enumerate().collect(),
        };
        if jobs.is_empty() {
            return;
        }
        for (i, _) in &jobs {
            if *i < self.probe_busy.len() {
                self.probe_busy[*i] = true;
            }
            if *i < self.probe_msg.len() {
                self.probe_msg[*i] = None;
            }
        }
        let (tx, rx) = channel();
        self.probe_rx = Some(rx);
        let c = ctx.clone();
        std::thread::spawn(move || {
            for (i, t) in jobs {
                let r = tools::probe_tool(&t);
                let _ = tx.send((i, r));
                c.request_repaint();
            }
        });
    }

    fn save_settings(&mut self) {
        self.sync_paths_to_draft();
        self.draft.retain(|t| !t.id.trim().is_empty());

        let mut reg = Registry::load();
        reg.tools = self.draft.clone();
        match reg.save() {
            Ok(p) => {
                self.registry = Registry::load();
                for (i, t) in self.registry.tools.iter().enumerate() {
                    if i < self.path_edit.len() {
                        self.path_edit[i] = t.paths.first().cloned().unwrap_or_default();
                    }
                }
                self.probe_msg = vec![None; self.draft.len()];
                self.probe_busy = vec![false; self.draft.len()];
                let n = self.registry.tools.iter().filter(|t| t.resolve().is_some()).count();
                self.settings_msg = format!("已保存 {}（{} / {} 已就位）", p.display(), n, self.registry.tools.len());
            }
            Err(e) => self.settings_msg = format!("保存失败：{}", e),
        }
    }

    /// 输入框内容即时进入草稿。否则用户填了路径，状态点还显示「未找到」，
    /// 点测试也还在测旧路径——这是之前最容易误解的地方。
    fn sync_paths_to_draft(&mut self) {
        for i in 0..self.draft.len().min(self.path_edit.len()) {
            let raw = self.path_edit[i].clone();
            tools::apply_preferred_path(&mut self.draft[i], &raw);
        }
    }

    fn dirty(&self) -> bool {
        self.draft.len() != self.registry.tools.len()
            || self
                .draft
                .iter()
                .zip(self.registry.tools.iter())
                .any(|(a, b)| a.paths != b.paths)
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        self.sync_paths_to_draft();
        let mut open = true;
        let mut browse: Option<usize> = None;
        let mut test_one: Option<usize> = None;
        let mut test_all = false;
        let mut do_save = false;
        let mut open_cfg = false;

        egui::Window::new("外部工具")
            .open(&mut open)
            .resizable(true)
            .collapsible(false)
            .default_width(920.0)
            .default_height(640.0)
            .min_width(780.0)
            .frame(
                egui::Frame::none()
                    .fill(PANEL)
                    .stroke(egui::Stroke::new(1.0_f32, HAIR))
                    .inner_margin(egui::Margin::same(18.0)),
            )
            .show(ctx, |ui| {
                let total = self.draft.len();
                let found = self.draft.iter().filter(|t| t.resolve().is_some()).count();
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("本机已就位").size(14.0).color(T1));
                    ui.label(
                        egui::RichText::new(format!("{} / {}", found, total))
                            .size(14.0)
                            .color(if found == total { ok_color() } else { ACCENT }),
                    );
                });
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "不捆绑、不下载。装在常见位置会自动认出来；装在别处就点「浏览」指定，或在输入框里直接填路径。",
                    )
                    .size(11.0)
                    .color(T3),
                );
                ui.add_space(10.0);
                ui.painter().hline(
                    ui.max_rect().x_range(),
                    ui.cursor().top(),
                    egui::Stroke::new(1.0_f32, HAIR),
                );
                ui.add_space(8.0);

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - 60.0).max(160.0))
                    .show(ui, |ui| {
                        egui::Grid::new("tools_rows")
                            .num_columns(4)
                            .spacing([10.0, 12.0])
                            .show(ui, |ui| {
                                for i in 0..self.draft.len() {
                                    let resolved = self.draft[i].resolve();
                                    ui.horizontal(|ui| {
                                        let (c, w) = match &resolved {
                                            Some(_) => (ok_color(), "●"),
                                            None => (T3, "○"),
                                        };
                                        ui.label(egui::RichText::new(w).size(9.0).color(c));
                                        ui.label(
                                            egui::RichText::new(&self.draft[i].name)
                                                .size(12.0)
                                                .color(T1),
                                        )
                                        .on_hover_text(&self.draft[i].note);
                                    });

                                    ui.vertical(|ui| {
                                        let hint = if resolved.is_some() {
                                            "已找到；要换就填新路径"
                                        } else {
                                            "未找到；填绝对路径，或留空去 PATH 找"
                                        };
                                        ui.add_sized(
                                            [452.0, 20.0],
                                            egui::TextEdit::singleline(&mut self.path_edit[i])
                                                .font(egui::TextStyle::Monospace)
                                                .hint_text(hint),
                                        );
                                        // 这一行只给一个信息：自检结果 > 实际解析到的路径
                                        let sub = match self
                                            .probe_msg
                                            .get(i)
                                            .and_then(|x| x.as_ref())
                                        {
                                            Some((ok, msg)) => (
                                                short(msg, 80),
                                                if *ok { T2 } else { BAD },
                                            ),
                                            None => match &resolved {
                                                Some(p) => (format!("实际 {}", p), T3),
                                                None => (
                                                    format!(
                                                        "未找到；试过 {}，装法见 README",
                                                        self.draft[i]
                                                            .paths
                                                            .first()
                                                            .cloned()
                                                            .unwrap_or_default()
                                                    ),
                                                    T3,
                                                ),
                                            },
                                        };
                                        ui.label(egui::RichText::new(sub.0).size(10.0).color(sub.1));
                                    });

                                    if link(ui, "浏览", T3).clicked() {
                                        browse = Some(i);
                                    }
                                    if self.probe_busy.get(i).copied().unwrap_or(false) {
                                        ui.label(egui::RichText::new("测试中").size(10.5).color(T3));
                                    } else if link(ui, "测试", T3).clicked() {
                                        test_one = Some(i);
                                    }
                                    ui.end_row();
                                }
                            });
                        ui.add_space(6.0);
                    });

                ui.painter().hline(
                    ui.max_rect().x_range(),
                    ui.cursor().top(),
                    egui::Stroke::new(1.0_f32, HAIR),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if link(ui, "全部测试", ACCENT).clicked() {
                        test_all = true;
                    }
                    ui.add_space(6.0);
                    if link(ui, "打开配置文件", T3).clicked() {
                        open_cfg = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if link(ui, "保存", ACCENT).clicked() {
                            do_save = true;
                        }
                        let dirty = self.dirty();
                        ui.label(
                            egui::RichText::new(if dirty { "有未保存改动" } else { "已同步" })
                                .size(10.0)
                                .color(if dirty { ACCENT } else { T3 }),
                        );
                        ui.label(
                            egui::RichText::new({
                                let t = self.registry.target();
                                let leaf = t
                                    .file_name()
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                let dir = t
                                    .parent()
                                    .and_then(|p| p.file_name())
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                format!("→ {}/{}", dir, leaf)
                            })
                            .size(10.0)
                            .color(T3),
                        )
                        .on_hover_text(self.registry.target().display().to_string());
                    });
                });
                if !self.settings_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(&self.settings_msg).size(10.5).color(T2));
                }
            });

        self.show_settings = open;

        if let Some(i) = browse {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                if i < self.path_edit.len() {
                    self.path_edit[i] = p.to_string_lossy().replace('\\', "/");
                }
            }
        }
        if let Some(i) = test_one {
            self.run_probes(Some(i), ctx);
        }
        if test_all {
            self.run_probes(None, ctx);
        }
        if do_save {
            self.save_settings();
        }
        if open_cfg {
            let target = self.registry.target();
            if target.is_file() {
                let _ = tools::reveal(&target);
            } else {
                let _ = tools::open_dir(target.parent().unwrap_or(&target));
            }
        }
    }
}

// ── 小部件 ──────────────────────────────────────────────

fn link(ui: &mut egui::Ui, text: &str, color: egui::Color32) -> egui::Response {
    ui.add(egui::Button::new(egui::RichText::new(text).size(11.5).color(color)).frame(false))
        .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn ok_color() -> egui::Color32 {
    egui::Color32::from_rgb(112, 168, 138)
}

/// 按字符截断，避免把汉字切成半个
fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(n).collect();
        out.push('…');
        out
    }
}

fn dot(ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("·").size(11.0).color(HAIR));
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.label(
        egui::RichText::new(title)
            .size(10.5)
            .color(T3)
            .extra_letter_spacing(1.2),
    );
    ui.add_space(3.0);
}

fn row(ui: &mut egui::Ui, f: &Finding, selected: bool) -> bool {
    let fill = if selected { SEL } else { egui::Color32::TRANSPARENT };
    let inner = egui::Frame::none()
        .fill(fill)
        .inner_margin(egui::Margin {
            left: 11.0,
            right: 8.0,
            top: 8.0,
            bottom: 8.0,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(bucket_word(f.bucket).0)
                        .size(10.5)
                        .color(bucket_color(f.bucket))
                        .monospace(),
                );
                ui.add_space(6.0);
                ui.label(egui::RichText::new(&f.title).size(12.5).color(T1));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!("{:.2}", f.confidence))
                            .size(10.5)
                            .color(T3)
                            .monospace(),
                    );
                });
            });
            ui.horizontal(|ui| {
                ui.add_space(22.0);
                ui.label(
                    egui::RichText::new(format!("{} · {}", f.layer, f.severity.label()))
                        .size(10.5)
                        .color(T3),
                );
            });
        });
    let resp = inner
        .response
        .interact(egui::Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);

    // 左侧竖条是唯一的选中标记：命中的桶色 → 强调色。不铺底色，避免遮盖文字。
    let r = inner.response.rect;
    let bar = if selected {
        Some(ACCENT)
    } else if resp.hovered() {
        Some(HAIR)
    } else {
        None
    };
    if let Some(c) = bar {
        ui.painter().rect_filled(
            egui::Rect::from_min_size(
                egui::pos2(r.left() - 14.0, r.top()),
                egui::vec2(2.0, r.height()),
            ),
            0.0,
            c,
        );
    }
    ui.add_space(1.0);
    resp.clicked()
}

fn bucket_word(b: Bucket) -> (&'static str, &'static str) {
    match b {
        Bucket::Tool => ("A", "一点就有"),
        Bucket::Visual => ("B", "得你自己看"),
        Bucket::Blindspot => ("C", "工具盲区"),
    }
}

fn bucket_color(b: Bucket) -> egui::Color32 {
    match b {
        Bucket::Tool => egui::Color32::from_rgb(112, 168, 138),
        Bucket::Visual => egui::Color32::from_rgb(118, 148, 200),
        Bucket::Blindspot => egui::Color32::from_rgb(166, 142, 190),
    }
}
