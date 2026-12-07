//! RouteFence（线路围栏）Windows 版可执行程序入口。
//!
//! 主窗口使用 `eframe` / `egui`；系统托盘使用 `tray-icon`。托盘在主线程（事件循环运行中）
//! 创建，其菜单与点击事件通过处理器写入命令队列并请求重绘，再由 [`RouteFenceApp::logic`]
//! 统一消费。关闭主窗口时拦截关闭请求并隐藏窗口，进程与托盘继续常驻巡检；只有托盘菜单
//! 的"退出"才真正结束进程。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui;
use rf_app::app::AppCoordinator;
use rf_app::integration::real_backends;
use rf_app::ui::{main_window, UiState};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// 托盘状态灯图标的像素尺寸。
const TRAY_ICON_SIZE: u32 = 32;

/// 主窗口无输入时的心跳间隔上限（毫秒）。
const MAX_IDLE_WAKE_MS: u64 = 500;

/// 托盘下发给应用的命令。
#[derive(Debug, Clone, Copy)]
enum TrayCommand {
    Show,
    TogglePause,
    Quit,
}

/// 存活的托盘资源；丢弃会使托盘图标消失，因此必须随应用常驻。
struct TrayRuntime {
    tray: TrayIcon,
    pause_item: CheckMenuItem,
}

/// 应用本体：协调器 + 界面本地状态 + 托盘。
struct RouteFenceApp {
    coordinator: AppCoordinator,
    ui_state: UiState,
    tray: Option<TrayRuntime>,
    tray_commands: Arc<Mutex<VecDeque<TrayCommand>>>,
    /// 上次应用的托盘图标颜色，用于避免无谓的重绘与系统调用。
    last_rgb: Option<[u8; 3]>,
    /// 是否正在退出（退出时不再拦截关闭请求）。
    quitting: bool,
}

impl RouteFenceApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_cjk_fonts(&cc.egui_ctx);

        let mut coordinator = AppCoordinator::new(real_backends());
        coordinator.start();

        let mut ui_state = UiState::default();
        if coordinator.state.should_show_wizard() {
            ui_state.show_wizard = true;
        }
        ui_state.reset_inputs(&coordinator);

        let tray_commands = Arc::new(Mutex::new(VecDeque::new()));
        let mut app = Self {
            coordinator,
            ui_state,
            tray: None,
            tray_commands,
            last_rgb: None,
            quitting: false,
        };
        app.init_tray(&cc.egui_ctx);
        app.sync_tray();
        app
    }

    /// 创建系统托盘与菜单。失败时记录错误但不阻止界面运行。
    fn init_tray(&mut self, ctx: &egui::Context) {
        match build_tray(self.tray_commands.clone(), ctx.clone()) {
            Ok(runtime) => self.tray = Some(runtime),
            Err(error) => {
                self.coordinator.state.last_error_message =
                    Some(format!("系统托盘初始化失败：{error}"));
            }
        }
    }

    /// 把托盘图标、提示文字与"暂停围栏"勾选状态同步到当前保护状态。
    fn sync_tray(&mut self) {
        let evaluation = self.coordinator.state.protection();
        let rgb = rf_app::app::status_light_rgb(evaluation.status_light);
        let paused = !self.coordinator.state.settings.master_enabled;
        let changed = self.last_rgb != Some(rgb);

        if let Some(runtime) = &self.tray {
            if changed {
                if let Ok(icon) = status_icon(rgb) {
                    let _ = runtime.tray.set_icon(Some(icon));
                }
            }
            let _ = runtime.tray.set_tooltip(Some(main_window::headline_for_tray(&self.coordinator)));
            runtime.pause_item.set_checked(paused);
        }

        self.last_rgb = Some(rgb);
    }

    /// 消费一条托盘命令。
    fn apply_tray_command(&mut self, ctx: &egui::Context, command: TrayCommand) {
        match command {
            TrayCommand::Show => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            TrayCommand::TogglePause => {
                let enabled = !self.coordinator.state.settings.master_enabled;
                self.coordinator.toggle_master_enabled(enabled);
            }
            TrayCommand::Quit => {
                self.quitting = true;
                std::process::exit(0);
            }
        }
    }
}

impl eframe::App for RouteFenceApp {
    /// 每帧执行：处理托盘命令、按间隔驱动协调器巡检、同步托盘状态。
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let commands: Vec<TrayCommand> = {
            let mut queue = self.tray_commands.lock().expect("托盘命令队列锁");
            queue.drain(..).collect()
        };
        for command in commands {
            self.apply_tray_command(ctx, command);
        }

        let now_ms = now_millis();
        if self.coordinator.next_poll_ms.is_none_or(|at| now_ms >= at) {
            self.coordinator.tick();
        }
        self.sync_tray();

        // 即使窗口隐藏也要定期唤醒，保证看门狗巡检与托盘状态持续更新。
        let delay_ms = self
            .coordinator
            .next_poll_ms
            .map_or(MAX_IDLE_WAKE_MS, |at| at.saturating_sub(now_ms))
            .clamp(50, MAX_IDLE_WAKE_MS);
        ctx.request_repaint_after(Duration::from_millis(delay_ms));
    }

    /// 绘制主窗口；拦截关闭请求改为隐藏到托盘。
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if !self.quitting && ctx.input(|input| input.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            return;
        }
        main_window::draw(ui, &mut self.coordinator, &mut self.ui_state);
    }
}

fn main() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("RouteFence 线路围栏")
        .with_inner_size([1120.0, 760.0])
        .with_min_inner_size([900.0, 600.0]);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        centered: true,
        ..Default::default()
    };

    eframe::run_native(
        "RouteFence",
        options,
        Box::new(|cc| Ok(Box::new(RouteFenceApp::new(cc)) as Box<dyn eframe::App>)),
    )
}

/// 构建托盘图标与菜单，并注册事件处理器。
fn build_tray(
    queue: Arc<Mutex<VecDeque<TrayCommand>>>,
    ctx: egui::Context,
) -> Result<TrayRuntime, String> {
    let show_item = MenuItem::with_id("show", "显示主窗口", true, None);
    let pause_item = CheckMenuItem::with_id("pause", "暂停围栏", true, false, None);
    let quit_item = MenuItem::with_id("quit", "退出 RouteFence", true, None);

    let menu = Menu::new();
    menu.append(&show_item).map_err(|error| error.to_string())?;
    menu.append(&pause_item).map_err(|error| error.to_string())?;
    menu.append(&PredefinedMenuItem::separator())
        .map_err(|error| error.to_string())?;
    menu.append(&quit_item).map_err(|error| error.to_string())?;

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("RouteFence 线路围栏")
        .with_icon(status_icon([142, 142, 147])?)
        .build()
        .map_err(|error| error.to_string())?;

    let menu_queue = queue.clone();
    let menu_ctx = ctx.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        let command = match event.id().as_ref() {
            "show" => Some(TrayCommand::Show),
            "pause" => Some(TrayCommand::TogglePause),
            "quit" => Some(TrayCommand::Quit),
            _ => None,
        };
        if let Some(command) = command {
            menu_queue.lock().expect("托盘命令队列锁").push_back(command);
            menu_ctx.request_repaint();
        }
    })));

    let tray_queue = queue;
    let tray_ctx = ctx;
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = event
        {
            tray_queue
                .lock()
                .expect("托盘命令队列锁")
                .push_back(TrayCommand::Show);
            tray_ctx.request_repaint();
        }
    }));

    Ok(TrayRuntime { tray, pause_item })
}

/// 生成纯色圆形状态灯托盘图标（带边缘抗锯齿）。
fn status_icon(rgb: [u8; 3]) -> Result<Icon, String> {
    let size = TRAY_ICON_SIZE;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let center = size as f32 / 2.0 - 0.5;
    let radius = size as f32 / 2.0 - 3.0;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let distance = (dx * dx + dy * dy).sqrt();
            if distance <= radius {
                let coverage = (radius - distance).clamp(0.0, 1.0);
                let index = ((y * size + x) * 4) as usize;
                rgba[index] = rgb[0];
                rgba[index + 1] = rgb[1];
                rgba[index + 2] = rgb[2];
                rgba[index + 3] = (coverage * 255.0).round() as u8;
            }
        }
    }
    Icon::from_rgba(rgba, size, size).map_err(|error| error.to_string())
}

/// 从仓库根目录的 PNG 解码窗口 / 任务栏图标。
fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../../../../Assets/Icons/AppIcon.png");
    let image = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (width, height) = image.dimensions();
    Some(egui::IconData {
        rgba: image.into_raw(),
        width,
        height,
    })
}

/// 内附中文显示：把系统 CJK 字体注册为默认字体的最低优先级回退。
fn install_cjk_fonts(ctx: &egui::Context) {
    for &path in cjk_font_candidates() {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        ctx.add_font(egui::FontInsert::new(
            "system-cjk",
            egui::FontData::from_owned(bytes),
            vec![
                egui::InsertFontFamily {
                    family: egui::FontFamily::Proportional,
                    priority: egui::FontPriority::Lowest,
                },
                egui::InsertFontFamily {
                    family: egui::FontFamily::Monospace,
                    priority: egui::FontPriority::Lowest,
                },
            ],
        ));
        return;
    }
}

#[cfg(target_os = "windows")]
fn cjk_font_candidates() -> &'static [&'static str] {
    &[
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
        r"C:\Windows\Fonts\Deng.ttf",
    ]
}

#[cfg(target_os = "macos")]
fn cjk_font_candidates() -> &'static [&'static str] {
    &[
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/Supplemental/Songti.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
    ]
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn cjk_font_candidates() -> &'static [&'static str] {
    &[
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    ]
}

/// 当前 Unix 毫秒时间戳。
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}
