//! 설정 UI (egui). 텔레그램 설정 편집, 테스트 전송, 서비스 설치/제어.

use crate::config::{self, Config, LoadError};
use crate::elevate::run_privileged;
use crate::service::{self, ServiceStatus};
use crate::telegram;
use anyhow::{anyhow, Result};
use eframe::egui::{self, Color32, RichText};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

pub fn run() -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([560.0, 680.0])
            .with_min_inner_size([460.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Logon Alert 설정",
        options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            Ok(Box::new(App::new()))
        }),
    )
    .map_err(|e| anyhow!("UI 실행 실패: {e}"))
}

/// 한글 표시를 위해 시스템 CJK 글꼴을 대체 글꼴로 추가한다.
fn setup_fonts(ctx: &egui::Context) {
    #[cfg(windows)]
    let candidates: &[&str] = &[
        "C:\\Windows\\Fonts\\malgun.ttf",
        "C:\\Windows\\Fonts\\gulim.ttc",
    ];
    #[cfg(target_os = "macos")]
    let candidates: &[&str] = &[
        "/System/Library/Fonts/AppleSDGothicNeo.ttc",
        "/System/Library/Fonts/Supplemental/AppleGothic.ttf",
    ];
    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[&str] = &[
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
        "/usr/share/fonts/nanum/NanumGothic.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(bytes));
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .push("cjk".to_owned());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

#[derive(PartialEq)]
enum LoadState {
    Loaded,
    Missing,
    Denied,
    Error(String),
}

enum TaskResult {
    Message(Result<String, String>),
    Config(Result<Config, String>),
    ChatId(Result<Option<(String, String)>, String>),
}

struct Task {
    label: String,
    rx: Receiver<TaskResult>,
}

struct App {
    cfg: Config,
    ignore_text: String,
    saved: Option<Config>,
    show_token: bool,
    load: LoadState,
    status: ServiceStatus,
    status_at: Instant,
    task: Option<Task>,
    notice: Option<(bool, String)>,
}

impl App {
    fn new() -> Self {
        let (cfg, load) = match config::try_load(&config::config_path()) {
            Ok(Some(c)) => (c, LoadState::Loaded),
            Ok(None) => (Config::default(), LoadState::Missing),
            Err(LoadError::Denied) => (Config::default(), LoadState::Denied),
            Err(LoadError::Other(e)) => (Config::default(), LoadState::Error(e)),
        };
        let saved = matches!(load, LoadState::Loaded).then(|| cfg.clone());
        Self {
            ignore_text: cfg.ignore_users.join(", "),
            cfg,
            saved,
            show_token: false,
            load,
            status: service::status(),
            status_at: Instant::now(),
            task: None,
            notice: None,
        }
    }

    fn form_config(&self) -> Config {
        let mut c = self.cfg.clone();
        c.bot_token = c.bot_token.trim().to_string();
        c.chat_id = c.chat_id.trim().to_string();
        c.host_label = c.host_label.trim().to_string();
        c.ignore_users = self
            .ignore_text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        c
    }

    fn apply_config(&mut self, cfg: Config) {
        self.ignore_text = cfg.ignore_users.join(", ");
        self.saved = Some(cfg.clone());
        self.cfg = cfg;
        self.load = LoadState::Loaded;
    }

    fn spawn(&mut self, label: &str, f: impl FnOnce() -> TaskResult + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(f());
        });
        self.notice = None;
        self.task = Some(Task {
            label: label.to_string(),
            rx,
        });
    }

    fn poll_task(&mut self) {
        let Some(task) = &self.task else { return };
        let Ok(result) = task.rx.try_recv() else {
            return;
        };
        self.task = None;
        match result {
            TaskResult::Message(r) => self.notice = Some((r.is_ok(), r.unwrap_or_else(|e| e))),
            TaskResult::Config(Ok(cfg)) => {
                self.apply_config(cfg);
                self.notice = Some((true, "설정을 불러왔습니다".into()));
            }
            TaskResult::Config(Err(e)) => self.notice = Some((false, e)),
            TaskResult::ChatId(Ok(Some((id, name)))) => {
                self.cfg.chat_id = id.clone();
                self.notice = Some((true, format!("채팅 ID {id} ({name}) 를 찾았습니다")));
            }
            TaskResult::ChatId(Ok(None)) => self.notice = Some((
                false,
                "최근 메시지가 없습니다. 텔레그램에서 봇에게 아무 메시지나 보낸 뒤 다시 시도하세요"
                    .into(),
            )),
            TaskResult::ChatId(Err(e)) => self.notice = Some((false, e)),
        }
        self.refresh_status();
    }

    fn refresh_status(&mut self) {
        self.status = service::status();
        self.status_at = Instant::now();
    }

    // ───── 작업 ─────

    fn load_elevated(&mut self) {
        self.spawn("설정 불러오는 중", || {
            TaskResult::Config(with_temp_file(|tmp| {
                run_privileged(&["config", "export", &tmp.to_string_lossy()])?;
                let text = std::fs::read_to_string(tmp)?;
                Ok(serde_json::from_str(&text)?)
            }))
        });
    }

    fn save(&mut self) {
        let cfg = self.form_config();
        self.cfg = cfg.clone();
        self.spawn("설정 저장 중", move || {
            let r = if service::is_admin() {
                config::save_system(&cfg).map_err(|e| format!("{e:#}"))
            } else {
                with_temp_file(|tmp| {
                    std::fs::write(tmp, serde_json::to_string_pretty(&cfg)?)?;
                    run_privileged(&["config", "import", &tmp.to_string_lossy()])
                })
            };
            TaskResult::Config(r.map(|()| cfg))
        });
    }

    fn test_send(&mut self) {
        let cfg = self.form_config();
        self.spawn("테스트 메시지 전송 중", move || {
            TaskResult::Message(
                telegram::send(
                    &cfg.bot_token,
                    &cfg.chat_id,
                    &telegram::test_message(&cfg.host()),
                )
                .map(|()| "테스트 메시지를 보냈습니다. 텔레그램을 확인하세요".to_string())
                .map_err(|e| e.to_string()),
            )
        });
    }

    fn find_chat_id(&mut self) {
        let token = self.cfg.bot_token.clone();
        self.spawn("채팅 ID 찾는 중", move || {
            TaskResult::ChatId(telegram::find_chat_id(&token).map_err(|e| e.to_string()))
        });
    }

    fn service_op(&mut self, op: &'static str, label: &str, done: &'static str) {
        self.spawn(label, move || {
            TaskResult::Message(
                run_privileged(&["service", op])
                    .map(|()| done.to_string())
                    .map_err(|e| format!("{e:#}")),
            )
        });
    }

    // ───── 화면 ─────

    fn ui_telegram(&mut self, ui: &mut egui::Ui, idle: bool) {
        ui.label(RichText::new("텔레그램").strong());
        egui::Grid::new("telegram")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("봇 토큰");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.cfg.bot_token)
                            .password(!self.show_token)
                            .hint_text("123456:ABC-DEF...")
                            .desired_width(300.0),
                    );
                    ui.checkbox(&mut self.show_token, "보기");
                });
                ui.end_row();

                ui.label("채팅 ID");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.cfg.chat_id)
                            .hint_text("예: 123456789")
                            .desired_width(180.0),
                    );
                    let has_token = !self.cfg.bot_token.trim().is_empty();
                    if ui
                        .add_enabled(idle && has_token, egui::Button::new("채팅 ID 찾기"))
                        .clicked()
                    {
                        self.find_chat_id();
                    }
                });
                ui.end_row();
            });
        ui.label(
            RichText::new("@BotFather 로 봇을 만들고, 봇에게 메시지를 하나 보낸 뒤 '채팅 ID 찾기'를 누르세요.")
                .small()
                .weak(),
        );
        let ready = self.form_config().is_ready();
        if ui
            .add_enabled(idle && ready, egui::Button::new("테스트 메시지 보내기"))
            .clicked()
        {
            self.test_send();
        }
    }

    fn ui_notify(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("알림").strong());
        ui.checkbox(&mut self.cfg.notify_success, "로그인 성공 알림");
        ui.checkbox(&mut self.cfg.notify_failure, "로그인 실패 알림");
        ui.checkbox(&mut self.cfg.notify_daemon_start, "데몬 시작 알림");
        egui::Grid::new("notify")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("호스트 표시 이름");
                let hostname = gethostname::gethostname().to_string_lossy().into_owned();
                ui.add(
                    egui::TextEdit::singleline(&mut self.cfg.host_label)
                        .hint_text(hostname)
                        .desired_width(240.0),
                );
                ui.end_row();

                ui.label("실패 알림 묶기");
                ui.add(
                    egui::DragValue::new(&mut self.cfg.failure_cooldown_secs)
                        .range(0..=3600)
                        .suffix(" 초"),
                )
                .on_hover_text("같은 사용자/출처의 실패는 이 시간 동안 한 번만 알립니다. 0 = 매번");
                ui.end_row();

                ui.label("제외할 사용자");
                ui.add(
                    egui::TextEdit::singleline(&mut self.ignore_text)
                        .hint_text("쉼표로 구분 (예: backup, svc-monitor)")
                        .desired_width(300.0),
                );
                ui.end_row();
            });
    }

    fn ui_save(&mut self, ui: &mut egui::Ui, idle: bool) {
        match &self.load {
            LoadState::Denied => {
                ui.colored_label(
                    Color32::from_rgb(220, 150, 30),
                    "설정 파일은 관리자만 읽을 수 있습니다. 기존 설정을 먼저 불러오세요.",
                );
                if ui
                    .add_enabled(idle, egui::Button::new("관리자 권한으로 불러오기"))
                    .clicked()
                {
                    self.load_elevated();
                }
            }
            LoadState::Error(e) => {
                ui.colored_label(Color32::LIGHT_RED, format!("설정 파일 오류: {e}"));
            }
            LoadState::Loaded | LoadState::Missing => {}
        }
        let dirty = self.saved.as_ref() != Some(&self.form_config());
        // 기존 설정을 읽지 못한 상태에서 저장하면 덮어쓰므로 막는다.
        let can_save = idle && self.load != LoadState::Denied;
        ui.horizontal(|ui| {
            let label = if dirty {
                "설정 저장 *"
            } else {
                "설정 저장"
            };
            if ui.add_enabled(can_save, egui::Button::new(label)).clicked() {
                self.save();
            }
            ui.label(
                RichText::new(config::config_path().display().to_string())
                    .small()
                    .weak(),
            );
        });
    }

    fn ui_service(&mut self, ui: &mut egui::Ui, idle: bool) {
        ui.label(RichText::new("데몬 (백그라운드 서비스)").strong());
        let color = match self.status {
            ServiceStatus::Running => Color32::from_rgb(60, 180, 90),
            ServiceStatus::Stopped => Color32::from_rgb(220, 150, 30),
            ServiceStatus::NotInstalled => Color32::GRAY,
            ServiceStatus::Other(_) => Color32::LIGHT_RED,
        };
        ui.horizontal(|ui| {
            ui.label("상태:");
            ui.colored_label(color, format!("● {}", self.status.label()));
        });
        let installed = self.status != ServiceStatus::NotInstalled;
        let running = self.status == ServiceStatus::Running;
        ui.horizontal_wrapped(|ui| {
            let install_label = if installed {
                "재설치 (업데이트)"
            } else {
                "설치 및 시작"
            };
            if ui
                .add_enabled(idle, egui::Button::new(install_label))
                .clicked()
            {
                self.service_op(
                    "install",
                    "서비스 설치 중",
                    "서비스를 설치하고 시작했습니다",
                );
            }
            if ui
                .add_enabled(idle && installed && !running, egui::Button::new("시작"))
                .clicked()
            {
                self.service_op("start", "서비스 시작 중", "서비스를 시작했습니다");
            }
            if ui
                .add_enabled(idle && running, egui::Button::new("중지"))
                .clicked()
            {
                self.service_op("stop", "서비스 중지 중", "서비스를 중지했습니다");
            }
            if ui
                .add_enabled(idle && installed, egui::Button::new("제거"))
                .clicked()
            {
                self.service_op(
                    "uninstall",
                    "서비스 제거 중",
                    "서비스를 제거했습니다 (설정은 유지)",
                );
            }
        });
        ui.label(
            RichText::new(format!(
                "설정을 저장하면 실행 중인 데몬이 자동으로 다시 읽습니다. 로그: {}",
                config::log_path().display()
            ))
            .small()
            .weak(),
        );
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_task();
        let idle = self.task.is_none();
        if idle && self.status_at.elapsed() > Duration::from_secs(3) {
            self.refresh_status();
        }

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.add_space(4.0);
            if let Some(task) = &self.task {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(&task.label);
                });
            } else if let Some((ok, msg)) = &self.notice {
                let color = if *ok {
                    Color32::from_rgb(60, 180, 90)
                } else {
                    Color32::LIGHT_RED
                };
                ui.colored_label(color, msg);
            } else {
                ui.label(RichText::new("준비").weak());
            }
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.heading("로그인 알림 (Logon Alert)");
                ui.label(RichText::new("로그인 성공/실패를 감지해 텔레그램으로 알립니다.").weak());
                ui.add_space(8.0);
                ui.group(|ui| self.ui_telegram(ui, idle));
                ui.add_space(6.0);
                ui.group(|ui| self.ui_notify(ui));
                ui.add_space(6.0);
                self.ui_save(ui, idle);
                ui.add_space(10.0);
                ui.separator();
                self.ui_service(ui, idle);
            });
        });

        ctx.request_repaint_after(if idle {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(100)
        });
    }
}

/// 사용자 소유 임시 파일로 작업하고 항상 지운다 (토큰이 남지 않게).
fn with_temp_file<T>(f: impl FnOnce(&std::path::Path) -> Result<T>) -> Result<T, String> {
    let tmp = config::new_temp_file().map_err(|e| format!("임시 파일 생성 실패: {e}"))?;
    let result = f(&tmp).map_err(|e| format!("{e:#}"));
    let _ = std::fs::remove_file(&tmp);
    result
}
