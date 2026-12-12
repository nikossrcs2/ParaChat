//! Simple, functional egui front-end.
//!
//! This is intentionally not a fancy chat client: it exposes the existing,
//! audited client operations (open/create identity, add/verify contacts, send
//! and receive, groups) with explicit security warnings. All crypto and network
//! work happens on the worker thread.

use crate::brand;
use crate::worker::{self, AdminView, Command, ContactView, Event, GroupView, Snapshot};
use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, RichText, ScrollArea, TextEdit};
use parachat_client::paths::DEFAULT_PUBLIC_RELAY;
use parachat_proto::{AccountId, GroupId};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Dimmed labels that stay readable in both themes.
fn dim(ui: &egui::Ui) -> Color32 {
    ui.visuals().weak_text_color()
}

/// Warning labels, themed by egui.
fn warn(ui: &egui::Ui) -> Color32 {
    ui.visuals().warn_fg_color
}

/// Error labels, themed by egui.
fn bad(ui: &egui::Ui) -> Color32 {
    ui.visuals().error_fg_color
}

/// Positive/verified labels. egui has no semantic colour for this.
fn good(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(105, 195, 125)
    } else {
        Color32::from_rgb(22, 120, 58)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Chats,
    Contacts,
    Groups,
    Account,
    Admin,
}

/// The relay Admin tools are only exposed to the local profile named `admin`
/// (case-insensitive). Other profiles can still use chats, files and identity.
fn admin_profile(profile: &str) -> bool {
    profile.eq_ignore_ascii_case("admin")
}

/// Insert a newline every `width` characters, for displaying long
/// unbroken strings (link codes) in a bounded box. Display-only: callers
/// copy the original string, not this chunked rendering.
fn chunk_text(text: &str, width: usize) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / width.max(1));
    for (index, ch) in text.chars().enumerate() {
        if index > 0 && index % width == 0 {
            out.push('\n');
        }
        out.push(ch);
    }
    out
}

fn hovered_display_name(file: &egui::HoveredFile) -> String {
    display_file_name("", file.path.as_deref())
}

fn display_file_name(name: &str, path: Option<&std::path::Path>) -> String {
    if !name.trim().is_empty() {
        return name.to_string();
    }
    path.and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string())
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.1} GB", value / GB)
    } else if value >= MB {
        format!("{:.1} MB", value / MB)
    } else if value >= KB {
        format!("{:.1} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChatKey {
    Contact(AccountId),
    Group(GroupId),
}

pub struct ParaChatApp {
    commands: Sender<Command>,
    events: Receiver<Event>,
    busy: bool,
    snapshot: Option<Snapshot>,
    screen: Screen,
    selected: Option<ChatKey>,
    logs: VecDeque<String>,
    error: Option<String>,

    data_dir: String,
    profile: String,
    server: String,
    passphrase: String,
    passphrase_confirm: String,
    create_mode: bool,
    restore_mode: bool,
    restore_uid: String,
    restore_key: String,
    multisession_mode: bool,
    multisession_uid: String,
    multisession_master_key: String,

    pin_new: String,
    pin_confirm: String,

    add_uid: String,
    add_alias: String,
    verify_uid: String,
    verify_code: String,
    qr_uri: Option<String>,
    qr_title: String,
    qr_hint: String,
    /// Multi-part link QRs being presented one at a time (auto-advancing).
    qr_parts: Vec<String>,
    qr_part: usize,
    qr_part_since: Instant,
    qr_jump: String,

    group_name: String,
    group_members: String,
    group_member_uid: String,
    manage_group: Option<GroupId>,
    confirm_delete_contact: Option<AccountId>,
    confirm_leave_group: Option<GroupId>,

    composer: String,
    attach_path: String,
    attach_caption: String,
    save_path: String,

    admin_view: Option<AdminView>,
    admin_relay: String,
    admin_password: String,
    admin_uid: String,
    admin_premium: bool,

    auto_refresh: bool,
    last_refresh: Instant,
    show_logs: bool,
    dark_mode: bool,

    /// Freshly generated one-time link code/key, shown in the Identity
    /// panel (not the log) until the user clears them or locks the profile.
    link_code: Option<String>,
    link_key: Option<String>,
    /// Linked devices as last reported by the relay.
    devices: Vec<worker::DeviceView>,
    confirm_unlink_device: Option<String>,
}

impl ParaChatApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        data_dir: PathBuf,
        profile: String,
        server: String,
        dark_mode: bool,
    ) -> Self {
        cc.egui_ctx.set_theme(if dark_mode {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        });
        let (event_tx, event_rx) = std::sync::mpsc::channel();
        let commands = worker::spawn(event_tx);
        Self {
            commands,
            events: event_rx,
            busy: false,
            snapshot: None,
            screen: Screen::Chats,
            selected: None,
            logs: VecDeque::new(),
            error: None,
            data_dir: data_dir.display().to_string(),
            profile,
            admin_relay: server.clone(),
            server,
            passphrase: String::new(),
            passphrase_confirm: String::new(),
            create_mode: false,
            restore_mode: false,
            restore_uid: String::new(),
            restore_key: String::new(),
            multisession_mode: false,
            multisession_uid: String::new(),
            multisession_master_key: String::new(),
            pin_new: String::new(),
            pin_confirm: String::new(),
            add_uid: String::new(),
            add_alias: String::new(),
            verify_uid: String::new(),
            verify_code: String::new(),
            qr_uri: None,
            qr_title: "QR code".into(),
            qr_hint: "Display/import only — there is no camera access.".into(),
            qr_parts: Vec::new(),
            qr_part: 0,
            qr_part_since: Instant::now(),
            qr_jump: String::new(),
            group_name: String::new(),
            group_members: String::new(),
            group_member_uid: String::new(),
            manage_group: None,
            confirm_delete_contact: None,
            confirm_leave_group: None,
            composer: String::new(),
            attach_path: String::new(),
            attach_caption: String::new(),
            save_path: String::new(),
            admin_view: None,
            admin_password: String::new(),
            admin_uid: String::new(),
            admin_premium: true,
            auto_refresh: true,
            last_refresh: Instant::now(),
            show_logs: false,
            dark_mode,
            link_code: None,
            link_key: None,
            devices: Vec::new(),
            confirm_unlink_device: None,
        }
    }

    fn send(&mut self, command: Command) {
        self.error = None;
        self.busy = true;
        if self.commands.send(command).is_err() {
            self.busy = false;
            self.error = Some("the background worker stopped unexpectedly".into());
        }
    }

    /// Switch the whole UI theme and swap the window/taskbar icon to the
    /// matching light or dark variant.
    fn set_dark(&mut self, ctx: &egui::Context, dark: bool) {
        self.dark_mode = dark;
        ctx.set_theme(if dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        });
        ctx.send_viewport_cmd(egui::ViewportCommand::Icon(Some(Arc::new(brand::icon(
            dark,
        )))));
        brand::save_theme(std::path::Path::new(&self.data_dir), dark);
    }

    fn log(&mut self, text: &str) {
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            self.logs.push_back(line.to_string());
        }
        while self.logs.len() > 300 {
            self.logs.pop_front();
        }
    }

    /// Drag-and-drop attachments: a file dropped anywhere on the window is
    /// staged in the file field, so no typing or pasting of paths is needed.
    /// Press "Send file" to encrypt and upload it.
    fn handle_file_drop(&mut self, ctx: &egui::Context) {
        let (hovered, dropped) =
            ctx.input(|i| (i.raw.hovered_files.clone(), i.raw.dropped_files.clone()));

        if !hovered.is_empty() {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("parachat-file-drop"),
            ));
            painter.rect_filled(screen, 0.0, Color32::from_black_alpha(180));
            let names: Vec<String> = hovered.iter().map(hovered_display_name).collect();
            let text = if names.len() == 1 {
                format!("Drop to attach\n{}", names[0])
            } else {
                format!("Drop to attach {} files\n{}", names.len(), names.join(", "))
            };
            painter.text(
                screen.center(),
                Align2::CENTER_CENTER,
                text,
                FontId::proportional(20.0),
                Color32::WHITE,
            );
        }

        if dropped.is_empty() {
            return;
        }
        let paths: Vec<PathBuf> = dropped
            .iter()
            .filter_map(|file| file.path.clone())
            .filter(|path| path.is_file())
            .collect();
        let Some(first) = paths.first() else {
            self.error = Some(
                "the dropped item is not a file (only files can be attached, not folders)".into(),
            );
            return;
        };
        let name = first
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| first.display().to_string());
        let size = std::fs::metadata(first).map(|meta| meta.len()).unwrap_or(0);
        self.attach_path = first.display().to_string();
        self.screen = Screen::Chats;
        if paths.len() > 1 {
            self.log(&format!(
                "Attached {} ({}). {} files were dropped; only the first is staged.",
                name,
                format_size(size),
                paths.len()
            ));
        } else {
            self.log(&format!(
                "Attached {} ({}). Press \"Send file\" to encrypt and send it.",
                name,
                format_size(size)
            ));
        }
    }

    fn poll_events(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Busy(busy) => self.busy = busy,
                Event::Snapshot(snapshot) => {
                    self.ensure_selection(&snapshot);
                    self.snapshot = Some(*snapshot);
                }
                Event::Locked => {
                    self.snapshot = None;
                    self.selected = None;
                    self.manage_group = None;
                    self.confirm_delete_contact = None;
                    self.confirm_leave_group = None;
                    self.link_code = None;
                    self.link_key = None;
                    self.devices.clear();
                    self.confirm_unlink_device = None;
                    self.verify_uid.clear();
                }
                Event::LinkGenerated { code, key } => {
                    self.link_code = Some(code);
                    self.link_key = Some(key);
                    // Jump straight to Identity so the panel is in front of
                    // the user the moment generation finishes.
                    self.screen = Screen::Account;
                    self.log(
                        "Device link code generated — copy it and the key from \
                         Identity → Device link, then clear them from the screen.",
                    );
                }
                Event::Devices(devices) => {
                    self.devices = devices;
                }
                Event::Info(text) => self.log(&text),
                Event::Admin(view) => self.admin_view = Some(*view),
                Event::Error(text) => self.error = Some(text),
            }
        }
    }

    fn ensure_selection(&mut self, snapshot: &Snapshot) {
        let valid = match self.selected {
            Some(ChatKey::Contact(account)) => snapshot
                .contacts
                .iter()
                .any(|contact| contact.account == account),
            Some(ChatKey::Group(id)) => snapshot.groups.iter().any(|group| group.id == id),
            None => false,
        };
        if valid {
            return;
        }
        self.selected = snapshot
            .contacts
            .first()
            .map(|contact| ChatKey::Contact(contact.account))
            .or_else(|| {
                snapshot
                    .groups
                    .first()
                    .map(|group| ChatKey::Group(group.id))
            });
    }

    fn submit_login(&mut self) {
        let data_dir = self.data_dir.trim();
        if data_dir.is_empty() {
            self.error = Some("data directory is empty".into());
            return;
        }
        if self.passphrase.len() < 8 {
            self.error = Some("passphrase must be at least 8 characters".into());
            return;
        }
        if self.create_mode {
            if self.passphrase != self.passphrase_confirm {
                self.error = Some("passphrases do not match".into());
                return;
            }
            if self.server.trim().is_empty() {
                self.error = Some("relay URL is empty".into());
                return;
            }
            let command = Command::Init {
                profile: self.profile.trim().to_string(),
                server: self.server.trim().to_string(),
                data_dir: PathBuf::from(data_dir),
                passphrase: std::mem::take(&mut self.passphrase),
            };
            self.passphrase_confirm.clear();
            self.send(command);
        } else if self.restore_mode {
            if self.passphrase != self.passphrase_confirm {
                self.error = Some("new PINs do not match".into());
                return;
            }
            if self.restore_uid.trim().is_empty() || self.restore_key.trim().is_empty() {
                self.error = Some("UID and recovery key are required".into());
                return;
            }
            if self.server.trim().is_empty() {
                self.error = Some("relay URL is empty".into());
                return;
            }
            let command = Command::Restore {
                profile: self.profile.trim().to_string(),
                server: self.server.trim().to_string(),
                uid: self.restore_uid.trim().to_string(),
                recovery_key: self.restore_key.trim().to_string(),
                data_dir: PathBuf::from(data_dir),
                passphrase: std::mem::take(&mut self.passphrase),
            };
            self.passphrase_confirm.clear();
            self.restore_key.clear();
            self.send(command);
        } else if self.multisession_mode {
            if self.passphrase != self.passphrase_confirm {
                self.error = Some("passphrases do not match".into());
                return;
            }
            let link_code = self.multisession_uid.trim();
            let link_has_key =
                !self.multisession_master_key.trim().is_empty() || link_code.contains("key=");
            if link_code.is_empty() || !link_has_key {
                self.error = Some(
                    "device link code and link key are required (or paste a \
                     parachat://link/v1 QR URI containing both)"
                        .into(),
                );
                return;
            }
            if self.server.trim().is_empty() {
                self.error = Some("relay URL is empty".into());
                return;
            }
            let command = Command::Link {
                profile: self.profile.trim().to_string(),
                server: self.server.trim().to_string(),
                code: self.multisession_uid.trim().to_string(),
                key: self.multisession_master_key.trim().to_string(),
                data_dir: PathBuf::from(data_dir),
                passphrase: std::mem::take(&mut self.passphrase),
            };
            self.passphrase_confirm.clear();
            self.multisession_uid.clear();
            self.multisession_master_key.clear();
            self.send(command);
        } else {
            if self.server.trim().is_empty() {
                self.error = Some("relay URL is empty".into());
                return;
            }
            let command = Command::Open {
                profile: self.profile.trim().to_string(),
                server: self.server.trim().to_string(),
                data_dir: PathBuf::from(data_dir),
                passphrase: std::mem::take(&mut self.passphrase),
            };
            self.send(command);
        }
    }
}

impl eframe::App for ParaChatApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        self.handle_file_drop(ctx);

        // Never leave a non-Admin profile on the Admin screen, even if the
        // profile was switched while that screen was open.
        if self.screen == Screen::Admin
            && self
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| !admin_profile(&snapshot.profile))
        {
            self.screen = Screen::Chats;
        }

        if self.auto_refresh
            && self.snapshot.is_some()
            && !self.busy
            && self.last_refresh.elapsed() >= Duration::from_secs(20)
        {
            self.last_refresh = Instant::now();
            self.send(Command::Receive);
        }

        self.top_panel(ctx);
        let rotation_due = self
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.pin_rotation_due)
            .unwrap_or(false);
        if rotation_due {
            egui::CentralPanel::default().show(ctx, |ui| self.pin_rotation_ui(ui));
        } else {
            if self.snapshot.is_some() {
                self.nav_panel(ctx);
            }
            // Panels must be registered before the CentralPanel that fills the rest.
            self.logs_panel(ctx);
            if self.snapshot.is_some() {
                self.main_panel(ctx);
            } else {
                egui::CentralPanel::default().show(ctx, |ui| self.login_ui(ui));
            }
        }
        self.qr_window(ctx);

        ctx.request_repaint_after(Duration::from_millis(200));
    }
}

impl ParaChatApp {
    fn top_panel(&mut self, ctx: &egui::Context) {
        let logged_in = self.snapshot.is_some();
        let epoch_skipped = self.snapshot.as_ref().map(|s| s.epoch_skipped).unwrap_or(0);
        let pending = self.snapshot.as_ref().map(|s| s.pending).unwrap_or(0);
        let account = self.snapshot.as_ref().map(|s| s.account.to_hex());
        let busy = self.busy;

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                brand::mark_widget(ui, 25.0);
                ui.add_space(4.0);
                ui.heading("ParaChat");
                ui.label(
                    RichText::new("security-first end-to-end messaging")
                        .small()
                        .color(dim(ui)),
                );
                if let Some(account) = &account {
                    ui.separator();
                    ui.label(RichText::new(short_hex(account)).monospace());
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (label, tip) = if self.dark_mode {
                        ("Light mode", "Switch to the light theme")
                    } else {
                        ("Dark mode", "Switch to the dark theme")
                    };
                    if ui.button(label).on_hover_text(tip).clicked() {
                        self.set_dark(ctx, !self.dark_mode);
                    }
                    ui.separator();
                    if logged_in {
                        if ui
                            .add_enabled(!busy, egui::Button::new("Lock"))
                            .on_hover_text("Clear keys from the UI process")
                            .clicked()
                        {
                            self.send(Command::Lock);
                        }
                        if ui
                            .add_enabled(!busy, egui::Button::new("Refresh keys"))
                            .on_hover_text("Publish a fresh signed bundle and one-time keys")
                            .clicked()
                        {
                            self.send(Command::Refresh);
                        }
                        if ui
                            .add_enabled(!busy, egui::Button::new("Check messages"))
                            .clicked()
                        {
                            self.last_refresh = Instant::now();
                            self.send(Command::Receive);
                        }
                        ui.checkbox(&mut self.auto_refresh, "Auto-check");
                        if ui.selectable_label(self.show_logs, "Activity").clicked() {
                            self.show_logs = !self.show_logs;
                        }
                    }
                });
            });

            if let Some(error) = &self.error {
                ui.colored_label(bad(ui), format!("Error: {error}"));
            }
            if logged_in && epoch_skipped > 0 {
                ui.colored_label(
                    warn(ui),
                    format!(
                        "Clock/epoch note: advanced {epoch_skipped} hourly epoch(s) since last use."
                    ),
                );
            }
            if logged_in && pending > 0 {
                ui.colored_label(
                    warn(ui),
                    format!("{pending} message(s) are locked pending verification or a group key."),
                );
            }
            if self.busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Working…");
                });
            }
            ui.add_space(3.0);
        });
    }

    fn nav_panel(&mut self, ctx: &egui::Context) {
        let Some(snapshot) = self.snapshot.clone() else {
            return;
        };
        egui::SidePanel::left("nav")
            .resizable(true)
            .default_width(235.0)
            .width_range(190.0..=340.0)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.label(RichText::new(&snapshot.profile).strong());
                ui.label(
                    RichText::new(format!("{}…", &snapshot.account.to_hex()[..8]))
                        .monospace()
                        .small()
                        .color(dim(ui)),
                );
                ui.separator();

                let mut screens = vec![
                    (Screen::Chats, "Chats"),
                    (Screen::Contacts, "Contacts"),
                    (Screen::Groups, "Groups"),
                    (Screen::Account, "Identity"),
                ];
                if admin_profile(&snapshot.profile) {
                    screens.push((Screen::Admin, "Relay Admin"));
                }
                for (screen, label) in screens {
                    if ui.selectable_label(self.screen == screen, label).clicked() {
                        self.screen = screen;
                    }
                }

                if self.screen == Screen::Chats {
                    ui.separator();
                    if snapshot.contacts.is_empty() && snapshot.groups.is_empty() {
                        ui.label(RichText::new("No conversations yet.").color(dim(ui)));
                        ui.label(
                            RichText::new("Add a contact, verify its SAS, then chat.")
                                .small()
                                .color(dim(ui)),
                        );
                    }
                    if !snapshot.contacts.is_empty() {
                        ui.label(RichText::new("DIRECT").small().color(dim(ui)));
                    }
                    for contact in &snapshot.contacts {
                        let marker = if contact.verified { "[v]" } else { "[?]" };
                        let label = format!("{marker} {}", contact.label);
                        let selected = self.selected == Some(ChatKey::Contact(contact.account));
                        if ui.selectable_label(selected, label).clicked() {
                            self.selected = Some(ChatKey::Contact(contact.account));
                        }
                    }
                    if !snapshot.groups.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("GROUPS").small().color(dim(ui)));
                    }
                    for group in &snapshot.groups {
                        let label = format!("# {}", group.name);
                        let selected = self.selected == Some(ChatKey::Group(group.id));
                        if ui.selectable_label(selected, label).clicked() {
                            self.selected = Some(ChatKey::Group(group.id));
                        }
                    }
                }
            });
    }

    fn main_panel(&mut self, ctx: &egui::Context) {
        let Some(snapshot) = self.snapshot.clone() else {
            return;
        };
        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Chats => self.chats_ui(ui, &snapshot),
            Screen::Contacts => self.contacts_ui(ui, &snapshot),
            Screen::Groups => self.groups_ui(ui, &snapshot),
            Screen::Account => self.account_ui(ui, &snapshot),
            Screen::Admin => self.admin_ui(ui, &snapshot),
        });
    }

    fn login_ui(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                brand::lockup(ui, 168.0);
                ui.add_space(6.0);
                ui.label(
                    "Your keys and messages are stored encrypted on this machine. \
                     The relay only sees ciphertext and routing metadata.",
                );
            });
            ui.add_space(16.0);

            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_max_width(620.0);
                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(
                            !self.create_mode && !self.restore_mode && !self.multisession_mode,
                            "Open existing profile",
                        )
                        .clicked()
                    {
                        self.create_mode = false;
                        self.restore_mode = false;
                        self.multisession_mode = false;
                    }
                    if ui
                        .selectable_label(self.create_mode, "Create new identity")
                        .clicked()
                    {
                        self.create_mode = true;
                        self.restore_mode = false;
                        self.multisession_mode = false;
                    }
                    if ui
                        .selectable_label(self.restore_mode, "Restore from backup")
                        .clicked()
                    {
                        self.restore_mode = true;
                        self.create_mode = false;
                        self.multisession_mode = false;
                    }
                    if ui
                        .selectable_label(self.multisession_mode, "Link another device")
                        .clicked()
                    {
                        self.multisession_mode = true;
                        self.create_mode = false;
                        self.restore_mode = false;
                    }
                });
                ui.separator();

                egui::Grid::new("login-grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Data directory");
                        ui.add(
                            TextEdit::singleline(&mut self.data_dir)
                                .desired_width(420.0)
                                .hint_text("%LOCALAPPDATA%\\ParaChat"),
                        );
                        ui.end_row();

                        ui.label("Profile");
                        ui.add(
                            TextEdit::singleline(&mut self.profile)
                                .desired_width(240.0)
                                .hint_text("main"),
                        );
                        ui.end_row();

                        ui.label("Relay URL");
                        ui.vertical(|ui| {
                            ui.add(
                                TextEdit::singleline(&mut self.server)
                                    .desired_width(420.0)
                                    .hint_text(DEFAULT_PUBLIC_RELAY),
                            );
                            ui.horizontal(|ui| {
                                if ui.small_button("Public relay").clicked() {
                                    self.server = DEFAULT_PUBLIC_RELAY.to_string();
                                }
                                if ui.small_button("Local relay").clicked() {
                                    self.server = "http://127.0.0.1:8080".to_string();
                                }
                                if !self.create_mode && !self.restore_mode && !self.multisession_mode {
                                    ui.label(
                                        RichText::new(
                                            "Opening with a different relay updates this profile.",
                                        )
                                        .small()
                                        .color(dim(ui)),
                                    );
                                }
                            });
                        });
                        ui.end_row();

                        if self.create_mode {
                            ui.label("Storage");
                            ui.label(
                                "The relay operator sets retention and upload limits. The public \
                                 relay uses a 7-day pool, with permanent storage available on request.",
                            );
                            ui.end_row();
                        }

                        if self.restore_mode {
                            ui.label("UID");
                            ui.add(
                                TextEdit::singleline(&mut self.restore_uid)
                                    .desired_width(420.0)
                                    .hint_text("saved 32 hex character UID"),
                            );
                            ui.end_row();

                            ui.label("Recovery key");
                            ui.add(
                                TextEdit::singleline(&mut self.restore_key)
                                    .password(true)
                                    .desired_width(420.0)
                                    .hint_text("saved 64 hex character recovery key"),
                            );
                            ui.end_row();
                        }

                        if self.multisession_mode {
                            ui.label("Device link code");
                            // Single-line on purpose: a multiline field expands
                            // to fit a pasted PCL1 code and pushes the rest of
                            // the login form off-screen. This scrolls sideways.
                            ui.add(
                                TextEdit::singleline(&mut self.multisession_uid)
                                    .desired_width(420.0)
                                    .hint_text("PCL1-… code or parachat://link/v1 QR URI"),
                            );
                            ui.end_row();

                            ui.label("Link key");
                            ui.add(
                                TextEdit::singleline(&mut self.multisession_master_key)
                                    .desired_width(420.0)
                                    .hint_text("64 hex character one-time link key"),
                            );
                            ui.end_row();
                        }

                        ui.label(if self.restore_mode || self.multisession_mode {
                            "New PIN"
                        } else {
                            "Passphrase"
                        });
                        ui.add(
                            TextEdit::singleline(&mut self.passphrase)
                                .password(true)
                                .desired_width(280.0)
                                .hint_text("at least 8 characters"),
                        );
                        ui.end_row();

                        if self.create_mode || self.restore_mode || self.multisession_mode {
                            ui.label(if self.restore_mode || self.multisession_mode {
                                "Repeat new PIN"
                            } else {
                                "Repeat passphrase"
                            });
                            ui.add(
                                TextEdit::singleline(&mut self.passphrase_confirm)
                                    .password(true)
                                    .desired_width(280.0),
                            );
                            ui.end_row();
                        }
                    });

                ui.add_space(6.0);
                let confirm_ready = self.passphrase == self.passphrase_confirm;
                let restore_ready =
                    !self.restore_uid.trim().is_empty() && !self.restore_key.trim().is_empty();
                let multisession_ready = !self.multisession_uid.trim().is_empty()
                    && (!self.multisession_master_key.trim().is_empty()
                        || self.multisession_uid.contains("key="));
                let ready = !self.busy
                    && self.passphrase.len() >= 8
                    && if self.create_mode {
                        confirm_ready && !self.server.trim().is_empty()
                    } else if self.restore_mode {
                        confirm_ready && restore_ready && !self.server.trim().is_empty()
                    } else if self.multisession_mode {
                        confirm_ready && multisession_ready && !self.server.trim().is_empty()
                    } else {
                        !self.server.trim().is_empty()
                    };
                let label = if self.create_mode {
                    "Create identity"
                } else if self.restore_mode {
                    "Restore from backup"
                } else if self.multisession_mode {
                    "Link this device"
                } else {
                    "Open profile"
                };
                if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                    self.submit_login();
                }
                if self.busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Contacting the relay…");
                    });
                }
            });

            ui.add_space(12.0);
            ui.label(
                RichText::new(
                    "The passphrase is never stored. Losing it loses this identity.\n\
                     The relay is HTTP-only; put TLS in front of it for any non-loopback use.",
                )
                .small()
                .color(dim(ui)),
            );

            if let Some(error) = &self.error {
                ui.add_space(8.0);
                ui.colored_label(bad(ui), format!("Error: {error}"));
            }
        });
    }

    fn pin_rotation_ui(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.heading("Daily PIN change required");
                ui.colored_label(
                    warn(ui),
                    "The profile is unlocked, but normal use is blocked until you choose a new PIN.",
                );
                ui.label(
                    "ParaChat requires a PIN change once every 24 hours. If the next day is \
                     missed as well, the next launch performs a panic wipe of all local data.",
                );
            });
            ui.add_space(16.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_max_width(460.0);
                egui::Grid::new("rotate-grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("New PIN");
                        ui.add(
                            TextEdit::singleline(&mut self.pin_new)
                                .password(true)
                                .desired_width(280.0)
                                .hint_text("at least 8 characters"),
                        );
                        ui.end_row();
                        ui.label("Repeat new PIN");
                        ui.add(
                            TextEdit::singleline(&mut self.pin_confirm)
                                .password(true)
                                .desired_width(280.0),
                        );
                        ui.end_row();
                    });
                let ready = !self.busy
                    && self.pin_new.len() >= 8
                    && self.pin_new == self.pin_confirm;
                if ui
                    .add_enabled(ready, egui::Button::new("Change PIN and continue"))
                    .clicked()
                {
                    let new_pin = std::mem::take(&mut self.pin_new);
                    self.pin_confirm.clear();
                    self.send(Command::RotatePin { new_pin });
                }
            });
            if let Some(error) = &self.error {
                ui.add_space(8.0);
                ui.colored_label(bad(ui), format!("Error: {error}"));
            }
        });
    }

    fn chats_ui(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let Some(key) = self.selected else {
            ui.heading("Chats");
            ui.label("Select a conversation, or add and verify a contact first.");
            return;
        };

        match key {
            ChatKey::Contact(account) => {
                let Some(contact) = snapshot
                    .contacts
                    .iter()
                    .find(|contact| contact.account == account)
                    .cloned()
                else {
                    ui.heading("Chats");
                    ui.label("That contact is no longer in the local state.");
                    return;
                };
                self.direct_chat_ui(ui, snapshot, &contact);
            }
            ChatKey::Group(id) => {
                let Some(group) = snapshot.groups.iter().find(|group| group.id == id).cloned()
                else {
                    ui.heading("Chats");
                    ui.label("That group is no longer in the local state.");
                    return;
                };
                self.group_chat_ui(ui, snapshot, &group);
            }
        }
    }

    fn direct_chat_ui(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot, contact: &ContactView) {
        ui.horizontal(|ui| {
            ui.heading(&contact.label);
            if contact.verified {
                ui.colored_label(good(ui), "VERIFIED");
            } else {
                ui.colored_label(warn(ui), "UNVERIFIED");
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new(contact.account.to_hex()).monospace().small());
            if ui.small_button("copy UID").clicked() {
                ui.ctx().copy_text(contact.account.to_hex());
            }
        });

        if !contact.verified {
            ui.add_space(4.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.colored_label(
                    warn(ui),
                    "Unverified: outgoing messages are blocked and incoming messages stay locked.",
                );
                ui.label("Compare this short authentication string in person:");
                ui.label(RichText::new(&contact.sas).monospace().size(20.0).strong());
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.verify_code)
                            .desired_width(240.0)
                            .hint_text("code shown on the other device"),
                    );
                    let ready = !self.busy && !self.verify_code.trim().is_empty();
                    if ui
                        .add_enabled(ready, egui::Button::new("Confirm verification"))
                        .clicked()
                    {
                        let code = self.verify_code.trim().to_string();
                        self.verify_code.clear();
                        self.send(Command::VerifyContact {
                            uid: contact.account.to_hex(),
                            code,
                        });
                    }
                    if ui.button("Refresh SAS").clicked() {
                        self.send(Command::RefreshContact {
                            uid: contact.account.to_hex(),
                        });
                    }
                    if ui.button("Show QR").clicked() {
                        self.qr_title = "Verification QR".into();
                        self.qr_hint = "Display/import only — there is no camera access.".into();
                        self.qr_uri = Some(verify_uri(contact));
                    }
                });
            });
        }

        ui.separator();
        let reserved = 78.0;
        let height = (ui.available_height() - reserved).max(90.0);
        ScrollArea::vertical()
            .max_height(height)
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                let entries: Vec<_> = snapshot
                    .history
                    .iter()
                    .filter(|entry| direct_entry(entry, snapshot.account, contact.account))
                    .collect();
                if entries.is_empty() {
                    ui.label(RichText::new("No messages yet.").color(dim(ui)));
                }
                for entry in entries {
                    self.history_entry_ui(ui, entry);
                }
            });

        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("File").small().color(dim(ui)));
            ui.add(
                TextEdit::singleline(&mut self.attach_path)
                    .desired_width(300.0)
                    .hint_text("drop a file here, or paste a path"),
            );
            ui.add(
                TextEdit::singleline(&mut self.attach_caption)
                    .desired_width(180.0)
                    .hint_text("caption (optional)"),
            );
            let file_ready = contact.verified && !self.busy && !self.attach_path.trim().is_empty();
            if ui
                .add_enabled(file_ready, egui::Button::new("Send file"))
                .clicked()
            {
                let path = self.attach_path.trim().to_string();
                let caption = self.attach_caption.trim().to_string();
                self.attach_path.clear();
                self.attach_caption.clear();
                self.send(Command::SendFile {
                    uid: contact.account.to_hex(),
                    path,
                    caption,
                });
            }
        });
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 96.0).max(140.0);
            let response = ui.add_sized(
                [width, 26.0],
                TextEdit::singleline(&mut self.composer).hint_text(if contact.verified {
                    "Write a message…"
                } else {
                    "Verify the contact before sending"
                }),
            );
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let ready = contact.verified && !self.busy && !self.composer.trim().is_empty();
            if ui.add_enabled(ready, egui::Button::new("Send")).clicked() || (enter && ready) {
                let text = self.composer.trim().to_string();
                if !text.is_empty() {
                    self.composer.clear();
                    self.send(Command::SendDirect {
                        uid: contact.account.to_hex(),
                        text,
                    });
                }
            }
        });
    }

    fn group_chat_ui(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot, group: &GroupView) {
        ui.horizontal(|ui| {
            ui.heading(format!("# {}", group.name));
            ui.label(
                RichText::new(format!("{} member(s)", group.members.len()))
                    .small()
                    .color(dim(ui)),
            );
            if group.is_creator {
                ui.colored_label(dim(ui), "you are the creator");
            }
        });
        let unverified = group
            .members
            .iter()
            .filter(|member| !member.verified)
            .count();
        if unverified > 0 {
            ui.colored_label(
                warn(ui),
                format!(
                    "{unverified} unverified member(s) cannot read group messages until verified."
                ),
            );
        }

        ui.separator();
        let reserved = 78.0;
        let height = (ui.available_height() - reserved).max(90.0);
        ScrollArea::vertical()
            .max_height(height)
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                let entries: Vec<_> = snapshot
                    .history
                    .iter()
                    .filter(|entry| entry.group == Some(group.id))
                    .collect();
                if entries.is_empty() {
                    ui.label(RichText::new("No messages yet.").color(dim(ui)));
                }
                for entry in entries {
                    self.history_entry_ui(ui, entry);
                }
            });

        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("File").small().color(dim(ui)));
            ui.add(
                TextEdit::singleline(&mut self.attach_path)
                    .desired_width(300.0)
                    .hint_text("drop a file here, or paste a path"),
            );
            ui.add(
                TextEdit::singleline(&mut self.attach_caption)
                    .desired_width(180.0)
                    .hint_text("caption (optional)"),
            );
            let file_ready = !self.busy && !self.attach_path.trim().is_empty();
            if ui
                .add_enabled(file_ready, egui::Button::new("Send file"))
                .clicked()
            {
                let path = self.attach_path.trim().to_string();
                let caption = self.attach_caption.trim().to_string();
                self.attach_path.clear();
                self.attach_caption.clear();
                self.send(Command::SendGroupFile {
                    name: group.name.clone(),
                    path,
                    caption,
                });
            }
        });
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 96.0).max(140.0);
            let response = ui.add_sized(
                [width, 26.0],
                TextEdit::singleline(&mut self.composer).hint_text("Write to the group…"),
            );
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let ready = !self.busy && !self.composer.trim().is_empty();
            if ui.add_enabled(ready, egui::Button::new("Send")).clicked() || (enter && ready) {
                let text = self.composer.trim().to_string();
                if !text.is_empty() {
                    self.composer.clear();
                    self.send(Command::SendGroup {
                        name: group.name.clone(),
                        text,
                    });
                }
            }
        });
    }

    fn contacts_ui(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        ui.heading("Contacts");
        ui.label(
            RichText::new(
                "Fetching a bundle is untrusted discovery. A contact becomes trusted only \
                 after you compare the SAS in person.",
            )
            .small()
            .color(dim(ui)),
        );
        ui.add_space(6.0);

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label("Add a contact");
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.add_uid)
                        .desired_width(360.0)
                        .hint_text("32 hex character UID"),
                );
                ui.label("Alias");
                ui.add(
                    TextEdit::singleline(&mut self.add_alias)
                        .desired_width(130.0)
                        .hint_text("optional"),
                );
                let ready = !self.busy && !self.add_uid.trim().is_empty();
                if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
                    let uid = self.add_uid.trim().to_string();
                    let alias = self.add_alias.trim().to_string();
                    self.add_uid.clear();
                    self.add_alias.clear();
                    self.send(Command::AddContact { uid, alias });
                }
            });
        });

        ui.add_space(8.0);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if snapshot.contacts.is_empty() {
                    ui.label(RichText::new("No contacts yet.").color(dim(ui)));
                }
                for contact in &snapshot.contacts {
                    self.contact_card(ui, contact);
                }
            });
    }

    fn contact_card(&mut self, ui: &mut egui::Ui, contact: &ContactView) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&contact.label).strong());
                if contact.verified {
                    ui.colored_label(good(ui), "VERIFIED");
                } else {
                    ui.colored_label(warn(ui), "UNVERIFIED");
                }
                ui.label(
                    RichText::new(format!("{} device(s)", contact.devices))
                        .small()
                        .color(dim(ui)),
                );
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new(contact.account.to_hex()).monospace().small());
                if ui.small_button("copy").clicked() {
                    ui.ctx().copy_text(contact.account.to_hex());
                }
            });
            ui.label(
                RichText::new(format!("master {}", short_hex(&contact.master)))
                    .small()
                    .color(dim(ui)),
            );
            ui.label(format!("SAS: {}", contact.sas));

            ui.horizontal(|ui| {
                if ui.button("Open chat").clicked() {
                    self.selected = Some(ChatKey::Contact(contact.account));
                    self.screen = Screen::Chats;
                }
                if ui.button("Refresh bundle").clicked() {
                    self.send(Command::RefreshContact {
                        uid: contact.account.to_hex(),
                    });
                }
                if ui.button("Verify QR").clicked() {
                    self.qr_title = "Verification QR".into();
                    self.qr_hint = "Display/import only — there is no camera access.".into();
                    self.qr_uri = Some(verify_uri(contact));
                }
                if !contact.verified && ui.button("Verify").clicked() {
                    self.verify_uid = contact.account.to_hex();
                    self.verify_code.clear();
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Delete contact"))
                    .on_hover_text(
                        "Remove this contact and its local 1:1 history from this profile",
                    )
                    .clicked()
                {
                    self.confirm_delete_contact = Some(contact.account);
                    self.confirm_leave_group = None;
                }
            });

            if self.confirm_delete_contact == Some(contact.account) {
                ui.separator();
                ui.colored_label(
                    warn(ui),
                    "Delete this contact? Its local 1:1 messages, file keys and Olm sessions \
                     are removed from this profile. The other person's copy and the relay are \
                     unchanged. Group messages are kept.",
                );
                ui.horizontal(|ui| {
                    let ready = !self.busy;
                    if ui
                        .add_enabled(
                            ready,
                            egui::Button::new(RichText::new("Delete contact").color(bad(ui))),
                        )
                        .clicked()
                    {
                        self.confirm_delete_contact = None;
                        self.verify_uid.clear();
                        self.verify_code.clear();
                        self.send(Command::DeleteContact {
                            uid: contact.account.to_hex(),
                        });
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_delete_contact = None;
                    }
                });
            }

            if self.verify_uid == contact.account.to_hex() {
                ui.separator();
                ui.label("Compare this SAS with the other person, then type it here:");
                ui.label(RichText::new(&contact.sas).monospace().size(18.0).strong());
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.verify_code)
                            .desired_width(240.0)
                            .hint_text("SAS code"),
                    );
                    let ready = !self.busy && !self.verify_code.trim().is_empty();
                    if ui
                        .add_enabled(ready, egui::Button::new("Confirm"))
                        .clicked()
                    {
                        let code = self.verify_code.trim().to_string();
                        self.verify_code.clear();
                        self.verify_uid.clear();
                        self.send(Command::VerifyContact {
                            uid: contact.account.to_hex(),
                            code,
                        });
                    }
                    if ui.button("Cancel").clicked() {
                        self.verify_uid.clear();
                        self.verify_code.clear();
                    }
                });
            }
        });
        ui.add_space(6.0);
    }

    fn groups_ui(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        ui.heading("Groups");
        ui.label(
            RichText::new(
                "Any member can send with their own Megolm session. Only the creator can \
                 change membership. Unverified members stay locked.",
            )
            .small()
            .color(dim(ui)),
        );
        ui.add_space(6.0);

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label("Create a group");
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(
                    TextEdit::singleline(&mut self.group_name)
                        .desired_width(180.0)
                        .hint_text("team"),
                );
                ui.label("Members");
                ui.add(
                    TextEdit::singleline(&mut self.group_members)
                        .desired_width(330.0)
                        .hint_text("UIDs separated by commas"),
                );
                let ready = !self.busy && !self.group_name.trim().is_empty();
                if ui.add_enabled(ready, egui::Button::new("Create")).clicked() {
                    let name = self.group_name.trim().to_string();
                    let members = self.group_members.trim().to_string();
                    self.group_name.clear();
                    self.group_members.clear();
                    self.send(Command::CreateGroup { name, members });
                }
            });
            ui.label(
                RichText::new("Only contacts whose SAS you already verified receive a key.")
                    .small()
                    .color(dim(ui)),
            );
        });

        ui.add_space(8.0);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if snapshot.groups.is_empty() {
                    ui.label(RichText::new("No groups yet.").color(dim(ui)));
                }
                for group in &snapshot.groups {
                    self.group_card(ui, group);
                }
            });
    }

    fn group_card(&mut self, ui: &mut egui::Ui, group: &GroupView) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("# {}", group.name)).strong());
                if group.is_creator {
                    ui.colored_label(dim(ui), "creator");
                }
                ui.label(
                    RichText::new(format!("creator {}", short_hex(&group.creator.to_hex())))
                        .small()
                        .color(dim(ui)),
                );
                ui.label(
                    RichText::new(short_hex(&group.id.to_hex()))
                        .monospace()
                        .small()
                        .color(dim(ui)),
                );
            });
            for member in &group.members {
                ui.horizontal(|ui| {
                    ui.label(if member.is_creator {
                        format!("{} (creator)", member.label)
                    } else {
                        member.label.clone()
                    });
                    if member.verified {
                        ui.colored_label(good(ui), "verified");
                    } else {
                        ui.colored_label(warn(ui), "UNVERIFIED");
                    }
                    if group.is_creator
                        && self.manage_group == Some(group.id)
                        && !member.is_creator
                        && ui.small_button("remove").clicked()
                    {
                        self.send(Command::RemoveGroupMember {
                            group: group.name.clone(),
                            uid: member.account.to_hex(),
                        });
                    }
                });
            }
            ui.horizontal(|ui| {
                if ui.button("Open chat").clicked() {
                    self.selected = Some(ChatKey::Group(group.id));
                    self.screen = Screen::Chats;
                }
                if group.is_creator {
                    let managing = self.manage_group == Some(group.id);
                    if ui
                        .button(if managing {
                            "Close manage"
                        } else {
                            "Manage members"
                        })
                        .clicked()
                    {
                        self.manage_group = if managing { None } else { Some(group.id) };
                        self.group_member_uid.clear();
                    }
                }
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(if group.is_creator {
                            "Delete group"
                        } else {
                            "Leave group"
                        }),
                    )
                    .clicked()
                {
                    self.confirm_leave_group = Some(group.id);
                    self.confirm_delete_contact = None;
                }
            });

            if self.confirm_leave_group == Some(group.id) {
                ui.separator();
                if group.is_creator {
                    ui.colored_label(
                        warn(ui),
                        "Delete this group from this profile? Its local message history is \
                         removed. Other members keep their copy; no delete notice is sent.",
                    );
                } else {
                    ui.colored_label(
                        warn(ui),
                        "Leave this group? Its local message history is removed. No leave \
                         message is sent, so the creator still lists this UID until they \
                         remove it.",
                    );
                }
                ui.horizontal(|ui| {
                    let ready = !self.busy;
                    let label = if group.is_creator {
                        "Delete group"
                    } else {
                        "Leave group"
                    };
                    if ui
                        .add_enabled(
                            ready,
                            egui::Button::new(RichText::new(label).color(bad(ui))),
                        )
                        .clicked()
                    {
                        self.confirm_leave_group = None;
                        self.manage_group = None;
                        self.group_member_uid.clear();
                        self.send(Command::LeaveGroup {
                            group: group.name.clone(),
                        });
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_leave_group = None;
                    }
                });
            }

            if group.is_creator && self.manage_group == Some(group.id) {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.group_member_uid)
                            .desired_width(330.0)
                            .hint_text("contact UID to add"),
                    );
                    let ready = !self.busy && !self.group_member_uid.trim().is_empty();
                    if ui
                        .add_enabled(ready, egui::Button::new("Add member"))
                        .clicked()
                    {
                        let uid = self.group_member_uid.trim().to_string();
                        self.group_member_uid.clear();
                        self.send(Command::AddGroupMember {
                            group: group.name.clone(),
                            uid,
                        });
                    }
                });
                ui.label(
                    RichText::new("Adding a member rotates the group key for verified members.")
                        .small()
                        .color(dim(ui)),
                );
            }
        });
        ui.add_space(6.0);
    }

    /// Multi-device panel: generate a one-time link code/key (shown here,
    /// with copy buttons — never buried in the activity log), and list or
    /// revoke the devices registered for this account.
    fn device_link_ui(&mut self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(RichText::new("Device link (multi-device)").strong());
            ui.label(
                RichText::new(
                    "Generate a one-time PCL1 code + key for another device or profile of \
                     this account. The new device gets its own mailbox, shares your verified \
                     contacts, and can be revoked below. Generate a fresh pair per device.",
                )
                .small()
                .color(dim(ui)),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Generate link code"))
                    .clicked()
                {
                    self.send(Command::ExportLink);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Refresh devices"))
                    .clicked()
                {
                    self.send(Command::ListDevices);
                }
            });

            if let (Some(code), Some(key)) = (self.link_code.clone(), self.link_key.clone()) {
                ui.add_space(6.0);
                ui.colored_label(
                    warn(ui),
                    "Treat the code and key below as secrets. Anyone with both can link \
                     their device to this account. Clear them from this screen when done.",
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("1 · Link code").strong());
                    if ui.small_button("copy code").clicked() {
                        ui.ctx().copy_text(code.clone());
                    }
                });
                // Fixed-height display box: a multiline TextEdit would expand
                // to fit the entire code, swallowing the rest of the page
                // and the mouse wheel. The copy button above copies the
                // stored original; line breaks here are display-only.
                let display_code = chunk_text(&code, 48);
                egui::ScrollArea::vertical()
                    .max_height(84.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.label(RichText::new(display_code).monospace().small());
                    });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("2 · Link key").strong());
                    if ui.small_button("copy key").clicked() {
                        ui.ctx().copy_text(key.clone());
                    }
                });
                let mut shown_key = key.clone();
                ui.add(
                    TextEdit::singleline(&mut shown_key)
                        .desired_width(ui.available_width())
                        .font(egui::FontId::monospace(13.0))
                        .hint_text("one-time link key"),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("Show link QR").clicked() {
                        let parts = parachat_client::app::device_link_qr_parts(&code, &key);
                        self.qr_title = "Device link QR".into();
                        if parts.parts.len() == 1 {
                            self.qr_hint =
                                "Scan with ParaChat mobile (Link a device → Scan QR code), or \
                                 paste the URI into the link-code field on another device."
                                    .into();
                            self.qr_parts.clear();
                            self.qr_uri = parts.parts.into_iter().next();
                        } else {
                            self.qr_hint = format!(
                                "This link is split into {} QR codes. Scan each one with \
                                 ParaChat mobile (Link a device → Scan QR code) — it keeps \
                                 scanning until all parts are captured. Codes auto-advance; \
                                 hover this window to hold the current part still.",
                                parts.parts.len()
                            );
                            self.qr_part = 0;
                            self.qr_part_since = Instant::now();
                            self.qr_uri = parts.parts.first().cloned();
                            self.qr_parts = parts.parts;
                        }
                    }
                    if ui.button("Done - clear code and key from screen").clicked() {
                        self.link_code = None;
                        self.link_key = None;
                    }
                });
            } else {
                ui.label(
                    RichText::new(
                        "No link code generated yet. Press “Generate link code”, then paste \
                         the code and enter the key on the new device under “Link another \
                         device”.",
                    )
                    .small()
                    .color(dim(ui)),
                );
            }

            ui.add_space(8.0);
            ui.label(RichText::new("Linked devices").strong());
            if self.devices.is_empty() {
                ui.label(
                    RichText::new("No device list loaded yet — press “Refresh devices”.")
                        .small()
                        .color(dim(ui)),
                );
            } else {
                let devices = self.devices.clone();
                for device in devices {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&device.device_id).monospace().small());
                        if device.this_device {
                            ui.colored_label(good(ui), "(this device)");
                        }
                        ui.label(
                            RichText::new(format!(
                                "mailbox {} · registered {}",
                                &device.mailbox[..8.min(device.mailbox.len())],
                                if device.created_at == 0 {
                                    "before device tracking".to_string()
                                } else {
                                    fmt_time(device.created_at)
                                }
                            ))
                            .small()
                            .color(dim(ui)),
                        );
                        if !device.this_device {
                            let confirming = self.confirm_unlink_device.as_deref()
                                == Some(device.device_id.as_str());
                            if confirming {
                                if ui
                                    .button(RichText::new("Confirm revoke").color(bad(ui)))
                                    .clicked()
                                {
                                    self.confirm_unlink_device = None;
                                    self.send(Command::UnlinkDevice {
                                        device_id: device.device_id.clone(),
                                    });
                                }
                                if ui.small_button("keep").clicked() {
                                    self.confirm_unlink_device = None;
                                }
                            } else if ui.small_button("revoke").clicked() {
                                self.confirm_unlink_device = Some(device.device_id.clone());
                            }
                        }
                    });
                }
                ui.label(
                    RichText::new(
                        "Revoking stops that device's relay credential immediately and drops \
                         its queued mail. Other devices keep working.",
                    )
                    .small()
                    .color(dim(ui)),
                );
            }
        });
    }

    fn account_ui(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        ui.heading("Identity");
        ui.label(
            RichText::new(
                "Your UID is a fingerprint of your master public key. There is no key server \
                 and no identity authority.",
            )
            .small()
            .color(dim(ui)),
        );
        ui.add_space(8.0);

        egui::Grid::new("identity-grid")
            .num_columns(2)
            .spacing([14.0, 8.0])
            .show(ui, |ui| {
                ui.label("Profile");
                ui.label(RichText::new(&snapshot.profile).monospace());
                ui.end_row();

                ui.label("UID");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(snapshot.account.to_hex()).monospace());
                    if ui.small_button("copy").clicked() {
                        ui.ctx().copy_text(snapshot.account.to_hex());
                    }
                });
                ui.end_row();

                ui.label("Master key");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&snapshot.master).monospace().small());
                    if ui.small_button("copy").clicked() {
                        ui.ctx().copy_text(snapshot.master.clone());
                    }
                });
                ui.end_row();

                ui.label("Device");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&snapshot.device).monospace());
                    if ui.small_button("copy").clicked() {
                        ui.ctx().copy_text(snapshot.device.clone());
                    }
                });
                ui.end_row();

                ui.label("Mailbox");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&snapshot.mailbox).monospace());
                    if ui.small_button("copy").clicked() {
                        ui.ctx().copy_text(snapshot.mailbox.clone());
                    }
                });
                ui.end_row();

                ui.label("Relay");
                ui.label(RichText::new(&snapshot.server).monospace());
                ui.end_row();

                ui.label("Storage");
                if snapshot.tiers_enabled {
                    ui.label(&snapshot.tier);
                } else {
                    ui.label("self-hosted (uniform limits)");
                }
                ui.end_row();

                ui.label("Encrypted state");
                ui.label(RichText::new(&snapshot.state_file).monospace().small());
                ui.end_row();

                ui.label("Pending locked");
                ui.label(snapshot.pending.to_string());
                ui.end_row();

                ui.label("Recovery key");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&snapshot.recovery_key).monospace().small());
                    if ui.small_button("copy").clicked() {
                        ui.ctx().copy_text(snapshot.recovery_key.clone());
                    }
                });
                ui.end_row();

                ui.label("Recovery backup");
                ui.label(if snapshot.recovery_published_at == 0 {
                    "not published".to_string()
                } else {
                    format!("published {}", fmt_time(snapshot.recovery_published_at))
                });
                ui.end_row();
            });

        self.device_link_ui(ui);

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(RichText::new("Recovery").strong());
            ui.label(
                RichText::new(
                    "Save the UID and recovery key offline. After a panic wipe they restore \
                     this profile from the relay. The relay only sees an encrypted blob.",
                )
                .small()
                .color(dim(ui)),
            );
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Publish recovery backup"))
                    .clicked()
                {
                    self.send(Command::PublishRecovery);
                }
                if ui.small_button("copy UID + key").clicked() {
                    ui.ctx().copy_text(format!(
                        "UID: {}\nRecovery key: {}",
                        snapshot.account.to_hex(),
                        snapshot.recovery_key
                    ));
                }
            });
        });

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(RichText::new("Change PIN now").strong());
            ui.horizontal(|ui| {
                ui.label("New PIN");
                ui.add(
                    TextEdit::singleline(&mut self.pin_new)
                        .password(true)
                        .desired_width(200.0),
                );
                ui.label("Repeat");
                ui.add(
                    TextEdit::singleline(&mut self.pin_confirm)
                        .password(true)
                        .desired_width(200.0),
                );
                let ready =
                    !self.busy && self.pin_new.len() >= 8 && self.pin_new == self.pin_confirm;
                if ui
                    .add_enabled(ready, egui::Button::new("Rotate PIN"))
                    .clicked()
                {
                    let new_pin = std::mem::take(&mut self.pin_new);
                    self.pin_confirm.clear();
                    self.send(Command::RotatePin { new_pin });
                }
            });
            ui.label(
                RichText::new("A PIN change is required once every 24 hours.")
                    .small()
                    .color(dim(ui)),
            );
        });

        ui.add_space(10.0);
        ui.separator();
        ui.label(
            RichText::new(
                "Security model:\n\
                 • The relay stores ciphertext only: no plaintext, names, contact graph, group \
                 membership, filenames, or sender identity.\n\
                 • Sender identity is sealed to the recipient device; the relay sees a mailbox.\n\
                 • Clock skew fails closed. Replay and tampering are rejected, not displayed.\n\
                 • Unverified senders stay locked until you verify their SAS in person.",
            )
            .small()
            .color(dim(ui)),
        );
    }

    fn logs_panel(&mut self, ctx: &egui::Context) {
        if !self.show_logs {
            return;
        }
        egui::TopBottomPanel::bottom("logs")
            .resizable(true)
            .default_height(140.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Activity").strong());
                    if ui.small_button("Clear").clicked() {
                        self.logs.clear();
                    }
                    if ui.small_button("Hide").clicked() {
                        self.show_logs = false;
                    }
                });
                ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(RichText::new("No activity yet.").color(dim(ui)));
                        }
                        for line in &self.logs {
                            ui.label(RichText::new(line).small().monospace());
                        }
                    });
            });
    }

    fn qr_window(&mut self, ctx: &egui::Context) {
        // Multi-part link QRs auto-advance so a phone can scan each part in
        // sequence without touching this screen. Hovering the window holds
        // the current part still while the phone focuses.
        let multi = !self.qr_parts.is_empty() && self.qr_title == "Device link QR";
        let pointer_over_area = ctx.is_pointer_over_area();
        if multi
            && !pointer_over_area
            && self.qr_part_since.elapsed() >= Duration::from_millis(2500)
        {
            self.qr_part = (self.qr_part + 1) % self.qr_parts.len();
            self.qr_uri = self.qr_parts.get(self.qr_part).cloned();
            self.qr_part_since = Instant::now();
        }
        let Some(uri) = self.qr_uri.clone() else {
            return;
        };
        let title = self.qr_title.clone();
        let hint = self.qr_hint.clone();
        let part_index = self.qr_part;
        let part_total = self.qr_parts.len();
        let mut nav: Option<i32> = None;
        let mut jump_to: Option<usize> = None;
        let mut open = true;
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .show(ctx, |ui| {
                ui.label(hint);
                match qr_blocks(&uri) {
                    Ok(blocks) => {
                        // Fit the whole QR inside the viewport: at a fixed
                        // font size dense (multi-part) codes overflow the
                        // 430px scroll area and get cropped — unscannable.
                        // Shrink the font so every module row is visible.
                        let lines = blocks.lines().count().max(1) as f32;
                        let font_size = (340.0 / lines).clamp(1.8, 5.0);
                        ScrollArea::both().max_height(430.0).show(ui, |ui| {
                            ui.label(RichText::new(blocks).monospace().size(font_size));
                        });
                    }
                    Err(err) => {
                        ui.colored_label(
                            bad(ui),
                            format!(
                                "Could not render QR ({err}). The link is too large for a \
                                 single QR code — copy the code and key as text instead."
                            ),
                        );
                    }
                }
                if multi {
                    ui.horizontal(|ui| {
                        if ui.button("‹ Prev").clicked() {
                            nav = Some(-1);
                        }
                        ui.label(format!("Part {} of {}", part_index + 1, part_total));
                        if ui.button("Next ›").clicked() {
                            nav = Some(1);
                        }
                        ui.add(
                            TextEdit::singleline(&mut self.qr_jump)
                                .desired_width(56.0)
                                .hint_text("#"),
                        );
                        if ui.button("Go to part").clicked() {
                            if let Ok(n) = self.qr_jump.trim().parse::<usize>() {
                                if n >= 1 && n <= part_total {
                                    jump_to = Some(n - 1);
                                }
                            }
                        }
                    });
                    ui.label(
                        RichText::new(
                            "Scanner says a part is missing? Type its number, press Go, \
                             then hover this window to hold it still and rescan.",
                        )
                        .small()
                        .color(dim(ui)),
                    );
                }
                ui.label(RichText::new(&uri).small().monospace());
                if ui.button("Copy URI").clicked() {
                    ui.ctx().copy_text(uri.clone());
                }
            });
        if let Some(idx) = jump_to {
            if multi && idx < self.qr_parts.len() {
                self.qr_part = idx;
                self.qr_uri = self.qr_parts.get(idx).cloned();
                self.qr_part_since = Instant::now();
            }
        }
        if let Some(dir) = nav {
            if multi && !self.qr_parts.is_empty() {
                let len = self.qr_parts.len() as i32;
                self.qr_part = ((self.qr_part as i32 + dir).rem_euclid(len)) as usize;
                self.qr_uri = self.qr_parts.get(self.qr_part).cloned();
                self.qr_part_since = Instant::now();
            }
        }
        if !open {
            self.qr_uri = None;
            self.qr_parts.clear();
            self.qr_part = 0;
        }
    }

    fn history_entry_ui(&mut self, ui: &mut egui::Ui, entry: &worker::HistoryView) {
        history_entry_ui(ui, entry);
        if let Some(file) = &entry.file {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Attachment: {} ({} bytes)", file.name, file.size))
                        .small()
                        .color(dim(ui)),
                );
                if ui.small_button("Save…").clicked() {
                    self.save_path = file.name.clone();
                }
                ui.add(
                    TextEdit::singleline(&mut self.save_path)
                        .desired_width(260.0)
                        .hint_text("destination file or directory"),
                );
                let ready = !self.busy && !self.save_path.trim().is_empty();
                if ui
                    .add_enabled(ready, egui::Button::new("Download"))
                    .clicked()
                {
                    self.send(Command::SaveFile {
                        attachment: file.attachment.to_hex(),
                        out: self.save_path.trim().to_string(),
                    });
                }
            });
        }
    }

    fn admin_ui(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        ui.heading("Relay Admin");
        ui.label(
            RichText::new(if snapshot.tiers_enabled {
                "Admin actions are authenticated by the relay itself. A modified client cannot \
                 grant Premium without the relay Admin password."
            } else {
                "This self-hosted relay has no storage tiers. Every account uses the relay \
                 operator's uniform retention and upload limits."
            })
            .small()
            .color(dim(ui)),
        );
        ui.add_space(6.0);

        if let Some(view) = &self.admin_view {
            ui.label(
                RichText::new(format!(
                    "Session relay: {} · {}",
                    view.relay,
                    if view.logged_in {
                        "logged in"
                    } else {
                        "not logged in"
                    }
                ))
                .small()
                .color(dim(ui)),
            );
        }

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label("Relay URL");
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.admin_relay)
                        .desired_width(420.0)
                        .hint_text("http://127.0.0.1:8080"),
                );
                let ready = !self.busy && !self.admin_relay.trim().is_empty();
                if ui
                    .add_enabled(ready, egui::Button::new("Check Admin status"))
                    .clicked()
                {
                    self.send(Command::AdminStatus {
                        relay: self.admin_relay.trim().to_string(),
                    });
                }
            });
            let initialized = self.admin_view.as_ref().and_then(|view| view.initialized);
            match initialized {
                Some(true) => {
                    ui.label(
                        RichText::new("Admin account is initialized. Log in with its password.")
                            .small()
                            .color(dim(ui)),
                    );
                    ui.horizontal(|ui| {
                        ui.label("Admin password");
                        ui.add(
                            TextEdit::singleline(&mut self.admin_password)
                                .password(true)
                                .desired_width(280.0),
                        );
                        let ready = !self.busy && !self.admin_password.is_empty();
                        if ui.add_enabled(ready, egui::Button::new("Log in")).clicked() {
                            let password = std::mem::take(&mut self.admin_password);
                            self.send(Command::AdminLogin {
                                relay: self.admin_relay.trim().to_string(),
                                password,
                            });
                        }
                    });
                }
                Some(false) => {
                    ui.colored_label(
                        warn(ui),
                        "No Admin account exists on this relay yet. Set a password now.",
                    );
                    ui.horizontal(|ui| {
                        ui.label("New Admin password");
                        ui.add(
                            TextEdit::singleline(&mut self.admin_password)
                                .password(true)
                                .desired_width(280.0)
                                .hint_text("at least 8 characters"),
                        );
                        let ready = !self.busy && self.admin_password.len() >= 8;
                        if ui
                            .add_enabled(ready, egui::Button::new("Create Admin"))
                            .clicked()
                        {
                            let password = std::mem::take(&mut self.admin_password);
                            self.send(Command::AdminSetup {
                                relay: self.admin_relay.trim().to_string(),
                                password,
                            });
                        }
                    });
                }
                None => {
                    ui.label(
                        RichText::new("Check the status before logging in.")
                            .small()
                            .color(dim(ui)),
                    );
                }
            }
        });

        if self
            .admin_view
            .as_ref()
            .map(|view| view.logged_in)
            .unwrap_or(false)
        {
            ui.add_space(8.0);
            if snapshot.tiers_enabled {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.label("Grant Premium by UID (paste or QR)");
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut self.admin_uid)
                                .desired_width(420.0)
                                .hint_text("32 hex character UID"),
                        );
                        if ui.button("Show my UID QR").clicked() {
                            self.qr_title = "Account QR".into();
                            self.qr_hint =
                                "Display/import only — there is no camera access.".into();
                            self.qr_uri = Some(format!(
                                "parachat://account/v1?uid={}",
                                snapshot.account.to_hex()
                            ));
                        }
                    });
                    ui.label(
                        RichText::new(
                            "Paste a UID with Ctrl+V. You can also show your own UID as a QR.",
                        )
                        .small()
                        .color(dim(ui)),
                    );
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.admin_premium, true, "Premium");
                        ui.selectable_value(&mut self.admin_premium, false, "Standard");
                        let ready = !self.busy && !self.admin_uid.trim().is_empty();
                        if ui
                            .add_enabled(ready, egui::Button::new("Apply tier"))
                            .clicked()
                        {
                            let uid = self.admin_uid.trim().to_string();
                            let tier = if self.admin_premium {
                                "premium".to_string()
                            } else {
                                "standard".to_string()
                            };
                            self.send(Command::AdminSetTier { uid, tier });
                        }
                        if ui
                            .add_enabled(!self.busy, egui::Button::new("Reload accounts"))
                            .clicked()
                        {
                            self.send(Command::AdminAccounts);
                        }
                    });
                });
            } else {
                ui.label(
                    RichText::new(
                        "Storage tiers are disabled by this relay's configuration. Accounts are \
                         listed below for diagnostics only.",
                    )
                    .small()
                    .color(dim(ui)),
                );
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Reload accounts"))
                    .clicked()
                {
                    self.send(Command::AdminAccounts);
                }
            }

            ui.add_space(8.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let accounts = self
                        .admin_view
                        .as_ref()
                        .map(|view| view.accounts.clone())
                        .unwrap_or_default();
                    if accounts.is_empty() {
                        ui.label(RichText::new("No accounts registered yet.").color(dim(ui)));
                    }
                    for account in accounts {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(account.uid.to_hex()).monospace().small());
                            if !snapshot.tiers_enabled {
                                ui.colored_label(dim(ui), "uniform");
                            } else if account.tier == "premium" {
                                ui.colored_label(good(ui), "PREMIUM");
                            } else {
                                ui.colored_label(dim(ui), "standard");
                            }
                            if snapshot.tiers_enabled
                                && account.tier != "premium"
                                && ui.small_button("Enable Premium").clicked()
                            {
                                self.send(Command::AdminSetTier {
                                    uid: account.uid.to_hex(),
                                    tier: "premium".to_string(),
                                });
                            }
                            if snapshot.tiers_enabled
                                && account.tier == "premium"
                                && ui.small_button("Set Standard").clicked()
                            {
                                self.send(Command::AdminSetTier {
                                    uid: account.uid.to_hex(),
                                    tier: "standard".to_string(),
                                });
                            }
                            if snapshot.tiers_enabled && ui.small_button("use UID").clicked() {
                                self.admin_uid = account.uid.to_hex();
                            }
                            ui.label(
                                RichText::new(format!("created {}", fmt_time(account.created_at)))
                                    .small()
                                    .color(dim(ui)),
                            );
                        });
                    }
                });
        }
    }
}

fn direct_entry(entry: &worker::HistoryView, me: AccountId, contact: AccountId) -> bool {
    if entry.group.is_some() {
        return false;
    }
    (entry.from == contact && entry.to == Some(me))
        || (entry.from == me && entry.to == Some(contact))
}

fn history_entry_ui(ui: &mut egui::Ui, entry: &worker::HistoryView) {
    let align = if entry.outgoing {
        Align::RIGHT
    } else {
        Align::LEFT
    };
    ui.with_layout(Layout::top_down(align), |ui| {
        let who = if entry.outgoing {
            "You"
        } else {
            entry.from_label.as_str()
        };
        ui.label(
            RichText::new(format!("{who} · {}", fmt_time(entry.sent_at)))
                .small()
                .color(dim(ui)),
        );
        if let Some(warning) = &entry.warning {
            ui.colored_label(warn(ui), warning);
        }
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_max_width(520.0);
            ui.label(&entry.text);
        });
    });
    ui.add_space(4.0);
}

fn verify_uri(contact: &ContactView) -> String {
    format!(
        "parachat://verify/v1?uid={}&master={}",
        contact.account.to_hex(),
        contact.master
    )
}

fn qr_blocks(data: &str) -> anyhow::Result<String> {
    let code = qrcode::QrCode::new(data.as_bytes())?;
    Ok(code
        .render::<char>()
        .quiet_zone(true)
        .module_dimensions(2, 1)
        .light_color(' ')
        .dark_color('█')
        .build())
}

fn short_hex(value: &str) -> String {
    if value.len() <= 16 {
        value.to_string()
    } else {
        format!("{}…{}", &value[..10], &value[value.len() - 6..])
    }
}

fn fmt_time(timestamp: u64) -> String {
    let seconds = timestamp % 86_400;
    let days = (timestamp / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds / 3_600,
        (seconds % 3_600) / 60
    )
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::{admin_profile, direct_entry, worker::HistoryView};
    use parachat_proto::AccountId;

    #[test]
    fn relay_admin_menu_is_only_for_the_admin_profile() {
        assert!(admin_profile("admin"));
        assert!(admin_profile("Admin"));
        assert!(admin_profile("ADMIN"));
        assert!(!admin_profile("alice"));
        assert!(!admin_profile("bob"));
        assert!(!admin_profile("administrator"));
        assert!(!admin_profile(""));
    }

    #[test]
    fn direct_chat_filter_files_synced_copies_under_the_recipient() {
        fn entry(from: AccountId, to: Option<AccountId>) -> HistoryView {
            HistoryView {
                at: 0,
                sent_at: 0,
                from,
                from_label: "x".into(),
                to,
                group: None,
                text: "hi".into(),
                warning: None,
                outgoing: false,
                file: None,
            }
        }
        let me = AccountId::random();
        let bob = AccountId::random();
        // Sent here, and a self-sync copy received on a linked device, both
        // carry to=Bob and must show in Bob's chat on either device.
        assert!(direct_entry(&entry(me, Some(bob)), me, bob));
        assert!(direct_entry(&entry(bob, Some(me)), me, bob));
        // Legacy copies recorded before payloads carried a recipient stay
        // unfiled (to=me) rather than being shown in every chat.
        assert!(!direct_entry(&entry(me, Some(me)), me, bob));
    }
}
