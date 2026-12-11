//! Branding: the logo mark, the text lockup, and the window icon.
//!
//! `assets/logo-dark.svg` and `assets/logo-light.svg` are the source of truth.
//! `build.rs` rasterizes them into the square window icon; the in-app mark is
//! drawn with egui so it stays crisp at any size and follows the theme.
//!
//! The selected theme is remembered in a small plaintext file next to the
//! encrypted profiles. A theme choice is not sensitive data.

use eframe::egui::{self, Color32, FontId, Rect, Stroke, Vec2};
use std::path::{Path, PathBuf};

const ICON_SIZE: u32 = 256;
const THEME_FILE: &str = "gui-theme";

/// Minimal mark bounds in SVG coordinates.
const MARK_W: f32 = 120.0;
const MARK_H: f32 = 180.0;
/// Text lockup bounds in SVG coordinates.
const LOCKUP_W: f32 = 320.0;
const LOCKUP_H: f32 = 200.0;

const ICON_DARK_RGBA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon_dark.rgba"));
const ICON_LIGHT_RGBA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon_light.rgba"));

/// Square window icon rendered from the matching SVG.
pub fn icon(dark: bool) -> egui::IconData {
    let rgba = if dark {
        ICON_DARK_RGBA
    } else {
        ICON_LIGHT_RGBA
    };
    debug_assert_eq!(rgba.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
    egui::IconData {
        rgba: rgba.to_vec(),
        width: ICON_SIZE,
        height: ICON_SIZE,
    }
}

fn theme_path(data_dir: &Path) -> PathBuf {
    data_dir.join(THEME_FILE)
}

/// Previously chosen theme, if any. `None` means use the built-in default.
pub fn load_theme(data_dir: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(theme_path(data_dir)).ok()?;
    // Tolerate a UTF-8 BOM from hand-edited theme files.
    match text.trim_start_matches('\u{feff}').trim() {
        "dark" => Some(true),
        "light" => Some(false),
        _ => None,
    }
}

/// Remember the chosen theme. Failure is not fatal: the GUI keeps working with
/// the in-memory choice and tries again next time.
pub fn save_theme(data_dir: &Path, dark: bool) {
    let _ = std::fs::create_dir_all(data_dir);
    let _ = std::fs::write(
        theme_path(data_dir),
        if dark { "dark\n" } else { "light\n" },
    );
}

/// Draw a rounded polyline. egui has no round caps or joins, so circles are
/// placed at every vertex to match the SVG's `stroke-linecap="round"`.
fn polyline(painter: &egui::Painter, points: &[egui::Pos2], width: f32, color: Color32) {
    painter.add(egui::Shape::line(
        points.to_vec(),
        Stroke::new(width, color),
    ));
    for point in points {
        painter.circle_filled(*point, width / 2.0, color);
    }
}

fn map(origin: egui::Pos2, scale: f32, x: f32, y: f32) -> egui::Pos2 {
    egui::pos2(origin.x + x * scale, origin.y + y * scale)
}

/// Draw the minimal mark (two strokes forming the "P" halves) inside `rect`.
pub fn mark(painter: &egui::Painter, rect: Rect, color: Color32) {
    let scale = (rect.width() / MARK_W).min(rect.height() / MARK_H);
    let origin = egui::pos2(
        rect.left() + (rect.width() - MARK_W * scale) / 2.0,
        rect.top() + (rect.height() - MARK_H * scale) / 2.0,
    );
    let stroke = 8.0 * scale;
    polyline(
        painter,
        &[
            map(origin, scale, 85.0, 20.0),
            map(origin, scale, 35.0, 80.0),
            map(origin, scale, 85.0, 80.0),
        ],
        stroke,
        color,
    );
    polyline(
        painter,
        &[
            map(origin, scale, 35.0, 100.0),
            map(origin, scale, 85.0, 100.0),
            map(origin, scale, 35.0, 160.0),
        ],
        stroke,
        color,
    );
}

/// A small, non-interactive mark suitable for the top bar.
pub fn mark_widget(ui: &mut egui::Ui, height: f32) -> egui::Response {
    let size = Vec2::new(height * MARK_W / MARK_H, height);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        mark(ui.painter(), rect, ui.visuals().strong_text_color());
    }
    response
}

/// Draw the text lockup (mark halves beside the "ParaChat" word) at `width`.
///
/// The mark sits in a 120x180 box at the left edge; the wordmark starts to its
/// right, vertically centred. Proportions match `assets/logo-text-*.svg`.
pub fn lockup(ui: &mut egui::Ui, width: f32) -> egui::Response {
    let height = width * LOCKUP_H / LOCKUP_W;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let color = ui.visuals().text_color();
    let scale = width / LOCKUP_W;
    let origin = rect.min;
    let painter = ui.painter();
    let stroke = 8.0 * scale;
    // Mark box: x 8..128, y 10..190 in lockup coordinates.
    polyline(
        painter,
        &[
            map(origin, scale, 8.0 + 85.0, 10.0 + 20.0),
            map(origin, scale, 8.0 + 35.0, 10.0 + 80.0),
            map(origin, scale, 8.0 + 85.0, 10.0 + 80.0),
        ],
        stroke,
        color,
    );
    polyline(
        painter,
        &[
            map(origin, scale, 8.0 + 35.0, 10.0 + 100.0),
            map(origin, scale, 8.0 + 85.0, 10.0 + 100.0),
            map(origin, scale, 8.0 + 35.0, 10.0 + 160.0),
        ],
        stroke,
        color,
    );
    painter.text(
        map(origin, scale, 148.0, 100.0),
        egui::Align2::LEFT_CENTER,
        "ParaChat",
        FontId::proportional(40.0 * scale),
        color,
    );
    response
}
