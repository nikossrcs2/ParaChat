//! Rasterize the minimal SVG marks into square RGBA window icons with transparent backgrounds.

use std::path::PathBuf;

const ICON_SIZE: u32 = 256;
const MARK_W: f32 = 120.0;
const MARK_H: f32 = 180.0;
/// Fraction of the square icon the mark should occupy vertically (optimized with padding so lines don't blend together).
const MARK_FILL: f32 = 0.72;

fn main() {
    let manifest = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is always set"),
    );
    let assets = manifest.join("../../assets");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is always set"));

    // Render using logo-light.svg (black strokes) onto a transparent background for clean taskbar integration
    render(&assets.join("logo-light.svg"), &out.join("icon_dark.rgba"));
    render(&assets.join("logo-light.svg"), &out.join("icon_light.rgba"));
}

fn render(source: &std::path::Path, destination: &std::path::Path) {
    println!("cargo:rerun-if-changed={}", source.display());
    let svg = std::fs::read_to_string(source)
        .unwrap_or_else(|err| panic!("read {}: {err}", source.display()));
    let tree = usvg::Tree::from_str(&svg, &usvg::Options::default())
        .unwrap_or_else(|err| panic!("parse {}: {err}", source.display()));

    let mut pixmap = tiny_skia::Pixmap::new(ICON_SIZE, ICON_SIZE).expect("allocate icon pixmap");
    pixmap.fill(tiny_skia::Color::TRANSPARENT);

    let scale = ICON_SIZE as f32 * MARK_FILL / MARK_H;
    let width = MARK_W * scale;
    let height = MARK_H * scale;
    let transform = tiny_skia::Transform::from_scale(scale, scale).post_translate(
        (ICON_SIZE as f32 - width) / 2.0,
        (ICON_SIZE as f32 - height) / 2.0,
    );
    resvg::render(&tree, transform, &mut pixmap.as_mut());

    std::fs::write(destination, pixmap.data())
        .unwrap_or_else(|err| panic!("write {}: {err}", destination.display()));
}
