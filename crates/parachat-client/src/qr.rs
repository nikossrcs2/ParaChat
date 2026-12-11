use anyhow::{bail, Context};
use std::path::Path;

/// Render a QR code as block characters. The QR is display/import only — there
/// is no camera access in Day-1.
pub fn print_qr(data: &str) -> anyhow::Result<()> {
    let code = qrcode::QrCode::new(data.as_bytes()).context("build qr")?;
    let rendered = code
        .render::<char>()
        .quiet_zone(true)
        .module_dimensions(1, 1)
        .light_color(' ')
        .dark_color('█')
        .build();
    println!("{rendered}");
    Ok(())
}

/// Decode a still image (PNG/JPEG) containing a QR code.
pub fn decode_qr_image(path: &Path) -> anyhow::Result<String> {
    let image = image::open(path)
        .with_context(|| format!("open image {}", path.display()))?
        .to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(image);
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        bail!("no QR code found in image");
    }
    let (meta, content) = grids[0].decode().context("decode qr")?;
    let _ = meta;
    Ok(content)
}
