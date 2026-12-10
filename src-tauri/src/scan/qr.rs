//! The QR codes in a picture: the one a site shows to set up a one-time code
//! (`commands::tools::scan_otp_qr`), and the ones an authenticator shows to
//! hand its accounts over (`commands::import::import_qr_images`).
//!
//! A picture is a screenshot as often as a photo. On Apple platforms a file
//! or a photo is read by Vision (`qr_apple`), which takes whatever the camera
//! and the photo library hand over — HEIC among them — and a code shot at an
//! angle or light on dark. Everywhere else, and for the clipboard's pixels on
//! every platform, it is read in pure Rust (`rqrr`): whole, at the size it
//! comes in, a transparent pixel counting as the white it is shown on. That
//! reader is at home with a screenshot and misses many a photo. Either way a
//! picture of more pixels than a camera takes is refused, not read.
//!
//! What a code holds is a seed, or every seed an authenticator keeps, so the
//! picture's bytes and pixels and the text read out of it are zeroized once
//! read. Best effort, as for the scanner: what Vision, the image decoder and
//! `rqrr` allocate along the way is dropped, not scrubbed.

use serde::Serialize;
use zeroize::Zeroizing;

use super::Image;
use crate::error::{Error, Result};
use crate::otp;

/// What a picture held for the one-time-code field.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum OtpQr {
    /// An enrolment link the generator takes, as the code spelled it, and who
    /// it is for.
    Found {
        link: Zeroizing<String>,
        issuer: Option<String>,
        account: Option<String>,
    },
    /// No QR code that could be read.
    None,
    /// QR codes, none of them a one-time code's link.
    NotOtp,
    /// A one-time code's link the generator refuses: counter-based, or asking
    /// for what it cannot generate.
    Refused,
}

/// The text of every QR code in the picture, in the order they were found;
/// empty when there is none. A path is read only if it names an image, as
/// for the scanner.
pub fn read(image: Image<'_>) -> Result<Vec<Zeroizing<String>>> {
    match image {
        Image::File(path) => {
            if !super::is_image(path) {
                return Err(Error::Unrecognized);
            }
            let bytes = Zeroizing::new(crate::storage::read_regular_file_capped(
                path,
                super::MAX_IMAGE_BYTES,
            )?);
            decode(&bytes)
        }
        Image::Bytes(bytes) => decode(bytes),
    }
}

/// The most pixels a picture that is read may have: past a 48-megapixel
/// camera's photo. A small file can describe an enormous picture, and reading
/// one costs memory by its pixels, not its bytes.
const MAX_PIXELS: usize = 50_000_000;

/// Whether a picture of this size is one that is read.
pub(super) fn fits(width: usize, height: usize) -> bool {
    width > 0 && height > 0 && width.saturating_mul(height) <= MAX_PIXELS
}

// The header says how big a picture is before any of it is decoded, for the
// formats read here (PNG, JPEG, TIFF, BMP) — the ones a few kilobytes of file
// can describe an enormous picture in. One past what is read is refused on
// that, before this decoder or Vision is handed it.
fn decode(bytes: &[u8]) -> Result<Vec<Zeroizing<String>>> {
    let size = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()
        .and_then(|reader| reader.into_dimensions().ok());
    if size.is_some_and(|(width, height)| !fits(width as usize, height as usize)) {
        return Err(Error::FileTooLarge);
    }
    read_bytes(bytes)
}

#[cfg(target_vendor = "apple")]
fn read_bytes(bytes: &[u8]) -> Result<Vec<Zeroizing<String>>> {
    super::qr_apple::read(bytes)
}

#[cfg(not(target_vendor = "apple"))]
fn read_bytes(bytes: &[u8]) -> Result<Vec<Zeroizing<String>>> {
    let picture = image::load_from_memory(bytes)
        .map_err(|e| Error::Other(format!("the image could not be read: {e}")))?;
    let (width, height) = (picture.width() as usize, picture.height() as usize);
    let pixels = Zeroizing::new(picture.into_luma_alpha8().into_raw());
    let luma = Zeroizing::new(
        pixels
            .chunks_exact(2)
            .map(|pixel| over_white(pixel[0], pixel[1]))
            .collect::<Vec<u8>>(),
    );
    Ok(read_luma(width, height, &luma))
}

/// [`read`] for pixels already decoded, four bytes each — what the clipboard
/// holds. Pixels that do not add up to the size given, or a picture past the
/// size that is read, hold no code.
pub fn read_rgba(width: usize, height: usize, rgba: &[u8]) -> Vec<Zeroizing<String>> {
    let sized = width.checked_mul(height).and_then(|n| n.checked_mul(4)) == Some(rgba.len());
    if !sized || !fits(width, height) {
        return Vec::new();
    }
    let luma = Zeroizing::new(
        rgba.chunks_exact(4)
            .map(|pixel| {
                let [r, g, b] = [pixel[0], pixel[1], pixel[2]].map(u32::from);
                over_white(((r * 299 + g * 587 + b * 114) / 1000) as u8, pixel[3])
            })
            .collect::<Vec<u8>>(),
    );
    read_luma(width, height, &luma)
}

fn read_luma(width: usize, height: usize, luma: &[u8]) -> Vec<Zeroizing<String>> {
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * width + x]);
    prepared
        .detect_grids()
        .iter()
        .filter_map(|grid| grid.decode().ok())
        .map(|(_, text)| Zeroizing::new(text))
        .collect()
}

// A pixel's brightness as it shows on a white page: a QR code saved with a
// transparent background has black in its clear pixels, and read as it is
// the whole code would be one black square.
fn over_white(luma: u8, alpha: u8) -> u8 {
    let (luma, alpha) = (u32::from(luma), u32::from(alpha));
    ((luma * alpha + 255 * (255 - alpha)) / 255) as u8
}

/// The first code among `codes` that sets up a one-time code, or why there
/// is none: a refused link says more than an unrelated code beside it.
pub fn otp_link(codes: &[Zeroizing<String>]) -> OtpQr {
    let mut seen = OtpQr::None;
    for code in codes {
        let text = code.trim();
        let link = text
            .get(..10)
            .is_some_and(|s| s.eq_ignore_ascii_case("otpauth://"));
        if !link {
            if matches!(seen, OtpQr::None) {
                seen = OtpQr::NotOtp;
            }
            continue;
        }
        if otp::parse(text).is_err() {
            seen = OtpQr::Refused;
            continue;
        }
        let (issuer, account) = otp::issuer_and_account(text);
        return OtpQr::Found {
            link: Zeroizing::new(text.to_string()),
            issuer,
            account,
        };
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcode::{Color, QrCode};

    const LINK: &str = "otpauth://totp/Acme:alice@acme.io?secret=JBSWY3DPEHPK3PXP&issuer=Acme";

    /// A canvas of `width` × `height` RGBA pixels in one colour.
    struct Canvas {
        width: usize,
        height: usize,
        rgba: Vec<u8>,
    }

    impl Canvas {
        fn new(width: usize, height: usize, fill: [u8; 4]) -> Self {
            Canvas {
                width,
                height,
                rgba: fill.repeat(width * height),
            }
        }

        fn rect(&mut self, x: usize, y: usize, w: usize, h: usize, fill: [u8; 4]) {
            for row in y..(y + h).min(self.height) {
                for col in x..(x + w).min(self.width) {
                    let at = (row * self.width + col) * 4;
                    self.rgba[at..at + 4].copy_from_slice(&fill);
                }
            }
        }

        /// `text` as a QR code at (`x`, `y`), each module `scale` pixels wide —
        /// a fraction, where a screenshot has scaled the page, leaves modules
        /// of uneven width, as a real one does — inside a quiet zone of
        /// `quiet` modules.
        #[allow(clippy::too_many_arguments)]
        fn qr(
            &mut self,
            text: &str,
            x: usize,
            y: usize,
            scale: f64,
            quiet: usize,
            dark: [u8; 4],
            light: [u8; 4],
        ) {
            let code = QrCode::new(text).unwrap();
            let modules = code.width();
            let colors = code.to_colors();
            let side = ((modules + 2 * quiet) as f64 * scale) as usize;
            for row in 0..side {
                for col in 0..side {
                    let (mx, my) = ((col as f64 / scale) as usize, (row as f64 / scale) as usize);
                    let inside = (quiet..quiet + modules).contains(&mx)
                        && (quiet..quiet + modules).contains(&my);
                    let fill = match inside
                        && colors[(my - quiet) * modules + (mx - quiet)] == Color::Dark
                    {
                        true => dark,
                        false => light,
                    };
                    self.rect(x + col, y + row, 1, 1, fill);
                }
            }
        }

        fn png(&self) -> Vec<u8> {
            let mut out = std::io::Cursor::new(Vec::new());
            image::RgbaImage::from_raw(self.width as u32, self.height as u32, self.rgba.clone())
                .unwrap()
                .write_to(&mut out, image::ImageFormat::Png)
                .unwrap();
            out.into_inner()
        }
    }

    const BLACK: [u8; 4] = [0, 0, 0, 255];
    const WHITE: [u8; 4] = [255, 255, 255, 255];

    fn texts(codes: &[Zeroizing<String>]) -> Vec<&str> {
        codes.iter().map(|code| code.as_str()).collect()
    }

    #[test]
    fn reads_a_clean_code_from_an_image_file() {
        let mut canvas = Canvas::new(400, 400, WHITE);
        canvas.qr(LINK, 20, 20, 8.0, 4, BLACK, WHITE);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("code.png");
        std::fs::write(&path, canvas.png()).unwrap();

        let codes = read(Image::File(&path)).unwrap();
        assert_eq!(texts(&codes), [LINK]);
        match otp_link(&codes) {
            OtpQr::Found {
                link,
                issuer,
                account,
            } => {
                assert_eq!(link.as_str(), LINK);
                assert_eq!(issuer.as_deref(), Some("Acme"));
                assert_eq!(account.as_deref(), Some("alice@acme.io"));
            }
            other => panic!("{other:?}"),
        }
    }

    // A laptop screenshot of a settings page: a grey page, a card, lines of
    // text around the code, the code scaled by a fraction and off centre, its
    // quiet zone the page's own card and narrower than the four modules the
    // spec asks for.
    #[test]
    fn reads_the_code_in_a_screenshot_of_the_page_that_shows_it() {
        let link = "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
                    &issuer=GitHub&algorithm=SHA1&digits=6&period=30";
        let mut canvas = Canvas::new(1440, 900, [242, 242, 245, 255]);
        canvas.rect(0, 0, 1440, 56, [36, 41, 47, 255]);
        canvas.rect(300, 120, 840, 700, WHITE);
        for line in 0..6 {
            canvas.rect(
                340,
                160 + line * 28,
                400 + line * 40,
                10,
                [87, 96, 106, 255],
            );
        }
        canvas.qr(link, 352, 360, 4.37, 2, [27, 31, 36, 255], WHITE);
        canvas.rect(760, 380, 320, 12, [87, 96, 106, 255]);
        canvas.rect(760, 420, 260, 12, [87, 96, 106, 255]);

        let codes = read(Image::Bytes(&canvas.png())).unwrap();
        assert_eq!(texts(&codes), [link]);
        assert!(matches!(otp_link(&codes), OtpQr::Found { .. }));
    }

    #[test]
    fn a_transparent_background_reads_as_the_white_it_is_shown_on() {
        let clear = [0, 0, 0, 0];
        let mut canvas = Canvas::new(360, 360, clear);
        canvas.qr(LINK, 10, 10, 7.0, 4, BLACK, clear);
        assert_eq!(texts(&read_rgba(360, 360, &canvas.rgba)), [LINK]);
    }

    #[test]
    fn every_code_in_the_picture_is_read() {
        let (first, second) = (
            "otpauth-migration://offline?data=AAAA",
            "otpauth-migration://offline?data=BBBB",
        );
        let mut canvas = Canvas::new(820, 400, WHITE);
        canvas.qr(first, 10, 10, 8.0, 4, BLACK, WHITE);
        canvas.qr(second, 420, 10, 8.0, 4, BLACK, WHITE);
        let mut found = texts(&read_rgba(820, 400, &canvas.rgba))
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        found.sort();
        assert_eq!(found, [first, second]);
    }

    #[test]
    fn a_picture_without_a_code_reads_nothing() {
        let mut canvas = Canvas::new(300, 200, WHITE);
        canvas.rect(20, 20, 200, 12, BLACK);
        let codes = read(Image::Bytes(&canvas.png())).unwrap();
        assert!(codes.is_empty());
        assert!(matches!(otp_link(&codes), OtpQr::None));
        // Pixels that do not add up to the size they are said to be.
        assert!(read_rgba(10, 10, &[0; 12]).is_empty());
    }

    // A white square of a few kilobytes as a file, and more pixels than are
    // read: refused by its header, before it is decoded.
    #[test]
    fn a_picture_past_the_size_that_is_read_is_refused() {
        assert!(fits(8064, 6048));
        assert!(!fits(8000, 8000));
        assert!(!fits(0, 100));
        assert!(!fits(usize::MAX, 2));

        let side = 7_200;
        let mut png = std::io::Cursor::new(Vec::new());
        image::GrayImage::from_pixel(side, side, image::Luma([255]))
            .write_to(&mut png, image::ImageFormat::Png)
            .unwrap();
        assert!(matches!(
            read(Image::Bytes(png.get_ref())),
            Err(Error::FileTooLarge)
        ));
    }

    #[test]
    fn what_is_not_an_image_is_refused() {
        assert!(matches!(
            read(Image::Bytes(b"name,password\n")),
            Err(Error::Other(_))
        ));
        let dir = tempfile::tempdir().unwrap();
        let text = dir.path().join("codes.txt");
        std::fs::write(&text, LINK).unwrap();
        assert!(matches!(read(Image::File(&text)), Err(Error::Unrecognized)));
    }

    #[test]
    fn a_code_that_sets_up_nothing_or_is_refused_says_which() {
        let code = |text: &str| vec![Zeroizing::new(text.to_string())];
        assert!(matches!(
            otp_link(&code("https://acme.io/2fa")),
            OtpQr::NotOtp
        ));
        assert!(matches!(
            otp_link(&code("otpauth-migration://offline?data=AAAA")),
            OtpQr::NotOtp
        ));
        assert!(matches!(
            otp_link(&code(
                "otpauth://hotp/Acme?secret=JBSWY3DPEHPK3PXP&counter=0"
            )),
            OtpQr::Refused
        ));
        assert!(matches!(
            otp_link(&code(
                "otpauth://totp/Acme?secret=JBSWY3DPEHPK3PXP&digits=4"
            )),
            OtpQr::Refused
        ));
        // A usable link wins over anything beside it, whichever comes first.
        let mixed = [
            Zeroizing::new("https://acme.io".to_string()),
            Zeroizing::new("otpauth://hotp/Acme?secret=JBSWY3DPEHPK3PXP".to_string()),
            Zeroizing::new(LINK.to_string()),
        ];
        assert!(matches!(otp_link(&mixed), OtpQr::Found { .. }));
        assert!(matches!(otp_link(&mixed[..2]), OtpQr::Refused));
    }

    #[test]
    fn a_found_link_reaches_the_webview_with_who_it_is_for() {
        let found = otp_link(&[Zeroizing::new(LINK.to_string())]);
        assert_eq!(
            serde_json::to_value(found).unwrap(),
            serde_json::json!({
                "status": "found", "link": LINK, "issuer": "Acme", "account": "alice@acme.io"
            })
        );
        assert_eq!(
            serde_json::to_value(OtpQr::NotOtp).unwrap(),
            serde_json::json!({ "status": "notOtp" })
        );
    }
}
