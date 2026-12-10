//! The QR codes in a picture, read by Vision (see `qr`).

use objc2_foundation::NSArray;
use objc2_vision::{VNBarcodeSymbologyQR, VNDetectBarcodesRequest, VNRequest};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// The text of every QR code in the picture `image` is the bytes of. What
/// Vision holds of it along the way is dropped, not scrubbed.
pub fn read(image: &[u8]) -> Result<Vec<Zeroizing<String>>> {
    let handler = super::ocr_apple::handler_over(image);
    let request = unsafe { VNDetectBarcodesRequest::new() };
    if let Some(qr) = unsafe { VNBarcodeSymbologyQR } {
        unsafe { request.setSymbologies(&NSArray::from_slice(&[qr])) };
    }
    let as_request: &VNRequest = &request;
    handler
        .performRequests_error(&NSArray::from_slice(&[as_request]))
        .map_err(|e| Error::Other(format!("the image could not be read: {e}")))?;
    let Some(codes) = (unsafe { request.results() }) else {
        return Ok(Vec::new());
    };
    Ok(codes
        .iter()
        .filter_map(|code| unsafe { code.payloadStringValue() })
        .map(|text| Zeroizing::new(text.to_string()))
        .collect())
}
