//! The QR codes in a picture, read by Vision (see `qr`).

use objc2::rc::autoreleasepool;
use objc2::AllocAnyThread;
use objc2_core_image::CIImage;
use objc2_foundation::{NSArray, NSData, NSDictionary};
use objc2_vision::{
    VNBarcodeSymbologyQR, VNDetectBarcodesRequest, VNImageRequestHandler, VNRequest,
};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// The text of every QR code in the picture `image` is the bytes of.
///
/// `qr` has already turned away a picture whose header says it is past what
/// is read. A format it has no header reader for — HEIC, WebP — says its size
/// only once Core Image has opened it, so that is checked here, before Vision
/// is handed the picture.
///
/// What Core Image and Vision hold along the way is a picture of seeds and is
/// autoreleased, so the pool is this call's own, as for the portrait: the
/// blocking thread a read runs on has none. It is dropped, not scrubbed.
pub fn read(image: &[u8]) -> Result<Vec<Zeroizing<String>>> {
    autoreleasepool(|_| {
        let picture = unsafe { CIImage::imageWithData(&NSData::with_bytes(image)) }
            .ok_or_else(|| Error::Other("the image could not be read".into()))?;
        let size = unsafe { picture.extent() }.size;
        if !super::qr::fits(size.width as usize, size.height as usize) {
            return Err(Error::FileTooLarge);
        }
        let handler = unsafe {
            VNImageRequestHandler::initWithCIImage_options(
                VNImageRequestHandler::alloc(),
                &picture,
                &NSDictionary::new(),
            )
        };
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
    })
}
