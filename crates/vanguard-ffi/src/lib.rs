#![deny(unsafe_op_in_unsafe_fn)]

//! Stable, versioned C ABI for Vanguard's platform-independent protocol
//! primitives. Callers own all input/output memory. No Rust allocation crosses
//! the ABI boundary, and identity private keys are never accepted here.

use std::ptr;
use std::slice;
use vanguard_protocol::{
    canonicalize_payload_json, event_id, verify_event, EventEnvelope, MAX_ENVELOPE_BYTES,
    MAX_PAYLOAD_BYTES,
};
use vanguard_trust::verify_snapshot;
use vanguard_wire::{decode_frame_prefix, encode_frame, MAX_FRAME_BYTES};

pub const ABI_VERSION: u32 = 1;
const MAX_REGISTRY_BYTES: usize = 8 * 1024 * 1024;
const MAX_CAMPUS_ID_BYTES: usize = 64;
const MAX_PINNED_KEY_BYTES: usize = 59;
const MAX_WIRE_INPUT_BYTES: usize = 1024 * 1024;

pub const VG_OK: i32 = 0;
pub const VG_INVALID_ARGUMENT: i32 = 1;
pub const VG_NULL_POINTER: i32 = 2;
pub const VG_INPUT_TOO_LARGE: i32 = 3;
pub const VG_INVALID_UTF8: i32 = 4;
pub const VG_INVALID_JSON: i32 = 5;
pub const VG_INVALID_PROTOCOL: i32 = 6;
pub const VG_INVALID_FRAME: i32 = 7;
pub const VG_BUFFER_TOO_SMALL: i32 = 8;
pub const VG_INVALID_REGISTRY: i32 = 9;
pub const VG_CALLBACK_FAILED: i32 = 10;

mod session_ffi;

/// Returns the C ABI version. Callers should reject unsupported versions.
#[no_mangle]
pub extern "C" fn vanguard_abi_version() -> u32 {
    ABI_VERSION
}

/// Canonicalizes one JSON object.
///
/// On VG_BUFFER_TOO_SMALL, out_len receives the exact required byte count.
/// Call again with a sufficiently large caller-owned output buffer. No NUL
/// terminator is appended.
///
/// # Safety
/// input must reference input_len readable bytes unless input_len is zero.
/// out_len must point to writable usize. When capacity is sufficient,
/// output must reference output_capacity writable bytes.
#[no_mangle]
pub unsafe extern "C" fn vanguard_protocol_canonicalize_payload(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    out_len: *mut usize,
) -> i32 {
    let input = match unsafe { read_input(input, input_len, MAX_PAYLOAD_BYTES) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let payload = match std::str::from_utf8(input) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_UTF8,
    };
    let canonical = match canonicalize_payload_json(payload) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_PROTOCOL,
    };
    unsafe { write_output(canonical.as_bytes(), output, output_capacity, out_len) }
}

/// Computes the Vanguard event ID for an already-canonical unsigned message.
///
/// The caller is responsible for supplying the exact protocol-v1 canonical
/// unsigned message bytes. This function does not parse or validate the message.
///
/// # Safety
/// message must reference message_len readable bytes unless the length is
/// zero. out_len must point to writable usize; output must be writable
/// when its capacity is sufficient.
#[no_mangle]
pub unsafe extern "C" fn vanguard_protocol_event_id(
    message: *const u8,
    message_len: usize,
    output: *mut u8,
    output_capacity: usize,
    out_len: *mut usize,
) -> i32 {
    let message = match unsafe { read_input(message, message_len, MAX_ENVELOPE_BYTES) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let id = event_id(message);
    unsafe { write_output(id.as_bytes(), output, output_capacity, out_len) }
}

/// Parses and verifies one strict protocol-v1 event envelope at the supplied
/// epoch time. Unknown and duplicate JSON fields are rejected by the model.
///
/// # Safety
/// event_json must reference event_json_len readable bytes unless the
/// length is zero. No other pointers are retained after this call.
#[no_mangle]
pub unsafe extern "C" fn vanguard_protocol_verify_event_json(
    event_json: *const u8,
    event_json_len: usize,
    now_epoch_ms: u64,
) -> i32 {
    let bytes = match unsafe { read_input(event_json, event_json_len, MAX_ENVELOPE_BYTES) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let event: EventEnvelope = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_JSON,
    };
    match verify_event(&event, Some(now_epoch_ms)) {
        Ok(()) => VG_OK,
        Err(_) => VG_INVALID_PROTOCOL,
    }
}

/// Encodes one bounded length-prefixed radio frame into caller-owned memory.
///
/// # Safety
/// payload must reference payload_len readable bytes unless the length is
/// zero. out_len must point to writable usize; output must be writable
/// when its capacity is sufficient.
#[no_mangle]
pub unsafe extern "C" fn vanguard_wire_encode_frame(
    payload: *const u8,
    payload_len: usize,
    output: *mut u8,
    output_capacity: usize,
    out_len: *mut usize,
) -> i32 {
    let payload = match unsafe { read_input(payload, payload_len, MAX_FRAME_BYTES) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let frame = match encode_frame(payload) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_FRAME,
    };
    unsafe { write_output(&frame, output, output_capacity, out_len) }
}

/// Decodes the first complete frame in a caller-owned byte slice without
/// copying its payload. payload_offset is relative to the original input.
///
/// # Safety
/// input must reference input_len readable bytes unless the length is zero.
/// Each output pointer must point to a writable usize.
#[no_mangle]
pub unsafe extern "C" fn vanguard_wire_decode_frame_prefix(
    input: *const u8,
    input_len: usize,
    payload_offset: *mut usize,
    payload_len: *mut usize,
    consumed: *mut usize,
) -> i32 {
    if payload_offset.is_null() || payload_len.is_null() || consumed.is_null() {
        return VG_NULL_POINTER;
    }
    let input = match unsafe { read_input(input, input_len, MAX_WIRE_INPUT_BYTES) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let frame = match decode_frame_prefix(input) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_FRAME,
    };
    unsafe {
        payload_offset.write(4);
        payload_len.write(frame.payload.len());
        consumed.write(frame.consumed);
    }
    VG_OK
}

/// Verifies a canonical, pinned-key-signed campus author-registry snapshot.
/// Returns the accepted sequence through out_sequence on success.
///
/// # Safety
/// Each input pointer must reference its declared readable byte length unless
/// that length is zero. out_sequence must point to writable u64.
#[no_mangle]
pub unsafe extern "C" fn vanguard_trust_verify_snapshot(
    snapshot_json: *const u8,
    snapshot_json_len: usize,
    pinned_server_key: *const u8,
    pinned_server_key_len: usize,
    expected_campus_id: *const u8,
    expected_campus_id_len: usize,
    now_epoch_ms: u64,
    max_snapshot_age_ms: u64,
    allowed_clock_skew_ms: u64,
    out_sequence: *mut u64,
) -> i32 {
    if out_sequence.is_null() {
        return VG_NULL_POINTER;
    }
    let snapshot_bytes =
        match unsafe { read_input(snapshot_json, snapshot_json_len, MAX_REGISTRY_BYTES) } {
            Ok(value) => value,
            Err(status) => return status,
        };
    let pinned_bytes = match unsafe {
        read_input(
            pinned_server_key,
            pinned_server_key_len,
            MAX_PINNED_KEY_BYTES,
        )
    } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let campus_bytes = match unsafe {
        read_input(
            expected_campus_id,
            expected_campus_id_len,
            MAX_CAMPUS_ID_BYTES,
        )
    } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let snapshot = match std::str::from_utf8(snapshot_bytes) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_UTF8,
    };
    let pinned_key = match std::str::from_utf8(pinned_bytes) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_UTF8,
    };
    let campus_id = match std::str::from_utf8(campus_bytes) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_UTF8,
    };
    let verified = match verify_snapshot(
        snapshot,
        pinned_key,
        campus_id,
        now_epoch_ms,
        max_snapshot_age_ms,
        allowed_clock_skew_ms,
    ) {
        Ok(value) => value,
        Err(_) => return VG_INVALID_REGISTRY,
    };
    unsafe { out_sequence.write(verified.sequence()) };
    VG_OK
}

unsafe fn read_input<'a>(
    input: *const u8,
    input_len: usize,
    maximum: usize,
) -> Result<&'a [u8], i32> {
    if input_len > maximum {
        return Err(VG_INPUT_TOO_LARGE);
    }
    if input_len == 0 {
        return Ok(&[]);
    }
    if input.is_null() {
        return Err(VG_NULL_POINTER);
    }
    Ok(unsafe { slice::from_raw_parts(input, input_len) })
}

unsafe fn write_output(
    bytes: &[u8],
    output: *mut u8,
    output_capacity: usize,
    out_len: *mut usize,
) -> i32 {
    if out_len.is_null() {
        return VG_NULL_POINTER;
    }
    unsafe { out_len.write(bytes.len()) };
    if output_capacity < bytes.len() {
        return VG_BUFFER_TOO_SMALL;
    }
    if !bytes.is_empty() && output.is_null() {
        return VG_NULL_POINTER;
    }
    if !bytes.is_empty() {
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    }
    VG_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_abi_version() {
        assert_eq!(vanguard_abi_version(), 1);
    }

    #[test]
    fn canonicalization_uses_caller_owned_two_pass_output() {
        let input = br#"{"b":2,"a":1}"#;
        let mut required = 0;
        let status = unsafe {
            vanguard_protocol_canonicalize_payload(
                input.as_ptr(),
                input.len(),
                ptr::null_mut(),
                0,
                &mut required,
            )
        };
        assert_eq!(status, VG_BUFFER_TOO_SMALL);
        let mut output = vec![0; required];
        let status = unsafe {
            vanguard_protocol_canonicalize_payload(
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut required,
            )
        };
        assert_eq!(status, VG_OK);
        assert_eq!(output, br#"{"a":1,"b":2}"#);
    }

    #[test]
    fn frame_prefix_returns_offsets_without_exposing_rust_owned_memory() {
        let frame = encode_frame(b"payload").unwrap();
        let (mut offset, mut length, mut consumed) = (0, 0, 0);
        let status = unsafe {
            vanguard_wire_decode_frame_prefix(
                frame.as_ptr(),
                frame.len(),
                &mut offset,
                &mut length,
                &mut consumed,
            )
        };
        assert_eq!(status, VG_OK);
        assert_eq!(offset, 4);
        assert_eq!(length, 7);
        assert_eq!(consumed, frame.len());
        assert_eq!(&frame[offset..offset + length], b"payload");
    }

    #[test]
    fn rejects_null_required_output_pointers() {
        let mut required = 0;
        let status = unsafe {
            vanguard_protocol_canonicalize_payload(
                br#"{}"#.as_ptr(),
                2,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
            )
        };
        assert_eq!(status, VG_NULL_POINTER);
        let status = unsafe {
            vanguard_wire_decode_frame_prefix(
                ptr::null(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert_eq!(status, VG_NULL_POINTER);
        let _ = &mut required;
    }

    #[test]
    fn rejects_invalid_utf8_and_oversized_inputs() {
        let invalid = [0xff];
        let mut required = 0;
        let status = unsafe {
            vanguard_protocol_canonicalize_payload(
                invalid.as_ptr(),
                invalid.len(),
                ptr::null_mut(),
                0,
                &mut required,
            )
        };
        assert_eq!(status, VG_INVALID_UTF8);
        let status = unsafe {
            vanguard_wire_encode_frame(
                ptr::null(),
                MAX_FRAME_BYTES + 1,
                ptr::null_mut(),
                0,
                &mut required,
            )
        };
        assert_eq!(status, VG_INPUT_TOO_LARGE);
    }
}
