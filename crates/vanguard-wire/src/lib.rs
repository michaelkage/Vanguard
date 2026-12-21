#![forbid(unsafe_code)]

//! Bounded framing primitives for Vanguard's TCP-backed radio transports.
//!
//! Frames use a four-byte unsigned big-endian payload length followed by
//! exactly that many bytes. The maximum payload is 24 KiB. The borrowed
//! prefix decoder does not allocate or copy payload bytes.

use std::io::{self, Read, Write};

use thiserror::Error;

/// Maximum frame payload, matching the Android radio codec.
pub const MAX_FRAME_BYTES: usize = 24 * 1024;
const FRAME_HEADER_BYTES: usize = 4;

/// Errors produced by the bounded radio frame codec.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("invalid Vanguard frame payload length: {0}")]
    InvalidLength(usize),
    #[error("frame header is incomplete")]
    IncompleteHeader,
    #[error("frame payload is incomplete")]
    IncompletePayload,
    #[error("frame I/O failed")]
    Io(#[from] io::Error),
}

/// A borrowed view into one frame prefix in a larger byte slice.
///
/// `consumed` includes the four-byte header and payload. Any bytes after
/// `consumed` belong to the next frame and are not copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameView<'a> {
    pub payload: &'a [u8],
    pub consumed: usize,
}

/// Decodes one complete frame from the start of `input` without allocating.
///
/// The input may contain additional consecutive frames; `FrameView::consumed`
/// reports how many bytes belong to the first frame.
pub fn decode_frame_prefix(input: &[u8]) -> Result<FrameView<'_>, FrameError> {
    let header = input
        .get(..FRAME_HEADER_BYTES)
        .ok_or(FrameError::IncompleteHeader)?;
    let payload_len =
        u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    validate_frame_length(payload_len)?;

    let consumed = FRAME_HEADER_BYTES + payload_len;
    if input.len() < consumed {
        return Err(FrameError::IncompletePayload);
    }

    Ok(FrameView {
        payload: &input[FRAME_HEADER_BYTES..consumed],
        consumed,
    })
}

/// Encodes a frame into one owned buffer.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    validate_frame_length(payload.len())?;

    let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Writes one frame and flushes the writer, preserving the Android codec's
/// per-frame flush behavior.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    validate_frame_length(payload.len())?;
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads one frame from a stream.
///
/// Returns `Ok(None)` only when EOF occurs before any byte of a new header.
/// A truncated header or payload is returned as an I/O error with
/// `ErrorKind::UnexpectedEof`. The payload length is validated before the
/// payload buffer is allocated.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0_u8; FRAME_HEADER_BYTES];

    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(FrameError::Io(error)),
        }
    }

    reader.read_exact(&mut header[1..])?;
    let payload_len =
        u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    validate_frame_length(payload_len)?;

    let mut payload = vec![0_u8; payload_len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn validate_frame_length(length: usize) -> Result<(), FrameError> {
    if !(1..=MAX_FRAME_BYTES).contains(&length) {
        return Err(FrameError::InvalidLength(length));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct FragmentedReader<R> {
        inner: R,
        max_chunk: usize,
    }

    impl<R: Read> Read for FragmentedReader<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let chunk_len = buffer.len().min(self.max_chunk);
            self.inner.read(&mut buffer[..chunk_len])
        }
    }

    #[test]
    fn encodes_and_decodes_small_frame_without_copying_payload() {
        let payload = [0x00, 0x01, 0xff, 0x7f];
        let encoded = encode_frame(&payload).unwrap();
        assert_eq!(&encoded[..4], &[0, 0, 0, 4]);

        let decoded = decode_frame_prefix(&encoded).unwrap();
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.consumed, encoded.len());
        assert_eq!(decoded.payload.as_ptr(), encoded[4..].as_ptr());
    }

    #[test]
    fn round_trips_maximum_sized_frame() {
        let payload = vec![0x5a; MAX_FRAME_BYTES];
        let encoded = encode_frame(&payload).unwrap();
        let decoded = decode_frame_prefix(&encoded).unwrap();
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.consumed, FRAME_HEADER_BYTES + MAX_FRAME_BYTES);

        let mut input = Cursor::new(encoded);
        assert_eq!(read_frame(&mut input).unwrap().unwrap(), payload);
    }

    #[test]
    fn prefix_decoder_leaves_consecutive_frames_unconsumed() {
        let first = encode_frame(&[1, 2]).unwrap();
        let second = encode_frame(&[3, 4, 5]).unwrap();
        let mut joined = first.clone();
        joined.extend_from_slice(&second);

        let decoded_first = decode_frame_prefix(&joined).unwrap();
        assert_eq!(decoded_first.payload, [1, 2]);
        let decoded_second = decode_frame_prefix(&joined[decoded_first.consumed..]).unwrap();
        assert_eq!(decoded_second.payload, [3, 4, 5]);
    }

    #[test]
    fn stream_reader_accepts_fragmented_reads() {
        let expected = vec![1, 2, 3, 4, 5];
        let encoded = encode_frame(&expected).unwrap();
        let mut reader = FragmentedReader {
            inner: Cursor::new(encoded),
            max_chunk: 1,
        };
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), expected);
    }

    #[test]
    fn returns_none_only_for_clean_end_of_stream() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert!(read_frame(&mut empty).unwrap().is_none());

        let mut truncated_header = Cursor::new(vec![0, 0]);
        assert!(matches!(
            read_frame(&mut truncated_header),
            Err(FrameError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[test]
    fn rejects_invalid_lengths_before_reading_payload() {
        for length in [0, MAX_FRAME_BYTES + 1, u32::MAX as usize] {
            let header = (length as u32).to_be_bytes();
            assert!(matches!(
                decode_frame_prefix(&header),
                Err(FrameError::InvalidLength(_))
            ));

            let mut reader = Cursor::new(header);
            assert!(matches!(
                read_frame(&mut reader),
                Err(FrameError::InvalidLength(_))
            ));
        }
    }

    #[test]
    fn distinguishes_incomplete_header_and_payload_in_slice_decoder() {
        assert!(matches!(
            decode_frame_prefix(&[0, 0, 0]),
            Err(FrameError::IncompleteHeader)
        ));
        assert!(matches!(
            decode_frame_prefix(&[0, 0, 0, 3, 1, 2]),
            Err(FrameError::IncompletePayload)
        ));
    }

    #[test]
    fn truncated_stream_payload_is_unexpected_eof() {
        let mut reader = Cursor::new(vec![0, 0, 0, 3, 9, 8]);
        assert!(matches!(
            read_frame(&mut reader),
            Err(FrameError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[test]
    fn reads_consecutive_stream_frames() {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, &[1, 2]).unwrap();
        write_frame(&mut encoded, &[3, 4, 5]).unwrap();

        let mut reader = Cursor::new(encoded);
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), [1, 2]);
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), [3, 4, 5]);
        assert!(read_frame(&mut reader).unwrap().is_none());
    }

    #[test]
    fn writer_rejects_empty_and_oversized_frames() {
        let mut output = Vec::new();
        assert!(matches!(
            write_frame(&mut output, &[]),
            Err(FrameError::InvalidLength(0))
        ));
        assert!(matches!(
            encode_frame(&vec![0; MAX_FRAME_BYTES + 1]),
            Err(FrameError::InvalidLength(_))
        ));
        assert!(matches!(
            write_frame(&mut output, &vec![0; MAX_FRAME_BYTES + 1]),
            Err(FrameError::InvalidLength(_))
        ));
        assert!(output.is_empty());
    }
}
