//! File-bulk and clipboard stream validation helpers.

use bytes::BytesMut;

use crate::wire::{
    MAX_CLIPBOARD_FRAME_BYTES, MAX_CLIPBOARD_TOTAL_BYTES, StreamKind, WireError, encode_frame,
    encode_stream_header, proto,
};

/// Encodes `StreamKind::FileBulk` followed by its length-prefixed `FileStreamHeader`.
pub fn encode_file_bulk_start(
    header: &proto::FileStreamHeader,
    out: &mut BytesMut,
) -> Result<(), WireError> {
    let _ = validate_file_bulk_tail(header)?;
    encode_stream_header(StreamKind::FileBulk, out);
    encode_frame(StreamKind::FileBulk, header, out)
}

/// Validates a `FileStreamHeader` and returns the exact count of raw tail bytes expected.
pub fn validate_file_bulk_tail(header: &proto::FileStreamHeader) -> Result<u64, WireError> {
    if header.event_id.is_empty() {
        return Err(WireError::InvalidFileBulkHeader(
            "event_id must not be empty",
        ));
    }
    if header.start_offset > header.total_bytes {
        return Err(WireError::InvalidFileBulkHeader(
            "start_offset exceeds total_bytes",
        ));
    }
    Ok(header.total_bytes - header.start_offset)
}

/// Policy outcome for a received `ClipboardHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardAction {
    /// Proceed reading chunk frames until `total_bytes`.
    Accept,
    /// Skip silently because the source marked the item concealed/sensitive.
    SkipConcealed,
    /// Ignore without modifying local clipboard (`total_bytes == 0`).
    EmptyNoOp,
}

/// Validates `ClipboardHeader` bounds and concealed/empty rules.
pub fn validate_clipboard_header(
    header: &proto::ClipboardHeader,
) -> Result<ClipboardAction, WireError> {
    if header.total_bytes > MAX_CLIPBOARD_TOTAL_BYTES {
        return Err(WireError::InvalidClipboardFrame(
            "total_bytes exceeds 16 MiB limit",
        ));
    }
    if header.concealed {
        return Ok(ClipboardAction::SkipConcealed);
    }
    if header.total_bytes == 0 {
        return Ok(ClipboardAction::EmptyNoOp);
    }
    Ok(ClipboardAction::Accept)
}

/// Stateful pure validator enforcing contiguous, bounded `ClipboardChunk` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardChunkValidator {
    total_bytes: u64,
    next_offset: u64,
    finished: bool,
}

impl ClipboardChunkValidator {
    /// Initializes a chunk validator for a non-empty accepted clipboard item.
    pub fn new(total_bytes: u64) -> Result<Self, WireError> {
        if total_bytes == 0 || total_bytes > MAX_CLIPBOARD_TOTAL_BYTES {
            return Err(WireError::InvalidClipboardFrame(
                "total_bytes must be within 1..=16 MiB",
            ));
        }
        Ok(Self {
            total_bytes,
            next_offset: 0,
            finished: false,
        })
    }

    /// Validates the next `ClipboardChunk` and advances `next_offset`.
    pub fn push(&mut self, chunk: &proto::ClipboardChunk) -> Result<(), WireError> {
        if self.finished {
            return Err(WireError::InvalidClipboardFrame("chunk received after eof"));
        }
        if chunk.data.is_empty() {
            return Err(WireError::InvalidClipboardFrame(
                "chunk data must not be empty",
            ));
        }
        if chunk.data.len() > MAX_CLIPBOARD_FRAME_BYTES {
            return Err(WireError::InvalidClipboardFrame(
                "chunk data exceeds 256 KiB limit",
            ));
        }
        if chunk.offset != self.next_offset {
            return Err(WireError::InvalidClipboardFrame(
                "chunk offset does not match expected position",
            ));
        }
        let len_u64 = u64::try_from(chunk.data.len())
            .map_err(|_| WireError::InvalidClipboardFrame("chunk length overflow"))?;
        let end = chunk
            .offset
            .checked_add(len_u64)
            .ok_or(WireError::InvalidClipboardFrame("chunk offset overflow"))?;
        if end > self.total_bytes {
            return Err(WireError::InvalidClipboardFrame(
                "chunk extends past total_bytes",
            ));
        }
        if chunk.eof != (end == self.total_bytes) {
            return Err(WireError::InvalidClipboardFrame(
                "eof flag does not match total_bytes boundary",
            ));
        }
        self.next_offset = end;
        self.finished = chunk.eof;
        Ok(())
    }

    /// Returns `true` once the final EOF chunk matching `total_bytes` was accepted.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.finished
    }
}
