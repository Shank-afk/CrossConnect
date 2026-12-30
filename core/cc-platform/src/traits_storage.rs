//! Storage provider traits for bounded preview reads, copy, stat, and resumable chunk I/O.

use std::path::Path;

use cc_protocol::permissions::StorageMode;

use crate::traits::{LocalEntry, LocalRoot, PlatformResult, StorageMutation};

/// Streaming reader handle for unidirectional `FILE_BULK` downloads.
pub trait ChunkReader: Send {
    /// Reads up to `buf.len()` bytes; returns `0` at EOF.
    fn read_chunk(&mut self, buf: &mut [u8]) -> PlatformResult<usize>;
}

/// Streaming writer handle for chunked resumable file uploads.
pub trait ChunkWriter: Send {
    /// Writes the next chunk of raw bytes.
    fn write_chunk(&mut self, data: &[u8]) -> PlatformResult<()>;
    /// Flushes data and finalizes the written file (verifying hash & renaming `.ccpart` if used).
    fn finalize(self: Box<Self>) -> PlatformResult<()>;
    /// Flushes buffered data to durable storage without finalizing (for pause/resume).
    fn flush_partial(&mut self) -> PlatformResult<u64> {
        Ok(0)
    }
}

/// Extended storage options used by `STORAGE_RPC` / `FILE_BULK` handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageCopyRequest<'a> {
    /// Root descriptor.
    pub root: &'a LocalRoot,
    /// Source relative path within `root`.
    pub src_rel: &'a str,
    /// Destination relative path within `root`.
    pub dst_rel: &'a str,
}

/// 11. Exposes scoped local filesystem browsing and chunked transfer I/O.
pub trait StorageProvider: Send + Sync {
    /// Returns default user-accessible roots.
    fn default_roots(&self) -> PlatformResult<Vec<LocalRoot>>;
    /// Lists a directory relative to `root`, enforcing `mode`.
    fn list_dir(
        &self,
        root: &LocalRoot,
        rel: &str,
        mode: StorageMode,
    ) -> PlatformResult<Vec<LocalEntry>>;
    /// Returns metadata for a single relative entry.
    fn stat(&self, root: &LocalRoot, rel: &str) -> PlatformResult<LocalEntry>;
    /// Reads a bounded byte range for remote preview streaming.
    fn read_range(
        &self,
        root: &LocalRoot,
        rel: &str,
        offset: u64,
        len: u32,
    ) -> PlatformResult<Vec<u8>>;
    /// Opens a streaming reader starting at `offset` for `FILE_BULK` downloads.
    fn open_reader(
        &self,
        root: &LocalRoot,
        rel: &str,
        offset: u64,
    ) -> PlatformResult<Box<dyn ChunkReader>>;
    /// Opens a chunked writer starting at `offset` for resumable uploads.
    fn open_writer(
        &self,
        root: &LocalRoot,
        rel: &str,
        offset: u64,
    ) -> PlatformResult<Box<dyn ChunkWriter>>;
    /// Opens a resumable `.ccpart` writer that optionally verifies SHA-256 and atomically renames.
    fn open_writer_part(
        &self,
        part_path: &Path,
        final_path: &Path,
        offset: u64,
        expected_sha256: Option<[u8; 32]>,
    ) -> PlatformResult<Box<dyn ChunkWriter>>;
    /// Copies a file or directory within `root`.
    fn copy_entry(&self, req: StorageCopyRequest<'_>, mode: StorageMode) -> PlatformResult<()>;
    /// Executes a mutating filesystem operation, enforcing `mode`.
    fn mutate(&self, op: StorageMutation, mode: StorageMode) -> PlatformResult<()>;
}
