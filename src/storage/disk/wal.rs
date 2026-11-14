use crate::error::{Result, TallyError};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Write-Ahead Log (`wal/current.wal`) ensuring atomic commits across OpLog, StateStore, and FTS.
/// Record framing: `[len: u32 LE][crc32: u32 LE][payload: len bytes]`.
pub struct WriteAheadLog {
    path: PathBuf,
}

impl WriteAheadLog {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Appends a WAL entry with CRC32 and optionally fsyncs before applying mutations.
    pub fn append_entry(&self, payload: &[u8], fsync: bool) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;

        let len = payload.len() as u32;
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(payload);
        let crc = hasher.finalize();

        file.write_all(&len.to_le_bytes())?;
        file.write_all(&crc.to_le_bytes())?;
        file.write_all(payload)?;
        file.flush()?;
        if fsync {
            file.sync_all()?;
        }
        Ok(())
    }

    /// Truncates/clears the WAL once the batch has been durably checkpointed into OpLog + StateStore.
    pub fn clear(&self, fsync: bool) -> Result<()> {
        if self.path.exists() {
            let file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&self.path)?;
            if fsync {
                file.sync_all()?;
            }
        }
        Ok(())
    }

    /// Recovers all complete, CRC32-valid WAL records if present, safely ignoring any torn tail.
    pub fn recover_if_present(wal_path: &Path) -> Result<Vec<Vec<u8>>> {
        if !wal_path.exists() {
            return Ok(Vec::new());
        }
        let mut file = File::open(wal_path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;

        let mut records = Vec::new();
        let mut offset = 0usize;
        while offset + 8 <= data.len() {
            let len = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
            let expected_crc =
                u32::from_le_bytes(data[offset + 4..offset + 8].try_into().unwrap());
            if offset + 8 + len > data.len() {
                // Torn write at tail — safely stop recovery here.
                break;
            }
            let payload = &data[offset + 8..offset + 8 + len];
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(payload);
            if hasher.finalize() != expected_crc {
                // Torn/corrupted partial tail — stop recovery here.
                break;
            }
            records.push(payload.to_vec());
            offset += 8 + len;
        }
        Ok(records)
    }

    /// Ensures parent directory exists.
    pub fn ensure_dir(dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).map_err(TallyError::Io)
    }
}
