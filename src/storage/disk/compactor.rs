use crate::error::{Result, TallyError};
use crate::storage::SnapshotBundle;
use crate::types::StreamId;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
struct SignedSnapshotFile {
    blake3_checksum: [u8; 32],
    bundle_bytes: Vec<u8>,
}

/// Snapshot writer/reader (`snapshots/snap_<stream>_<id>.ek`) and segment unlinking compactor.
pub struct Compactor;

impl Compactor {
    pub fn stream_sanitized(stream: &StreamId) -> String {
        stream
            .as_str()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    pub fn snapshot_path(dir: &Path, bundle: &SnapshotBundle) -> PathBuf {
        let s = Self::stream_sanitized(&bundle.meta.stream);
        let id_short = &bundle.meta.snapshot_id.to_hex()[..16];
        dir.join(format!("snap_{}_{}.ek", s, id_short))
    }

    pub fn write_snapshot(dir: &Path, bundle: &SnapshotBundle) -> Result<PathBuf> {
        fs::create_dir_all(dir)?;
        let bundle_bytes =
            bincode::serialize(bundle).map_err(|e| TallyError::Serialization(e.to_string()))?;
        let checksum = *blake3::hash(&bundle_bytes).as_bytes();
        let envelope = SignedSnapshotFile {
            blake3_checksum: checksum,
            bundle_bytes,
        };
        let encoded =
            bincode::serialize(&envelope).map_err(|e| TallyError::Serialization(e.to_string()))?;
        let final_path = Self::snapshot_path(dir, bundle);
        let tmp_path = final_path.with_extension("ek.tmp");
        fs::write(&tmp_path, &encoded)?;
        fs::rename(&tmp_path, &final_path)?;
        Ok(final_path)
    }

    pub fn load_latest_snapshot(dir: &Path, stream: &StreamId) -> Result<Option<SnapshotBundle>> {
        if !dir.exists() {
            return Ok(None);
        }
        let prefix = format!("snap_{}_", Self::stream_sanitized(stream));
        let mut latest: Option<SnapshotBundle> = None;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(&prefix) && name.ends_with(".ek") {
                let raw = fs::read(entry.path())?;
                let envelope: SignedSnapshotFile = bincode::deserialize(&raw)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?;
                let actual = *blake3::hash(&envelope.bundle_bytes).as_bytes();
                if actual != envelope.blake3_checksum {
                    return Err(TallyError::Corruption(format!(
                        "snapshot {} checksum mismatch",
                        name
                    )));
                }
                let bundle: SnapshotBundle = bincode::deserialize(&envelope.bundle_bytes)
                    .map_err(|e| TallyError::Corruption(e.to_string()))?;
                if &bundle.meta.stream == stream {
                    let take = match &latest {
                        None => true,
                        Some(prev) => bundle.meta.ops_covered >= prev.meta.ops_covered,
                    };
                    if take {
                        latest = Some(bundle);
                    }
                }
            }
        }
        Ok(latest)
    }
}
