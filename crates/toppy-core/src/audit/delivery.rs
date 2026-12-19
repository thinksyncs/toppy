//! Durable delivery markers. The existing append-only log holds the payload.
use super::{
    load_entries, sha256_hex, ship_entries, ship_entry, AuditEntry, AuditError, AuditShipConfig,
};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), AuditError> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), AuditError> {
    Ok(())
}

fn marker(entry: &AuditEntry) -> Result<String, AuditError> {
    Ok(format!(
        "{:020}-{}.pending",
        entry.seq,
        sha256_hex(&serde_json::to_vec(entry)?)
    ))
}

struct Outbox {
    folder: PathBuf,
    log: PathBuf,
}

impl Outbox {
    fn open(path: &Path, url: &str) -> Result<Self, AuditError> {
        let log = path.canonicalize()?;
        if !log.is_file() {
            return Err(AuditError::Invalid("expected a regular audit log".into()));
        }
        let mut folder = log.as_os_str().to_owned();
        // Changing the target must never route an old backlog to a new service.
        folder.push(format!(".outbox-{}", sha256_hex(url.as_bytes())));
        let folder = PathBuf::from(folder);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&folder) {
            Ok(()) => sync_dir(folder.parent().unwrap())?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        let meta = fs::symlink_metadata(&folder)?;
        if !meta.is_dir() {
            return Err(AuditError::Invalid("invalid outbox directory".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 || meta.uid() != fs::metadata(&log)?.uid() {
                return Err(AuditError::Invalid(
                    "outbox must be private and owned by the log owner".into(),
                ));
            }
        }
        Ok(Self { folder, log })
    }

    fn enqueue(&self, entries: &[AuditEntry]) -> Result<(), AuditError> {
        // No partial record to expose. A marker is just an empty, exclusively created file.
        #[cfg(windows)]
        OpenOptions::new()
            .append(true)
            .open(&self.log)?
            .sync_all()?;
        #[cfg(not(windows))]
        File::open(&self.log)?.sync_all()?;
        for entry in entries {
            let name = self.folder.join(marker(entry)?);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&name) {
                Ok(file) => file.sync_all()?,
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        && fs::symlink_metadata(&name)?.is_file() => {}
                Err(e) => return Err(e.into()),
            }
        }
        sync_dir(&self.folder)
    }

    fn drain(
        &self,
        batch_size: usize,
        mut send: impl FnMut(&[AuditEntry]) -> Result<(), AuditError>,
    ) -> Result<usize, AuditError> {
        if batch_size == 0 {
            return Err(AuditError::Invalid("batch size must be positive".into()));
        }
        let lock_path = self.folder.join(".drain");
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            if !meta.is_file() {
                return Err(AuditError::Invalid("invalid outbox lock".into()));
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        lock.try_lock()
            .map_err(|_| AuditError::Ship("outbox is busy or cannot be locked".into()))?;
        let mut pending = Vec::new();
        for file in fs::read_dir(&self.folder)? {
            let file = file?;
            let name = file.file_name();
            if name == ".drain" {
                continue;
            }
            let name = name
                .into_string()
                .map_err(|_| AuditError::Invalid("invalid delivery marker".into()))?;
            if !file.file_type()?.is_file()
                || !name.ends_with(".pending")
                || file.metadata()?.len() != 0
            {
                return Err(AuditError::Invalid("unrecognized outbox entry".into()));
            }
            pending.push(name);
        }
        pending.sort_unstable();
        if pending.is_empty() {
            return Ok(0);
        }
        let entries = load_entries(&self.log)?;
        let mut selected = Vec::with_capacity(pending.len());
        for name in &pending {
            let entry = name
                .split_once('-')
                .and_then(|(n, _)| n.parse::<usize>().ok())
                .and_then(|n| n.checked_sub(1))
                .and_then(|index| entries.get(index))
                .ok_or_else(|| {
                    AuditError::Invalid("pending entry no longer exists in the log".into())
                })?;
            if marker(entry)? != *name {
                return Err(AuditError::Invalid(
                    "log changed since enqueue; retain pending entries".into(),
                ));
            }
            selected.push(entry.clone());
        }
        // Gaps may exist when shipping was disabled. Never silently include intervening events.
        let mut offset = 0;
        for run in selected.chunk_by(|a, b| a.seq.checked_add(1) == Some(b.seq)) {
            for chunk in run.chunks(batch_size) {
                send(chunk)?;
                for name in &pending[offset..offset + chunk.len()] {
                    fs::remove_file(self.folder.join(name))?;
                }
                sync_dir(&self.folder)?;
                offset += chunk.len();
            }
        }
        Ok(offset)
    }
}

/// Retain an event for the next drain without attempting transport.
pub fn queue_entry(
    log: &Path,
    entry: &AuditEntry,
    config: &AuditShipConfig,
) -> Result<(), AuditError> {
    Outbox::open(log, &config.url)?.enqueue(std::slice::from_ref(entry))
}

/// Record the entry before transport. A transport error leaves it available for retry.
pub fn deliver_entry(
    log: &Path,
    entry: &AuditEntry,
    config: &AuditShipConfig,
) -> Result<usize, AuditError> {
    let queue = Outbox::open(log, &config.url)?;
    queue.enqueue(std::slice::from_ref(entry))?;
    queue.drain(1, |batch| ship_entry(&batch[0], config))
}

/// Explicit full replay is separate from draining a destination's pending entries.
pub fn deliver_log(
    log: &Path,
    config: &AuditShipConfig,
    batch_size: usize,
    pending_only: bool,
) -> Result<usize, AuditError> {
    let queue = Outbox::open(log, &config.url)?;
    if !pending_only {
        queue.enqueue(&load_entries(log)?)?;
    }
    queue.drain(batch_size, |batch| ship_entries(batch, config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{append_event, AuditEvent};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> (Temp, PathBuf, Vec<AuditEntry>) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "toppy-outbox-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let log = dir.join("audit.jsonl");
        let entries = (1..=5)
            .map(|n| {
                append_event(
                    &log,
                    n,
                    AuditEvent {
                        actor: "fixture".into(),
                        action: "test".into(),
                        target: "local".into(),
                        allowed: true,
                        auth_subject: None,
                        reason: None,
                    },
                )
                .unwrap()
            })
            .collect();
        (Temp(dir), log, entries)
    }

    #[test]
    fn deferred_failure_event_keeps_the_chain_contiguous() {
        let (_dir, log, entries) = fixture();
        let cfg = AuditShipConfig {
            url: "target-deferred".into(),
            token: None,
            timeout_secs: 1,
            retry_attempts: 0,
            retry_backoff_ms: 0,
        };
        let q = Outbox::open(&log, &cfg.url).unwrap();
        q.enqueue(&entries[..3]).unwrap();
        queue_entry(&log, &entries[3], &cfg).unwrap();
        q.enqueue(&entries[4..]).unwrap();
        let mut seen = Vec::new();
        q.drain(8, |chunk| {
            seen.push(chunk.iter().map(|e| e.seq).collect::<Vec<_>>());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![vec![1, 2, 3, 4, 5]]);
    }

    #[test]
    fn failed_batch_survives_restart_and_removes_only_acknowledged_markers() {
        let (_dir, log, entries) = fixture();
        let q = Outbox::open(&log, "target-a").unwrap();
        q.enqueue(&entries).unwrap();
        q.enqueue(&entries).unwrap();
        assert!(q
            .drain(2, |chunk| if chunk[0].seq == 1 {
                Ok(())
            } else {
                Err(AuditError::Ship("offline".into()))
            })
            .is_err());
        let other = Outbox::open(&log, "target-b").unwrap();
        assert_eq!(other.drain(2, |_| panic!()).unwrap(), 0);
        let again = Outbox::open(&log, "target-a").unwrap();
        let mut seen = Vec::new();
        assert_eq!(
            again
                .drain(2, |chunk| {
                    seen.extend_from_slice(chunk);
                    Ok(())
                })
                .unwrap(),
            3
        );
        assert_eq!(seen, entries[2..]);
        assert_eq!(again.drain(2, |_| panic!()).unwrap(), 0);
    }

    #[test]
    fn disabled_intervals_are_not_replayed_and_parallel_drains_do_not_overlap() {
        let (_dir, log, entries) = fixture();
        let q = Outbox::open(&log, "target").unwrap();
        q.enqueue(&[entries[0].clone(), entries[3].clone()])
            .unwrap();
        let mut seen = Vec::new();
        q.drain(20, |chunk| {
            assert!(q.drain(1, |_| panic!()).is_err());
            assert_eq!(chunk.len(), 1);
            seen.push(chunk[0].seq);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, [1, 4]);
    }

    #[test]
    fn refuses_a_rotated_log_without_consuming_markers() {
        let (_dir, log, entries) = fixture();
        let q = Outbox::open(&log, "target").unwrap();
        q.enqueue(&entries).unwrap();
        let original = fs::read(&log).unwrap();
        fs::write(&log, b"").unwrap();
        assert!(q.drain(1, |_| panic!()).is_err());
        fs::write(&log, original).unwrap();
        assert_eq!(q.drain(1, |_| Ok(())).unwrap(), 5);
    }
}
