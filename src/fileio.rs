//! Bounded reads of files the user names.
//!
//! A FIFO or a device given as an input file would block the CLI for ever or
//! fill the memory. [`read_capped`] accepts regular files only, up to a cap.

use std::io::Read as _;
use std::path::Path;

use anyhow::{Context, Result};

/// Read a regular file of at most `cap` bytes. Refuses FIFOs, devices,
/// sockets and directories before opening for read. A symbolic link to a
/// regular file is followed.
///
/// The buffer is allocated once at the size of the file, so a caller that
/// wraps the result in `Zeroizing` wipes the only copy.
pub fn read_capped(path: &Path, cap: usize, what: &str) -> Result<Vec<u8>> {
    let failed = || format!("Failed to read {what}: {}", path.display());
    let metadata = std::fs::metadata(path).with_context(failed)?;
    if !metadata.is_file() {
        anyhow::bail!("{}: not a regular file", failed());
    }
    let too_large = || anyhow::anyhow!("{}: larger than the limit of {cap} bytes", failed());
    let size = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    if size > cap {
        return Err(too_large());
    }
    // One spare byte lets `read_to_end` see the end of the file without growing.
    let mut data = Vec::with_capacity(size.saturating_add(1));
    std::fs::File::open(path)
        .with_context(failed)?
        .take(u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut data)
        .with_context(failed)?;
    // The size is a hint: a file can grow after it was read.
    if data.len() > cap {
        return Err(too_large());
    }
    Ok(data)
}

/// [`read_capped`] for text; anything but UTF-8 is an error.
pub fn read_capped_string(path: &Path, cap: usize, what: &str) -> Result<String> {
    String::from_utf8(read_capped(path, cap, what)?).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read {what}: {}: not UTF-8 text, {}",
            path.display(),
            e.utf8_error()
        )
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn file_of(bytes: usize) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        std::fs::write(&path, vec![b'a'; bytes]).unwrap();
        (dir, path)
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(read_capped(&path, 16, "PEM file")));
        let result = rx.recv_timeout(std::time::Duration::from_secs(1)).expect("blocked");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("PEM file") && err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn refuses_a_file_over_the_cap() {
        let (_dir, path) = file_of(17);
        let err = read_capped(&path, 16, "headers file").unwrap_err().to_string();
        assert!(err.contains("headers file") && err.contains("16 bytes"), "{err}");
    }

    #[test]
    fn reads_a_file_at_the_cap() {
        let (_dir, path) = file_of(16);
        let data = read_capped(&path, 16, "file").unwrap();
        assert_eq!(data, vec![b'a'; 16]);
        assert_eq!(read_capped_string(&path, 16, "file").unwrap().len(), 16);
    }

    #[test]
    fn refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_capped(dir.path(), 16, "file").unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn follows_a_link_to_a_regular_file() {
        let (dir, path) = file_of(3);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(read_capped(&link, 16, "file").unwrap(), b"aaa");
    }

    #[test]
    fn a_missing_file_and_binary_text_are_named() {
        let (dir, path) = file_of(0);
        let err = format!("{:#}", read_capped(&dir.path().join("no"), 16, "CSR file").unwrap_err());
        assert!(err.contains("Failed to read CSR file"), "{err}");
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        let err = read_capped_string(&path, 16, "CSR file").unwrap_err().to_string();
        assert!(err.contains("not UTF-8"), "{err}");
    }
}
