use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Exclusive single-writer host lock enforcing at-most-once concurrent write execution (K20 / K26 / A16).
pub struct HostWriteLock {
    #[allow(dead_code)]
    file: File,
    path: PathBuf,
    #[cfg(not(unix))]
    marker_path: PathBuf,
}

impl HostWriteLock {
    pub fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("failed creating lock directory `{}`: {e}", parent.display())
            })?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let mut file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(lock_path)
                .map_err(|e| format!("failed opening lockfile `{}`: {e}", lock_path.display()))?;

            // SAFETY: file.as_raw_fd() is a valid open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "host single-writer lock `{}` is busy: {err}",
                    lock_path.display()
                ));
            }
            let _ = file.set_len(0);
            let _ = writeln!(file, "pid={}", std::process::id());
            Ok(Self {
                file,
                path: lock_path.to_path_buf(),
            })
        }

        #[cfg(not(unix))]
        {
            let marker_path = lock_path.with_extension("active");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&marker_path)
                .map_err(|_| {
                    format!("host single-writer lock `{}` is busy", lock_path.display())
                })?;
            let _ = writeln!(file, "pid={}", std::process::id());
            Ok(Self {
                file,
                path: lock_path.to_path_buf(),
                marker_path,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for HostWriteLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = fs::remove_file(&self.marker_path);
        }
    }
}
