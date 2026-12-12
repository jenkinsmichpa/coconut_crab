#![allow(
    clippy::missing_errors_doc,
    reason = "internal helpers document outcomes in their module"
)]

use std::{
    env::current_exe,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use tempfile::NamedTempFile;
use tracing::{debug, warn};

use crate::error::Error;

pub fn read_file_data(
    file_path: impl AsRef<Path>,
    max_size: u64,
) -> Result<Option<Vec<u8>>, Error> {
    let file_path = file_path.as_ref();
    let file = File::open(file_path).map_err(|source| Error::OpenFile {
        path: file_path.to_path_buf(),
        source,
    })?;
    let mut limited = file.take(max_size.saturating_add(1));
    let cap = usize::try_from(max_size.min(8 * 1024 * 1024)).unwrap_or(usize::MAX);
    let mut data = Vec::with_capacity(cap);
    limited
        .read_to_end(&mut data)
        .map_err(|source| Error::ReadFile {
            path: file_path.to_path_buf(),
            source,
        })?;
    if u64::try_from(data.len()).is_ok_and(|len| len > max_size) {
        warn!(
            max_size,
            path = %file_path.display(),
            "File size exceeds max read size"
        );
        return Ok(None);
    }
    debug!(path = %file_path.display(), "Successfully read file");
    Ok(Some(data))
}

pub fn current_exe_dir() -> Result<PathBuf, Error> {
    let exe_path = current_exe()?;
    debug!(path = %exe_path.display(), "Got EXE path");
    let Some(parent) = exe_path.parent() else {
        return Err(Error::NoExeParent);
    };
    debug!(path = %parent.display(), "Got EXE parent path");
    Ok(parent.to_path_buf())
}

pub fn write_to_file(data: &[u8], file_path: impl AsRef<Path>) -> Result<(), Error> {
    let file_path = file_path.as_ref();
    let parent = file_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(parent).map_err(|source| Error::WriteFile {
        path: file_path.to_path_buf(),
        source,
    })?;
    temp.write_all(data).map_err(|source| Error::WriteFile {
        path: file_path.to_path_buf(),
        source,
    })?;
    temp.as_file()
        .sync_all()
        .map_err(|source| Error::WriteFile {
            path: file_path.to_path_buf(),
            source,
        })?;
    temp.persist(file_path)
        .map_err(|error| Error::ReplaceFile {
            path: file_path.to_path_buf(),
            source: error.error,
        })?;
    debug!(path = %file_path.display(), "Successfully wrote data to file");
    Ok(())
}
