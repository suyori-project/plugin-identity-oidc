//! File-backed projections serialize updates across processes sharing the same directory.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use suyori_contracts::suyori::plugin::v1::HandleScimResponse;
use tempfile::NamedTempFile;

use super::models::ScimSnapshot;
use super::scim_error;

#[derive(Debug)]
pub(super) enum Directory {
    Memory(ScimSnapshot),
    File(PathBuf),
}

impl Default for Directory {
    fn default() -> Self {
        Self::Memory(ScimSnapshot::default())
    }
}

impl Directory {
    pub(super) fn open(path: Option<PathBuf>) -> Self {
        let Some(path) = path else {
            return Self::default();
        };
        // Only initialization may create a new directory. An existing invalid
        // snapshot is never replaced, including after a failed write.
        if initialize(&path).is_err() {
            tracing::error!("SCIM snapshot unavailable");
        }
        Self::File(path)
    }

    pub(super) fn available(&self) -> bool {
        match self {
            Self::Memory(_) => true,
            Self::File(path) => read(path).is_ok(),
        }
    }

    pub(super) fn transaction(
        &mut self,
        write: bool,
        action: impl FnOnce(&mut ScimSnapshot) -> HandleScimResponse,
    ) -> io::Result<HandleScimResponse> {
        let mut candidate;
        let _guard;
        match self {
            Self::File(path) => {
                // Readers observe one complete snapshot via atomic rename.
                // Writers lock a separate file whose inode survives replacement.
                _guard = if write { Some(lock(path)?) } else { None };
                candidate = read(path)?;
            }
            Self::Memory(current) if !write => return Ok(action(current)),
            Self::Memory(current) => candidate = current.clone(),
        }
        let response = action(&mut candidate);
        if write && (200..300).contains(&response.status_code) {
            if let Err((status, reason)) = candidate.validate() {
                return Ok(scim_error(status, reason));
            }
            match self {
                Self::File(path) => save(path, &candidate)?,
                Self::Memory(current) => *current = candidate,
            }
        }
        Ok(response)
    }
}

impl ScimSnapshot {
    fn validate(&self) -> Result<(), (u32, &'static str)> {
        let mut names = BTreeSet::new();
        let mut subjects = BTreeSet::new();
        for (id, user) in &self.users {
            if id.is_empty()
                || id != &user.id
                || user.user_name.trim().is_empty()
                || user.subject().trim().is_empty()
                || user.subject().trim() != user.subject()
            {
                return Err((400, "Invalid SCIM user identity"));
            }
            if !names.insert(user.user_name.trim().to_lowercase())
                || !subjects.insert(user.subject())
            {
                return Err((409, "SCIM user name or subject already assigned"));
            }
        }
        let mut groups = BTreeSet::new();
        for (id, group) in &self.groups {
            if id.is_empty() || id != &group.id || group.display_name.trim().is_empty() {
                return Err((400, "Invalid SCIM group"));
            }
            if !groups.insert(group.display_name.trim().to_lowercase()) {
                return Err((409, "SCIM group name already assigned"));
            }
            if group
                .member_user_ids
                .iter()
                .any(|member| !self.users.contains_key(member))
            {
                return Err((400, "Group contains an unknown user"));
            }
        }
        Ok(())
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn lock(path: &Path) -> io::Result<File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let guard = options.open(name)?;
    #[cfg(unix)]
    rustix::fs::flock(&guard, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    Ok(guard)
}

fn initialize(path: &Path) -> io::Result<()> {
    fs::create_dir_all(parent(path))?;
    let _guard = lock(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => read(path).map(drop),
        Err(e) if e.kind() == io::ErrorKind::NotFound => save(path, &ScimSnapshot::default()),
        Err(e) => Err(e),
    }
}

fn read(path: &Path) -> io::Result<ScimSnapshot> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let snapshot: ScimSnapshot = serde_json::from_slice(&fs::read(path)?)?;
    snapshot
        .validate()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(snapshot)
}

fn save(path: &Path, snapshot: &ScimSnapshot) -> io::Result<()> {
    let mut temp = NamedTempFile::new_in(parent(path))?;
    serde_json::to_writer(temp.as_file_mut(), snapshot)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|failure| failure.error)?;
    #[cfg(unix)]
    File::open(parent(path))?.sync_all()?;
    Ok(())
}
