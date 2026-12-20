//! Path validation, traversal/symlink-escape defenses, and cross-platform input collection.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};

use crate::error::{G3fcError, Result};
use crate::format::time_to_ticks;
use crate::options::{TYPE_DIRECTORY, TYPE_FILE, TYPE_SYMLINK};

/// Collected filesystem item prepared for archival.
#[derive(Debug, Clone)]
pub(crate) struct InputItem {
    pub local_path: PathBuf,
    pub archive_path: String,
    pub entry_type: &'static str,
    pub meta: PlatformMeta,
    pub symlink_target: Option<String>,
}

/// Platform-normalized permissions, ownership, and timestamps.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PlatformMeta {
    pub permissions: u16,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub creation_time: i64,
    pub modification_time: i64,
}

/// Validates that `p` is a safe relative POSIX path per G3FC v2.0 Sections 5.1 and 12.
pub fn validate_archive_path(p: &str) -> Result<String> {
    if p.is_empty() {
        return Err(G3fcError::PathTraversal("empty archive path".into()));
    }
    if p.contains('\0') || p.contains('\\') {
        return Err(G3fcError::PathTraversal(format!(
            "forbidden character in path {p:?}"
        )));
    }
    if p.starts_with('/') {
        return Err(G3fcError::PathTraversal(format!("absolute path {p:?}")));
    }
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(G3fcError::PathTraversal(format!(
            "drive-prefixed path {p:?}"
        )));
    }
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(G3fcError::PathTraversal(format!(
                "unsafe segment {seg:?} in path {p:?}"
            )));
        }
    }
    Ok(p.to_owned())
}

/// Ensures a symbolic link target is relative and cannot escape the extraction root.
pub fn validate_symlink_target(link_archive_path: &str, target: &str) -> Result<()> {
    if target.is_empty() {
        return Err(G3fcError::PathTraversal(format!(
            "empty symlink target for {link_archive_path:?}"
        )));
    }
    if target.contains('\0') || target.contains('\\') {
        return Err(G3fcError::PathTraversal(format!(
            "unsafe symlink target {target:?}"
        )));
    }
    if target.starts_with('/') {
        return Err(G3fcError::PathTraversal(format!(
            "absolute symlink target {target:?}"
        )));
    }
    let bytes = target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(G3fcError::PathTraversal(format!(
            "drive-prefixed symlink target {target:?}"
        )));
    }

    let mut stack: Vec<&str> = match link_archive_path.rsplit_once('/') {
        Some((parent, _)) => parent.split('/').filter(|s| !s.is_empty()).collect(),
        None => Vec::new(),
    };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(G3fcError::PathTraversal(format!(
                        "symlink {link_archive_path:?} -> {target:?} escapes extraction root"
                    )));
                }
            }
            other => stack.push(other),
        }
    }
    Ok(())
}

/// Normalizes a user-supplied archive query path to forward-slash relative form.
pub(crate) fn normalize_archive_query(p: &str) -> String {
    let mut s = p.replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_owned();
    }
    while s.ends_with('/') {
        s.pop();
    }
    s
}

/// Expands input file and directory paths into validated [`InputItem`] entries.
pub(crate) fn collect_input_items(
    inputs: &[PathBuf],
    preserve_base_dir: bool,
    follow_symlinks: bool,
    archive_prefix: &str,
) -> Result<Vec<InputItem>> {
    if inputs.is_empty() {
        return Err(G3fcError::InvalidArgument(
            "at least one input path is required".into(),
        ));
    }

    let clean_prefix = {
        let trimmed = archive_prefix.replace('\\', "/");
        let trimmed = trimmed.trim_matches('/');
        if trimmed.is_empty() {
            String::new()
        } else {
            validate_archive_path(trimmed)?
        }
    };

    let mut seen = HashSet::new();
    let mut items = Vec::new();

    let mut push_item = |mut item: InputItem| -> Result<()> {
        if !clean_prefix.is_empty() {
            item.archive_path = format!("{clean_prefix}/{}", item.archive_path);
        }
        item.archive_path = validate_archive_path(&item.archive_path)?;
        if !seen.insert(item.archive_path.clone()) {
            return Err(G3fcError::InvalidArgument(format!(
                "duplicate archive path {:?}",
                item.archive_path
            )));
        }
        items.push(item);
        Ok(())
    };

    for raw_input in inputs {
        if raw_input.as_os_str().is_empty() {
            return Err(G3fcError::InvalidArgument("empty input path".into()));
        }
        let meta = stat_input(raw_input, follow_symlinks)?;

        if meta.file_type().is_symlink() && !follow_symlinks {
            let target = fs::read_link(raw_input)?;
            let posix_target = path_to_posix(&target);
            let base = raw_input
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    G3fcError::InvalidArgument(format!("invalid symlink path {raw_input:?}"))
                })?;
            let check_path = if clean_prefix.is_empty() {
                base.to_owned()
            } else {
                format!("{clean_prefix}/{base}")
            };
            validate_symlink_target(&check_path, &posix_target)?;
            push_item(InputItem {
                local_path: raw_input.clone(),
                archive_path: base.to_owned(),
                entry_type: TYPE_SYMLINK,
                meta: read_platform_meta(&meta),
                symlink_target: Some(posix_target),
            })?;
            continue;
        }

        if !meta.is_dir() {
            let base = raw_input
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    G3fcError::InvalidArgument(format!("invalid file name {raw_input:?}"))
                })?;
            push_item(InputItem {
                local_path: raw_input.clone(),
                archive_path: base.to_owned(),
                entry_type: TYPE_FILE,
                meta: read_platform_meta(&meta),
                symlink_target: None,
            })?;
            continue;
        }

        let base_name = raw_input
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && *s != ".")
            .map(str::to_owned);
        let use_base = preserve_base_dir && base_name.is_some();

        walk_dir_input(
            raw_input,
            raw_input,
            use_base,
            base_name.as_deref(),
            follow_symlinks,
            &mut |rel_posix, info, full_path| {
                let arch_path = if use_base {
                    let b = base_name.as_deref().unwrap_or_default();
                    if rel_posix.is_empty() {
                        b.to_owned()
                    } else {
                        format!("{b}/{rel_posix}")
                    }
                } else if rel_posix.is_empty() {
                    return Ok(());
                } else {
                    rel_posix.to_owned()
                };

                let pmeta = read_platform_meta(info);
                if info.file_type().is_symlink() {
                    let target = fs::read_link(full_path)?;
                    let posix_target = path_to_posix(&target);
                    let check_path = if clean_prefix.is_empty() {
                        arch_path.clone()
                    } else {
                        format!("{clean_prefix}/{arch_path}")
                    };
                    validate_symlink_target(&check_path, &posix_target)?;
                    push_item(InputItem {
                        local_path: full_path.to_path_buf(),
                        archive_path: arch_path,
                        entry_type: TYPE_SYMLINK,
                        meta: pmeta,
                        symlink_target: Some(posix_target),
                    })
                } else if info.is_dir() {
                    push_item(InputItem {
                        local_path: full_path.to_path_buf(),
                        archive_path: arch_path,
                        entry_type: TYPE_DIRECTORY,
                        meta: pmeta,
                        symlink_target: None,
                    })
                } else if info.is_file() {
                    push_item(InputItem {
                        local_path: full_path.to_path_buf(),
                        archive_path: arch_path,
                        entry_type: TYPE_FILE,
                        meta: pmeta,
                        symlink_target: None,
                    })
                } else {
                    Ok(())
                }
            },
        )?;
    }

    Ok(items)
}

fn stat_input(path: &Path, follow_symlinks: bool) -> Result<fs::Metadata> {
    if follow_symlinks {
        Ok(fs::metadata(path)?)
    } else {
        Ok(fs::symlink_metadata(path)?)
    }
}

fn walk_dir_input(
    root: &Path,
    current: &Path,
    include_root_dir: bool,
    _base_name: Option<&str>,
    follow_symlinks: bool,
    cb: &mut dyn FnMut(&str, &fs::Metadata, &Path) -> Result<()>,
) -> Result<()> {
    if include_root_dir && current == root {
        let info = stat_input(current, follow_symlinks)?;
        cb("", &info, current)?;
    }

    let mut entries: Vec<fs::DirEntry> =
        fs::read_dir(current)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let full = entry.path();
        let info = stat_input(&full, follow_symlinks)?;
        let rel = full.strip_prefix(root).map_err(|e| {
            G3fcError::PathTraversal(format!("failed computing relative path: {e}"))
        })?;
        let rel_posix = path_to_posix(rel);
        cb(&rel_posix, &info, &full)?;
        if info.is_dir() {
            walk_dir_input(root, &full, false, None, follow_symlinks, cb)?;
        }
    }
    Ok(())
}

/// Converts a platform `Path` into forward-slash POSIX notation.
fn path_to_posix(path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(os) => parts.push(os.to_string_lossy().into_owned()),
            Component::ParentDir => parts.push("..".to_owned()),
            Component::CurDir => {}
            Component::RootDir => {
                return format!(
                    "/{}",
                    path.to_string_lossy()
                        .replace('\\', "/")
                        .trim_start_matches('/')
                );
            }
            Component::Prefix(_) => return path.to_string_lossy().replace('\\', "/"),
        }
    }
    parts.join("/")
}

/// Extracts platform-specific permissions, UID/GID, and creation/modification timestamps.
fn read_platform_meta(info: &fs::Metadata) -> PlatformMeta {
    let now = Utc::now();
    let mod_dt = info
        .modified()
        .ok()
        .map(DateTime::<Utc>::from)
        .unwrap_or(now);
    let create_dt = info
        .created()
        .ok()
        .map(DateTime::<Utc>::from)
        .unwrap_or(mod_dt);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        PlatformMeta {
            permissions: (info.mode() & 0o7777) as u16,
            uid: Some(info.uid()),
            gid: Some(info.gid()),
            creation_time: time_to_ticks(create_dt),
            modification_time: time_to_ticks(mod_dt),
        }
    }

    #[cfg(not(unix))]
    {
        let permissions = if info.is_dir() {
            0o755
        } else if info.permissions().readonly() {
            0o444
        } else {
            0o644
        };
        PlatformMeta {
            permissions,
            uid: None,
            gid: None,
            creation_time: time_to_ticks(create_dt),
            modification_time: time_to_ticks(mod_dt),
        }
    }
}

/// Converts 100ns Gregorian ticks back to `SystemTime` for restoring file timestamps.
pub(crate) fn ticks_to_system_time(ticks: i64) -> SystemTime {
    let dt = crate::format::ticks_to_datetime(ticks);
    SystemTime::from(dt)
}
