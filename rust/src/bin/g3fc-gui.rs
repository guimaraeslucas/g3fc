//! WinZip/WinRAR-style desktop GUI for G3PIX G3FC Archiver 2.0 powered by Slint.
//!
//! All archive operations are delegated directly to the `g3fc` library crate.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rfd::FileDialog;
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{ComponentHandle, ModelRc, VecModel};
use zeroize::Zeroizing;

use g3fc::{
    AddOptions, Archive, ArchiveInfo, CREATING_SYSTEM, CompressionAlgorithm, CreateOptions,
    EncryptionAlgorithm, EntryPropertiesUpdate, EntryStatus, ExtractOptions, FecScheme, FileEntry,
    FindOptions, G3fcError, Limits, OpenOptions, ProgressEvent, PurgeOptions, SOFTWARE_VERSION,
    format::ticks_to_datetime, format::time_to_ticks,
};

slint::include_modules!();

/// Action waiting on a password prompt from the user.
#[derive(Debug, Clone)]
enum PendingPasswordAction {
    None,
    Open(PathBuf),
    QuickExtract(PathBuf, PathBuf),
    Repair(PathBuf),
}

/// Classification of OS drag-and-drop batches onto the GUI window.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DropAction {
    OpenArchive(PathBuf),
    QuickExtractArchive(PathBuf),
    AppendToOpen(Vec<PathBuf>),
    CreateFromDropped(Vec<PathBuf>),
}

/// Shared application state guarded behind `Arc<Mutex<AppState>>`.
struct AppState {
    archive: Option<Arc<Archive>>,
    archive_path: Option<PathBuf>,
    password: Zeroizing<Vec<u8>>,
    open_limits: Limits,
    allow_insecure_kdf: bool,
    auto_repair_metadata: bool,
    pending_inputs: Vec<PathBuf>,
    pending_pw_action: PendingPasswordAction,
    visible_entries: Vec<FileEntry>,
    drop_batch: Vec<PathBuf>,
    drop_flush_scheduled: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            archive: None,
            archive_path: None,
            password: Zeroizing::new(Vec::new()),
            open_limits: Limits::default(),
            allow_insecure_kdf: false,
            auto_repair_metadata: false,
            pending_inputs: Vec::new(),
            pending_pw_action: PendingPasswordAction::None,
            visible_entries: Vec::new(),
            drop_batch: Vec::new(),
            drop_flush_scheduled: false,
        }
    }
}

/// Configures the Slint platform backend and defaults to the software renderer on Windows.
///
/// On Windows, the default OpenGL/WGL FemtoVG path can produce a black client area under
/// some GPU drivers, whereas the built-in `software` (`softbuffer`) renderer avoids WGL issues
/// unless the user explicitly sets `SLINT_BACKEND`.
fn configure_gui_backend() -> std::result::Result<(), slint::PlatformError> {
    #[allow(unused_mut)]
    let mut selector = slint::BackendSelector::new().backend_name("winit".into());
    #[cfg(target_os = "windows")]
    if std::env::var_os("SLINT_BACKEND").is_none() {
        selector = selector.renderer_name("software".into());
    }
    selector.select()
}

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    configure_gui_backend()?;

    let ui = AppWindow::new()?;
    let state = Arc::new(Mutex::new(AppState::default()));

    sync_limits_to_ui(&ui, Limits::default(), false, false);
    register_callbacks(&ui, &state);
    register_drag_and_drop(&ui, &state);

    ui.run()?;
    Ok(())
}

/// Connects all Slint menu, toolbar, modal, and filter callbacks to `g3fc`.
fn register_callbacks(ui: &AppWindow, state: &Arc<Mutex<AppState>>) {
    // File -> Exit
    let ui_weak = ui.as_weak();
    ui.on_exit_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            let _ = app.hide();
        }
    });

    // Modal close / cancel
    let ui_weak = ui.as_weak();
    ui.on_close_modal(move || {
        if let Some(app) = ui_weak.upgrade() {
            app.set_active_modal("".into());
        }
    });

    // File -> New Archive / Toolbar New
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_new_archive_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            let guard = st.lock().unwrap();
            update_create_inputs_summary(&app, &guard.pending_inputs);
            app.set_active_modal("create".into());
        }
    });

    // File -> Open Archive / Toolbar Open
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_open_archive_requested(move || {
        let Some(path) = FileDialog::new()
            .add_filter("G3FC Archive", &["g3fc"])
            .pick_file()
        else {
            return;
        };
        if let Some(app) = ui_weak.upgrade() {
            trigger_open_archive(&app, &st, path, None);
        }
    });

    // File -> Close Archive / Toolbar Close
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_close_archive_requested(move || {
        {
            let mut guard = st.lock().unwrap();
            guard.archive = None;
            guard.archive_path = None;
            guard.password = Zeroizing::new(Vec::new());
            guard.visible_entries.clear();
        }
        if let Some(app) = ui_weak.upgrade() {
            app.set_archive_open(false);
            app.set_archive_path(
                "No archive open — drag & drop files to compress or a .g3fc file to open/extract"
                    .into(),
            );
            app.set_summary_text("No container loaded".into());
            app.set_status_text("Archive closed".into());
            app.set_selected_row(-1);
            app.set_rows(ModelRc::new(VecModel::<FileRow>::default()));
        }
    });

    // File -> Export Metadata (JSON)
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_export_json_requested(move || {
        let Some(dest) = FileDialog::new()
            .add_filter("JSON", &["json"])
            .set_file_name("archive_info.json")
            .save_file()
        else {
            return;
        };
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let res = {
            let guard = st.lock().unwrap();
            guard.archive.as_ref().map(|ar| {
                File::create(&dest)
                    .map_err(G3fcError::from)
                    .and_then(|mut f| ar.write_info_json(&mut f))
            })
        };
        match res {
            Some(Ok(())) => {
                app.set_status_text(format!("Exported JSON to {}", dest.display()).into())
            }
            Some(Err(e)) => show_report(&app, "Export Error", &e.to_string()),
            None => app.set_status_text("No archive open".into()),
        }
    });

    // Archive -> Add Files / Toolbar Add Files
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_add_files_requested(move || {
        let Some(files) = FileDialog::new().pick_files() else {
            return;
        };
        if let Some(app) = ui_weak.upgrade() {
            trigger_append_inputs(&app, &st, files);
        }
    });

    // Archive -> Add Folder / Toolbar Add Folder
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_add_folder_requested(move || {
        let Some(folder) = FileDialog::new().pick_folder() else {
            return;
        };
        if let Some(app) = ui_weak.upgrade() {
            trigger_append_inputs(&app, &st, vec![folder]);
        }
    });

    // Archive -> Extract All / Selected
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_extract_all_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            let guard = st.lock().unwrap();
            if let Some(ref p) = guard.archive_path {
                let default_dir = default_extract_dir(p);
                app.set_ext_dest(default_dir.display().to_string().into());
            }
            app.set_ext_selected_only(false);
            app.set_active_modal("extract".into());
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_extract_selected_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            if app.get_selected_row() < 0 {
                return;
            }
            let guard = st.lock().unwrap();
            if let Some(ref p) = guard.archive_path {
                let default_dir = default_extract_dir(p);
                app.set_ext_dest(default_dir.display().to_string().into());
            }
            app.set_ext_selected_only(true);
            app.set_active_modal("extract".into());
        }
    });

    // Extract modal Browse & Confirm
    let ui_weak = ui.as_weak();
    ui.on_extract_browse_dest(move || {
        if let Some(folder) = FileDialog::new().pick_folder()
            && let Some(app) = ui_weak.upgrade()
        {
            app.set_ext_dest(folder.display().to_string().into());
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_extract_confirm(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let dest_str = app.get_ext_dest().to_string();
        if dest_str.trim().is_empty() {
            show_report(&app, "Extract Error", "Please choose a destination folder.");
            return;
        }
        let selected_only = app.get_ext_selected_only();
        let selected_idx = app.get_selected_row();
        let (arc_arc, target_path, limits) = {
            let guard = st.lock().unwrap();
            let Some(ar) = guard.archive.as_ref().map(Arc::clone) else {
                return;
            };
            let target = if selected_only && selected_idx >= 0 {
                guard
                    .visible_entries
                    .get(selected_idx as usize)
                    .map(|e| e.path.clone())
            } else {
                None
            };
            (ar, target, guard.open_limits)
        };
        let opts = ExtractOptions {
            overwrite: app.get_ext_overwrite(),
            preserve_permissions: app.get_ext_preserve_perms(),
            preserve_timestamps: app.get_ext_preserve_times(),
            include_hidden: app.get_ext_include_hidden(),
            create_symlinks: app.get_ext_create_symlinks(),
            limits,
        };
        app.set_active_modal("".into());
        start_busy(&app, "Preparing extraction...", &dest_str);

        let ui_cb = ui_weak.clone();
        let mut on_progress = make_progress_sink(ui_weak.clone());
        std::thread::spawn(move || {
            let res = if let Some(t) = target_path {
                arc_arc.extract_entries_with_progress(&dest_str, &[t], opts, &mut on_progress)
            } else {
                arc_arc.extract_all_with_progress(&dest_str, opts, &mut on_progress)
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = ui_cb.upgrade() {
                    finish_busy(&app);
                    match res {
                        Ok(rep) => app.set_status_text(
                            format!(
                                "Extracted {} files, {} dirs, {} symlinks ({} bytes) to {}",
                                rep.files_extracted,
                                rep.dirs_created,
                                rep.symlinks_created,
                                rep.bytes_uncompressed,
                                dest_str
                            )
                            .into(),
                        ),
                        Err(e) => show_report(&app, "Extraction Failed", &e.to_string()),
                    }
                }
            });
        });
    });

    // Archive -> Save Single File As...
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_save_single_requested(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let idx = app.get_selected_row();
        if idx < 0 {
            return;
        }
        let (arc_arc, limits, entry_path, default_name) = {
            let guard = st.lock().unwrap();
            let Some(ar) = guard.archive.as_ref().map(Arc::clone) else {
                return;
            };
            let Some(entry) = guard.visible_entries.get(idx as usize) else {
                return;
            };
            let name = entry
                .path
                .rsplit('/')
                .next()
                .unwrap_or("output.bin")
                .to_owned();
            (ar, guard.open_limits, entry.path.clone(), name)
        };
        let Some(dest) = FileDialog::new().set_file_name(&default_name).save_file() else {
            return;
        };

        start_busy(&app, "Reading file...", &entry_path);
        let ui_cb = ui_weak.clone();
        let mut on_progress = make_progress_sink(ui_weak.clone());
        std::thread::spawn(move || {
            let res = arc_arc
                .read_file_with_progress(&entry_path, limits, &mut on_progress)
                .and_then(|bytes| std::fs::write(&dest, &bytes).map_err(G3fcError::from));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = ui_cb.upgrade() {
                    finish_busy(&app);
                    match res {
                        Ok(()) => app.set_status_text(
                            format!("Saved {entry_path} to {}", dest.display()).into(),
                        ),
                        Err(e) => show_report(&app, "Save File Failed", &e.to_string()),
                    }
                }
            });
        });
    });

    // Archive -> Verify Integrity
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_verify_requested(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let arc_arc = {
            let guard = st.lock().unwrap();
            guard.archive.as_ref().map(Arc::clone)
        };
        let Some(arc_arc) = arc_arc else {
            return;
        };
        start_busy(&app, "Verifying archive integrity...", "");
        let ui_cb = ui_weak.clone();
        let mut on_progress = make_progress_sink(ui_weak.clone());
        std::thread::spawn(move || {
            let res = arc_arc.verify_with_progress(&mut on_progress);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = ui_cb.upgrade() {
                    finish_busy(&app);
                    match res {
                        Ok(rep) => {
                            let summary = format!(
                                "Header Valid: {}\nFooter Valid: {}\nIndex Valid: {}\nFiles Checked: {}\nChunks Checked: {}\nMetadata FEC: {:?}\nData FEC: {:?}\nOverall Valid: {}\nErrors:\n{}",
                                rep.header_valid,
                                rep.footer_valid,
                                rep.index_valid,
                                rep.files_checked,
                                rep.chunks_checked,
                                rep.metadata_fec_valid,
                                rep.data_fec_valid,
                                rep.valid(),
                                if rep.errors.is_empty() {
                                    "  (none)".to_owned()
                                } else {
                                    rep.errors.join("\n")
                                }
                            );
                            app.set_status_text(format!("Verify complete: valid={}", rep.valid()).into());
                            show_report(&app, "Integrity Verification Report", &summary);
                        }
                        Err(e) => show_report(&app, "Verification Error", &e.to_string()),
                    }
                }
            });
        });
    });

    // Archive -> Repair via FEC
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_repair_requested(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let target_path = {
            let guard = st.lock().unwrap();
            guard.archive_path.clone()
        }
        .or_else(|| {
            FileDialog::new()
                .add_filter("G3FC Archive", &["g3fc"])
                .pick_file()
        });
        let Some(target_path) = target_path else {
            return;
        };
        trigger_repair_archive(&app, &st, target_path, None);
    });

    // Archive -> Purge / Compact
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_purge_requested(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let mut ar = match take_unique_archive(&st) {
            Ok(Some(ar)) => ar,
            Ok(None) => return,
            Err(msg) => {
                show_report(&app, "Archive Busy", &msg);
                return;
            }
        };
        start_busy(&app, "Purging & compacting archive...", "");
        let ui_cb = ui_weak.clone();
        let st_cb = Arc::clone(&st);
        std::thread::spawn(move || {
            let res = ar.purge(PurgeOptions::default());
            {
                let mut guard = st_cb.lock().unwrap();
                guard.archive = Some(Arc::new(ar));
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = ui_cb.upgrade() {
                    finish_busy(&app);
                    match res {
                        Ok(rep) => {
                            refresh_listing(&app, &st_cb);
                            app.set_status_text(
                                format!(
                                    "Purged {} entries ({} kept), {} -> {} bytes",
                                    rep.entries_removed,
                                    rep.entries_kept,
                                    rep.old_size,
                                    rep.new_size
                                )
                                .into(),
                            );
                        }
                        Err(e) => show_report(&app, "Purge Error", &e.to_string()),
                    }
                }
            });
        });
    });

    // Entry -> Properties...
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_properties_requested(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let idx = app.get_selected_row();
        if idx < 0 {
            return;
        }
        let guard = st.lock().unwrap();
        let Some(entry) = guard.visible_entries.get(idx as usize) else {
            return;
        };
        populate_properties_modal(&app, entry);
        app.set_active_modal("properties".into());
    });

    // Entry -> Save Properties
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_properties_save(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let entry_path = app.get_prop_path().to_string();
        let status = match app.get_prop_status_idx() {
            1 => EntryStatus::Hidden,
            2 => EntryStatus::Deleted,
            _ => EntryStatus::Normal,
        };
        let permissions = match parse_octal_mode(&app.get_prop_permissions()) {
            Ok(p) => p,
            Err(e) => {
                show_report(&app, "Invalid Permissions", &e);
                return;
            }
        };
        let uid = match parse_optional_u32(&app.get_prop_uid()) {
            Ok(v) => v,
            Err(e) => {
                show_report(&app, "Invalid UID", &e);
                return;
            }
        };
        let gid = match parse_optional_u32(&app.get_prop_gid()) {
            Ok(v) => v,
            Err(e) => {
                show_report(&app, "Invalid GID", &e);
                return;
            }
        };
        let mtime = match parse_rfc3339_ticks(&app.get_prop_mtime()) {
            Ok(v) => v,
            Err(e) => {
                show_report(&app, "Invalid Timestamp", &e);
                return;
            }
        };

        let update = EntryPropertiesUpdate {
            status: Some(status),
            permissions: Some(permissions),
            uid: Some(uid),
            gid: Some(gid),
            modification_time: Some(mtime),
        };
        let res = {
            let mut guard = st.lock().unwrap();
            guard
                .archive
                .as_mut()
                .and_then(Arc::get_mut)
                .map(|ar| ar.update_entry_properties(&entry_path, update))
        };
        match res {
            Some(Ok(())) => {
                app.set_active_modal("".into());
                refresh_listing(&app, &st);
                app.set_status_text(format!("Updated properties for {entry_path}").into());
            }
            Some(Err(e)) => show_report(&app, "Update Properties Failed", &e.to_string()),
            None => {}
        }
    });

    // Entry -> Set Status / Delete / Restore / Restore All
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_set_entry_status(move |status_str| {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let status = match status_str.as_str() {
            "hidden" => EntryStatus::Hidden,
            "deleted" => EntryStatus::Deleted,
            _ => EntryStatus::Normal,
        };
        apply_selected_status(&app, &st, status);
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_delete_entry_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            apply_selected_status(&app, &st, EntryStatus::Deleted);
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_restore_entry_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            apply_selected_status(&app, &st, EntryStatus::Normal);
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_restore_all_requested(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let res = {
            let mut guard = st.lock().unwrap();
            guard
                .archive
                .as_mut()
                .and_then(Arc::get_mut)
                .map(|ar| ar.restore(&[], true))
        };
        match res {
            Some(Ok(n)) => {
                refresh_listing(&app, &st);
                app.set_status_text(format!("Restored {n} entries").into());
            }
            Some(Err(e)) => show_report(&app, "Restore Error", &e.to_string()),
            None => {}
        }
    });

    // Filter & View refresh
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_filter_changed(move || {
        if let Some(app) = ui_weak.upgrade() {
            refresh_listing(&app, &st);
        }
    });

    // Tools -> Security & Anti-Zipbomb Limits...
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_show_limits_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            let guard = st.lock().unwrap();
            sync_limits_to_ui(
                &app,
                guard.open_limits,
                guard.allow_insecure_kdf,
                guard.auto_repair_metadata,
            );
            app.set_active_modal("limits".into());
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_limits_reset(move || {
        if let Some(app) = ui_weak.upgrade() {
            let mut guard = st.lock().unwrap();
            guard.open_limits = Limits::default();
            guard.allow_insecure_kdf = false;
            guard.auto_repair_metadata = false;
            sync_limits_to_ui(&app, Limits::default(), false, false);
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_limits_save(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        match parse_limits_from_ui(&app) {
            Ok((lim, insecure, auto_rep)) => {
                {
                    let mut guard = st.lock().unwrap();
                    guard.open_limits = lim;
                    guard.allow_insecure_kdf = insecure;
                    guard.auto_repair_metadata = auto_rep;
                }
                app.set_active_modal("".into());
                app.set_status_text("Updated security and anti-zipbomb limits".into());
            }
            Err(e) => show_report(&app, "Invalid Limit Value", &e),
        }
    });

    // Tools -> Archive Summary...
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_show_info_requested(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let summary_opt = {
            let guard = st.lock().unwrap();
            guard
                .archive
                .as_ref()
                .map(|ar| format_archive_summary(ar.path(), &ar.info()))
        };
        if let Some(txt) = summary_opt {
            show_report(&app, "Archive Summary", &txt);
        }
    });

    // Help -> About
    let ui_weak = ui.as_weak();
    ui.on_show_about_requested(move || {
        if let Some(app) = ui_weak.upgrade() {
            let about = format!(
                "{CREATING_SYSTEM} ({SOFTWARE_VERSION})\n\n\
                 Format Specification: G3FC v2.0 (g3fc-spec-02)\n\
                 Features:\n\
                 - Argon2id + HKDF-SHA256 + AES-256-GCM / ChaCha20-Poly1305\n\
                 - Per-chunk Zstandard compression & BLAKE3-256 integrity\n\
                 - Systematic Cauchy Reed-Solomon FEC over GF(2^8) (0x11D)\n\
                 - Split volume support (.g3fc0, .g3fc1, ..., .g3fc.fec<n>)\n\
                 - Built-in anti-zipbomb and path-traversal defenses\n\
                 - Drag & drop compression, append, open, and quick extract\n\n\
                 License: GNU General Public License v2.0\n\
                 https://g3pix.com.br/g3fc/"
            );
            show_report(&app, "About G3PIX G3FC Archiver 2.0", &about);
        }
    });

    // Create modal controls
    let ui_weak = ui.as_weak();
    ui.on_create_browse_output(move || {
        if let Some(dest) = FileDialog::new()
            .add_filter("G3FC Archive", &["g3fc"])
            .set_file_name("archive.g3fc")
            .save_file()
            && let Some(app) = ui_weak.upgrade()
        {
            app.set_create_output(dest.display().to_string().into());
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_create_add_files(move || {
        if let Some(files) = FileDialog::new().pick_files()
            && let Some(app) = ui_weak.upgrade()
        {
            let mut guard = st.lock().unwrap();
            guard.pending_inputs.extend(files);
            update_create_inputs_summary(&app, &guard.pending_inputs);
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_create_add_folder(move || {
        if let Some(folder) = FileDialog::new().pick_folder()
            && let Some(app) = ui_weak.upgrade()
        {
            let mut guard = st.lock().unwrap();
            guard.pending_inputs.push(folder);
            update_create_inputs_summary(&app, &guard.pending_inputs);
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_create_clear_inputs(move || {
        if let Some(app) = ui_weak.upgrade() {
            let mut guard = st.lock().unwrap();
            guard.pending_inputs.clear();
            update_create_inputs_summary(&app, &guard.pending_inputs);
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_create_confirm(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let output_raw = app.get_create_output();
        let output_trimmed = output_raw.trim();
        if output_trimmed.is_empty() {
            show_report(&app, "Create Error", "Output .g3fc path is required.");
            return;
        }
        let output = PathBuf::from(output_trimmed);
        let inputs = {
            let guard = st.lock().unwrap();
            guard.pending_inputs.clone()
        };
        if inputs.is_empty() {
            show_report(
                &app,
                "Create Error",
                "Please add at least one input file or folder.",
            );
            return;
        }
        let opts = match build_create_options_from_ui(&app) {
            Ok(o) => o,
            Err(e) => {
                show_report(&app, "Invalid Create Options", &e);
                return;
            }
        };
        let pw_copy = opts.password.clone();
        let allow_insecure_create = opts.allow_insecure_kdf;
        let open_limits = {
            let guard = st.lock().unwrap();
            guard.open_limits
        };
        app.set_create_password("".into());
        app.set_active_modal("".into());
        start_busy(&app, "Creating archive...", &output.display().to_string());

        let ui_cb = ui_weak.clone();
        let st_cb = Arc::clone(&st);
        let mut on_progress = make_progress_sink(ui_weak.clone());
        std::thread::spawn(move || {
            let res = g3fc::create_and_open_with_progress(
                &output,
                &inputs,
                opts,
                open_limits,
                &mut on_progress,
            );
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = ui_cb.upgrade() {
                    finish_busy(&app);
                    match res {
                        Ok((summary, ar)) => {
                            {
                                let mut guard = st_cb.lock().unwrap();
                                guard.pending_inputs.clear();
                                guard.archive = Some(Arc::new(ar));
                                guard.archive_path = Some(output.clone());
                                guard.password = Zeroizing::new(pw_copy);
                                guard.allow_insecure_kdf |= allow_insecure_create;
                            }
                            refresh_listing(&app, &st_cb);
                            app.set_status_text(
                                format!(
                                    "Created {} ({} files, {} chunks)",
                                    output.display(),
                                    summary.files_added,
                                    summary.chunks_written
                                )
                                .into(),
                            );
                        }
                        Err(e) => show_report(&app, "Create Archive Failed", &e.to_string()),
                    }
                }
            });
        });
    });

    // Password modal confirm / cancel
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_password_cancel(move || {
        let mut guard = st.lock().unwrap();
        guard.pending_pw_action = PendingPasswordAction::None;
        if let Some(app) = ui_weak.upgrade() {
            app.set_pw_input("".into());
            app.set_active_modal("".into());
        }
    });

    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.on_password_confirm(move || {
        let Some(app) = ui_weak.upgrade() else {
            return;
        };
        let pw = app.get_pw_input().to_string().into_bytes();
        let insecure = app.get_pw_allow_insecure_kdf();
        let auto_rep = app.get_pw_auto_repair_metadata();
        app.set_pw_input("".into());
        app.set_active_modal("".into());

        let action = {
            let mut guard = st.lock().unwrap();
            guard.allow_insecure_kdf = insecure;
            guard.auto_repair_metadata = auto_rep;
            std::mem::replace(&mut guard.pending_pw_action, PendingPasswordAction::None)
        };
        match action {
            PendingPasswordAction::Open(p) => trigger_open_archive(&app, &st, p, Some(pw)),
            PendingPasswordAction::QuickExtract(p, dest) => {
                trigger_quick_extract(&app, &st, p, dest, Some(pw))
            }
            PendingPasswordAction::Repair(p) => trigger_repair_archive(&app, &st, p, Some(pw)),
            PendingPasswordAction::None => {}
        }
    });
}

/// Attaches OS-level file drag-and-drop hooks using Slint's winit window event callback.
fn register_drag_and_drop(ui: &AppWindow, state: &Arc<Mutex<AppState>>) {
    let ui_weak = ui.as_weak();
    let st = Arc::clone(state);
    ui.window().on_winit_window_event(move |_win, event| {
        match event {
            WindowEvent::HoveredFile(_) => {
                if let Some(app) = ui_weak.upgrade() {
                    app.set_drop_hovering(true);
                }
            }
            WindowEvent::HoveredFileCancelled => {
                if let Some(app) = ui_weak.upgrade() {
                    app.set_drop_hovering(false);
                }
            }
            WindowEvent::DroppedFile(path) => {
                let schedule = {
                    let mut guard = st.lock().unwrap();
                    guard.drop_batch.push(path.clone());
                    if guard.drop_flush_scheduled {
                        false
                    } else {
                        guard.drop_flush_scheduled = true;
                        true
                    }
                };
                if let Some(app) = ui_weak.upgrade() {
                    app.set_drop_hovering(false);
                }
                if schedule {
                    let ui_cb = ui_weak.clone();
                    let st_cb = Arc::clone(&st);
                    let _ = slint::invoke_from_event_loop(move || {
                        let batch = {
                            let mut guard = st_cb.lock().unwrap();
                            guard.drop_flush_scheduled = false;
                            std::mem::take(&mut guard.drop_batch)
                        };
                        if let Some(app) = ui_cb.upgrade() {
                            handle_dropped_batch(&app, &st_cb, batch);
                        }
                    });
                }
            }
            _ => {}
        }
        EventResult::Propagate
    });
}

/// Classifies a dropped batch of OS paths into open, quick-extract, append, or create actions.
fn classify_drop(
    paths: &[PathBuf],
    archive_open: bool,
    drop_mode_index: i32,
) -> Option<DropAction> {
    if paths.is_empty() {
        return None;
    }
    if paths.len() == 1 && is_g3fc_file(&paths[0]) {
        if drop_mode_index == 1 {
            return Some(DropAction::QuickExtractArchive(paths[0].clone()));
        }
        return Some(DropAction::OpenArchive(paths[0].clone()));
    }
    if archive_open {
        Some(DropAction::AppendToOpen(paths.to_vec()))
    } else {
        Some(DropAction::CreateFromDropped(paths.to_vec()))
    }
}

fn is_g3fc_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("g3fc"))
}

fn handle_dropped_batch(app: &AppWindow, state: &Arc<Mutex<AppState>>, batch: Vec<PathBuf>) {
    let archive_open = {
        let guard = state.lock().unwrap();
        guard.archive.is_some()
    };
    let Some(action) = classify_drop(&batch, archive_open, app.get_drop_mode_index()) else {
        return;
    };
    match action {
        DropAction::OpenArchive(p) => trigger_open_archive(app, state, p, None),
        DropAction::QuickExtractArchive(p) => {
            let dest = default_extract_dir(&p);
            trigger_quick_extract(app, state, p, dest, None);
        }
        DropAction::AppendToOpen(paths) => trigger_append_inputs(app, state, paths),
        DropAction::CreateFromDropped(paths) => {
            let suggested = suggest_archive_output(&paths[0]);
            {
                let mut guard = state.lock().unwrap();
                guard.pending_inputs = paths;
                update_create_inputs_summary(app, &guard.pending_inputs);
            }
            if app.get_create_output().is_empty() {
                app.set_create_output(suggested.display().to_string().into());
            }
            app.set_active_modal("create".into());
        }
    }
}

fn trigger_open_archive(
    app: &AppWindow,
    state: &Arc<Mutex<AppState>>,
    path: PathBuf,
    password_override: Option<Vec<u8>>,
) {
    let (limits, insecure, auto_rep) = {
        let guard = state.lock().unwrap();
        (
            guard.open_limits,
            guard.allow_insecure_kdf,
            guard.auto_repair_metadata,
        )
    };
    let pw = password_override.unwrap_or_default();
    start_busy(app, "Opening archive...", &path.display().to_string());

    let ui_cb = app.as_weak();
    let st_cb = Arc::clone(state);
    let mut on_progress = make_progress_sink(app.as_weak());
    std::thread::spawn(move || {
        let res = Archive::open_with_progress(
            &path,
            OpenOptions {
                password: pw.clone(),
                allow_insecure_kdf: insecure,
                auto_repair_metadata: auto_rep,
                limits,
            },
            &mut on_progress,
        );
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = ui_cb.upgrade() else {
                return;
            };
            finish_busy(&app);
            match res {
                Ok(ar) => {
                    {
                        let mut guard = st_cb.lock().unwrap();
                        guard.archive = Some(Arc::new(ar));
                        guard.archive_path = Some(path.clone());
                        guard.password = Zeroizing::new(pw);
                    }
                    refresh_listing(&app, &st_cb);
                    app.set_status_text(format!("Opened {}", path.display()).into());
                }
                Err(G3fcError::PasswordRequired) => {
                    {
                        let mut guard = st_cb.lock().unwrap();
                        guard.pending_pw_action = PendingPasswordAction::Open(path);
                        app.set_pw_allow_insecure_kdf(guard.allow_insecure_kdf);
                        app.set_pw_auto_repair_metadata(guard.auto_repair_metadata);
                    }
                    app.set_pw_prompt_title("Unlock Encrypted Archive".into());
                    app.set_active_modal("password".into());
                    app.set_status_text("Password required".into());
                }
                Err(e) => {
                    app.set_status_text("Failed to open archive".into());
                    show_report(&app, "Open Archive Failed", &e.to_string());
                }
            }
        });
    });
}

fn trigger_quick_extract(
    app: &AppWindow,
    state: &Arc<Mutex<AppState>>,
    path: PathBuf,
    dest: PathBuf,
    password_override: Option<Vec<u8>>,
) {
    let (limits, insecure, auto_rep) = {
        let guard = state.lock().unwrap();
        (
            guard.open_limits,
            guard.allow_insecure_kdf,
            guard.auto_repair_metadata,
        )
    };
    let pw = password_override.unwrap_or_default();
    start_busy(
        app,
        "Opening archive for extraction...",
        &path.display().to_string(),
    );

    let ui_cb = app.as_weak();
    let st_cb = Arc::clone(state);
    let mut on_progress = make_progress_sink(app.as_weak());
    std::thread::spawn(move || {
        let res = Archive::open_with_progress(
            &path,
            OpenOptions {
                password: pw.clone(),
                allow_insecure_kdf: insecure,
                auto_repair_metadata: auto_rep,
                limits,
            },
            &mut on_progress,
        )
        .and_then(|ar| {
            let rep = ar.extract_all_with_progress(
                &dest,
                ExtractOptions {
                    overwrite: true,
                    preserve_permissions: true,
                    preserve_timestamps: true,
                    limits,
                    ..Default::default()
                },
                &mut on_progress,
            )?;
            Ok((ar, rep))
        });

        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = ui_cb.upgrade() else {
                return;
            };
            finish_busy(&app);
            match res {
                Ok((ar, rep)) => {
                    {
                        let mut guard = st_cb.lock().unwrap();
                        guard.archive = Some(Arc::new(ar));
                        guard.archive_path = Some(path.clone());
                        guard.password = Zeroizing::new(pw);
                    }
                    refresh_listing(&app, &st_cb);
                    app.set_status_text(
                        format!(
                            "Quick-extracted {} files ({} bytes) to {}",
                            rep.files_extracted,
                            rep.bytes_uncompressed,
                            dest.display()
                        )
                        .into(),
                    );
                }
                Err(G3fcError::PasswordRequired) => {
                    {
                        let mut guard = st_cb.lock().unwrap();
                        guard.pending_pw_action = PendingPasswordAction::QuickExtract(path, dest);
                        app.set_pw_allow_insecure_kdf(guard.allow_insecure_kdf);
                        app.set_pw_auto_repair_metadata(guard.auto_repair_metadata);
                    }
                    app.set_pw_prompt_title("Unlock Archive for Quick Extract".into());
                    app.set_active_modal("password".into());
                }
                Err(e) => show_report(&app, "Quick Extract Failed", &e.to_string()),
            }
        });
    });
}

fn trigger_append_inputs(app: &AppWindow, state: &Arc<Mutex<AppState>>, inputs: Vec<PathBuf>) {
    if inputs.is_empty() {
        return;
    }
    let mut ar = match take_unique_archive(state) {
        Ok(Some(ar)) => ar,
        Ok(None) => {
            app.set_status_text("No archive open".into());
            return;
        }
        Err(msg) => {
            show_report(app, "Archive Busy", &msg);
            return;
        }
    };
    let count = inputs.len();
    start_busy(
        app,
        "Adding files to archive...",
        &format!("{count} item(s) selected"),
    );

    let ui_cb = app.as_weak();
    let st_cb = Arc::clone(state);
    let mut on_progress = make_progress_sink(app.as_weak());
    std::thread::spawn(move || {
        let res = ar.add_with_progress(&inputs, AddOptions::default(), &mut on_progress);
        {
            let mut guard = st_cb.lock().unwrap();
            guard.archive = Some(Arc::new(ar));
        }
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = ui_cb.upgrade() {
                finish_busy(&app);
                match res {
                    Ok(sum) => {
                        refresh_listing(&app, &st_cb);
                        app.set_status_text(
                            format!(
                                "Appended {} files, {} dirs ({} chunks)",
                                sum.files_added, sum.dirs_added, sum.chunks_written
                            )
                            .into(),
                        );
                    }
                    Err(e) => show_report(&app, "Append Failed", &e.to_string()),
                }
            }
        });
    });
}

fn trigger_repair_archive(
    app: &AppWindow,
    state: &Arc<Mutex<AppState>>,
    path: PathBuf,
    password_override: Option<Vec<u8>>,
) {
    let (pw, limits, insecure) = {
        let guard = state.lock().unwrap();
        let effective_pw = password_override.unwrap_or_else(|| guard.password.to_vec());
        (effective_pw, guard.open_limits, guard.allow_insecure_kdf)
    };
    start_busy(
        app,
        "Repairing archive via Reed-Solomon FEC...",
        &path.display().to_string(),
    );

    let ui_cb = app.as_weak();
    let st_cb = Arc::clone(state);
    let mut on_progress = make_progress_sink(app.as_weak());
    std::thread::spawn(move || {
        let res = g3fc::repair_archive(
            &path,
            OpenOptions {
                password: pw.clone(),
                allow_insecure_kdf: insecure,
                auto_repair_metadata: true,
                limits,
            },
        )
        .and_then(|rep| {
            let ar = Archive::open_with_progress(
                &path,
                OpenOptions {
                    password: pw.clone(),
                    allow_insecure_kdf: insecure,
                    auto_repair_metadata: true,
                    limits,
                },
                &mut on_progress,
            )?;
            Ok((rep, ar))
        });

        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = ui_cb.upgrade() else {
                return;
            };
            finish_busy(&app);
            match res {
                Ok((rep, ar)) => {
                    {
                        let mut guard = st_cb.lock().unwrap();
                        guard.archive = Some(Arc::new(ar));
                        guard.archive_path = Some(path.clone());
                        guard.password = Zeroizing::new(pw);
                    }
                    refresh_listing(&app, &st_cb);
                    let msg = format!(
                        "Header Repaired: {}\nIndex Repaired: {}\nData Stripes Repaired: {}\nSplit Volumes Reconstructed: {}\nEdit Version: {}",
                        rep.header_repaired,
                        rep.index_repaired,
                        rep.data_shards_repaired,
                        rep.volumes_reconstructed,
                        rep.edit_version
                    );
                    app.set_status_text("FEC repair completed cleanly".into());
                    show_report(&app, "Reed-Solomon FEC Repair Report", &msg);
                }
                Err(G3fcError::PasswordRequired) => {
                    {
                        let mut guard = st_cb.lock().unwrap();
                        guard.pending_pw_action = PendingPasswordAction::Repair(path);
                    }
                    app.set_pw_prompt_title("Unlock Archive for FEC Repair".into());
                    app.set_active_modal("password".into());
                }
                Err(e) => show_report(&app, "FEC Repair Failed", &e.to_string()),
            }
        });
    });
}

fn apply_selected_status(app: &AppWindow, state: &Arc<Mutex<AppState>>, status: EntryStatus) {
    let idx = app.get_selected_row();
    if idx < 0 {
        return;
    }
    let res = {
        let mut guard = state.lock().unwrap();
        let target = guard
            .visible_entries
            .get(idx as usize)
            .map(|e| e.path.clone());
        match (guard.archive.as_mut().and_then(Arc::get_mut), target) {
            (Some(ar), Some(p)) => Some(ar.set_status(&[p], status)),
            _ => None,
        }
    };
    match res {
        Some(Ok(n)) => {
            refresh_listing(app, state);
            app.set_status_text(format!("Updated {n} entry(ies) to {status}").into());
        }
        Some(Err(e)) => show_report(app, "Status Update Failed", &e.to_string()),
        None => {}
    }
}

fn refresh_listing(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
    let find_opts = FindOptions {
        pattern: app.get_filter_pattern().to_string(),
        regex: app.get_filter_regex(),
        case_insensitive: app.get_filter_case_insensitive(),
        include_hidden: app.get_show_hidden(),
        include_deleted: app.get_show_deleted(),
    };

    let mut guard = state.lock().unwrap();
    let Some(ref ar) = guard.archive else {
        app.set_archive_open(false);
        return;
    };

    let info = ar.info();
    let path_str = guard
        .archive_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    let entries = match ar.find(&find_opts) {
        Ok(list) => list,
        Err(e) => {
            app.set_status_text(format!("Filter error: {e}").into());
            return;
        }
    };

    let rows: Vec<FileRow> = entries
        .iter()
        .map(|e| {
            let dt = ticks_to_datetime(e.modification_time);
            FileRow {
                path: e.path.clone().into(),
                entry_type: e.entry_type.clone().into(),
                size_text: format_bytes(e.uncompressed_size).into(),
                stored_text: format_bytes(e.stored_bytes()).into(),
                status_text: e.status.to_string().into(),
                mode_text: format!("{:04o}", e.permissions).into(),
                modified_text: dt.format("%Y-%m-%d %H:%M:%S").to_string().into(),
            }
        })
        .collect();

    let summary = format!(
        "{} entries ({} active) | {} | v2.0 edit {} | {} | FEC: {}",
        info.entry_count,
        info.active_entry_count,
        format_bytes(info.total_uncompressed_size),
        info.edit_version,
        info.encryption,
        if let (Some(k), Some(m)) = (info.fec_data_shards, info.fec_parity_shards) {
            format!("{k}+{m}")
        } else {
            "off".to_owned()
        }
    );

    guard.visible_entries = entries;
    app.set_archive_open(true);
    app.set_archive_path(path_str.into());
    app.set_summary_text(summary.into());
    app.set_selected_row(-1);
    app.set_rows(ModelRc::new(VecModel::from(rows)));
}

fn populate_properties_modal(app: &AppWindow, entry: &FileEntry) {
    app.set_prop_path(entry.path.clone().into());
    app.set_prop_type(entry.entry_type.clone().into());
    app.set_prop_uuid(uuid::Uuid::from_bytes(entry.uuid).to_string().into());
    app.set_prop_size(format_bytes(entry.uncompressed_size).into());
    app.set_prop_stored(format_bytes(entry.stored_bytes()).into());
    app.set_prop_chunks(entry.chunks.len().to_string().into());
    app.set_prop_blake3(hex_bytes(&entry.blake3_hash).into());
    app.set_prop_symlink(entry.symlink_target.as_deref().unwrap_or("(none)").into());
    app.set_prop_status_idx(match entry.status {
        EntryStatus::Normal => 0,
        EntryStatus::Hidden => 1,
        EntryStatus::Deleted => 2,
    });
    app.set_prop_permissions(format!("{:04o}", entry.permissions).into());
    app.set_prop_uid(entry.uid.map_or(String::new(), |v| v.to_string()).into());
    app.set_prop_gid(entry.gid.map_or(String::new(), |v| v.to_string()).into());
    app.set_prop_mtime(
        ticks_to_datetime(entry.modification_time)
            .to_rfc3339()
            .into(),
    );
}

fn update_create_inputs_summary(app: &AppWindow, inputs: &[PathBuf]) {
    let summary = if inputs.is_empty() {
        "No input files or folders selected".to_owned()
    } else if inputs.len() == 1 {
        inputs[0].display().to_string()
    } else {
        format!(
            "{} items ({}, ...)",
            inputs.len(),
            inputs[0]
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("item")
        )
    };
    app.set_create_inputs_summary(summary.into());
}

/// Maps the Create modal encryption selector and password to an [`EncryptionAlgorithm`].
///
/// Selecting `None` (`0`) automatically upgrades to `AES-256-GCM` when a password is supplied.
/// Explicitly selecting an encrypted cipher with an empty password returns a validation error.
fn resolve_create_encryption(
    idx: i32,
    password: &[u8],
) -> std::result::Result<EncryptionAlgorithm, String> {
    let encryption = match idx {
        1 => EncryptionAlgorithm::Aes256Gcm,
        2 => EncryptionAlgorithm::ChaCha20Poly1305,
        _ if !password.is_empty() => EncryptionAlgorithm::Aes256Gcm,
        _ => EncryptionAlgorithm::None,
    };
    if encryption != EncryptionAlgorithm::None && password.is_empty() {
        return Err(
            "A password is required when encryption is enabled. Enter a password or set Encryption to None."
                .to_owned(),
        );
    }
    Ok(encryption)
}

fn build_create_options_from_ui(app: &AppWindow) -> std::result::Result<CreateOptions, String> {
    let compression = if app.get_create_compression_idx() == 0 {
        CompressionAlgorithm::None
    } else {
        CompressionAlgorithm::Zstd
    };
    let compression_level: i32 = if compression == CompressionAlgorithm::Zstd {
        let raw_level = app.get_create_compression_level();
        let trimmed = raw_level.trim();
        if trimmed.is_empty() {
            6
        } else {
            let level: i32 = trimmed
                .parse()
                .map_err(|_| "Compression level must be an integer (1-22)".to_owned())?;
            if !(1..=22).contains(&level) {
                return Err("Compression level must be between 1 and 22".to_owned());
            }
            level
        }
    } else {
        6
    };
    let chunk_size = parse_human_size(&app.get_create_chunk_size())?;
    let split_size = parse_human_size(&app.get_create_split_size())?;

    let password = app.get_create_password().to_string().into_bytes();
    let encryption = resolve_create_encryption(app.get_create_encryption_idx(), &password)?;

    let (kdf_memory_kib, kdf_iterations, kdf_parallelism) =
        if encryption != EncryptionAlgorithm::None {
            let mem: u32 = app
                .get_create_kdf_memory()
                .trim()
                .parse()
                .map_err(|_| "Argon2id KiB must be an integer".to_owned())?;
            let iters: u32 = app
                .get_create_kdf_iterations()
                .trim()
                .parse()
                .map_err(|_| "Argon2id iterations must be an integer".to_owned())?;
            let lanes: u32 = app
                .get_create_kdf_parallelism()
                .trim()
                .parse()
                .map_err(|_| "Argon2id lanes must be an integer".to_owned())?;
            (mem, iters, lanes)
        } else {
            (0, 0, 0)
        };

    let (fec_scheme, fec_data_shards, fec_parity_shards, fec_shard_size) =
        if app.get_create_fec_enabled() {
            let k: u8 = app
                .get_create_fec_data()
                .trim()
                .parse()
                .map_err(|_| "FEC data shards k must be 1-254".to_owned())?;
            let m: u8 = app
                .get_create_fec_parity()
                .trim()
                .parse()
                .map_err(|_| "FEC parity shards m must be 1-254".to_owned())?;
            let shard_size = parse_human_size(&app.get_create_fec_shard_size())?;
            (FecScheme::RsCauchy, k, m, shard_size)
        } else {
            (FecScheme::None, 0, 0, 0)
        };

    Ok(CreateOptions {
        chunk_size: u32::try_from(chunk_size).map_err(|_| "chunk_size overflows u32")?,
        compression,
        compression_level,
        encryption,
        password,
        kdf_memory_kib,
        kdf_iterations,
        kdf_parallelism,
        allow_insecure_kdf: app.get_create_allow_insecure_kdf(),
        fec_scheme,
        fec_data_shards,
        fec_parity_shards,
        fec_shard_size: u32::try_from(fec_shard_size)
            .map_err(|_| "fec_shard_size overflows u32")?,
        split_size,
        follow_symlinks: app.get_create_follow_symlinks(),
        preserve_base_dir: app.get_create_preserve_base_dir(),
        zero_password: true,
    })
}

fn sync_limits_to_ui(app: &AppWindow, lim: Limits, insecure: bool, auto_rep: bool) {
    app.set_lim_max_file_size(lim.max_file_size.to_string().into());
    app.set_lim_max_total_size(lim.max_total_extract_size.to_string().into());
    app.set_lim_max_file_count(lim.max_file_count.to_string().into());
    app.set_lim_max_chunk_count(lim.max_chunk_count.to_string().into());
    app.set_lim_max_index_size(lim.max_index_size.to_string().into());
    app.set_lim_max_ratio(lim.max_compression_ratio.to_string().into());
    app.set_lim_max_kdf_memory(lim.max_kdf_memory_kib.to_string().into());
    app.set_lim_max_kdf_iterations(lim.max_kdf_iterations.to_string().into());
    app.set_lim_allow_insecure_kdf(insecure);
    app.set_lim_auto_repair_metadata(auto_rep);
}

fn parse_limits_from_ui(app: &AppWindow) -> std::result::Result<(Limits, bool, bool), String> {
    let limits = Limits {
        max_file_size: parse_human_size(&app.get_lim_max_file_size())?,
        max_total_extract_size: parse_human_size(&app.get_lim_max_total_size())?,
        max_file_count: app
            .get_lim_max_file_count()
            .trim()
            .parse()
            .map_err(|_| "Invalid max entry count".to_owned())?,
        max_chunk_count: app
            .get_lim_max_chunk_count()
            .trim()
            .parse()
            .map_err(|_| "Invalid max chunk count".to_owned())?,
        max_index_size: parse_human_size(&app.get_lim_max_index_size())?,
        max_compression_ratio: app
            .get_lim_max_ratio()
            .trim()
            .parse()
            .map_err(|_| "Invalid max compression ratio".to_owned())?,
        max_kdf_memory_kib: app
            .get_lim_max_kdf_memory()
            .trim()
            .parse()
            .map_err(|_| "Invalid max KDF KiB".to_owned())?,
        max_kdf_iterations: app
            .get_lim_max_kdf_iterations()
            .trim()
            .parse()
            .map_err(|_| "Invalid max KDF iterations".to_owned())?,
    };
    Ok((
        limits,
        app.get_lim_allow_insecure_kdf(),
        app.get_lim_auto_repair_metadata(),
    ))
}

/// Maximum lines displayed in the modal `TextEdit` to keep Slint software renderer `i16`
/// glyph coordinates well below `i16::MAX` (32,767 px).
const MAX_REPORT_LINES: usize = 250;
/// Maximum UTF-8 bytes displayed in the modal `TextEdit`.
const MAX_REPORT_BYTES: usize = 16_384;
/// Maximum entries previewed inside the Archive Summary dialog.
const MAX_SUMMARY_ENTRIES: usize = 50;

/// Takes exclusive ownership of the open `Archive` for background mutation (`add` / `purge`).
///
/// Always restore the `Archive` into `state.archive` on both success and error paths.
fn take_unique_archive(
    state: &Arc<Mutex<AppState>>,
) -> std::result::Result<Option<Archive>, String> {
    let mut guard = state.lock().unwrap();
    let Some(arc) = guard.archive.take() else {
        return Ok(None);
    };
    match Arc::try_unwrap(arc) {
        Ok(ar) => Ok(Some(ar)),
        Err(shared) => {
            guard.archive = Some(shared);
            Err(
                "Another archive operation is currently running. Please wait until it finishes."
                    .to_owned(),
            )
        }
    }
}

/// Shows the busy progress loader overlay in indeterminate mode.
fn start_busy(app: &AppWindow, stage: &str, detail: &str) {
    app.set_progress_stage(stage.into());
    app.set_progress_detail(detail.into());
    app.set_progress_value(0.0);
    app.set_progress_indeterminate(true);
    app.set_status_text(stage.into());
    app.set_busy(true);
}

/// Hides the busy progress loader overlay and resets its state.
fn finish_busy(app: &AppWindow) {
    app.set_busy(false);
    app.set_progress_stage("".into());
    app.set_progress_detail("".into());
    app.set_progress_value(0.0);
    app.set_progress_indeterminate(true);
}

/// Builds a throttled progress callback that safely forwards [`ProgressEvent`] updates onto the
/// Slint event loop at most every 40 ms (or immediately when the stage or item index changes).
fn make_progress_sink(
    ui_weak: slint::Weak<AppWindow>,
) -> impl FnMut(ProgressEvent) + Send + 'static {
    let mut last_sent = Instant::now() - Duration::from_secs(1);
    let mut last_stage = String::new();
    let mut last_item = usize::MAX;
    move |ev: ProgressEvent| {
        let now = Instant::now();
        let stage_changed = ev.stage != last_stage;
        let item_changed = ev.completed_items != last_item;
        let finished = (ev.total_items > 0 && ev.completed_items >= ev.total_items)
            || (ev.total_bytes > 0 && ev.bytes_done >= ev.total_bytes);
        if !stage_changed
            && !item_changed
            && !finished
            && now.duration_since(last_sent) < Duration::from_millis(40)
        {
            return;
        }
        last_sent = now;
        last_stage.clone_from(&ev.stage);
        last_item = ev.completed_items;

        let (indeterminate, ratio) = if ev.total_bytes > 0 {
            (
                false,
                (ev.bytes_done as f64 / ev.total_bytes as f64).clamp(0.0, 1.0) as f32,
            )
        } else if ev.total_items > 0 {
            (
                false,
                (ev.completed_items as f64 / ev.total_items as f64).clamp(0.0, 1.0) as f32,
            )
        } else {
            (true, 0.0)
        };

        let detail = if ev.total_items > 0 {
            if ev.total_bytes > 0 {
                format!(
                    "{}/{} files ({} / {})  {}",
                    ev.completed_items.min(ev.total_items),
                    ev.total_items,
                    format_bytes(ev.bytes_done.min(ev.total_bytes)),
                    format_bytes(ev.total_bytes),
                    ev.current_path
                )
            } else {
                format!(
                    "{}/{} files  {}",
                    ev.completed_items.min(ev.total_items),
                    ev.total_items,
                    ev.current_path
                )
            }
        } else if !ev.current_path.is_empty() {
            ev.current_path.clone()
        } else {
            "Please wait...".to_owned()
        };

        let status = if indeterminate {
            ev.stage.clone()
        } else {
            format!("{} ({}%)", ev.stage, (ratio * 100.0).round() as u32)
        };

        let ui = ui_weak.clone();
        let stage = ev.stage;
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = ui.upgrade() {
                app.set_progress_stage(stage.into());
                app.set_progress_detail(detail.into());
                app.set_progress_value(ratio);
                app.set_progress_indeterminate(indeterminate);
                app.set_status_text(status.into());
            }
        });
    }
}

/// Formats a concise, bounded human-readable summary for the Archive Summary dialog.
///
/// Full per-entry metadata can be exported via **File → Export Metadata (JSON)...**.
fn format_archive_summary(archive_path: &Path, info: &ArchiveInfo) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "G3PIX G3FC Archiver 2.0 — Container Summary");
    let _ = writeln!(out, "Path: {}", archive_path.display());
    let _ = writeln!(out, "UUID: {}", info.container_uuid);
    let _ = writeln!(
        out,
        "Format: v{} (edit {})",
        info.format_version, info.edit_version
    );
    let _ = writeln!(out, "Created: {}", info.creation_time.to_rfc3339());
    let _ = writeln!(out, "Modified: {}", info.modification_time.to_rfc3339());
    let _ = writeln!(
        out,
        "Creator: {} ({})",
        info.creating_system, info.software_version
    );
    let _ = writeln!(
        out,
        "Chunk Size: {}",
        format_bytes(u64::from(info.chunk_size))
    );
    let _ = writeln!(out, "Compression: {}", info.compression);
    let _ = writeln!(out, "Encryption: {}", info.encryption);
    if info.kdf != "none" {
        let _ = writeln!(
            out,
            "KDF: {} (memory={} KiB, iterations={}, parallelism={})",
            info.kdf,
            info.kdf_memory_kib.unwrap_or(0),
            info.kdf_iterations.unwrap_or(0),
            info.kdf_parallelism.unwrap_or(0)
        );
    }
    if let (Some(k), Some(m)) = (info.fec_data_shards, info.fec_parity_shards) {
        let _ = writeln!(out, "FEC: {} (k={}, m={})", info.fec_scheme, k, m);
    } else {
        let _ = writeln!(out, "FEC: {}", info.fec_scheme);
    }
    let _ = writeln!(out, "Split Archive: {}", info.split_archive);
    let _ = writeln!(
        out,
        "Entries: {} total ({} active, {} deleted)",
        info.entry_count, info.active_entry_count, info.deleted_entry_count
    );
    let _ = writeln!(out, "Total Chunks: {}", info.total_data_chunks);
    let _ = writeln!(
        out,
        "Total Uncompressed Size: {}",
        format_bytes(info.total_uncompressed_size)
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Entries Preview (first {} of {}):",
        info.entries.len().min(MAX_SUMMARY_ENTRIES),
        info.entries.len()
    );
    for e in info.entries.iter().take(MAX_SUMMARY_ENTRIES) {
        let _ = writeln!(
            out,
            "  [{}] {} ({}, {})",
            e.status,
            e.path,
            e.entry_type,
            format_bytes(e.uncompressed_size)
        );
    }
    if info.entries.len() > MAX_SUMMARY_ENTRIES {
        let _ = writeln!(
            out,
            "  ... {} more entries omitted. Use File -> Export Metadata (JSON)... for the complete list.",
            info.entries.len() - MAX_SUMMARY_ENTRIES
        );
    }
    out
}

/// Truncates modal report text safely on UTF-8 and line boundaries to prevent Slint software
/// renderer `i16` glyph coordinate overflows.
fn truncate_report_text(text: &str) -> String {
    let mut byte_end = 0usize;
    let mut truncated = false;

    for (lines, segment) in text.split_inclusive('\n').enumerate() {
        if lines >= MAX_REPORT_LINES || byte_end + segment.len() > MAX_REPORT_BYTES {
            truncated = true;
            break;
        }
        byte_end += segment.len();
    }

    if !truncated {
        return text.to_owned();
    }

    let mut slice_end = byte_end;
    if slice_end == 0 && !text.is_empty() {
        slice_end = MAX_REPORT_BYTES.min(text.len());
        while slice_end > 0 && !text.is_char_boundary(slice_end) {
            slice_end -= 1;
        }
    }
    let mut out = text[..slice_end].to_owned();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(
        "\n[Output truncated for display. Use File -> Export Metadata (JSON)... to inspect full metadata.]",
    );
    out
}

fn show_report(app: &AppWindow, title: &str, text: &str) {
    app.set_report_title(title.into());
    app.set_report_text(truncate_report_text(text).into());
    app.set_active_modal("report".into());
}

fn default_extract_dir(archive_path: &Path) -> PathBuf {
    let parent = archive_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = archive_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    parent.join(format!("{stem}_extracted"))
}

fn suggest_archive_output(first_input: &Path) -> PathBuf {
    let parent = first_input.parent().unwrap_or_else(|| Path::new("."));
    let stem = first_input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    parent.join(format!("{stem}.g3fc"))
}

fn parse_human_size(raw: &str) -> std::result::Result<u64, String> {
    let s = raw.trim().to_ascii_uppercase();
    if s.is_empty() {
        return Ok(0);
    }
    let suffixes: [(&str, u64); 9] = [
        ("TIB", 1024 * 1024 * 1024 * 1024),
        ("TB", 1000 * 1000 * 1000 * 1000),
        ("GIB", 1024 * 1024 * 1024),
        ("GB", 1000 * 1000 * 1000),
        ("MIB", 1024 * 1024),
        ("MB", 1000 * 1000),
        ("KIB", 1024),
        ("KB", 1000),
        ("B", 1),
    ];
    for (suf, mult) in suffixes {
        if let Some(num) = s.strip_suffix(suf) {
            let v: u64 = num
                .trim()
                .parse()
                .map_err(|_| format!("Invalid size: {raw}"))?;
            return v
                .checked_mul(mult)
                .ok_or_else(|| format!("Size overflow: {raw}"));
        }
    }
    s.parse().map_err(|_| format!("Invalid size: {raw}"))
}

fn parse_octal_mode(raw: &str) -> std::result::Result<u16, String> {
    let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
    let mode = u16::from_str_radix(trimmed, 8)
        .map_err(|_| format!("Expected octal permission mode such as 0644, got {raw:?}"))?;
    if mode > 0o7777 {
        return Err("Permissions must be <= 7777".into());
    }
    Ok(mode)
}

fn parse_optional_u32(raw: &str) -> std::result::Result<Option<u32>, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    t.parse::<u32>()
        .map(Some)
        .map_err(|_| format!("Expected unsigned integer, got {raw:?}"))
}

fn parse_rfc3339_ticks(raw: &str) -> std::result::Result<i64, String> {
    let dt = DateTime::parse_from_rfc3339(raw.trim())
        .map_err(|e| format!("Expected RFC 3339 UTC timestamp: {e}"))?;
    Ok(time_to_ticks(dt.with_timezone(&Utc)))
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_drop_classification() {
        let g3fc_path = PathBuf::from("backup.g3fc");
        let txt_path = PathBuf::from("notes.txt");

        assert_eq!(
            classify_drop(std::slice::from_ref(&g3fc_path), false, 0),
            Some(DropAction::OpenArchive(g3fc_path.clone()))
        );
        assert_eq!(
            classify_drop(std::slice::from_ref(&g3fc_path), true, 1),
            Some(DropAction::QuickExtractArchive(g3fc_path))
        );
        assert_eq!(
            classify_drop(std::slice::from_ref(&txt_path), false, 0),
            Some(DropAction::CreateFromDropped(vec![txt_path.clone()]))
        );
        assert_eq!(
            classify_drop(std::slice::from_ref(&txt_path), true, 0),
            Some(DropAction::AppendToOpen(vec![txt_path]))
        );
    }

    #[test]
    fn test_property_parsers() {
        assert_eq!(parse_octal_mode("0755").unwrap(), 0o755);
        assert_eq!(parse_octal_mode("644").unwrap(), 0o644);
        assert!(parse_octal_mode("9999").is_err());

        assert_eq!(parse_optional_u32("").unwrap(), None);
        assert_eq!(parse_optional_u32("1000").unwrap(), Some(1000));
        assert!(parse_optional_u32("abc").is_err());

        let ticks = parse_rfc3339_ticks("2026-12-17T23:00:00Z").unwrap();
        assert_eq!(
            ticks_to_datetime(ticks).to_rfc3339(),
            "2026-12-17T23:00:00+00:00"
        );
        assert_eq!(parse_human_size("64KiB").unwrap(), 65_536);
    }

    #[test]
    fn test_resolve_create_encryption() {
        assert_eq!(
            resolve_create_encryption(0, b"").unwrap(),
            EncryptionAlgorithm::None
        );
        assert_eq!(
            resolve_create_encryption(0, b"secret").unwrap(),
            EncryptionAlgorithm::Aes256Gcm
        );
        assert!(resolve_create_encryption(1, b"").is_err());
        assert_eq!(
            resolve_create_encryption(1, b"secret").unwrap(),
            EncryptionAlgorithm::Aes256Gcm
        );
        assert!(resolve_create_encryption(2, b"").is_err());
        assert_eq!(
            resolve_create_encryption(2, b"secret").unwrap(),
            EncryptionAlgorithm::ChaCha20Poly1305
        );
    }

    #[test]
    fn test_create_and_open_gui_defaults_and_weak_kdf() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("hello.txt");
        std::fs::write(&input, b"hello from gui test").unwrap();

        // Default unencrypted Zstd create + open
        let out_plain = dir.path().join("plain.g3fc");
        let plain_opts = CreateOptions {
            chunk_size: parse_human_size("4MiB").unwrap() as u32,
            compression: CompressionAlgorithm::Zstd,
            compression_level: 6,
            encryption: resolve_create_encryption(0, b"").unwrap(),
            password: Vec::new(),
            kdf_memory_kib: 0,
            kdf_iterations: 0,
            kdf_parallelism: 0,
            allow_insecure_kdf: false,
            fec_scheme: FecScheme::None,
            fec_data_shards: 0,
            fec_parity_shards: 0,
            fec_shard_size: 0,
            split_size: 0,
            follow_symlinks: false,
            preserve_base_dir: true,
            zero_password: true,
        };
        let summary = g3fc::create(&out_plain, std::slice::from_ref(&input), plain_opts).unwrap();
        assert_eq!(summary.files_added, 1);
        let ar = Archive::open(&out_plain, OpenOptions::default()).unwrap();
        assert_eq!(ar.entries().len(), 1);

        // Weak KDF create + immediate open propagating allow_insecure_kdf
        let out_weak = dir.path().join("weak.g3fc");
        let pw = b"testpass".to_vec();
        let weak_opts = CreateOptions {
            chunk_size: parse_human_size("4MiB").unwrap() as u32,
            compression: CompressionAlgorithm::Zstd,
            compression_level: 6,
            encryption: resolve_create_encryption(1, &pw).unwrap(),
            password: pw.clone(),
            kdf_memory_kib: 16_384,
            kdf_iterations: 1,
            kdf_parallelism: 1,
            allow_insecure_kdf: true,
            fec_scheme: FecScheme::None,
            fec_data_shards: 0,
            fec_parity_shards: 0,
            fec_shard_size: 0,
            split_size: 0,
            follow_symlinks: false,
            preserve_base_dir: true,
            zero_password: true,
        };
        let allow_insecure_create = weak_opts.allow_insecure_kdf;
        g3fc::create(&out_weak, std::slice::from_ref(&input), weak_opts).unwrap();
        let ar_weak = Archive::open(
            &out_weak,
            OpenOptions {
                password: pw,
                allow_insecure_kdf: allow_insecure_create,
                auto_repair_metadata: false,
                limits: Limits::default(),
            },
        )
        .unwrap();
        assert_eq!(ar_weak.entries().len(), 1);
    }

    #[test]
    fn test_report_truncation_prevents_overflow() {
        let mut big = String::new();
        for i in 0..3_000 {
            use std::fmt::Write as _;
            let _ = writeln!(big, "line {i:04}: some long archive metadata entry");
        }
        let truncated = truncate_report_text(&big);
        assert!(truncated.len() <= MAX_REPORT_BYTES + 128);
        assert!(truncated.lines().count() <= MAX_REPORT_LINES + 3);
        assert!(truncated.contains("Output truncated"));

        // Verify UTF-8 boundary safety on a single huge multibyte line.
        let multibyte = "é".repeat(20_000);
        let safe = truncate_report_text(&multibyte);
        assert!(safe.len() <= MAX_REPORT_BYTES + 128);
        assert!(safe.contains("Output truncated"));
    }

    #[test]
    fn test_archive_summary_is_bounded_for_many_entries() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("many");
        std::fs::create_dir_all(&src_dir).unwrap();
        for i in 0..220 {
            std::fs::write(src_dir.join(format!("f_{i:03}.txt")), b"x").unwrap();
        }
        let out = dir.path().join("many.g3fc");
        let mut opts = CreateOptions::default();
        opts.compression = CompressionAlgorithm::None;
        let (_, ar) =
            g3fc::create_and_open_with_progress(&out, &[src_dir], opts, Limits::default(), |_| {})
                .unwrap();
        let summary = format_archive_summary(ar.path(), &ar.info());
        assert!(summary.contains("more entries omitted"));
        assert!(summary.lines().count() <= 100);
    }

    #[test]
    fn test_encrypted_112kb_progress_and_fast_extract() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("payload.bin");
        let data = vec![0x5Au8; 112 * 1024];
        std::fs::write(&input, &data).unwrap();
        let out = dir.path().join("enc.g3fc");
        let pw = b"strong-test-password".to_vec();

        let mut create_stages = Vec::new();
        let mut create_opts = CreateOptions::default();
        create_opts.compression = CompressionAlgorithm::Zstd;
        create_opts.encryption = EncryptionAlgorithm::Aes256Gcm;
        create_opts.password = pw.clone();
        let (summary, mut ar) = g3fc::create_and_open_with_progress(
            &out,
            std::slice::from_ref(&input),
            create_opts,
            Limits::default(),
            |ev| create_stages.push(ev.stage),
        )
        .unwrap();
        assert_eq!(summary.files_added, 1);
        assert!(create_stages.iter().any(|s| s.contains("Argon2id")));
        assert!(create_stages.iter().any(|s| s.contains("Compressing")));

        let mut open_stages = Vec::new();
        let ar_reopened = Archive::open_with_progress(
            &out,
            OpenOptions {
                password: pw,
                ..Default::default()
            },
            |ev| open_stages.push(ev.stage),
        )
        .unwrap();
        assert!(open_stages.iter().any(|s| s.contains("Argon2id")));
        assert!(open_stages.iter().any(|s| s.contains("Decrypting")));
        assert_eq!(ar_reopened.entries().len(), 1);

        let extra = dir.path().join("extra.txt");
        std::fs::write(&extra, b"more bytes").unwrap();
        let mut add_stages = Vec::new();
        ar.add_with_progress(&[extra], AddOptions::default(), |ev| {
            add_stages.push(ev.stage)
        })
        .unwrap();
        assert!(add_stages.iter().any(|s| s.contains("Compressing")));

        // Extract directly from the open Archive (no second Argon2id derivation).
        let dest = dir.path().join("out");
        let mut ext_events = Vec::new();
        let start = Instant::now();
        let rep = ar
            .extract_all_with_progress(&dest, ExtractOptions::default(), |ev| ext_events.push(ev))
            .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(rep.files_extracted, 2);
        assert!(ext_events.iter().any(|ev| ev.stage.contains("Decrypting")));
        assert!(elapsed < Duration::from_secs(5), "extract took {elapsed:?}");
        assert_eq!(std::fs::read(dest.join("payload.bin")).unwrap(), data);

        let mut verify_stages = Vec::new();
        let vrep = ar
            .verify_with_progress(|ev| verify_stages.push(ev.stage))
            .unwrap();
        assert!(vrep.valid());
        assert!(verify_stages.iter().any(|s| s == "Verifying"));
    }
}
