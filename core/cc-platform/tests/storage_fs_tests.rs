//! Security, canonicalization, resume, and SHA-256 tests for `FsStorageProvider`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use cc_platform::{FsStorageProvider, LocalRoot, PlatformError, StorageProvider};
use cc_protocol::permissions::StorageMode;
use sha2::{Digest, Sha256};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("cc_stor_test_{tag}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn list_dir_hides_sensitive_entries_and_ccpart_files() {
    let base = temp_dir("hide");
    let data_dir = base.join("app_data");
    assert!(fs::create_dir_all(&data_dir).is_ok());
    assert!(fs::create_dir_all(base.join(".ssh")).is_ok());
    assert!(fs::write(base.join(".env.local"), b"SECRET=1").is_ok());
    assert!(fs::write(base.join("active.ccpart"), b"partial").is_ok());
    assert!(fs::write(base.join("notes.txt"), b"hello").is_ok());
    let prov = FsStorageProvider::new(data_dir);
    let root = LocalRoot {
        root_id: "home".to_owned(),
        label: "Home".to_owned(),
        abs_path: base.to_string_lossy().into_owned(),
    };

    let entries = prov.list_dir(&root, "", StorageMode::ReadOnly);
    assert!(entries.is_ok());
    let names: Vec<String> = entries
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, vec!["notes.txt".to_owned()]);
    assert!(matches!(
        prov.list_dir(&root, "", StorageMode::Off),
        Err(PlatformError::PermissionDenied(_))
    ));
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn blocks_traversal_case_variants_and_symlink_escapes() {
    let base = temp_dir("sym");
    let outside = temp_dir("outside");
    let secret = outside.join("secret.txt");
    assert!(fs::write(&secret, b"nope").is_ok());
    assert!(std::os::unix::fs::symlink(&secret, base.join("escape.txt")).is_ok());
    assert!(fs::create_dir_all(base.join("sub/.SSH")).is_ok());
    assert!(fs::write(base.join("sub/.SSH/id_rsa"), b"key").is_ok());

    let prov = FsStorageProvider::new(base.join("data"));
    let root = LocalRoot {
        root_id: "home".to_owned(),
        label: "Home".to_owned(),
        abs_path: base.to_string_lossy().into_owned(),
    };
    assert!(matches!(
        prov.resolve_existing(&root, "../outside/secret.txt"),
        Err(PlatformError::PermissionDenied(_))
    ));
    assert!(matches!(
        prov.resolve_existing(&root, "escape.txt"),
        Err(PlatformError::PermissionDenied(_))
    ));
    assert!(matches!(
        prov.resolve_existing(&root, "sub/.SSH/id_rsa"),
        Err(PlatformError::PermissionDenied(_))
    ));
    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn part_writer_resumes_verifies_sha256_and_rolls_back_on_mismatch() {
    let base = temp_dir("part");
    let prov = FsStorageProvider::new(base.join("data"));
    let part = base.join("ev1.ccpart");
    let final_ok = base.join("ok.bin");
    let final_bad = base.join("bad.bin");
    let payload = b"CrossConnect resumable payload!";
    let digest: [u8; 32] = Sha256::digest(payload).into();

    let mut w1 = prov
        .open_writer_part(&part, &final_ok, 0, Some(digest))
        .ok();
    assert!(
        w1.as_mut()
            .is_some_and(|w| w.write_chunk(&payload[..12]).is_ok())
    );
    assert_eq!(w1.as_mut().and_then(|w| w.flush_partial().ok()), Some(12));
    drop(w1);

    let mut w2 = prov
        .open_writer_part(&part, &final_ok, 12, Some(digest))
        .ok();
    assert!(
        w2.as_mut()
            .is_some_and(|w| w.write_chunk(&payload[12..]).is_ok())
    );
    assert!(w2.is_some_and(|w| w.finalize().is_ok()));
    assert!(!part.exists());
    assert_eq!(
        fs::read(&final_ok).ok().as_deref(),
        Some(payload.as_slice())
    );

    let mut bad = prov
        .open_writer_part(&part, &final_bad, 0, Some([0xFF; 32]))
        .ok();
    assert!(
        bad.as_mut()
            .is_some_and(|w| w.write_chunk(b"corrupt").is_ok())
    );
    assert!(bad.is_some_and(|w| w.finalize().is_err()));
    assert!(!part.exists());
    assert!(!final_bad.exists());
    let _ = fs::remove_dir_all(&base);
}
