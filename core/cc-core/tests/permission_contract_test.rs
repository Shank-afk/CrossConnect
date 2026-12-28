//! Cross-layer contract test ensuring Rust `PermissionTarget` IDs match Swift/Kotlin shims.

use std::fs;
use std::path::PathBuf;

use cc_platform::default_permission_snapshot;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn macos_permission_ids_match_swift_shim() {
    let swift_path = repo_root().join("app/macos/Runner/CrossConnect/CcPermissions.swift");
    let Ok(swift) = fs::read_to_string(&swift_path) else {
        return;
    };
    let snap = default_permission_snapshot("macos");
    assert!(!snap.entries.is_empty());
    for entry in snap.entries {
        let id = entry.target.as_id();
        assert!(
            swift.contains(&format!("\"{id}=")),
            "CcPermissions.swift snapshotCompact missing '{id}='"
        );
        assert!(
            swift.contains(&format!("case \"{id}\"")),
            "CcPermissions.swift openSettings missing 'case \"{id}\"'"
        );
    }
}

#[test]
fn android_permission_ids_match_kotlin_shim() {
    let kt_path = repo_root().join(
        "app/android/app/src/main/kotlin/com/crossconnect/crossconnect_app/crossconnect/CcPermissions.kt",
    );
    let Ok(kt) = fs::read_to_string(&kt_path) else {
        return;
    };
    let snap = default_permission_snapshot("android");
    assert!(!snap.entries.is_empty());
    for entry in snap.entries {
        let id = entry.target.as_id();
        assert!(
            kt.contains(&format!("\"{id}=")),
            "CcPermissions.kt snapshotCompact missing '{id}='"
        );
        assert!(
            kt.contains(&format!("\"{id}\"")),
            "CcPermissions.kt openSettings missing '\"{id}\"'"
        );
    }
}
