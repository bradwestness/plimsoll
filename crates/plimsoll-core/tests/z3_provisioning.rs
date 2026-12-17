//! Offline, deterministic tests for pinned Z3 manifest, hardened archive extraction,
//! lock-guarded provisioning, and resolution precedence.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use plimsoll_core::smt::archive::{download_and_hash, verify_sha256_hex};
use plimsoll_core::smt::manifest::{
    PINNED_Z3_VERSION, Z3Arch, Z3Platform, Z3ReleaseAsset, managed_executable_path, resolve_asset,
    resolve_tools_root,
};
use plimsoll_core::smt::provision::{Z3ProvisionEnv, Z3ResolutionSource, resolve_z3};
use plimsoll_core::smt::z3::{Z3Config, detect_z3_with_env, run_smt, z3_version};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn build_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, data, unix_mode) in entries {
            let mut opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            if let Some(mode) = unix_mode {
                opts = opts.unix_permissions(*mode);
            }
            writer.start_file(*name, opts).expect("start_file");
            writer.write_all(data).expect("write zip entry");
        }
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn make_executable(path: &std::path::Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, content).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    }
}

fn base_env(tools_root: PathBuf, platform: Z3Platform, arch: Z3Arch) -> Z3ProvisionEnv {
    Z3ProvisionEnv {
        platform,
        arch,
        env_z3_path: None,
        env_no_download: false,
        path_env: None,
        extra_search_paths: Vec::new(),
        tools_root: Some(tools_root),
        asset_override: None,
        downloader: None,
        download_timeout: Duration::from_secs(10),
        lock_timeout: Duration::from_secs(5),
    }
}

#[test]
fn manifest_covers_all_supported_platforms_and_rejects_unknown() {
    let expected = [
        (Z3Platform::Linux, Z3Arch::X86_64, "linux-x64", "z3"),
        (Z3Platform::Linux, Z3Arch::Aarch64, "linux-arm64", "z3"),
        (Z3Platform::MacOs, Z3Arch::Aarch64, "osx-arm64", "z3"),
        (Z3Platform::MacOs, Z3Arch::X86_64, "osx-x64", "z3"),
        (Z3Platform::Windows, Z3Arch::X86_64, "win-x64", "z3.exe"),
        (Z3Platform::Windows, Z3Arch::Aarch64, "win-arm64", "z3.exe"),
        (Z3Platform::Windows, Z3Arch::X86, "win-x86", "z3.exe"),
    ];
    for (plat, arch, rid, exe) in expected {
        let asset = resolve_asset(plat, arch).expect("supported asset");
        assert_eq!(asset.version, PINNED_Z3_VERSION);
        assert_eq!(asset.rid, rid);
        assert_eq!(asset.executable_name, exe);
        assert!(
            asset
                .download_url
                .starts_with("https://github.com/Z3Prover/z3/releases/download/")
        );
        assert!(asset.download_url.ends_with(&asset.file_name));
        assert_eq!(asset.sha256_hex.len(), 64);
        assert!(verify_sha256_hex(
            &asset.sha256_hex,
            &asset.sha256_hex.to_ascii_uppercase()
        ));
    }

    assert!(resolve_asset(Z3Platform::Linux, Z3Arch::X86).is_none());
    assert!(resolve_asset(Z3Platform::Other, Z3Arch::X86_64).is_none());
    assert!(resolve_asset(Z3Platform::MacOs, Z3Arch::Other).is_none());
}

#[test]
fn tools_root_resolution_prefers_plimsoll_home_and_never_uses_tmp() {
    let custom = resolve_tools_root(Some("/opt/plimsoll"), Some("/home/u"), None, None)
        .expect("custom root");
    assert_eq!(custom, PathBuf::from("/opt/plimsoll/tools/z3"));

    let home = resolve_tools_root(Some("   "), Some("/home/u"), Some("/fallback"), None)
        .expect("home root");
    assert_eq!(home, PathBuf::from("/home/u/.plimsoll/tools/z3"));

    let win = resolve_tools_root(None, None, Some("/Users/dev"), Some("/AppData"))
        .expect("userprofile root");
    assert_eq!(win, PathBuf::from("/Users/dev/.plimsoll/tools/z3"));

    let local = resolve_tools_root(None, None, None, Some("/AppData")).expect("localappdata");
    assert_eq!(local, PathBuf::from("/AppData/.plimsoll/tools/z3"));

    assert!(resolve_tools_root(None, None, None, None).is_none());
    assert!(resolve_tools_root(Some(" \"\" "), Some("   "), None, None).is_none());
    assert!(resolve_tools_root(Some("/bad\0path"), None, None, None).is_none());
}

#[test]
fn env_override_takes_precedence_and_fails_closed_when_invalid() {
    let dir = TempDir::new().expect("temp dir");
    let env_z3 = dir.path().join("custom-z3");
    let path_dir = dir.path().join("bin");
    make_executable(&env_z3, b"#!/bin/sh\necho z3\n");
    make_executable(&path_dir.join("z3"), b"#!/bin/sh\necho path\n");

    let mut env = base_env(dir.path().join("tools"), Z3Platform::Linux, Z3Arch::X86_64);
    env.env_z3_path = Some(env_z3.display().to_string());
    env.path_env = Some(path_dir.display().to_string());

    let res = resolve_z3(true, false, None, &env);
    assert!(res.success);
    assert_eq!(res.source, Z3ResolutionSource::EnvironmentVariable);
    assert_eq!(res.executable_path.as_deref(), Some(env_z3.as_path()));

    // Missing PLIMSOLL_Z3 must fail closed rather than falling back to PATH.
    env.env_z3_path = Some(dir.path().join("missing-z3").display().to_string());
    let missing = resolve_z3(true, false, None, &env);
    assert!(!missing.success);
    assert_eq!(missing.source, Z3ResolutionSource::EnvironmentVariable);
    assert!(
        missing
            .error
            .as_deref()
            .unwrap_or("")
            .contains("missing file")
    );

    // Quote-only PLIMSOLL_Z3 fails closed.
    env.env_z3_path = Some("\"\"".to_string());
    let quoted = resolve_z3(true, false, None, &env);
    assert!(!quoted.success);
    assert_eq!(quoted.source, Z3ResolutionSource::EnvironmentVariable);

    // Non-executable file on Unix fails closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let non_exec = dir.path().join("non-exec-z3");
        fs::write(&non_exec, b"not executable").expect("write");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod");
        env.env_z3_path = Some(non_exec.display().to_string());
        let ne = resolve_z3(true, false, None, &env);
        assert!(!ne.success);
        assert_eq!(ne.source, Z3ResolutionSource::EnvironmentVariable);
        assert!(ne.error.as_deref().unwrap_or("").contains("non-executable"));
    }
}

#[test]
fn resolves_path_managed_cache_and_respects_no_download() {
    let dir = TempDir::new().expect("temp dir");
    let tools_root = dir.path().join("tools");
    let asset = resolve_asset(Z3Platform::Linux, Z3Arch::X86_64).expect("asset");
    let managed = managed_executable_path(&tools_root, &asset);

    // 1. Nothing installed, check-only -> Unavailable.
    let mut env = base_env(tools_root.clone(), Z3Platform::Linux, Z3Arch::X86_64);
    let unavail = resolve_z3(false, false, None, &env);
    assert!(!unavail.success);
    assert_eq!(unavail.source, Z3ResolutionSource::Unavailable);

    // 2. PLIMSOLL_NO_DOWNLOAD blocks even when allow_download=true and force=true.
    env.env_no_download = true;
    let blocked = resolve_z3(true, true, None, &env);
    assert!(!blocked.success);
    assert_eq!(blocked.source, Z3ResolutionSource::Unavailable);
    assert!(
        blocked
            .error
            .as_deref()
            .unwrap_or("")
            .contains("PLIMSOLL_NO_DOWNLOAD")
    );
    env.env_no_download = false;

    // 3. Present in managed cache -> ManagedCache.
    make_executable(&managed, b"#!/bin/sh\necho managed\n");
    let cached = resolve_z3(false, false, None, &env);
    assert!(cached.success);
    assert_eq!(cached.source, Z3ResolutionSource::ManagedCache);
    assert_eq!(cached.executable_path.as_deref(), Some(managed.as_path()));

    // 4. Present on PATH -> SystemPath beats ManagedCache.
    let path_dir = dir.path().join("sysbin");
    let path_z3 = path_dir.join("z3");
    make_executable(&path_z3, b"#!/bin/sh\necho sys\n");
    env.path_env = Some(path_dir.display().to_string());
    let sys = resolve_z3(false, false, None, &env);
    assert!(sys.success);
    assert_eq!(sys.source, Z3ResolutionSource::SystemPath);
    assert_eq!(sys.executable_path.as_deref(), Some(path_z3.as_path()));
}

#[test]
fn downloads_verifies_sha256_extracts_atomically_and_reuses_cache() {
    let dir = TempDir::new().expect("temp dir");
    let tools_root = dir.path().join("tools");
    let zip_bytes = build_zip(&[
        (
            "z3-5.4.1-x64-glibc-2.39/README.txt",
            b"ignored",
            Some(0o100_644),
        ),
        (
            "z3-5.4.1-x64-glibc-2.39/bin/z3",
            b"#!/bin/sh\necho ok\n",
            Some(0o100_755),
        ),
    ]);
    let digest = sha256_hex(&zip_bytes);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    let payload = Arc::new(zip_bytes);
    let payload_cb = Arc::clone(&payload);

    let mut env = base_env(tools_root.clone(), Z3Platform::Linux, Z3Arch::X86_64);
    env.asset_override = Some(Z3ReleaseAsset {
        version: PINNED_Z3_VERSION.to_string(),
        rid: "linux-x64".to_string(),
        file_name: "z3-5.4.1-x64-glibc-2.39.zip".to_string(),
        download_url: "https://example.invalid/z3.zip".to_string(),
        sha256_hex: digest,
        executable_name: "z3".to_string(),
    });
    env.downloader = Some(Box::new(move |_url, writer| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        writer.write_all(&payload_cb)?;
        Ok(())
    }));

    let mut status = Vec::new();
    let res = resolve_z3(true, false, Some(&mut status), &env);
    assert!(res.success, "expected success, got: {res:?}");
    assert_eq!(res.source, Z3ResolutionSource::Downloaded);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let installed = res.executable_path.expect("installed path");
    assert_eq!(
        fs::read(&installed).expect("read z3"),
        b"#!/bin/sh\necho ok\n"
    );
    assert!(String::from_utf8_lossy(&status).contains("Provisioning pinned Z3"));

    // Verify no leftover temp zips or staging directories remain.
    let target_dir = installed.parent().expect("target dir");
    let leftover: Vec<_> = fs::read_dir(target_dir)
        .expect("read target_dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftover, vec!["z3".to_string()]);

    // Subsequent call without force reuses managed cache without invoking downloader.
    let second = resolve_z3(true, false, None, &env);
    assert!(second.success);
    assert_eq!(second.source, Z3ResolutionSource::ManagedCache);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Subsequent call with force re-downloads and overwrites atomically.
    let forced = resolve_z3(true, true, None, &env);
    assert!(forced.success);
    assert_eq!(forced.source, Z3ResolutionSource::Downloaded);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn windows_extraction_installs_allowlisted_runtime_dlls_only() {
    let dir = TempDir::new().expect("temp dir");
    let tools_root = dir.path().join("tools");
    let zip_bytes = build_zip(&[
        ("z3-5.4.1-x64-win/bin/z3.exe", b"MZ-z3", None),
        ("z3-5.4.1-x64-win/bin/vcruntime140.dll", b"dll1", None),
        ("z3-5.4.1-x64-win/bin/msvcp140.dll", b"dll2", None),
        ("z3-5.4.1-x64-win/bin/vcomp140.dll", b"dll3", None),
        ("z3-5.4.1-x64-win/bin/untrusted.dll", b"nope", None),
    ]);
    let digest = sha256_hex(&zip_bytes);

    let mut env = base_env(tools_root, Z3Platform::Windows, Z3Arch::X86_64);
    env.asset_override = Some(Z3ReleaseAsset {
        version: PINNED_Z3_VERSION.to_string(),
        rid: "win-x64".to_string(),
        file_name: "z3-5.4.1-x64-win.zip".to_string(),
        download_url: "https://example.invalid/z3-win.zip".to_string(),
        sha256_hex: digest,
        executable_name: "z3.exe".to_string(),
    });
    env.downloader = Some(Box::new(move |_url, writer| {
        writer.write_all(&zip_bytes)?;
        Ok(())
    }));

    let res = resolve_z3(true, false, None, &env);
    assert!(res.success, "got: {res:?}");
    let exe = res.executable_path.expect("z3.exe");
    let target = exe.parent().expect("target dir");
    assert!(target.join("z3.exe").is_file());
    assert!(target.join("vcruntime140.dll").is_file());
    assert!(target.join("msvcp140.dll").is_file());
    assert!(target.join("vcomp140.dll").is_file());
    assert!(!target.join("untrusted.dll").exists());
}

#[test]
fn rejects_checksum_mismatch_symlinks_duplicates_and_zip_slip() {
    let dir = TempDir::new().expect("temp dir");

    // 1. Checksum mismatch
    let valid_zip = build_zip(&[("z3/bin/z3", b"ok", Some(0o100_755))]);
    let mut env = base_env(dir.path().join("t1"), Z3Platform::Linux, Z3Arch::X86_64);
    env.asset_override = Some(Z3ReleaseAsset {
        version: PINNED_Z3_VERSION.to_string(),
        rid: "linux-x64".to_string(),
        file_name: "z3.zip".to_string(),
        download_url: "https://example.invalid/z3.zip".to_string(),
        sha256_hex: "0".repeat(64),
        executable_name: "z3".to_string(),
    });
    let z1 = valid_zip.clone();
    env.downloader = Some(Box::new(move |_, w| {
        w.write_all(&z1)?;
        Ok(())
    }));
    let mismatch = resolve_z3(true, false, None, &env);
    assert!(!mismatch.success);
    assert_eq!(mismatch.source, Z3ResolutionSource::ChecksumMismatch);

    // 2. POSIX symlink entry rejected
    let symlink_zip = {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .add_symlink(
                    "z3/bin/z3",
                    "/etc/passwd",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .expect("add_symlink");
            writer.finish().expect("finish");
        }
        cursor.into_inner()
    };
    let mut env2 = base_env(dir.path().join("t2"), Z3Platform::Linux, Z3Arch::X86_64);
    env2.asset_override = Some(Z3ReleaseAsset {
        version: PINNED_Z3_VERSION.to_string(),
        rid: "linux-x64".to_string(),
        file_name: "z3.zip".to_string(),
        download_url: "https://example.invalid/z3.zip".to_string(),
        sha256_hex: sha256_hex(&symlink_zip),
        executable_name: "z3".to_string(),
    });
    env2.downloader = Some(Box::new(move |_, w| {
        w.write_all(&symlink_zip)?;
        Ok(())
    }));
    let sym = resolve_z3(true, false, None, &env2);
    assert!(!sym.success);
    assert_eq!(sym.source, Z3ResolutionSource::DownloadFailed);
    assert!(sym.error.as_deref().unwrap_or("").contains("symlink"));

    // 3. Duplicate bin/z3 entries rejected
    let dup_zip = build_zip(&[
        ("a/bin/z3", b"one", Some(0o100_755)),
        ("b/bin/z3", b"two", Some(0o100_755)),
    ]);
    let mut env3 = base_env(dir.path().join("t3"), Z3Platform::Linux, Z3Arch::X86_64);
    env3.asset_override = Some(Z3ReleaseAsset {
        version: PINNED_Z3_VERSION.to_string(),
        rid: "linux-x64".to_string(),
        file_name: "z3.zip".to_string(),
        download_url: "https://example.invalid/z3.zip".to_string(),
        sha256_hex: sha256_hex(&dup_zip),
        executable_name: "z3".to_string(),
    });
    env3.downloader = Some(Box::new(move |_, w| {
        w.write_all(&dup_zip)?;
        Ok(())
    }));
    let dup = resolve_z3(true, false, None, &env3);
    assert!(!dup.success);
    assert!(dup.error.as_deref().unwrap_or("").contains("duplicate"));

    // 4. Zip-slip traversal entries ignored, causing missing bin/z3 failure
    let slip_zip = build_zip(&[
        ("../bin/z3", b"evil", Some(0o100_755)),
        ("/bin/z3", b"evil2", Some(0o100_755)),
    ]);
    let mut env4 = base_env(dir.path().join("t4"), Z3Platform::Linux, Z3Arch::X86_64);
    env4.asset_override = Some(Z3ReleaseAsset {
        version: PINNED_Z3_VERSION.to_string(),
        rid: "linux-x64".to_string(),
        file_name: "z3.zip".to_string(),
        download_url: "https://example.invalid/z3.zip".to_string(),
        sha256_hex: sha256_hex(&slip_zip),
        executable_name: "z3".to_string(),
    });
    env4.downloader = Some(Box::new(move |_, w| {
        w.write_all(&slip_zip)?;
        Ok(())
    }));
    let slip = resolve_z3(true, false, None, &env4);
    assert!(!slip.success);
    assert!(
        slip.error
            .as_deref()
            .unwrap_or("")
            .contains("did not contain")
    );
}

#[test]
fn download_and_hash_enforces_max_archive_bytes() {
    let dir = TempDir::new().expect("temp dir");
    let dest = dir.path().join("archive.tmp");
    let err = download_and_hash("https://example.invalid/big.zip", &dest, 16, |_, w| {
        w.write_all(&[0u8; 32])?;
        Ok(())
    })
    .expect_err("expected oversize failure");
    assert!(err.to_string().contains("exceeded maximum allowed size"));

    assert!(!verify_sha256_hex("short", "short"));
    assert!(!verify_sha256_hex(&"g".repeat(64), &"g".repeat(64)));
}

#[test]
fn install_lock_handles_contention_and_double_checked_cache() {
    let dir = TempDir::new().expect("temp dir");
    let tools_root = dir.path().join("tools");
    let version_dir = tools_root.join(PINNED_Z3_VERSION);
    let target_dir = version_dir.join("linux-x64");
    fs::create_dir_all(&target_dir).expect("dirs");
    let lock_path = version_dir.join(".linux-x64.lock");

    // 1. Holding lock longer than timeout causes DownloadFailed timeout.
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .expect("open lock");
    lock_file.try_lock().expect("acquire exclusive lock");

    let mut env = base_env(tools_root.clone(), Z3Platform::Linux, Z3Arch::X86_64);
    env.lock_timeout = Duration::from_millis(60);
    let timed_out = resolve_z3(true, false, None, &env);
    assert!(!timed_out.success);
    assert_eq!(timed_out.source, Z3ResolutionSource::DownloadFailed);
    assert!(
        timed_out
            .error
            .as_deref()
            .unwrap_or("")
            .contains("timed out")
    );

    // 2. While lock is held, another process finishes installing z3 and releases lock.
    // Waiting caller sees managed cache via double-checked locking without calling downloader.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    env.lock_timeout = Duration::from_secs(3);
    env.downloader = Some(Box::new(move |_, _| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));

    let z3_path = target_dir.join("z3");
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let releaser = std::thread::spawn(move || {
        ready_rx.recv().expect("ready signal");
        make_executable(&z3_path, b"#!/bin/sh\necho peer\n");
        drop(lock_file);
    });

    ready_tx.send(()).expect("send ready");
    let res = resolve_z3(true, false, None, &env);
    releaser.join().expect("join releaser");
    assert!(res.success, "got: {res:?}");
    assert_eq!(res.source, Z3ResolutionSource::ManagedCache);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn unsupported_platform_and_missing_tools_root_return_clear_errors() {
    let dir = TempDir::new().expect("temp dir");
    let unsupported_env = base_env(dir.path().join("tools"), Z3Platform::Other, Z3Arch::Other);
    let res = resolve_z3(true, false, None, &unsupported_env);
    assert!(!res.success);
    assert_eq!(res.source, Z3ResolutionSource::UnsupportedPlatform);

    let mut no_root_env = base_env(dir.path().join("tools"), Z3Platform::Linux, Z3Arch::X86_64);
    no_root_env.tools_root = None;
    let res2 = resolve_z3(true, false, None, &no_root_env);
    assert!(!res2.success);
    assert_eq!(res2.source, Z3ResolutionSource::DownloadFailed);
    assert!(
        res2.error
            .as_deref()
            .unwrap_or("")
            .contains("PLIMSOLL_HOME")
    );
}

#[test]
fn detect_z3_and_z3_config_fail_closed_on_invalid_or_non_executable_env_override() {
    let dir = TempDir::new().expect("temp dir");
    let tools_root = dir.path().join("tools");
    let asset = resolve_asset(Z3Platform::Linux, Z3Arch::X86_64).expect("asset");
    let managed = managed_executable_path(&tools_root, &asset);
    let path_dir = dir.path().join("sysbin");
    let path_z3 = path_dir.join("z3");
    let custom_z3 = dir.path().join("custom-z3");

    make_executable(&managed, b"#!/bin/sh\necho managed\n");
    make_executable(&path_z3, b"#!/bin/sh\necho path\n");
    make_executable(&custom_z3, b"#!/bin/sh\necho custom\n");

    let mut env = base_env(tools_root, Z3Platform::Linux, Z3Arch::X86_64);
    env.path_env = Some(path_dir.display().to_string());

    // 1. Unset PLIMSOLL_Z3 resolves from PATH.
    assert_eq!(detect_z3_with_env(&env).as_deref(), Some(path_z3.as_path()));
    assert_eq!(Z3Config::from_env(&env).binary, path_z3);

    // 2. Quoted valid PLIMSOLL_Z3 strips quotes and resolves cleanly.
    env.env_z3_path = Some(format!("\"{}\"", custom_z3.display()));
    assert_eq!(
        detect_z3_with_env(&env).as_deref(),
        Some(custom_z3.as_path())
    );
    assert_eq!(Z3Config::from_env(&env).binary, custom_z3);

    // 3. Missing PLIMSOLL_Z3 fails closed instead of falling back to PATH or managed cache.
    let missing = dir.path().join("does-not-exist-z3");
    env.env_z3_path = Some(missing.display().to_string());
    assert_eq!(detect_z3_with_env(&env), None);
    let mut cfg = Z3Config::from_env(&env);
    cfg.cache_dir = None;
    assert_eq!(cfg.binary, missing);
    assert!(run_smt("(check-sat)\n", &cfg).is_err());

    // 4. Bare relative "z3" (missing in cwd) resolves to an absolute path so run_smt cannot search PATH.
    env.env_z3_path = Some("z3".to_string());
    assert_eq!(detect_z3_with_env(&env), None);
    let mut rel_cfg = Z3Config::from_env(&env);
    rel_cfg.cache_dir = None;
    assert_ne!(rel_cfg.binary, PathBuf::from("z3"));
    assert!(rel_cfg.binary.is_absolute());
    assert!(run_smt("(check-sat)\n", &rel_cfg).is_err());

    // 5. Quote-only PLIMSOLL_Z3 fails closed without searching PATH.
    env.env_z3_path = Some("\"\"".to_string());
    assert_eq!(detect_z3_with_env(&env), None);
    let mut empty_cfg = Z3Config::from_env(&env);
    empty_cfg.cache_dir = None;
    assert!(empty_cfg.binary.as_os_str().is_empty());
    assert!(run_smt("(check-sat)\n", &empty_cfg).is_err());
    assert!(z3_version(&empty_cfg.binary).is_err());

    // 6. Non-executable regular file on Unix is rejected by detect_z3_with_env and fails closed in run_smt.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let non_exec = dir.path().join("non-exec-z3");
        fs::write(&non_exec, b"#!/bin/sh\necho nope\n").expect("write");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod");
        env.env_z3_path = Some(non_exec.display().to_string());
        assert_eq!(detect_z3_with_env(&env), None);
        let mut ne_cfg = Z3Config::from_env(&env);
        ne_cfg.cache_dir = None;
        assert_eq!(ne_cfg.binary, non_exec);
        assert!(run_smt("(check-sat)\n", &ne_cfg).is_err());
    }

    // 7. When PLIMSOLL_Z3 is unset and nothing is installed, Z3Config::from_env preserves the "z3" default.
    let empty_env = base_env(
        dir.path().join("empty-tools"),
        Z3Platform::Linux,
        Z3Arch::X86_64,
    );
    assert_eq!(detect_z3_with_env(&empty_env), None);
    assert_eq!(Z3Config::from_env(&empty_env).binary, PathBuf::from("z3"));
}
