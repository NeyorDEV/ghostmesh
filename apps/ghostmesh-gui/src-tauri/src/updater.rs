//! In-app update of the standalone executable.
//!
//! The release publishes `latest.json` (version, download address, SHA-256) and `latest.json.sig`,
//! signed with the maintainer's release key. The app accepts an update only when the signature
//! verifies under the key built into the program, the version is newer, the address is a GitHub
//! release asset of this project and the downloaded file matches the signed hash. The running
//! executable is then renamed aside, the new one takes its place, and the app starts it.

use ghost_core::update::{release_key, verify_file, verify_manifest, UpdateManifest};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MANIFEST_URL: &str =
    "https://github.com/NeyorDEV/ghostmesh/releases/latest/download/latest.json";
/// Only assets of this project's releases may be downloaded, even if a manifest says otherwise.
const ALLOWED_PREFIX: &str = "https://github.com/NeyorDEV/ghostmesh/releases/download/";
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_EXE_BYTES: u64 = 200 * 1024 * 1024;
/// Port the mesh engine binds first; a new instance waits until the old one has released it.
const ENGINE_PORT: u16 = 4242;

fn http_get(url: &str, max: u64) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .redirects(5)
        .build();
    let response = agent
        .get(url)
        .call()
        .map_err(|e| format!("download failed: {e}"))?;
    let mut body = Vec::new();
    response
        .into_reader()
        .take(max + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("download failed: {e}"))?;
    if body.len() as u64 > max {
        return Err("the file is larger than allowed".into());
    }
    Ok(body)
}

fn parse_signature(text: &str) -> Result<[u8; 64], String> {
    hex::decode(text.trim())
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
        .ok_or_else(|| "the signature file is not 64 bytes in hex".to_string())
}

/// Downloads and verifies the manifest of the latest release. `Err` when nothing valid is offered
/// (including "already up to date").
pub fn fetch_manifest(current_version: &str) -> Result<UpdateManifest, String> {
    let key = release_key().ok_or("no release key is built into this version")?;
    fetch_manifest_with(MANIFEST_URL, ALLOWED_PREFIX, &key, current_version)
}

fn fetch_manifest_with(
    manifest_url: &str,
    allowed_prefix: &str,
    key: &[u8; 32],
    current_version: &str,
) -> Result<UpdateManifest, String> {
    let json = http_get(manifest_url, MAX_MANIFEST_BYTES)?;
    let sig = parse_signature(&String::from_utf8_lossy(&http_get(
        &format!("{manifest_url}.sig"),
        1024,
    )?))?;
    let manifest = verify_manifest(&json, &sig, key, current_version).map_err(|e| e.to_string())?;
    if !manifest.url.starts_with(allowed_prefix) {
        return Err("the update is not hosted on this project's releases".into());
    }
    Ok(manifest)
}

/// Downloads the executable named by a verified manifest and checks its hash.
pub fn download_verified(manifest: &UpdateManifest) -> Result<Vec<u8>, String> {
    let bytes = http_get(&manifest.url, MAX_EXE_BYTES)?;
    verify_file(&bytes, manifest).map_err(|e| e.to_string())?;
    if !bytes.starts_with(b"MZ") {
        return Err("the downloaded file is not a Windows program".into());
    }
    Ok(bytes)
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(suffix);
    path.with_file_name(name)
}

/// Puts `new_bytes` in place of the executable at `current`, keeping the old one as `<name>.old`.
/// A running executable cannot be overwritten on Windows, but it can be renamed. On any failure
/// the old file is put back.
pub fn swap_executable(current: &Path, new_bytes: &[u8]) -> Result<(), String> {
    let staged = sibling(current, ".new");
    let old = sibling(current, ".old");
    std::fs::write(&staged, new_bytes)
        .map_err(|e| format!("cannot write the update next to the program: {e}"))?;
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::rename(current, &old) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("cannot move the current program aside: {e}"));
    }
    if let Err(e) = std::fs::rename(&staged, current) {
        let _ = std::fs::rename(&old, current);
        let _ = std::fs::remove_file(&staged);
        return Err(format!("cannot install the update: {e}"));
    }
    Ok(())
}

/// Removes the leftover of a previous update.
pub fn cleanup_old(current: &Path) {
    let _ = std::fs::remove_file(sibling(current, ".old"));
    let _ = std::fs::remove_file(sibling(current, ".new"));
}

/// After an update the old process is still shutting down: wait until it has released the engine
/// port, otherwise the new instance would take it for a second window and use another identity.
pub fn wait_for_previous_instance() {
    for _ in 0..60 {
        if std::net::UdpSocket::bind(("0.0.0.0", ENGINE_PORT)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gm-updater-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Serves `body` once over plain HTTP on localhost.
    fn serve_once(body: Vec<u8>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", l.local_addr().unwrap());
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
            }
        });
        url
    }

    /// Serves each `(path, body)` for as long as the test runs.
    fn serve_paths(files: Vec<(&'static str, Vec<u8>)>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = match files.iter().find(|(p, _)| *p == path) {
                    Some((_, b)) => ("200 OK", b.clone()),
                    None => ("404 Not Found", Vec::new()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
            }
        });
        base
    }

    fn manifest_json(version: &str, url: &str) -> Vec<u8> {
        format!(
            r#"{{"version":"{version}","url":"{url}","sha256":"{}","notes":"n"}}"#,
            "ab".repeat(32)
        )
        .into_bytes()
    }

    #[test]
    fn signed_manifest_is_accepted_and_every_tampering_is_refused() {
        let key = ghost_crypto::IdentityKeypair::generate().unwrap();
        let other = ghost_crypto::IdentityKeypair::generate().unwrap();
        let release =
            "https://github.com/NeyorDEV/ghostmesh/releases/download/v9.9.9/ghostmesh-gui.exe";
        let json = manifest_json("9.9.9", release);
        let sign = |k: &ghost_crypto::IdentityKeypair, body: &[u8]| {
            hex::encode(ghost_crypto::xeddsa_sign(&k.private, body))
        };

        let base = serve_paths(vec![
            ("/ok.json", json.clone()),
            ("/ok.json.sig", sign(&key, &json).into_bytes()),
            ("/forged.json", json.clone()),
            ("/forged.json.sig", sign(&other, &json).into_bytes()),
            (
                "/edited.json",
                manifest_json("9.9.9", "https://evil.example/a.exe"),
            ),
            ("/edited.json.sig", sign(&key, &json).into_bytes()),
            (
                "/off-site.json",
                manifest_json("9.9.9", "https://evil.example/a.exe"),
            ),
            (
                "/off-site.json.sig",
                sign(&key, &manifest_json("9.9.9", "https://evil.example/a.exe")).into_bytes(),
            ),
            ("/same.json", manifest_json("0.4.0", release)),
            (
                "/same.json.sig",
                sign(&key, &manifest_json("0.4.0", release)).into_bytes(),
            ),
            ("/old.json", manifest_json("0.3.1", release)),
            (
                "/old.json.sig",
                sign(&key, &manifest_json("0.3.1", release)).into_bytes(),
            ),
        ]);
        let ask = |name: &str, current: &str| {
            fetch_manifest_with(
                &format!("{base}/{name}.json"),
                ALLOWED_PREFIX,
                &key.public,
                current,
            )
        };

        let m = ask("ok", "0.4.0").expect("a genuine newer release is accepted");
        assert_eq!(m.version, "9.9.9");
        assert!(
            ask("forged", "0.4.0").unwrap_err().contains("signature"),
            "signed by another key"
        );
        assert!(
            ask("edited", "0.4.0").unwrap_err().contains("signature"),
            "edited after signing"
        );
        assert!(
            ask("off-site", "0.4.0").unwrap_err().contains("not hosted"),
            "signed but hosted elsewhere"
        );
        assert!(
            ask("same", "0.4.0").unwrap_err().contains("not newer"),
            "same version"
        );
        assert!(
            ask("old", "0.4.0").unwrap_err().contains("not newer"),
            "rollback"
        );
        assert!(ask("missing", "0.4.0").is_err(), "no manifest");
    }

    #[test]
    fn swap_keeps_the_old_file_and_cleanup_removes_it() {
        let dir = temp_dir("swap");
        let exe = dir.join("ghostmesh-gui.exe");
        std::fs::write(&exe, b"old program").unwrap();
        swap_executable(&exe, b"new program").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new program");
        assert_eq!(
            std::fs::read(dir.join("ghostmesh-gui.exe.old")).unwrap(),
            b"old program"
        );
        assert!(!dir.join("ghostmesh-gui.exe.new").exists());
        cleanup_old(&exe);
        assert!(!dir.join("ghostmesh-gui.exe.old").exists());
        assert_eq!(
            std::fs::read(&exe).unwrap(),
            b"new program",
            "cleanup never touches the program"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_swap_leaves_the_program_alone() {
        let dir = temp_dir("fail");
        let missing = dir.join("does-not-exist.exe");
        assert!(swap_executable(&missing, b"new").is_err());
        assert!(
            !missing.exists(),
            "nothing must be created in place of a missing program"
        );
        assert!(
            !dir.join("does-not-exist.exe.new").exists(),
            "the staged file is cleaned up"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn downloads_are_size_limited() {
        let url = serve_once(vec![7u8; 5000]);
        assert_eq!(http_get(&url, 10_000).unwrap().len(), 5000);
        let url = serve_once(vec![7u8; 5000]);
        assert!(http_get(&url, 1000).unwrap_err().contains("larger"));
    }

    #[test]
    fn signature_file_parsing() {
        assert!(parse_signature(&"ab".repeat(64)).is_ok());
        assert!(parse_signature(&format!("{}\n", "ab".repeat(64))).is_ok());
        for bad in ["", "zz", &"ab".repeat(63), &"ab".repeat(65)] {
            assert!(parse_signature(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn downloaded_file_must_match_the_signed_hash_and_be_a_program() {
        let payload = b"MZ fake program".to_vec();
        let manifest = |hash: String| UpdateManifest {
            version: "9.9.9".into(),
            url: String::new(),
            sha256: hash,
            notes: String::new(),
        };
        let good = hex::encode(ghost_crypto::sha256(&payload));
        let url = serve_once(payload.clone());
        let m = UpdateManifest {
            url,
            ..manifest(good.clone())
        };
        assert_eq!(download_verified(&m).unwrap(), payload);

        let url = serve_once(payload.clone());
        let m = UpdateManifest {
            url,
            ..manifest("00".repeat(32))
        };
        assert!(download_verified(&m).is_err(), "wrong hash");

        let text = b"not a program".to_vec();
        let url = serve_once(text.clone());
        let m = UpdateManifest {
            url,
            ..manifest(hex::encode(ghost_crypto::sha256(&text)))
        };
        assert!(download_verified(&m)
            .unwrap_err()
            .contains("not a Windows program"));
    }
}
