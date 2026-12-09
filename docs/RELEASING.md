# Releasing (maintainers)

Updates are signed so that the desktop app can install them without trusting the download site.

## One-time setup

```powershell
ghostmesh-cli update keygen $HOME\.ghostmesh-release\release.key
```

This prints the public key. Put it in `RELEASE_PUBLIC_KEY_HEX` in `crates/ghost-core/src/update.rs`
(already done for the current key). **The private key file is never committed.** Back it up: if it is
lost, no existing installation can accept another update, and users must install by hand.

## For each release

1. Bump the version everywhere (`Cargo.toml`, `tauri.conf.json`, the app banner, README, CHANGELOG,
   `packages/ghostmesh-cli/package.json`), run `cargo fmt`, `cargo clippy`, `cargo test`, and wait for
   the CI to be green on the release commit.
2. Build: `cargo build --release -p ghost-cli -p ghostmesh-gui -p ghost-relay`.
3. Copy the three programs as `ghostmesh-cli.exe`, `ghostmesh-gui.exe`, `ghost-relay.exe`.
4. Write `latest.json` for the desktop app:

   ```json
   {
     "version": "0.4.0",
     "url": "https://github.com/NeyorDEV/ghostmesh/releases/download/v0.4.0/ghostmesh-gui.exe",
     "sha256": "<SHA-256 of ghostmesh-gui.exe, 64 hex characters>",
     "notes": "What changed"
   }
   ```

   `Get-FileHash .\ghostmesh-gui.exe -Algorithm SHA256` gives the hash (lower-case it).
5. Sign it: `ghostmesh-cli update sign latest.json --key $HOME\.ghostmesh-release\release.key`
   creates `latest.json.sig`. Sign the **final** file: any later edit invalidates the signature.
6. Tag and publish, attaching the three programs, `latest.json` and `latest.json.sig`.
   The app reads `releases/latest/download/latest.json`, so these two files must be in every release.
7. Publish the npm package (`npm run bundle`, then `npm publish` in `packages/ghostmesh-cli`).

The app refuses a manifest whose version is not newer than the installed one, whose signature does
not match, or whose address is not a release asset of this repository.
