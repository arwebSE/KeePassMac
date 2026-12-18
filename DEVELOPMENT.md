# Developing KeePassMac

For the packaged app, see [installation](README.md#get-started) and the [user guide](GUIDE.md).

## Build on macOS

Use Xcode or the Command Line Tools with the macOS 26 SDK or newer, plus
`uv`. The SDK is needed to compile the Liquid Glass APIs. The app targets
macOS 15 and uses standard native materials there.

If needed, install the developer tools with `xcode-select --install`. If you
use Homebrew, install uv with `brew install uv`. The project supports Python
3.12 and 3.13. Run these commands from the repository root.

```sh
uv sync --locked --group packaging
uv run --locked --group packaging python scripts/build_macos.py
```

The first build downloads dependencies pinned in [uv.lock](uv.lock).
The build script compiles the SwiftUI app, packages the Python engine and
runtime with PyInstaller, generates the app icon, and bundles dependency
licenses. It applies and verifies a local ad-hoc signature. Building requires
no Apple Developer account, signing identity, or notarization service.

The default outputs are `dist/KeePassMac.app` and
`dist/KeePassMac-<version>-macos-<architecture>.dmg`. The script builds for
the host architecture. Build on Apple silicon for arm64 or an Intel Mac
for x86_64. The packaged app includes its own runtime.

For a local build without a disk image, use the following commands. Quit any
other running copy of KeePassMac before launching this one.

```sh
uv run --locked --group packaging python scripts/build_macos.py --no-dmg --output ./dist
open ./dist/KeePassMac.app
```

## Test changes

```sh
uv run --locked pytest
uv run --locked ruff check .
```

The suite uses temporary databases and [public fixtures](tests/fixtures/README.md).
It covers KDBX 3 and 4, AES and ChaCha20, AES-KDF, Argon2 and Argon2id, read-only
access, independent sessions, entry history, attachments, backup retention,
failed writes, and conflict detection. Use synthetic data for UI testing.

## How the app works

- [Native app](macos/KeePassMac.swift) owns the SwiftUI views, vault tabs,
  clipboard handling, and session lifecycle. Each unlocked tab has its own
  engine process. Locking clears the tab’s credential references and stops
  that process.
- [Engine bridge](src/keepassmac/bridge.py) handles line-delimited JSON over
  private stdin and stdout pipes. The app passes credentials through these
  pipes and starts no HTTP server.
- [Vault operations](src/keepassmac/vault.py) use PyKeePass for KDBX parsing
  and encryption. Searches exclude passwords, notes, and custom fields.
  Website fields trigger no automatic navigation or favicon requests.
- [Packaging](scripts/build_macos.py) runs the [icon generator](scripts/icon.swift)
  and uses a content hash in the icon filename so macOS can refresh changed artwork.

## Writes and recovery

Creating a database uses an exclusive hard link to publish a complete encrypted
file without overwriting an existing one. If the destination doesn’t support
hard links, create the database locally and move it afterward.

To edit an existing database, KeePassMac acquires a sidecar lock, applies changes
to an in-memory copy, and serializes it to a restricted temporary file on the same
filesystem. It flushes the file, backs up the previous encrypted database, and
atomically replaces the original before committing the in-memory state.

Digest checks before serialization, before backup, and before replacement detect
external edits. Other clients and sync providers can still race these checks.
KeePassMac doesn’t merge concurrent changes.

Restoring an entry preserves its location and history and adds a snapshot of
the current version before replacement. It uses the same save path as an edit.
After a successful save, retention applies only to backups created under the
[rolling backup policy](GUIDE.md#find-a-database-backup). Legacy timestamped
backups are left untouched.

## Distribution

Publish the corresponding source, modifications, and build instructions alongside
binary releases. Include the matching PyKeePass source distribution in the release
source archive and verify its checksum against `uv.lock`. Keep the app version in
`pyproject.toml`, `uv.lock`, the engine’s `ping` response, and `INSTALL.txt` in sync.

See the [GPL license](LICENSE) and [third-party notices](THIRD_PARTY.md).
SwiftUI and AppKit are system frameworks supplied by macOS.
