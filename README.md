# KeePassMac

A native macOS interface for KeePass databases. Multiple vaults, separate keys,
independent locking. SwiftUI, system blue, and real Liquid Glass on macOS 26+.
Native material fallback on macOS 15.

KeePassMac is an independent project for working with KeePass database files.
It is neither affiliated with nor endorsed by the KeePass project or its developer,
Dominik Reichl.

## Run the app

Open `KeePassMac.app`, or drag it from the DMG into Applications. The app includes
its database engine and Python runtime. No Homebrew, Python installation, Apple
account or subscription is required on the recipient's Mac.

The supplied build targets **Apple Silicon, macOS 15 or later**. It uses a local
ad-hoc signature and is not notarized. On a downloaded copy, try opening it, then
choose **System Settings → Privacy & Security → Open Anyway** if macOS blocks it.
An organization can enforce policies that disallow this exception. A DMG or
Homebrew cask does not remove Gatekeeper checks. Do not disable Gatekeeper globally.

## Included

- Open several `.kdbx` files at once, including multi-select in the file picker.
- Tabs with separate passwords, optional key files, searches, selections and locks.
- Restore all open databases on launch, with the previously selected tab selected.
  Restored vaults start locked. The app remembers their file paths and tab order.
- KDBX 3/4 through PyKeePass; tested AES, ChaCha20, AES-KDF, Argon2 and Argon2id fixtures.
- Vaults open for editing by default. Choose Open read-only on the locked tab or set it as the default in Settings.
- Create databases, search titles/usernames/websites, add/edit entries, generate
  random passwords and move entries to the database recycle bin.
- Choose standard or existing custom icons for entries, or import a local image.
- Preserve custom fields, entry history and attachments when editing regular fields.
- Reveal/copy credentials; clear app-owned clipboard contents after 30 seconds.
- Independent database-engine process per vault, terminated when that vault locks.
- Lock current vault with Cmd+L; lock every vault with Cmd+Shift+L.
- Lock all vaults on sleep and when the macOS session becomes inactive. The
  five-minute app inactivity lock is off by default and can be enabled in Settings.
- System light/dark appearance and native accessibility controls.
- For databases in the standard macOS OneDrive folder, the status bar shows
  local file availability and uses OneDrive’s local query command to check
  whether the file is pinned. Use OneDrive or Finder to check upload progress.
- No account, network listener, cloud service, analytics, license check or paid tier.

## Saving and backups

Every save copies the previous encrypted version to `<database-name>.old.kdbx`
beside the original. By default this is the only rolling backup. In Settings,
choose to keep 3, 5, or 10 versions per database to save additional copies in
`.<database-name>.kdbx.keepassmac-backups/`. The limit is applied after a successful
save and covers only rolling backups made under this policy. Older timestamped
backups can be removed manually. Each backup uses the credentials of its own version.

The next encrypted database is written to a restricted temporary file on the same
filesystem, flushed, and atomically replaces the original. Memory commits only
after replacement succeeds. A digest check before serialization and immediately
before replacement rejects external changes. A sidecar lock serializes KeePassMac
writers. Other KeePass clients do not honor this lock; avoid simultaneous editing
across apps/devices. Cloud providers may have their own races, virtual-file behavior
and conflict handling. This is not a database merging or sync implementation.

Creating a vault publishes a fully written encrypted file with an exclusive hard
link, avoiding overwrites and incomplete destination files. This requires a local
filesystem supporting hard links; create locally first if a storage provider does
not support them. Use your existing cloud provider to move the encrypted file.

## Current limits

No browser extension, AutoFill provider, Touch ID unlock, YubiKey challenge-response,
database merge, TOTP generator, passkey operation, group editor, or attachment/history
viewer yet. KeePass field references are displayed literally; they are not resolved.
Use another KeePass client to restore recycle-bin entries or inspect entry history.
The editor supports standard text fields and entry icons.

Clipboard managers and Universal Clipboard can retain copied values outside this
app's control. Concealed/transient pasteboard markers are advisory. Locking
removes the UI's credential references and terminates the database process.

## Build without an Apple Developer account

Install current Apple command-line developer tools (or Xcode), with the macOS 26+
SDK for Liquid Glass APIs, and `uv`. No paid developer membership is needed:

```sh
brew install uv
xcode-select --install  # only if developer tools are not already installed
uv sync --locked
uv run pytest
uv run --group packaging python scripts/build_macos.py
```

The script builds the native SwiftUI executable, bundles a private PyKeePass engine
with PyInstaller, ad-hoc signs locally (`codesign --sign -`), verifies the signature
and creates the `.app` and DMG in `dist/`. It never contacts an
Apple notarization service and requires no signing identity. Build on an Intel Mac
to produce an Intel package; the current package is not a universal binary.

To choose another output directory:

```sh
uv run --group packaging python scripts/build_macos.py --output ./dist
```

PyInstaller packaging and Swift compilation are local. Building requires downloading
the dependencies pinned in `uv.lock`; using the finished app does not.

## Architecture

`macos/KeePassMac.swift` contains the native UI and tab models. Each unlocked tab
starts a separate packaged Python process. Private stdin/stdout pipes carry JSON
requests; passwords are never command-line arguments, preferences, environment
variables, exports or log files. No HTTP server is involved.

`src/keepassmac/vault.py` provides database operations and guarded saves.
`src/keepassmac/bridge.py` implements the private process protocol.
KDBX encryption and parsing come from PyKeePass and its dependencies, not a custom
cryptographic implementation. The backend runs offline; website fields never
trigger favicon downloads or automatic navigation.

Tests cover KDBX compatibility, metadata and history retention, rolling backups,
read-only enforcement, failed writes, conflict detection, and independent sessions.

## License

GPL-3.0-or-later. No feature gates or subscription code. See LICENSE and THIRD_PARTY.md.

> [!WARNING]
> **Use KeePassMac at your own risk.** The app is provided as is, without warranty.
> To the extent permitted by law, its developers disclaim liability for database
> corruption, data loss, and related damages. See sections 15 and 16 of the
> [GPL license](LICENSE).

Distribute the corresponding source alongside any binary release, including
modifications and build instructions. SwiftUI and AppKit are system frameworks
provided by macOS; the app source is open, while the operating system is proprietary.
