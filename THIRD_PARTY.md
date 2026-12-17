# Dependencies

KeePassMac source is GPL-3.0-or-later. Dependency versions and hashes are pinned
in `uv.lock`. The app bundles the relevant dependency license files under
`KeePassMac.app/Contents/Resources/licenses/`.

- PyKeePass — GPL-3.0, https://github.com/libkeepass/pykeepass.
  The release source archive includes the upstream PyKeePass 4.2.0 source
  distribution. Its checksum is recorded in `uv.lock`.
- filelock — Unlicense, https://github.com/tox-dev/filelock
- CPython — Python Software Foundation license, https://www.python.org/
- PyCryptodomex — BSD/public-domain components, https://www.pycryptodome.org/
- argon2-cffi and argon2-cffi-bindings — MIT, https://github.com/hynek/argon2-cffi
- CFFI — MIT, https://cffi.readthedocs.io/
- lxml — BSD and bundled libxml2/libxslt notices, https://lxml.de/
- Construct — MIT, https://github.com/construct/construct
- pyotp — MIT, https://github.com/pyauth/pyotp
- Supporting dependencies: see the bundled license texts and `uv.lock`.

PyInstaller is a build tool licensed GPL-2.0-or-later with a distribution exception:
https://pyinstaller.org/en/stable/license.html

SwiftUI, AppKit and SF Symbols are supplied by Apple's SDK and macOS under Apple's
terms. No custom fonts, remote images or third-party artwork are loaded by the app.

The tests include public PyKeePass fixtures under GPL-3.0; see tests/fixtures/README.md.
