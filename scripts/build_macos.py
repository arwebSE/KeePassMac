"""Build a self-contained native .app and optional DMG with ad-hoc signing only."""

import argparse
import hashlib
import importlib.metadata
import json
import platform
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path


def run(*args):
    subprocess.run([str(arg) for arg in args], check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-dmg", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error(
            "Build the native app on macOS with Xcode or its command-line tools installed."
        )
    root = Path(__file__).resolve().parents[1]
    version = importlib.metadata.version("keepassmac-vault")
    destination = (args.output or root / "dist").resolve()
    destination.mkdir(parents=True, exist_ok=True)
    build = root / "build" / "release"
    build.mkdir(parents=True, exist_ok=True)
    run(
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--name",
        "keepassmac-engine",
        "--paths",
        root / "src",
        "--distpath",
        build / "dist",
        "--workpath",
        build / "pyinstaller",
        "--specpath",
        build,
        "--copy-metadata",
        "pykeepass",
        "--collect-data",
        "pykeepass",
        "--copy-metadata",
        "filelock",
        "--hidden-import",
        "pykeepass.kdbx_parsing.kdbx3",
        "--hidden-import",
        "pykeepass.kdbx_parsing.kdbx4",
        "--collect-submodules",
        "Cryptodome",
        root / "scripts" / "engine_entry.py",
    )
    app = build / "KeePassMac.app"
    if app.exists():
        shutil.rmtree(app)
    contents = app / "Contents"
    macos = contents / "MacOS"
    resources = contents / "Resources"
    macos.mkdir(parents=True)
    resources.mkdir()
    shutil.copytree(build / "dist" / "keepassmac-engine", resources / "engine")
    architecture = "arm64" if platform.machine() == "arm64" else "x86_64"
    run(
        "xcrun",
        "swiftc",
        "-O",
        "-swift-version",
        "5",
        "-parse-as-library",
        "-target",
        f"{architecture}-apple-macosx15.0",
        "-framework",
        "SwiftUI",
        "-framework",
        "AppKit",
        root / "macos" / "KeePassMac.swift",
        "-o",
        macos / "KeePassMac",
    )
    iconset = build / "KeePassMac.iconset"
    iconset.mkdir(exist_ok=True)
    run("xcrun", "swift", root / "scripts" / "icon.swift", iconset)
    icon = build / "KeePassMac.icns"
    run("iconutil", "-c", "icns", iconset, "-o", icon)
    # Give changed artwork a new resource name so macOS can refresh cached app icons.
    icon_digest = hashlib.sha256(icon.read_bytes()).hexdigest()[:12]
    icon_name = f"KeePassMac-{icon_digest}.icns"
    shutil.copyfile(icon, resources / icon_name)
    info = {
        "CFBundleName": "KeePassMac",
        "CFBundleDisplayName": "KeePassMac",
        "CFBundleExecutable": "KeePassMac",
        "CFBundleIdentifier": "org.keepassmac.app",
        "CFBundleVersion": version,
        "CFBundleShortVersionString": version,
        "CFBundlePackageType": "APPL",
        "CFBundleIconFile": icon_name,
        "LSMinimumSystemVersion": "15.0",
        "NSHighResolutionCapable": True,
        "CFBundleDocumentTypes": [
            {
                "CFBundleTypeName": "KeePass Database",
                "CFBundleTypeRole": "Editor",
                "LSHandlerRank": "Alternate",
                "LSItemContentTypes": ["org.keepassmac.kdbx"],
            }
        ],
        "UTImportedTypeDeclarations": [
            {
                "UTTypeIdentifier": "org.keepassmac.kdbx",
                "UTTypeDescription": "KeePass Database",
                "UTTypeConformsTo": ["public.data"],
                "UTTypeTagSpecification": {"public.filename-extension": ["kdbx"]},
            }
        ],
    }
    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
    shutil.copyfile(root / "LICENSE", resources / "LICENSE-GPL-3.0.txt")
    shutil.copyfile(root / "THIRD_PARTY.md", resources / "THIRD_PARTY.md")
    # Bundle dependency license texts and metadata rather than requiring network access.
    licenses = resources / "licenses"
    licenses.mkdir()
    for distribution in importlib.metadata.distributions():
        name = distribution.metadata.get("Name", "unknown")
        if name.lower() in {"pytest", "ruff", "pyinstaller", "keepassmac-vault"}:
            continue
        for file in distribution.files or []:
            if file.name.lower().startswith(("license", "copying", "notice")) or (
                "licenses" in file.parts and file.suffix.lower() in (".txt", ".md", ".rst")
            ):
                source = Path(distribution.locate_file(file))
                if source.is_file():
                    target = licenses / name / str(file)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source, target)
    (resources / "build-info.json").write_text(
        json.dumps(
            {
                "version": version,
                "architecture": architecture,
                "python": platform.python_version(),
                "pykeepass": importlib.metadata.version("pykeepass"),
                "signing": "ad-hoc",
                "notarized": False,
            },
            indent=2,
        )
    )
    # This uses a local ad-hoc signature, with no Apple identity, account or network service.
    run("codesign", "--force", "--deep", "--sign", "-", app)
    run("codesign", "--verify", "--deep", "--strict", app)
    shipped = destination / "KeePassMac.app"
    if shipped.exists():
        shutil.rmtree(shipped)
    shutil.copytree(app, shipped, symlinks=True)
    print(f"Application: {shipped}", flush=True)
    if not args.no_dmg:
        staging = build / "dmg"
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir()
        shutil.copytree(shipped, staging / shipped.name, symlinks=True)
        (staging / "Applications").symlink_to("/Applications")
        shutil.copyfile(root / "INSTALL.txt", staging / "Read me first.txt")
        dmg = destination / f"KeePassMac-{version}-macos-{architecture}.dmg"
        run(
            "hdiutil",
            "create",
            "-ov",
            "-volname",
            "KeePassMac",
            "-srcfolder",
            staging,
            "-format",
            "UDZO",
            dmg,
        )
        print(f"Disk image: {dmg}", flush=True)


if __name__ == "__main__":
    main()
