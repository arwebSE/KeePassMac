import io
import os
import shutil
from pathlib import Path

import pytest
from lxml.etree import SubElement
from pykeepass import PyKeePass

from keepassmac.bridge import Engine
from keepassmac.vault import Vault, VaultError, generate_password

FIXTURES = Path(__file__).parent / "fixtures"
PASSWORD = "keepassmac-test-passphrase"


@pytest.fixture
def vault(tmp_path):
    return Vault.create(str(tmp_path / "personal.kdbx"), PASSWORD)


@pytest.mark.parametrize(
    "name,keyfile",
    [
        ("test3.kdbx", "test3.key"),
        ("test4.kdbx", "test4.key"),
        ("test4_aes.kdbx", "test4.key"),
        ("test4_chacha20.kdbx", "test4.key"),
        ("test4_argon2id.kdbx", ""),
    ],
)
def test_upstream_kdbx_fixtures_roundtrip(name, keyfile, tmp_path):
    target = tmp_path / name
    shutil.copyfile(FIXTURES / name, target)
    key = str(FIXTURES / keyfile) if keyfile else ""
    vault = Vault.open(str(target), "password", key, read_only=False)
    version, cipher, kdf = vault.db.version, vault.db.encryption_algorithm, vault.db.kdf_algorithm
    count = len(vault.db.entries)
    entry_id = vault.save_entry(None, {"title": "KeePassMac roundtrip", "password": "test-secret"})
    reopened = PyKeePass(target, password="password", keyfile=key or None)
    assert len(reopened.entries) == count + 1
    assert str(reopened.find_entries(title="KeePassMac roundtrip", first=True).uuid) == entry_id
    assert (reopened.version, reopened.encryption_algorithm, reopened.kdf_algorithm) == (
        version,
        cipher,
        kdf,
    )


def test_edit_preserves_custom_fields_attachments_history_and_backup(vault):
    native = vault.db.add_entry(vault.db.root_group, "Before", "original", "old secret")
    native.set_custom_property("my-custom-field", "custom-secret", protect=True)
    native.add_attachment(vault.db.add_binary(b"test attachment bytes"), "sample.txt")
    output = io.BytesIO()
    vault.db.save(output)
    vault.path.write_bytes(output.getvalue())
    vault = Vault.open(str(vault.path), PASSWORD, read_only=False)
    original = vault.path.read_bytes()
    entry_id = str(native.uuid)
    vault.save_entry(
        entry_id, {"title": "After", "username": "new", "password": "new secret", "notes": "notes"}
    )
    reopened = Vault.open(str(vault.path), PASSWORD)
    entry = reopened.entry(entry_id)
    assert entry.title == "After"
    assert entry.custom_properties["my-custom-field"] == "custom-secret"
    assert entry.is_custom_property_protected("my-custom-field")
    assert entry.attachments[0].binary == b"test attachment bytes"
    assert entry.history[-1].password == "old secret"
    backup = vault.path.with_suffix(".old.kdbx")
    assert backup.read_bytes() == original
    assert os.stat(backup).st_mode & 0o077 == 0


def test_rolling_backups_respect_the_limit_and_keep_legacy_files(vault):
    folder = vault.path.with_name(f".{vault.path.name}.keepassmac-backups")
    folder.mkdir()
    legacy = folder / "20261217T120011123456Z-1234abcd.kdbx"
    legacy.write_bytes(vault.path.read_bytes())
    backup = vault.path.with_suffix(".old.kdbx")

    previous_versions = []
    engine = Engine()
    session = engine.dispatch(
        {"command": "open", "path": str(vault.path), "password": PASSWORD, "read_only": False}
    )["session"]
    for i in range(4):
        previous_versions.append(vault.path.read_bytes())
        engine.dispatch(
            {"command": "save", "session": session, "fields": {"title": str(i)}, "backup_count": 3}
        )
        assert backup.read_bytes() == previous_versions[-1]

    archives = sorted(folder.glob("rolling-*.kdbx"), reverse=True)
    assert [path.read_bytes() for path in archives] == previous_versions[-2:-4:-1]

    previous = vault.path.read_bytes()
    engine.dispatch({"command": "save", "session": session, "fields": {"title": "One backup"}})
    assert backup.read_bytes() == previous
    assert list(folder.iterdir()) == [legacy]
    assert legacy.read_bytes() == previous_versions[0]


def test_read_only_refuses_writes(vault):
    raw = vault.path.read_bytes()
    readonly = Vault.open(str(vault.path), PASSWORD)
    with pytest.raises(VaultError, match="read-only"):
        readonly.save_entry(None, {"title": "No write"})
    assert vault.path.read_bytes() == raw


def test_wrong_password_leaves_file_unchanged(vault):
    raw = vault.path.read_bytes()
    with pytest.raises(VaultError, match="password or key"):
        Vault.open(str(vault.path), "wrong-password")
    assert vault.path.read_bytes() == raw


def test_missing_database_reports_file_error_before_decryption(tmp_path):
    with pytest.raises(VaultError, match="database could not be found"):
        Engine().dispatch(
            {
                "command": "open",
                "path": str(tmp_path / "missing.kdbx"),
                "password": PASSWORD,
            }
        )


def test_database_download_timeout_is_reported_before_decryption(tmp_path, monkeypatch):
    path = tmp_path / "online-only.kdbx"
    path.touch()

    def timeout(self):
        raise TimeoutError("Simulated file provider timeout")

    monkeypatch.setattr(Path, "read_bytes", timeout)
    with pytest.raises(VaultError, match="make the file available offline"):
        Engine().dispatch({"command": "open", "path": str(path), "password": PASSWORD})


def test_read_only_detail_includes_saved_password(vault):
    root = vault.db.root_group
    saved = vault.db.add_entry(root, "Saved password", "user", "sample-secret")
    empty = vault.db.add_entry(root, "Empty password", "user", "")
    vault.db.save(vault.path)

    engine = Engine()
    opened = engine.dispatch({"command": "open", "path": str(vault.path), "password": PASSWORD})
    assert opened["read_only"]
    for entry, expected in ((saved, "sample-secret"), (empty, "")):
        detail = engine.dispatch(
            {"command": "detail", "session": opened["session"], "entry": str(entry.uuid)}
        )
        assert detail["password"] == expected


def test_open_returns_saved_icons_for_groups_and_entries(vault):
    group = vault.db.add_group(vault.db.root_group, "Servers", icon="3")
    entry = vault.db.add_entry(group, "Server login", "test", "test", icon="30")
    icon_id = "AQIDBAUGBwgJCgsMDQ4PEA=="
    icons = vault.db.tree.find("./Meta/CustomIcons")
    if icons is None:
        icons = SubElement(vault.db.tree.find("./Meta"), "CustomIcons")
    icon = SubElement(icons, "Icon")
    SubElement(icon, "UUID").text = icon_id
    SubElement(icon, "Data").text = "iVBORw0KGgo="
    SubElement(entry._element, "CustomIconUUID").text = icon_id
    vault.db.save(vault.path)

    engine = Engine()
    result = engine.dispatch({"command": "open", "path": str(vault.path), "password": PASSWORD})
    assert result["groups"][0]["icon"] == {"builtin": 3, "custom": None}
    assert result["custom_icons"][icon_id] == "iVBORw0KGgo="
    entries = engine.dispatch({"command": "list", "session": result["session"]})["entries"]
    assert entries[0]["icon"] == {"builtin": 30, "custom": icon_id}


def test_entry_icon_changes_round_trip_through_the_engine(vault):
    png = (
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jVxk"
        "AAAAASUVORK5CYII="
    )
    engine = Engine()
    opened = engine.dispatch(
        {"command": "open", "path": str(vault.path), "password": PASSWORD, "read_only": False}
    )
    session = opened["session"]

    def save(title, icon=None, entry=None):
        request = {"command": "save", "session": session, "fields": {"title": title}}
        if icon is not None:
            request["icon"] = icon
        if entry is not None:
            request["entry"] = entry
        return engine.dispatch(request)

    first = save("First", {"png": png})
    icon_id = first["icon"]["custom"]
    second = save("Second", {"custom": icon_id})
    save("Renamed", entry=first["entry"])
    save("Second", {"builtin": 30}, entry=second["entry"])

    reopened = engine.dispatch({"command": "open", "path": str(vault.path), "password": PASSWORD})
    assert reopened["custom_icons"][icon_id] == png
    detail = engine.dispatch(
        {"command": "detail", "session": reopened["session"], "entry": first["entry"]}
    )
    assert detail["title"] == "Renamed"
    assert detail["icon"]["custom"] == icon_id
    kdbx = Vault.open(str(vault.path), PASSWORD)
    entry = kdbx.entry(second["entry"])
    assert entry.icon == "30"
    assert entry._element.find("CustomIconUUID") is None
    assert entry.history[-1]._get_subelement_text("CustomIconUUID") == icon_id


def test_external_edit_is_not_overwritten(vault):
    external = Vault.open(str(vault.path), PASSWORD, read_only=False)
    external.save_entry(None, {"title": "External change"})
    latest = vault.path.read_bytes()
    with pytest.raises(VaultError, match="changed outside"):
        vault.save_entry(None, {"title": "Stale edit"})
    assert vault.path.read_bytes() == latest
    assert not vault.entries()


def test_failed_replace_keeps_file_and_memory(vault, monkeypatch):
    original = vault.path.read_bytes()

    def fail(*args):
        raise OSError("Simulated disk failure")

    monkeypatch.setattr("keepassmac.vault.os.replace", fail)
    with pytest.raises(OSError):
        vault.save_entry(None, {"title": "Must not commit"})
    assert vault.path.read_bytes() == original
    assert not vault.entries()
    assert not list(vault.path.parent.glob(".keepassmac-*"))


def test_conflict_during_serialization_is_detected(vault, monkeypatch):
    original_backup = vault._backup
    changed = b"replacement from another writer"

    def external_write(backup_count):
        original_backup(backup_count)
        vault.path.write_bytes(changed)

    monkeypatch.setattr(vault, "_backup", external_write)
    with pytest.raises(VaultError, match="changed outside"):
        vault.save_entry(None, {"title": "Do not overwrite"})
    assert vault.path.read_bytes() == changed
    assert not vault.entries()


def test_recycle_retains_entry(vault):
    entry_id = vault.save_entry(None, {"title": "Recycle me"})
    vault.recycle_entry(entry_id)
    assert vault.entries() == []
    assert vault.entry(entry_id).group.uuid == vault.db.recyclebin_group.uuid


def test_search_is_case_insensitive_and_does_not_search_secrets(vault):
    vault.save_entry(
        None,
        {
            "title": "Example",
            "username": "Tester",
            "password": "SECRET-MARKER",
            "notes": "PRIVATE-NOTE",
        },
    )
    assert len(vault.entries("example TESTER")) == 1
    assert vault.entries("SECRET-MARKER") == []
    assert vault.entries("PRIVATE-NOTE") == []


def test_create_never_overwrites(vault):
    original = vault.path.read_bytes()
    with pytest.raises(FileExistsError):
        Vault.create(str(vault.path), "different-password")
    assert vault.path.read_bytes() == original


def test_independent_open_databases_and_lock(vault, tmp_path):
    second = Vault.create(str(tmp_path / "work.kdbx"), "different-password")
    first_id = vault.save_entry(None, {"title": "Personal-only"})
    second.save_entry(None, {"title": "Work-only"})
    engine = Engine()
    first_session = engine.dispatch(
        {"command": "open", "path": str(vault.path), "password": PASSWORD}
    )["session"]
    second_session = engine.dispatch(
        {"command": "open", "path": str(second.path), "password": "different-password"}
    )["session"]
    assert (
        engine.dispatch({"command": "list", "session": first_session})["entries"][0]["title"]
        == "Personal-only"
    )
    assert (
        engine.dispatch({"command": "list", "session": second_session})["entries"][0]["title"]
        == "Work-only"
    )
    engine.dispatch({"command": "close", "session": first_session})
    with pytest.raises(VaultError, match="locked"):
        engine.dispatch({"command": "detail", "session": first_session, "entry": first_id})
    assert (
        engine.dispatch({"command": "list", "session": second_session})["entries"][0]["title"]
        == "Work-only"
    )
    engine.dispatch({"command": "close_all"})
    assert engine.vaults == {}


def test_password_generator():
    passwords = {generate_password() for _ in range(50)}
    assert len(passwords) == 50
    assert all(len(password) == 24 for password in passwords)
