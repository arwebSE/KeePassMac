import base64
import io
import shutil
from pathlib import Path

import pytest

from keepassmac.bridge import Engine
from keepassmac.vault import Vault, VaultError

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("format_name", ["test3", "test4"])
def test_version_and_attachment_roundtrip(tmp_path, format_name):
    path = tmp_path / "sample.kdbx"
    shutil.copyfile(FIXTURES / f"{format_name}.kdbx", path)
    key = str(FIXTURES / f"{format_name}.key")
    vault = Vault.open(str(path), "password", key, read_only=False)
    group = vault.db.add_group(vault.db.root_group, "Example")
    entry = vault.db.add_entry(group, "Old", "alice", "one", notes="earlier")
    entry.set_custom_property("Token", "old value", protect=True)
    entry.icon = "5"
    first = b"Sample data." * 40000
    entry.add_attachment(vault.db.add_binary(first), "../sample.txt")
    entry.save_history()
    entry.title = "Middle"
    entry.save_history()  # The same timestamp must still produce two selectable versions.
    entry.title = "Current"
    entry.password = "two"
    entry.icon = "11"
    entry.set_custom_property("Token", "new value", protect=True)
    entry.attachments[0].delete()
    entry.add_attachment(vault.db.add_binary(b"updated"), "sample.txt")
    output = io.BytesIO()
    vault.db.save(output)
    path.write_bytes(output.getvalue())
    engine = Engine()
    session = engine.dispatch(
        dict(command="open", path=str(path), password="password", keyfile=key, read_only=False)
    )["session"]
    entry_id = str(entry.uuid)

    def call(command, **params):
        return engine.dispatch(dict(command=command, session=session, entry=entry_id, **params))

    before = path.read_bytes()
    versions = call("history")["versions"]
    assert [v["title"] for v in versions] == ["Middle", "Old"]
    assert set(versions[0]) == {"id", "modified", "title"}
    assert call("detail", version=0)["custom"]["Token"] == "old value"
    assert call("detail", version=0)["attachments"] == [{"id": 0, "name": "../sample.txt"}]
    assert base64.b64decode(call("attachment", version=0, index=0)["data"]) == first
    assert base64.b64decode(call("attachment", index=0)["data"]) == b"updated"
    for bad in (-1, 2, None, False):
        with pytest.raises(VaultError):
            call("restore", version=bad)
        with pytest.raises(VaultError):
            call("attachment", index=bad)
    assert before == path.read_bytes()
    call("restore", version=0, backup_count=3)
    assert path.with_suffix(".old.kdbx").read_bytes() == before
    assert call("detail")["history"] == 3
    assert call("detail", version=2)["password"] == "two"
    reopened = Vault.open(str(path), "password", key)
    live = reopened.entry(entry_id)
    assert live.group.uuid == group.uuid
    assert live.title == "Old" and live.notes == "earlier" and live.password == "one"
    assert live.is_custom_property_protected("Token")
    assert live.custom_properties["Token"] == "old value"
    assert live.icon == "5" and live.attachments[0].binary == first
    assert [item.title for item in live.history] == ["Old", "Middle", "Current"]
    assert all(not item.history for item in live.history)
    with pytest.raises(VaultError, match="read-only"):
        reopened.restore_version(entry_id, 1)
    export = tmp_path / "saved.txt"
    reopened.export_attachment(live, 0, str(export))
    assert export.read_bytes() == first and export.stat().st_mode & 0o077 == 0
    with pytest.raises(VaultError, match="already exists"):
        reopened.export_attachment(live, 0, str(path))
    call("restore", version=2)
    assert call("detail")["password"] == "two"
    assert base64.b64decode(call("attachment", index=0)["data"]) == b"updated"
    assert call("detail")["history"] == 4
    path.write_bytes(before)
    with pytest.raises(VaultError, match="changed outside"):
        call("restore", version=0)
    assert path.read_bytes() == before
    call("close")
    with pytest.raises(VaultError, match="locked"):
        call("history")


def test_attachment_boundaries_and_invalid_ref(tmp_path):
    vault = Vault.create(str(tmp_path / "test.kdbx"), "example-only-password")
    item = vault.db.add_entry(vault.db.root_group, "Files", "", "")
    data = b"x" * (12 * 1024 * 1024 + 1)
    item.add_attachment(vault.db.add_binary(data), "copy.bin")
    item.add_attachment(vault.db.add_binary(b""), "copy.bin")
    item.add_attachment(-1, "broken")
    engine = Engine()
    engine.vaults["test"] = vault
    request = dict(session="test", command="attachment", entry=str(item.uuid))
    assert engine.dispatch(dict(request, index=0)) == {"tooLarge": True}
    assert engine.dispatch(dict(request, index=1)) == {"data": ""}
    out = tmp_path / "export.bin"
    with pytest.raises(VaultError, match="damaged"):
        vault.export_attachment(item, 2, str(out))
    assert not out.exists()
    engine.dispatch(dict(request, command="export_attachment", index=0, destination=str(out)))
    assert out.read_bytes() == data
