"""KDBX operations. No application-specific encryption or plaintext exports."""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import io
import os
import secrets
import stat
import string
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from filelock import FileLock, Timeout
from lxml.etree import SubElement
from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import CredentialsError, HeaderChecksumError, PayloadChecksumError


class VaultError(Exception):
    """A user-facing error with no credential values."""


def generate_password(length: int = 24) -> str:
    if not 16 <= length <= 128:
        raise ValueError("Choose a password length between 16 and 128.")
    alphabet = string.ascii_letters + string.digits + "!@#$%&*-_=+?"
    while True:
        result = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(
            any(c in chars for c in result)
            for chars in (
                string.ascii_lowercase,
                string.ascii_uppercase,
                string.digits,
                "!@#$%&*-_=+?",
            )
        ):
            return result


class Vault:
    def __init__(self, path: Path, database: PyKeePass, raw: bytes, read_only: bool):
        self.path = path
        self.db = database
        self._raw = raw
        self.read_only = read_only

    @classmethod
    def open(cls, path: str, password: str, keyfile: str = "", read_only: bool = True):
        try:
            target = Path(path).expanduser().resolve(strict=True)
            if not stat.S_ISREG(target.stat().st_mode):
                raise VaultError("Choose a .kdbx file.")
            raw = target.read_bytes()
        except TimeoutError:
            raise VaultError(
                "The database could not download in time. In Finder, make the file available "
                "offline, wait for the download, then try again."
            ) from None
        except FileNotFoundError:
            raise VaultError("The database could not be found. Reopen it from Finder.") from None
        except PermissionError:
            raise VaultError("macOS denied access to the database file.") from None
        except OSError:
            raise VaultError(
                "The database file could not be read. Check its location in Finder."
            ) from None
        if not raw:
            raise VaultError("The database file is empty. Check that it has finished downloading.")
        try:
            database = PyKeePass(
                io.BytesIO(raw), password=password or None, keyfile=keyfile or None
            )
        except CredentialsError:
            raise VaultError("The password or key file did not unlock this database.") from None
        except (HeaderChecksumError, PayloadChecksumError):
            raise VaultError(
                "The database failed an integrity check. Try a known-good copy of the .kdbx file."
            ) from None
        except OSError:
            raise VaultError(
                "The key file could not be read. Make it available offline or select it again."
            ) from None
        except Exception:
            raise VaultError(
                "This database could not be opened. Check that it is fully downloaded and is a "
                "supported KDBX 3 or 4 file. Hardware challenge-response is not supported yet."
            ) from None
        return cls(target, database, raw, read_only)

    @classmethod
    def create(cls, path: str, password: str):
        target = Path(path).expanduser().absolute()
        if not password:
            raise VaultError("A master password is required.")
        if target.exists() or target.is_symlink():
            raise FileExistsError(target)
        temporary = None
        try:
            output = io.BytesIO()
            create_database(output, password=password)
            payload = output.getvalue()
            fd, temporary = tempfile.mkstemp(prefix=".keepassmac-create-", dir=target.parent)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            # Link a complete encrypted file into place atomically, and refuse to replace
            # a file created by someone else while key derivation was running.
            os.link(temporary, target)
        finally:
            if temporary is not None:
                Path(temporary).unlink(missing_ok=True)
        return cls.open(str(target), password, read_only=False)

    def entries(self, query: str = "", group_id: str = ""):
        words = query.casefold().split()
        groups = None
        if group_id:
            group = self.db.find_groups(uuid=UUID(group_id), first=True)
            if group is None:
                return []
            groups = {g.uuid for g in [group, *group.subgroups]}
            pending = list(group.subgroups)
            while pending:
                current = pending.pop()
                groups.update(g.uuid for g in current.subgroups)
                pending.extend(current.subgroups)
        recycle = self.db.recyclebin_group
        result = []
        for entry in self.db.entries:
            parent = entry.group
            discarded = False
            while parent:
                if recycle is not None and parent.uuid == recycle.uuid:
                    discarded = True
                    break
                parent = parent.parentgroup
            if discarded or (groups is not None and entry.group.uuid not in groups):
                continue
            # Never include passwords, notes, or custom fields in search results.
            haystack = " ".join(
                [entry.title or "", entry.username or "", entry.url or ""]
            ).casefold()
            if all(word in haystack for word in words):
                result.append(entry)
        return sorted(result, key=lambda e: ((e.title or "").casefold(), str(e.uuid)))

    def entry(self, entry_id: str):
        entry = self.db.find_entries(uuid=UUID(entry_id), first=True)
        if entry is None:
            raise VaultError("This entry no longer exists.")
        return entry

    def save_entry(
        self, entry_id: str | None, fields: dict, group_id: str = "", icon: dict | None = None
    ):
        if not fields.get("title", "").strip():
            raise VaultError("Give the entry a title.")

        def change(database):
            if entry_id:
                entry = database.find_entries(uuid=UUID(entry_id), first=True)
                if entry is None:
                    raise VaultError("This entry no longer exists.")
                entry.save_history()
                for field in ("title", "username", "password", "url", "notes"):
                    setattr(entry, field, fields.get(field, ""))
                entry.touch(modify=True)
            else:
                group = database.find_groups(uuid=UUID(group_id), first=True) if group_id else None
                entry = database.add_entry(
                    group or database.root_group,
                    force_creation=True,
                    **{
                        field: fields.get(field, "")
                        for field in ("title", "username", "password", "url", "notes")
                    },
                )
            if icon is not None:
                self._set_entry_icon(database, entry, icon)
            return str(entry.uuid)

        return self._transaction(change)

    @staticmethod
    def _set_entry_icon(database, entry, icon):
        if not isinstance(icon, dict) or len(icon) != 1:
            raise VaultError("Choose a valid entry icon.")

        current = entry._element.find("CustomIconUUID")
        if "builtin" in icon:
            number = icon["builtin"]
            if type(number) is not int or not 0 <= number <= 68:
                raise VaultError("Choose a valid standard icon.")
            entry.icon = str(number)
            if current is not None:
                entry._element.remove(current)
            return

        icons = database.tree.find("./Meta/CustomIcons")
        if "custom" in icon:
            icon_id = icon["custom"]
            if icons is None or not any(
                "".join((key.text or "").split()) == icon_id for key in icons.findall("Icon/UUID")
            ):
                raise VaultError("This custom icon is no longer available in the database.")
        elif "png" in icon:
            encoded = icon["png"]
            if not isinstance(encoded, str) or not 0 < len(encoded) <= 64 * 1024:
                raise VaultError("Choose a valid image for the entry icon.")
            try:
                png = base64.b64decode(encoded, validate=True)
            except (ValueError, binascii.Error):
                raise VaultError("Choose a valid image for the entry icon.") from None
            if not png.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"):
                raise VaultError("Choose a valid PNG for the entry icon.")
            if icons is None:
                icons = SubElement(database.tree.find("./Meta"), "CustomIcons")
            icon_id = base64.b64encode(uuid4().bytes).decode("ascii")
            image = SubElement(icons, "Icon")
            SubElement(image, "UUID").text = icon_id
            SubElement(image, "Data").text = encoded
        else:
            raise VaultError("Choose a valid entry icon.")

        if current is None:
            current = SubElement(entry._element, "CustomIconUUID")
        current.text = icon_id

    def recycle_entry(self, entry_id: str):
        def change(database):
            entry = database.find_entries(uuid=UUID(entry_id), first=True)
            if entry is None:
                raise VaultError("This entry no longer exists.")
            database.trash_entry(entry)

        self._transaction(change)

    def _transaction(self, change):
        if self.read_only:
            raise VaultError(
                "This vault was opened read-only. Lock and reopen it to enable editing."
            )
        try:
            with FileLock(str(self.path) + ".keepassmac.lock", timeout=0):
                self._check_unchanged()
                candidate = copy.deepcopy(self.db)
                result = change(candidate)
                output = io.BytesIO()
                candidate.save(output)
                payload = output.getvalue()
                self._backup()
                temporary = None
                try:
                    fd, temporary = tempfile.mkstemp(prefix=".keepassmac-", dir=self.path.parent)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(payload)
                        stream.flush()
                        os.fsync(stream.fileno())
                    self._check_unchanged()
                    os.replace(temporary, self.path)
                    temporary = None
                finally:
                    if temporary:
                        Path(temporary).unlink(missing_ok=True)
                # Commit memory only after the encrypted file has been replaced successfully.
                self.db = candidate
                self._raw = payload
                return result
        except Timeout:
            raise VaultError(
                "Another KeePassMac window is saving this vault. Try again shortly."
            ) from None

    def _check_unchanged(self):
        try:
            current = self.path.read_bytes()
        except OSError:
            raise VaultError(
                "The vault is unavailable. Reconnect its storage and reopen it."
            ) from None
        if hashlib.sha256(current).digest() != hashlib.sha256(self._raw).digest():
            raise VaultError(
                "The file changed outside KeePassMac. Your edit was not saved. "
                "Lock and reopen the vault to load the newer version."
            )

    def _backup(self):
        folder = self.path.parent / ("." + self.path.name + ".keepassmac-backups")
        folder.mkdir(mode=0o700, exist_ok=True)
        if folder.is_symlink():
            raise VaultError("The backup folder is a symbolic link. Saving was stopped.")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = folder / (stamp + "-" + secrets.token_hex(4) + ".kdbx")
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(self._raw)
            stream.flush()
            os.fsync(stream.fileno())
        # Backups are intentionally retained; deleting old versions is a user decision.

    def close(self):
        self.db = None
        self._raw = b""
