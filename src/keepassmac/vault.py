"""KDBX operations. Attachment exports require an explicit destination."""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import io
import os
import re
import secrets
import stat
import string
import tempfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from filelock import FileLock, Timeout
from lxml.etree import SubElement
from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import CredentialsError, HeaderChecksumError, PayloadChecksumError

ROLLING_ARCHIVE_NAME = re.compile(r"rolling-\d{8}T\d{12}Z-[0-9a-f]{8}\.kdbx")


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

    @staticmethod
    def version(entry, index):
        # Versions are appended in KDBX order. Timestamps need not be unique.
        history = entry.history
        if type(index) is not int or not 0 <= index < len(history):
            raise VaultError("This version is no longer available.")
        return history[index]

    def restore_version(self, entry_id, index, backup_count=1):
        def change(database):
            entry = database.find_entries(uuid=UUID(entry_id), first=True)
            if entry is None:
                raise VaultError("This entry no longer exists.")
            source = self.version(entry, index)
            if source.uuid != entry.uuid or source._element.find("History") is not None:
                raise VaultError("This version does not belong to the selected entry.")
            # Restore the whole record, including protected fields, references,
            # expiry, tags, custom icons and unknown extensions. Keep its location
            # and the entire timeline, including a snapshot of the current state.
            restored = copy.deepcopy(source._element)
            current = entry._element
            location = current.find("Times/LocationChanged")
            times = restored.find("Times")
            if times is None or times.find("LastModificationTime") is None:
                raise VaultError("This version has no modification time and cannot be restored.")
            if location is not None:
                old_location = times.find("LocationChanged")
                if old_location is not None:
                    times.remove(old_location)
                times.append(copy.deepcopy(location))
            entry.save_history()
            restored.append(current.find("History"))
            current.getparent().replace(current, restored)
            entry._element = restored
            entry.touch(modify=True)
            return entry_id

        return self._transaction(change, backup_count)

    def attachment_chunks(self, entry, index):
        # PyKeePass's default attachment search excludes historical entries.
        # Resolve just this entry's reference, never a caller-supplied binary ID.
        files = entry._element.findall("Binary")
        if type(index) is not int or not 0 <= index < len(files):
            raise VaultError("This attachment is no longer available.")
        try:
            ref = int(files[index].find("Value").get("Ref"))
            if ref < 0:
                raise ValueError
            if self.db.version >= (4, 0):
                # Each KDBX 4 inner-header binary starts with one flag byte.
                data = self.db.payload.inner_header.binary[ref].data
                if not data:
                    raise ValueError
                yield memoryview(data)[1:]
                return

            # KDBX 3 stores optionally compressed blobs in Meta, keyed by ID.
            blob = self.db.tree.find(f"./Meta/Binaries/Binary[@ID='{ref}']")
            if blob is None:
                raise ValueError
            data = base64.b64decode("".join((blob.text or "").split()), validate=True)
            if blob.get("Compressed") != "True":
                yield data
                return
            stream = zlib.decompressobj(zlib.MAX_WBITS | 32)
            for start in range(0, len(data), 65536):
                chunk = data[start : start + 65536]
                while chunk:
                    yield stream.decompress(chunk, 262144)
                    chunk = stream.unconsumed_tail
            if not stream.eof or stream.unused_data:
                raise ValueError
        except (AttributeError, KeyError, TypeError, ValueError, IndexError, zlib.error):
            raise VaultError("The attachment is missing or damaged.") from None

    def export_attachment(self, entry, index, destination):
        # Never interpret the embedded filename as a path or overwrite an existing file.
        try:
            fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as output:
                    for chunk in self.attachment_chunks(entry, index):
                        output.write(chunk)
            except BaseException:
                Path(destination).unlink(missing_ok=True)
                raise
        except FileExistsError:
            raise VaultError("That file already exists. Choose a new name.") from None
        except OSError:
            raise VaultError("Could not save the attachment. Try another location.") from None

    def save_entry(
        self,
        entry_id: str | None,
        fields: dict,
        group_id: str = "",
        icon: dict | None = None,
        backup_count: int = 1,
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

        return self._transaction(change, backup_count)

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

    def recycle_entry(self, entry_id: str, backup_count: int = 1):
        def change(database):
            entry = database.find_entries(uuid=UUID(entry_id), first=True)
            if entry is None:
                raise VaultError("This entry no longer exists.")
            database.trash_entry(entry)

        self._transaction(change, backup_count)

    def _transaction(self, change, backup_count: int):
        if self.read_only:
            raise VaultError(
                "This vault was opened read-only. Lock and reopen it to enable editing."
            )
        if type(backup_count) is not int or not 1 <= backup_count <= 10:
            raise VaultError("Choose a backup limit between 1 and 10.")
        try:
            with FileLock(str(self.path) + ".keepassmac.lock", timeout=0):
                self._check_unchanged()
                candidate = copy.deepcopy(self.db)
                result = change(candidate)
                output = io.BytesIO()
                candidate.save(output)
                payload = output.getvalue()
                temporary = self._stage_file(payload)
                try:
                    self._check_unchanged()
                    self._backup(backup_count)
                    self._check_unchanged()
                    os.replace(temporary, self.path)
                finally:
                    temporary.unlink(missing_ok=True)
                # Commit memory only after the encrypted file has been replaced successfully.
                self.db = candidate
                self._raw = payload
                self._prune_archives(backup_count - 1)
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

    @property
    def _archive_folder(self):
        return self.path.with_name(f".{self.path.name}.keepassmac-backups")

    def _stage_file(self, data: bytes, *, folder: Path | None = None) -> Path:
        fd, name = tempfile.mkstemp(prefix=".keepassmac-", dir=folder or self.path.parent)
        path = Path(name)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return path

    def _replace_backup(self, path: Path, data: bytes):
        temporary = self._stage_file(data, folder=path.parent)
        try:
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def _backup(self, backup_count: int):
        backup = self.path.with_name(f"{self.path.stem}.old.kdbx")
        try:
            existing = backup.lstat()
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise VaultError(
                "The rolling backup location is not a regular file. Saving was stopped."
            )

        if backup_count > 1 and existing is not None:
            previous = backup.read_bytes()
            if previous != self._raw:
                folder = self._archive_folder
                folder.mkdir(mode=0o700, exist_ok=True)
                if folder.is_symlink():
                    raise VaultError("The backup folder is a symbolic link. Saving was stopped.")
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
                archive = folder / f"rolling-{stamp}-{secrets.token_hex(4)}.kdbx"
                self._replace_backup(archive, previous)
        self._replace_backup(backup, self._raw)

    def _prune_archives(self, keep: int):
        folder = self._archive_folder
        try:
            if folder.is_symlink():
                return
            archives = sorted(
                (path for path in folder.iterdir() if ROLLING_ARCHIVE_NAME.fullmatch(path.name)),
                reverse=True,
            )
            for obsolete in archives[keep:]:
                if stat.S_ISREG(obsolete.lstat().st_mode):
                    obsolete.unlink()
        except OSError:
            # Retention is retried on the next save. The vault is already committed.
            pass

    def close(self):
        self.db = None
        self._raw = b""
