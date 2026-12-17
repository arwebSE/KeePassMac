"""Private, line-delimited JSON protocol over inherited stdin/stdout pipes.

No listener, socket, HTTP server, credential command-line arguments or log files.
Each opened database is an independent session. The native UI owns pipe handles.
"""

from __future__ import annotations

import base64
import json
import sys
import uuid

from keepassmac.vault import Vault, VaultError, generate_password


class Engine:
    def __init__(self):
        self.vaults = {}

    def dispatch(self, request):
        command = request["command"]
        if command == "ping":
            return {"version": "1.2.0", "protocol": 1}
        if command in ("open", "create"):
            if command == "create":
                vault = Vault.create(request["path"], request["password"])
            else:
                vault = Vault.open(
                    request["path"],
                    request.get("password", ""),
                    request.get("keyfile", ""),
                    request.get("read_only", True),
                )
            token = str(uuid.uuid4())
            self.vaults[token] = vault
            return {
                "session": token,
                "path": str(vault.path),
                "read_only": vault.read_only,
                "groups": self.groups(vault),
                "custom_icons": custom_icons(vault),
            }
        if command == "generate":
            return {"password": generate_password()}
        if command == "close_all":
            for vault in self.vaults.values():
                vault.close()
            self.vaults.clear()
            return {}
        session = request.get("session")
        if session not in self.vaults:
            raise VaultError("This vault is locked. Unlock it to continue.")
        vault = self.vaults[session]
        if command == "close":
            self.vaults.pop(session).close()
            return {}
        if command == "list":
            return {
                "entries": [
                    {
                        "id": str(entry.uuid),
                        "title": entry.title or "Untitled",
                        "username": entry.username or "",
                        "url": entry.url or "",
                        "group": entry.group.name or "General",
                        "icon": icon_reference(entry),
                    }
                    for entry in vault.entries(request.get("query", ""), request.get("group", ""))
                ]
            }
        if command == "restore":
            return {
                "entry": vault.restore_version(
                    request["entry"], request["version"], request.get("backup_count", 1)
                )
            }
        if command == "history":
            versions = []
            for i, item in enumerate(vault.entry(request["entry"]).history):
                try:
                    modified = item.mtime
                except (ValueError, OverflowError):
                    modified = None
                versions.append(
                    {
                        "id": i,
                        "title": item.title or "Untitled",
                        "modified": modified.timestamp() if modified else None,
                    }
                )
            return {"versions": versions[::-1]}
        if command in ("detail", "attachment", "export_attachment"):
            current = vault.entry(request["entry"])
            entry = vault.version(current, request["version"]) if "version" in request else current
            if command == "export_attachment":
                vault.export_attachment(entry, request["index"], request["destination"])
                return {}
            if command == "attachment":
                data = bytearray()
                for chunk in vault.attachment_chunks(entry, request["index"]):
                    if len(data) + len(chunk) > 12 * 1024 * 1024:
                        return {"tooLarge": True}
                    data.extend(chunk)
                return {"data": base64.b64encode(data).decode("ascii")}
            return {
                "id": str(entry.uuid),
                "title": entry.title or "Untitled",
                "username": entry.username or "",
                "password": entry.password or "",
                "url": entry.url or "",
                "notes": entry.notes or "",
                "group": entry.group.name or "General",
                "custom": {key: value or "" for key, value in entry.custom_properties.items()},
                "icon": icon_reference(entry),
                "history": len(entry._element.findall("History/Entry")),
                "attachments": [
                    {"id": i, "name": item.findtext("Key") or "Attachment"}
                    for i, item in enumerate(entry._element.findall("Binary"))
                ],
            }
        if command == "save":
            icon = request.get("icon")
            entry_id = vault.save_entry(
                request.get("entry"),
                request["fields"],
                request.get("group", ""),
                icon,
                backup_count=request.get("backup_count", 1),
            )
            result = {"entry": entry_id}
            if icon is not None:
                result["icon"] = icon_reference(vault.entry(entry_id))
            return result
        if command == "trash":
            vault.recycle_entry(request["entry"], backup_count=request.get("backup_count", 1))
            return {}
        raise VaultError("This command is not supported.")

    def groups(self, vault):
        result = []
        recycle = vault.db.recyclebin_group

        def visit(group, depth):
            if recycle is not None and group.uuid == recycle.uuid:
                return
            result.append(
                {
                    "id": str(group.uuid),
                    "name": group.name or "Untitled",
                    "depth": depth,
                    "icon": icon_reference(group),
                }
            )
            for child in group.subgroups:
                visit(child, depth + 1)

        for group in vault.db.root_group.subgroups:
            visit(group, 0)
        return result


def icon_reference(item):
    """PyKeePass exposes IconID directly and CustomIconUUID via the underlying XML."""
    try:
        builtin = int(item.icon)
    except (TypeError, ValueError):
        builtin = None
    custom = item._get_subelement_text("CustomIconUUID") or ""
    return {"builtin": builtin, "custom": "".join(custom.split()) or None}


def custom_icons(vault):
    result = {}
    remaining = 8 * 1024 * 1024
    for icon in vault.db.tree.findall("./Meta/CustomIcons/Icon"):
        key = "".join((icon.findtext("UUID") or "").split())
        encoded = icon.findtext("Data") or ""
        if not key or key in result or not 0 < len(encoded) <= min(350_000, remaining):
            continue
        result[key] = "".join(encoded.split())
        remaining -= len(encoded)
    return result


def main():
    engine = Engine()
    for line in sys.stdin:
        request = None
        try:
            request = json.loads(line)
            response = {"id": request["id"], "result": engine.dispatch(request)}
        except Exception as error:
            response = {
                "id": request.get("id") if isinstance(request, dict) else None,
                "error": str(error)
                if isinstance(error, VaultError)
                else "The operation failed. Check file permissions, available disk space and "
                "whether the vault is fully downloaded. No edit was committed by this operation.",
            }
        sys.stdout.write(json.dumps(response, ensure_ascii=True) + "\n")
        sys.stdout.flush()
        # Do not retain the most recent request/response (possibly credentials) in loop locals.
        request = response = line = None
    engine.dispatch({"command": "close_all"})


if __name__ == "__main__":
    main()
