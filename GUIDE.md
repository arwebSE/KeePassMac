# Using KeePassMac

[Download and installation](README.md#get-started) · [Report a problem](https://github.com/arwebSE/KeePassMac/issues)

## Open and lock databases

Press **⌘O** and select one or more KeePass files. Unlock each with its password
and, if needed, its key file. Each tab keeps its own search,
selection, and lock state. When you quit, KeePassMac remembers the file paths,
tab order, and selected tab. You’ll need to unlock each database again on launch.

| To do this | Press |
| --- | --- |
| Search titles, usernames, and websites in the active tab | ⌘F |
| Lock the active database | ⌘L |
| Lock every database | ⇧⌘L |
| Close the active tab | ⇧⌘W |
| Create a database | ⇧⌘N |

Databases open for editing by default. Select **Open read-only** before unlocking
to browse without changing a file. You can make that the default in **Settings**.

KeePassMac locks all databases when your Mac sleeps or your macOS session becomes
inactive. To lock them after five minutes of inactivity in the app, turn on
**Settings → Lock after 5 minutes of inactivity**. This option is off by default.

## Find a previous password

Select the entry, click **Entry History**, and choose a version by date.
Use the eye to reveal the old password or copy it directly. You can do this
without changing the current entry.

To bring back the entire version, choose **Restore Version…** and confirm.
This restores its fields, icon, and attachments. The version you replaced
stays in history. Restoring requires editing access.

KeePassMac clears a copied value after 30 seconds if it’s still on the clipboard.
Clipboard managers and Universal Clipboard may keep separate copies.

## View an attachment

Click a filename under **Attachments** in the current entry or a previous version.
KeePassMac previews images and PDFs up to 12 MiB and UTF-8 text up to 1 MiB in
memory. For larger files or other formats, use **Save As…** and choose a new name.

**Saved attachments are unencrypted copies.** Locking the database won’t remove
them. You can preview and export attachments in read-only mode.

## Find a database backup

Before saving changes to `Personal.kdbx`, KeePassMac saves the previous encrypted
file as `Personal.old.kdbx` in the same folder. Each save replaces that backup.

To keep more versions, go to **Settings → Backups per database** and choose
**3**, **5**, or **10**. Older copies go in a hidden folder beside the database,
such as `.Personal.kdbx.keepassmac-backups`. Press **⇧⌘.** in Finder to show
hidden files. Use the password and key file that were in effect when that
version was saved.

To inspect a backup, make a copy under a new name and open it read-only.
Keep a separate backup elsewhere in case you lose the whole folder.

## Use OneDrive

Click **OneDrive** in the status bar to see whether your database is available
on this Mac. For offline access, choose **Always Keep on This Device** in Finder.
Check OneDrive for upload progress before switching devices.

Edit a database on only one device at a time. If the file changes elsewhere,
KeePassMac stops the save. Let syncing finish, then lock and reopen the database
to load the latest copy before reapplying your edit.

## Check compatibility

KeePassMac opens KDBX 3 and 4 files with passwords and optional key files.
It doesn’t support hardware challenge-response, Touch ID, browser integration,
AutoFill, passkeys, or one-time code generation.

You can edit standard entry fields and icons. For group or attachment editing,
database merging, or restoring entries from the recycle bin, use another KeePass
client. KeePass field references display as written.

On a managed Mac, your organization may block apps that Apple hasn’t notarized.
If you can’t use **Open Anyway**, contact your administrator.

When reporting a problem, include your macOS version, the KeePassMac version
shown in Settings, and steps to reproduce it. Leave out real passwords, key
files, databases, and screenshots containing private information.
