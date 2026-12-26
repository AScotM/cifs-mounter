# CIFS Mounter 2.0.0

A lightweight Python 3 command-line utility for mounting, unmounting,
inspecting and generating fstab entries for SMB/CIFS shares on Linux.

Standard library only. Designed for Fedora and other systemd-based
Linux environments. No GUI, daemon or background polling.

## Installation

Fedora, Rocky Linux, AlmaLinux and compatible distributions:

```bash
sudo dnf install python3 cifs-utils util-linux
```

Run directly after extracting:

```bash
python3 main.py --help
python3 main.py --version
```

Optional system-wide installation (copy a reviewed version owned by root):

```bash
sudo install -m 0755 main.py /usr/local/bin/cifs-mounter
```

Replace `python3 main.py` with `cifs-mounter` in the examples if installed.

## Mount an SMB share

### Interactive authentication

```bash
sudo python3 main.py mount //server/share /mnt/shared --username smbuser
```

The password is requested through a non-echoing terminal prompt and written to
a temporary private credentials file, removed in normal cleanup (including
ordinary errors). Passwords are never passed as command-line options or
environment variables. A forced kill or system failure can leave a temporary
file behind; remove any abandoned private `cifs-mounter-*` directories after
checking they are not in use. The tool refuses to fall back to echoed input.

### Credentials file

For automation, create a **new** private file as root (do not overwrite an
existing credential file):

```bash
sudo install -m 0600 /dev/null /root/.cifs-credentials
sudoedit /root/.cifs-credentials
```

File format:

```ini
username=smbuser
password=REPLACE_WITH_PASSWORD
domain=WORKGROUP
```

The domain line is optional. Do not commit credentials to Git or pass
passwords as arguments. Protect the file, its parent directories and backups.
A credential file must be a regular, non-symlink file with no group/other
permissions; its absolute path cannot contain commas or control characters.
Use ordinary single-line values; newline-containing credentials are not
supported.

```bash
sudo python3 main.py mount //server/share /mnt/shared \
    --credentials-file /root/.cifs-credentials \
    --vers 3.1.1 --read-only
```

The mount point must be absolute, empty, not already mounted and free of
symlink components. A missing directory is created. The root directory is
refused. Mount/unmount require root; use a trusted, root-owned mount location.
Default mount flags are `nosuid,nodev,noexec` (data shares, not executable
shares). Normal kernel SMB dialect negotiation is used unless `--vers` is set;
explicit SMB1 is not supported. Use SMB encryption with `--extra-options seal`
when supported by the server.

## Status and inspection

No root access or mount helper installation is required:

```bash
python3 main.py status /mnt/shared
python3 main.py inspect /mnt/shared --json
```

These look up the exact absolute mount path in the current process's mount
namespace, using `/proc/self/mountinfo`. They report any filesystem at the
target, including CIFS/SMB3. Symlink aliases are not resolved. A missing mount
is a successful status query with `mounted: false`; an ambiguous stacked
mount is an error.

## Unmount

```bash
sudo python3 main.py unmount /mnt/shared --timeout 60
```

Only CIFS/SMB3 mounts are accepted. The mount ID is checked before invoking
`umount` and the target is inspected afterward. No force or lazy unmount
is performed. Stop applications using the share before unmounting.

## Generate an fstab entry

```bash
sudo python3 main.py fstab-entry //server/share /mnt/shared \
    --credentials-file /root/.cifs-credentials \
    --vers 3.1.1 --read-only --nofail --x-systemd-automount
```

The tool prints a line with escaped fstab fields, `_netdev` and
the requested systemd options. It never writes to `/etc/fstab`.
Review the entry before adding it manually. Do not use a temporary
interactive credentials file in fstab. If you edit fstab, reload systemd's
configuration before using the new generated mount units.

## Options and output

- `--uid`, `--gid`: local numeric ownership mapping.
- `--file-mode`, `--dir-mode`: octal modes.
- `--read-only`: request a read-only mount.
- `--vers`: default, 2.1, 3.0, 3.02, 3.1.1.
- `--extra-options`: constrained list; run `mount --help` for the supported
  keys. Options that override credentials or managed security settings are refused.
  Use `noperm` only if you understand that local permission enforcement changes.
- `--timeout`: helper subprocess timeout, 1–3600 seconds (default 60).
- `--json`: before or after a subcommand, with structured runtime errors.
  Argument-parser errors retain the normal argparse stderr format.

Exit codes: 0 success, 2 validation/helper failure or invalid CLI syntax,
3 OS error, 130 interrupted. A successful status command does not mean the
target is mounted; inspect the `mounted` field.

Helper diagnostics are intentionally not echoed to prevent credential
disclosure. If mounting fails, inspect the kernel journal locally:

```bash
sudo journalctl -k -n 100 --no-pager
```

A timeout or interrupted command does not guarantee that the kernel mount
operation has stopped. Inspect the mount state before retrying.

## Changes in 2.0

- Password command-line option removed. Interactive prompt or protected
  credential file replaces it.
- Fstab generation requires persistent credentials and uses escaped fields.
- JSON output no longer serializes raw config objects or credentials.
- Mount IDs, complete kernel field escape handling, and stacked mount refusal.
- CIFS-only unmount, mount/post-unmount verification and empty-target validation.
- Operation-specific dependencies, restricted mount options, trusted executable
  search paths, helper timeouts and read-only status without mount helpers.
- No dependency on an external Python package.

This is an administrative CLI, not a privilege-separation service.
Filesystem and mount state can still change between checks and privileged
operations. Use root-controlled paths, do not allow untrusted users to modify
them, and avoid competing mount/unmount operations. Credentials files are not
parsed or ownership-audited beyond file type and permissions; protect their
ownership and parent directories. The helper and kernel control the actual SMB
authentication, mount semantics and protocol behavior.

## Testing

```bash
python3 -m unittest -v
python3 -m py_compile main.py
```

The suite uses mocked helpers and synthetic mount records; no real mounts,
unmounts or SMB connections are performed. Validate against a dedicated
test share on your own Linux machine before production use.

## License

GNU General Public License version 3 or later. See LICENSE.
