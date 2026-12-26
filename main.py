#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CIFS mount administration for Linux. Standard library only."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


VERSION = "2.0.0"
CIFS_TYPES = {"cifs", "smb3"}
MOUNTINFO = Path("/proc/self/mountinfo")
ESCAPES = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}
SECRET_KEYS = {"password", "pass", "password2", "pass2", "passwd",
               "credentials", "cred"}


class CIFSError(Exception):
    """Expected validation, mount, or inspection error."""


@dataclass(frozen=True)
class CIFSConfig:
    share: str
    mount_point: Path
    username: Optional[str] = None
    domain: Optional[str] = None
    credentials_file: Optional[Path] = None
    uid: Optional[int] = None
    gid: Optional[int] = None
    file_mode: Optional[str] = None
    dir_mode: Optional[str] = None
    vers: Optional[str] = None
    read_only: bool = False
    extra_options: Optional[str] = None
    nofail: bool = False
    x_systemd_automount: bool = False


@dataclass(frozen=True)
class MountInfo:
    mount_id: int
    source: str
    mount_point: str
    fstype: str
    options: tuple[str, ...]

    @property
    def is_cifs(self) -> bool:
        return self.fstype in CIFS_TYPES


def decode_mount_field(value: str) -> str:
    """Decode kernel escape sequences exactly once."""
    return re.sub(r"\\(040|011|012|134)", lambda m: ESCAPES[m.group(1)], value)


def escape_fstab(value: str) -> str:
    """Escape whitespace and backslashes in a single fstab field."""
    return (value.replace("\\", r"\134").replace(" ", r"\040")
            .replace("\t", r"\011").replace("\n", r"\012"))


def redact_options(options: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(
        opt.partition("=")[0] + "=<redacted>"
        if opt.partition("=")[0].lower() in SECRET_KEYS and "=" in opt
        else opt
        for opt in options
    )


def parse_mountinfo(text: str) -> list[MountInfo]:
    mounts = []
    for line in text.split("\n"):
        if not line:
            continue
        # Field separator is explicitly " - "; optional fields vary in number.
        before, sep, after = line.partition(" - ")
        fields = before.split()
        tail = after.split()
        if not sep or len(fields) < 6 or len(tail) < 3:
            raise CIFSError("malformed mountinfo record")
        try:
            mount_id = int(fields[0])
        except ValueError as exc:
            raise CIFSError("invalid mount ID in mountinfo") from exc
        options = tuple(dict.fromkeys(fields[5].split(",") + tail[2].split(",")))
        mounts.append(MountInfo(
            mount_id, decode_mount_field(tail[1]),
            decode_mount_field(fields[4]), tail[0], redact_options(options)
        ))
    return mounts


def absolute_target(path: Path) -> Path:
    if not path.is_absolute():
        raise CIFSError("mount point must be an absolute path")
    if any(ord(char) < 32 or ord(char) == 127 for char in str(path)):
        raise CIFSError("mount point contains a control character")
    # Reject parent components rather than silently changing the requested target.
    if ".." in path.parts:
        raise CIFSError("mount point must not contain '..'")
    return Path(os.path.normpath(path))


def validate_action_target(path: Path) -> Path:
    target = absolute_target(path)
    if target == Path("/"):
        raise CIFSError("refusing to mount or unmount the root directory")
    # Detect symlink components without following them.
    for component in (*reversed(target.parents), target):
        if component.is_symlink():
            raise CIFSError("mount point must not contain symlink components")
    return target


def validate_share(share: str) -> None:
    # Limit the interface to an explicit //server/share, not a subdirectory.
    if not re.fullmatch(r"//[^/\\\s,]+/[^/\\,]+", share):
        raise CIFSError("share must have the form //server/share")
    if any(ord(char) < 32 or ord(char) == 127 for char in share):
        raise CIFSError("share contains a control character")


def validate_credentials(path: Path) -> Path:
    if not path.is_absolute():
        raise CIFSError("credentials file must be an absolute path")
    if "," in str(path) or any(ord(char) < 32 or ord(char) == 127 for char in str(path)):
        raise CIFSError("credentials file path contains an unsupported character")
    try:
        # lstat rejects a symlink at the final path component.
        info = path.lstat()
    except OSError as exc:
        raise CIFSError("cannot access credentials file") from exc
    if not stat.S_ISREG(info.st_mode):
        raise CIFSError("credentials path must be a regular, non-symlink file")
    if info.st_mode & 0o077:
        raise CIFSError("credentials file must not be accessible to group or others (chmod 600)")
    return path


# Advanced options are deliberately limited so credentials, ro, mount targets,
# privilege options and authentication settings cannot be overridden.
EXTRA_FLAGS = {"seal", "sign", "soft", "hard", "serverino", "noserverino",
               "noperm", "noexec", "nosuid", "nodev", "nobrl"}
EXTRA_VALUES = {
    "cache": r"(?:none|strict|loose)",
    "actimeo": r"[0-9]{1,6}",
    "iocharset": r"[A-Za-z0-9_-]+",
    "rsize": r"[0-9]{1,9}",
    "wsize": r"[0-9]{1,9}",
}
CONFLICTING_FLAGS = ({"soft", "hard"}, {"serverino", "noserverino"})


def parse_extra_options(value: Optional[str]) -> list[str]:
    if not value:
        return []
    result = []
    seen = set()
    for raw in value.split(","):
        option = raw.strip()
        key, equals, setting = option.partition("=")
        if key in seen:
            raise CIFSError("duplicate extra option")
        if not equals and key in EXTRA_FLAGS:
            pass
        elif equals and key in EXTRA_VALUES and re.fullmatch(EXTRA_VALUES[key], setting):
            pass
        else:
            raise CIFSError("unsupported extra option; use --help for supported options")
        seen.add(key)
        result.append(option)
    if any(pair <= seen for pair in CONFLICTING_FLAGS):
        raise CIFSError("conflicting extra options")
    return result


def validate_config(config: CIFSConfig, *, fstab: bool = False) -> None:
    validate_share(config.share)
    target = absolute_target(config.mount_point)
    if target == Path("/"):
        raise CIFSError("refusing to use / as a mount point")
    if config.credentials_file:
        if config.username is not None or config.domain is not None:
            raise CIFSError("choose either --credentials-file or --username/--domain")
        validate_credentials(config.credentials_file)
    elif fstab:
        raise CIFSError("fstab generation requires --credentials-file")
    elif not config.username:
        raise CIFSError("use --credentials-file or --username (interactive prompt)")
    for value in (config.username, config.domain):
        if value is not None and (not value or any(ord(c) < 32 or ord(c) == 127 for c in value)):
            raise CIFSError("invalid username or domain")
    for value in (config.uid, config.gid):
        if value is not None and not 0 <= value <= 4294967294:
            raise CIFSError("UID/GID must be a valid nonnegative Linux ID")
    for value in (config.file_mode, config.dir_mode):
        if value is not None and not re.fullmatch(r"0?[0-7]{3}", value):
            raise CIFSError("file and directory modes must be three octal digits, optionally prefixed by 0")
    if config.vers is not None and config.vers not in {"2.1", "3.0", "3.02", "3.1.1", "default"}:
        raise CIFSError("unsupported SMB dialect; SMB1 is not permitted")
    if not fstab and (config.nofail or config.x_systemd_automount):
        raise CIFSError("--nofail and --x-systemd-automount are only for fstab-entry")
    parse_extra_options(config.extra_options)


def build_options(config: CIFSConfig, credential_path: Path, *, fstab: bool = False) -> list[str]:
    options = [f"credentials={credential_path}", "nosuid", "nodev", "noexec"]
    for key in ("uid", "gid", "file_mode", "dir_mode", "vers"):
        value = getattr(config, key)
        if value is not None:
            options.append(f"{key}={value}")
    if config.read_only:
        options.append("ro")
    if fstab:
        options.append("_netdev")
        if config.nofail:
            options.append("nofail")
        if config.x_systemd_automount:
            options.append("x-systemd.automount")
    options.extend(parse_extra_options(config.extra_options))
    return list(dict.fromkeys(options))


def prompt_password() -> str:
    # getpass can fall back to echoed input on noninteractive streams; refuse it.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("SMB password: ")
    except (getpass.GetPassWarning, EOFError) as exc:
        raise CIFSError("interactive password input unavailable; use --credentials-file") from exc
    if any(ord(c) < 32 or ord(c) == 127 for c in password):
        raise CIFSError("password contains an unsupported control character")
    return password


def build_fstab_entry(config: CIFSConfig) -> str:
    validate_config(config, fstab=True)
    assert config.credentials_file is not None
    options = build_options(config, config.credentials_file, fstab=True)
    return " ".join((escape_fstab(config.share),
                     escape_fstab(str(config.mount_point)), "cifs",
                     escape_fstab(",".join(options)), "0", "0"))


class CIFSManager:
    def __init__(self, timeout: int = 60) -> None:
        self.timeout = timeout

    def read_mounts(self) -> list[MountInfo]:
        try:
            return parse_mountinfo(MOUNTINFO.read_text(encoding="utf-8", errors="surrogateescape"))
        except OSError as exc:
            raise CIFSError("failed to read /proc/self/mountinfo") from exc

    def get_mount_info(self, mount_point: Path) -> Optional[MountInfo]:
        target = str(absolute_target(mount_point))
        matches = [item for item in self.read_mounts() if item.mount_point == target]
        if len(matches) > 1:
            raise CIFSError("multiple stacked mounts at target; refusing ambiguous operation")
        return matches[0] if matches else None

    @staticmethod
    def require_root() -> None:
        if os.geteuid() != 0:
            raise CIFSError("mount and unmount require root privileges (use sudo)")

    @staticmethod
    def binary(name: str) -> str:
        # Never use an inherited, user-controlled PATH for privileged commands.
        found = shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")
        if not found:
            raise CIFSError(f"{name} not found; install cifs-utils and util-linux")
        return found

    def execute(self, command: list[str], action: str) -> None:
        try:
            result = subprocess.run(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=self.timeout, check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
            )
        except subprocess.TimeoutExpired as exc:
            raise CIFSError(f"{action} timed out; inspect the mount state before retrying") from exc
        except OSError as exc:
            raise CIFSError(f"could not execute {action} helper") from exc
        if result.returncode:
            # Raw helper diagnostics can expose authentication data.
            raise CIFSError(f"{action} helper exited with status {result.returncode}; inspect the kernel journal")

    def mount(self, config: CIFSConfig) -> MountInfo:
        validate_config(config)
        self.require_root()
        target = validate_action_target(config.mount_point)
        helper = self.binary("mount.cifs")
        if self.get_mount_info(target):
            raise CIFSError("mount point is already mounted")
        target.mkdir(parents=True, exist_ok=True)
        if not target.is_dir() or any(target.iterdir()):
            raise CIFSError("mount point must be an empty directory")
        # Repeat detection after filesystem changes.
        validate_action_target(target)
        if self.get_mount_info(target):
            raise CIFSError("mount point became mounted during validation")

        def perform(credential_path: Path) -> None:
            validate_action_target(target)
            if self.get_mount_info(target) or not target.is_dir() or any(target.iterdir()):
                raise CIFSError("mount target changed during validation")
            validate_credentials(credential_path)
            options = build_options(config, credential_path)
            self.execute([helper, config.share, str(target), "-o", ",".join(options)], "mount")

        if config.credentials_file:
            perform(config.credentials_file)
        else:
            # TemporaryDirectory is private (0700); file is opened 0600.
            # No password in argv, environment, JSON or fstab.
            password = prompt_password()
            with tempfile.TemporaryDirectory(prefix="cifs-mounter-") as directory:
                credential_path = Path(directory) / "credentials"
                fd = os.open(credential_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(f"username={config.username}\npassword={password}\n")
                    if config.domain:
                        handle.write(f"domain={config.domain}\n")
                perform(credential_path)

        info = self.get_mount_info(target)
        if not info or not info.is_cifs or info.source.casefold() != config.share.casefold():
            raise CIFSError("mount helper succeeded but expected CIFS source was not verified; inspect manually")
        return info

    def unmount(self, mount_point: Path) -> None:
        self.require_root()
        target = validate_action_target(mount_point)
        info = self.get_mount_info(target)
        if not info:
            raise CIFSError("mount point is not mounted")
        if not info.is_cifs:
            raise CIFSError("refusing to unmount a non-CIFS filesystem")
        helper = self.binary("umount")
        # Refuse if mount identity changes between checks.
        current = self.get_mount_info(target)
        if not current or current.mount_id != info.mount_id or not current.is_cifs:
            raise CIFSError("mount changed during validation")
        self.execute([helper, "--", str(target)], "unmount")
        if self.get_mount_info(target):
            raise CIFSError("unmount helper succeeded but the target remains mounted")


def mount_info_to_dict(info: Optional[MountInfo]) -> dict:
    if info is None:
        return {"mounted": False, "source": None, "mount_point": None,
                "fstype": None, "options": [], "mount_id": None}
    return {"mounted": True, "source": info.source, "mount_point": info.mount_point,
            "fstype": info.fstype, "options": list(info.options), "mount_id": info.mount_id}


def print_status(info: Optional[MountInfo]) -> None:
    if info is None:
        print("not mounted")
        return
    print(f"mounted      : yes\nsource       : {info.source}\n"
          f"mount_point  : {info.mount_point}\nfstype       : {info.fstype}\n"
          f"mount ID     : {info.mount_id}\noptions      :")
    for option in info.options:
        print(f"  {option}")


def add_config_arguments(parser: argparse.ArgumentParser, *, fstab: bool) -> None:
    parser.add_argument("share", help="//server/share")
    parser.add_argument("mount_point", type=Path, help="absolute local directory")
    authentication = parser.add_mutually_exclusive_group(required=True)
    authentication.add_argument("--credentials-file", type=Path, help="private credentials file")
    if not fstab:
        authentication.add_argument("--username", help="prompt securely for password")
        parser.add_argument("--domain")
    parser.add_argument("--uid", type=int)
    parser.add_argument("--gid", type=int)
    parser.add_argument("--file-mode")
    parser.add_argument("--dir-mode")
    parser.add_argument("--vers", choices=["default", "2.1", "3.0", "3.02", "3.1.1"])
    parser.add_argument("--read-only", action="store_true")
    parser.add_argument("--extra-options", help="comma-separated: " +
                        ", ".join(sorted(EXTRA_FLAGS)) + "; cache=, actimeo=, iocharset=, rsize=, wsize=")
    if fstab:
        parser.add_argument("--nofail", action="store_true")
        parser.add_argument("--x-systemd-automount", action="store_true")


def timeout_value(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be an integer") from exc
    if not 1 <= number <= 3600:
        raise argparse.ArgumentTypeError("timeout must be between 1 and 3600 seconds")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cifs-mounter", description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    commands = parser.add_subparsers(dest="command", required=True)

    for name in ("mount", "unmount", "status", "inspect", "fstab-entry"):
        command = commands.add_parser(name)
        command.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        if name in {"mount", "fstab-entry"}:
            add_config_arguments(command, fstab=name == "fstab-entry")
        else:
            command.add_argument("mount_point", type=Path)
        if name in {"mount", "unmount"}:
            command.add_argument("--timeout", type=timeout_value, default=60)
    return parser


def config_from_args(args: argparse.Namespace) -> CIFSConfig:
    return CIFSConfig(**{name: getattr(args, name) for name in CIFSConfig.__dataclass_fields__
                        if hasattr(args, name)})


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    manager = CIFSManager(getattr(args, "timeout", 60))
    result = {"ok": True, "action": args.command}

    try:
        if args.command == "mount":
            info = manager.mount(config_from_args(args))
            result["mount"] = mount_info_to_dict(info)
            if not args.json:
                print_status(info)
        elif args.command == "unmount":
            manager.unmount(args.mount_point)
            result["mount_point"] = str(args.mount_point)
            if not args.json:
                print(f"unmounted {args.mount_point}")
        elif args.command in {"status", "inspect"}:
            info = manager.get_mount_info(args.mount_point)
            result["mount"] = mount_info_to_dict(info)
            if args.command == "inspect":
                result["is_cifs"] = bool(info and info.is_cifs)
            if not args.json:
                print_status(info)
                if args.command == "inspect":
                    print(f"is_cifs      : {'yes' if result['is_cifs'] else 'no'}")
        elif args.command == "fstab-entry":
            entry = build_fstab_entry(config_from_args(args))
            result["entry"] = entry
            if not args.json:
                print(entry)

        if args.json:
            print(json.dumps(result, indent=2))
        return 0
    except (CIFSError, OSError, KeyboardInterrupt) as exc:
        if isinstance(exc, KeyboardInterrupt):
            message, code = "interrupted; inspect mount state before retrying", 130
        elif isinstance(exc, CIFSError):
            message, code = str(exc), 2
        else:
            message, code = "OS error: " + (exc.strerror or type(exc).__name__), 3
        if args.json:
            print(json.dumps({"ok": False, "action": args.command, "error": message}))
        else:
            print(f"error: {message}", file=sys.stderr)
        return code


if __name__ == "__main__":
    raise SystemExit(main())
