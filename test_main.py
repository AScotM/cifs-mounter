# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests: never perform a real mount or unmount."""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main


def info(target, fstype="cifs", source="//server/share", mount_id=12):
    return main.MountInfo(mount_id, source, str(target), fstype, ("rw",))


class MountTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.target = self.directory / "shared folder"
        self.credentials = self.directory / "private credentials"
        self.credentials.write_text("username=test\npassword=dummy,comma\n")
        self.credentials.chmod(0o600)
        self.manager = main.CIFSManager()

    def config(self, **overrides):
        values = dict(share="//server/share", mount_point=self.target,
                      credentials_file=self.credentials)
        values.update(overrides)
        return main.CIFSConfig(**values)

    def test_mountinfo_escapes(self):
        record = r"12 1 0:80 / /mnt/a\040b\134c\011d\012e rw - cifs //server/share\040name rw,vers=3.1.1,password=unsafe"
        mount = main.parse_mountinfo(record)[0]
        self.assertEqual(mount.mount_point, "/mnt/a b\\c\td\ne")
        self.assertEqual(mount.source, "//server/share name")
        self.assertEqual(mount.mount_id, 12)
        self.assertIn("password=<redacted>", mount.options)

    def test_mountinfo_decode_once(self):
        self.assertEqual(main.decode_mount_field(r"\134040"), r"\040")

    def test_malformed_mountinfo(self):
        with self.assertRaises(main.CIFSError):
            main.parse_mountinfo("invalid")

    def test_stacked_mounts_refused(self):
        with patch.object(self.manager, "read_mounts", return_value=[
            info(self.target), info(self.target, mount_id=13)
        ]):
            with self.assertRaisesRegex(main.CIFSError, "stacked"):
                self.manager.get_mount_info(self.target)

    def test_fstab_escape(self):
        entry = main.build_fstab_entry(self.config(
            share="//server/shared folder", nofail=True, x_systemd_automount=True
        ))
        self.assertIn(r"//server/shared\040folder", entry)
        self.assertIn(r"shared\040folder cifs", entry)
        self.assertIn(r"private\040credentials", entry)
        self.assertIn("_netdev,nofail,x-systemd.automount", entry)
        self.assertNotIn("dummy", entry)

    def test_fstab_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main.main(["--json", "fstab-entry", "//server/share",
                              str(self.target), "--credentials-file", str(self.credentials)])
        data = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertTrue(data["ok"])
        self.assertIn("entry", data)
        self.assertNotIn("dummy", output.getvalue())

    def test_json_error_with_argument_list(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main.main(["fstab-entry", "//server", str(self.target),
                              "--credentials-file", str(self.credentials), "--json"])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(output.getvalue())["ok"])

    def test_public_credentials_refused(self):
        self.credentials.chmod(0o644)
        with self.assertRaisesRegex(main.CIFSError, "chmod 600"):
            main.validate_config(self.config())

    def test_credentials_symlink_refused(self):
        link = self.directory / "link"
        link.symlink_to(self.credentials)
        with self.assertRaises(main.CIFSError):
            main.validate_config(self.config(credentials_file=link))

    def test_no_interactive_credentials_in_fstab(self):
        with self.assertRaises(main.CIFSError):
            main.build_fstab_entry(self.config(credentials_file=None, username="test"))

    def test_option_restrictions(self):
        for options in ("rw", "password=secret", "credentials=/tmp/x",
                        "seal,seal", "soft,hard", "suid", "vers=1.0", "cache=bogus"):
            with self.subTest(options=options), self.assertRaises(main.CIFSError):
                main.validate_config(self.config(extra_options=options))
        options = main.build_options(self.config(read_only=True,
            extra_options="seal,cache=strict"), self.credentials)
        self.assertTrue({"nosuid", "nodev", "noexec", "ro", "seal", "cache=strict"} <= set(options))

    def test_invalid_config(self):
        for kwargs in ({"share": "//server"}, {"share": "//server/share/sub"},
                       {"uid": -1}, {"dir_mode": "888"}, {"vers": "1.0"},
                       {"nofail": True}, {"mount_point": Path("relative")}):
            with self.subTest(kwargs=kwargs), self.assertRaises(main.CIFSError):
                main.validate_config(self.config(**kwargs))

    def test_symlink_mount_target_refused(self):
        self.target.symlink_to(self.directory)
        with self.assertRaises(main.CIFSError):
            main.validate_action_target(self.target)

    @patch.object(main.CIFSManager, "require_root")
    def test_non_cifs_unmount_refused(self, root):
        with patch.object(self.manager, "get_mount_info", return_value=info(self.target, "ext4")), \
             patch.object(self.manager, "execute") as execute:
            with self.assertRaisesRegex(main.CIFSError, "non-CIFS"):
                self.manager.unmount(self.target)
            execute.assert_not_called()

    @patch.object(main.CIFSManager, "require_root")
    def test_changed_mount_refused(self, root):
        with patch.object(self.manager, "get_mount_info", side_effect=[
            info(self.target), info(self.target, mount_id=13)
        ]), patch.object(self.manager, "binary", return_value="/usr/bin/umount"), \
             patch.object(self.manager, "execute") as execute:
            with self.assertRaisesRegex(main.CIFSError, "changed"):
                self.manager.unmount(self.target)
            execute.assert_not_called()

    @patch.object(main.CIFSManager, "require_root")
    def test_unmount_verified(self, root):
        with patch.object(self.manager, "get_mount_info", side_effect=[
            info(self.target, "smb3"), info(self.target, "smb3"), None
        ]), patch.object(self.manager, "binary", return_value="/usr/bin/umount"), \
             patch.object(self.manager, "execute") as execute:
            self.manager.unmount(self.target)
            execute.assert_called_once_with(["/usr/bin/umount", "--", str(self.target)], "unmount")

    @patch.object(main.CIFSManager, "require_root")
    def test_mount_verified(self, root):
        with patch.object(self.manager, "get_mount_info", side_effect=[
            None, None, None, info(self.target)
        ]), patch.object(self.manager, "binary", return_value="/usr/sbin/mount.cifs"), \
             patch.object(self.manager, "execute") as execute:
            result = self.manager.mount(self.config())
            self.assertTrue(result.is_cifs)
            command = execute.call_args.args[0]
            self.assertNotIn("dummy", str(command))
            self.assertIn(f"credentials={self.credentials}", command[-1])

    @patch.object(main.CIFSManager, "require_root")
    def test_interactive_password_uses_private_temporary_file(self, root):
        used = []
        def check(command, action):
            path = Path(command[-1].split(",")[0].split("=", 1)[1])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertIn("password=dummy,comma", path.read_text())
            self.assertNotIn("dummy,comma", str(command))
            used.append(path)
        with patch.object(self.manager, "get_mount_info", side_effect=[
            None, None, None, info(self.target)
        ]), patch.object(self.manager, "binary", return_value="/usr/sbin/mount.cifs"), \
             patch.object(self.manager, "execute", side_effect=check), \
             patch.object(main, "prompt_password", return_value="dummy,comma"):
            self.manager.mount(self.config(credentials_file=None, username="test"))
        self.assertEqual(len(used), 1)
        self.assertFalse(used[0].exists())

    @patch.object(main.CIFSManager, "require_root")
    def test_nonempty_mountpoint_refused(self, root):
        self.target.mkdir()
        (self.target / "file").touch()
        with patch.object(self.manager, "get_mount_info", return_value=None), \
             patch.object(self.manager, "binary", return_value="/usr/sbin/mount.cifs"), \
             patch.object(self.manager, "execute") as execute:
            with self.assertRaisesRegex(main.CIFSError, "empty"):
                self.manager.mount(self.config())
            execute.assert_not_called()

    @patch.object(main.subprocess, "run")
    def test_timeout_handling(self, run):
        run.side_effect = subprocess.TimeoutExpired(["mount.cifs"], 60)
        with self.assertRaisesRegex(main.CIFSError, "timed out"):
            self.manager.execute(["mount.cifs"], "mount")
        self.assertEqual(run.call_args.kwargs["timeout"], 60)

    @patch.object(main.subprocess, "run")
    def test_helper_error_does_not_expose_raw_output(self, run):
        run.return_value = subprocess.CompletedProcess(["mount.cifs"], 32)
        with self.assertRaisesRegex(main.CIFSError, "status 32"):
            self.manager.execute(["mount.cifs"], "mount")
        self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_status_without_helpers(self):
        with patch.object(main.CIFSManager, "binary") as binary, \
             patch.object(main.CIFSManager, "get_mount_info", return_value=None), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main.main(["status", str(self.target), "--json"]), 0)
            self.assertFalse(json.loads(output.getvalue())["mount"]["mounted"])
            binary.assert_not_called()


if __name__ == "__main__":
    unittest.main()
