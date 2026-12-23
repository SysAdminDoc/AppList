import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import struct
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from applist import bundles, exports
from applist.cli import run_cli
from applist.bundles import validate_restore_bundle, write_manifest
from applist.exports import write_powershell_export, write_restore_bundle_export
from applist.models import Application

APPS = [
    Application(name="Alpha", version="1.0", winget_id="Acme.Alpha"),
    Application(name="Alpha for me", version="1.0", winget_id="acme.alpha", architecture="User"),
    Application(name="Store Tool", winget_id="9NBLGGH4NNS1", app_type="Store App"),
    Application(name="requests", version="2.32.3", app_type="Python Package"),
    Application(name="git", version="2.45.0", app_type="Chocolatey", winget_id="Git.Git"),
    Application(name=f"By hand {chr(0xE9)}{chr(0x4E2D)}", version="3.0"),
]


class BundleCase(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp = Path(self._temporary.name)
        self.folder = self.tmp / "bundle"
        write_restore_bundle_export(APPS, str(self.folder))

    def errors(self, path=None):
        report = validate_restore_bundle(str(path or self.folder))
        self.assertEqual(report["valid"], not report["errors"])
        return "\n".join(report["errors"])

    def manifest_with_hash(self, value):
        manifest = json.loads((self.folder / "manifest.json").read_text(encoding="utf-8"))
        manifest["files"]["manifest"]["sha256"] = value
        return json.dumps(manifest).encode("ascii")

    def zipped(self, change=None):
        """Zip the bundle folder, letting change(archive) add members."""
        path = self.tmp / "changed.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in self.folder.iterdir():
                archive.write(file, file.name)
            if change:
                change(archive)
        return path


class ManifestTests(BundleCase):
    def test_manifest_describes_every_file_including_itself(self):
        raw = (self.folder / "manifest.json").read_bytes()
        manifest = json.loads(raw)
        files = {entry["path"]: entry for entry in manifest["files"].values()}

        self.assertEqual(sorted(files), sorted(path.name for path in self.folder.iterdir()))
        for name, entry in files.items():
            content = (self.folder / name).read_bytes()
            if name == "manifest.json":
                content = content.replace(entry["sha256"].encode(), b"0" * 64)
            with self.subTest(name=name):
                self.assertEqual(entry["size"], len(content))
                self.assertEqual(entry["sha256"], hashlib.sha256(content).hexdigest())

    def test_each_app_comes_back_one_way(self):
        manifest = json.loads((self.folder / "manifest.json").read_text(encoding="utf-8"))

        self.assertEqual(
            manifest["coverage"], {"by_hand": 1, "chocolatey": 1, "msstore": 1, "pip": 1, "winget": 2}
        )
        # git came from Chocolatey, so winget must not install a second copy.
        self.assertNotIn("Git.Git", (self.folder / "winget-packages.json").read_text(encoding="utf-8"))
        self.assertIn('id="git"', (self.folder / "packages.config").read_text(encoding="utf-8"))

    def test_a_program_chocolatey_installed_is_left_to_chocolatey(self):
        def program(name, **fields):
            return Application(name=name, version="9.9", source="HKLM64", **fields)

        both = [
            program("Contoso Tool", winget_id="Contoso.Tool", chocolatey_id="contosotool"),
            Application(name="contosotool", version="1.0", source="Chocolatey", app_type="Chocolatey"),
            program("Contoso Other", winget_id="Contoso.Other"),
        ]
        # With a filter on, the package's own row may not be in the bundle.
        for apps, choco in ((both, {"contosotool": "1.0"}), ((both[0], both[2]), {"contosotool": None})):
            with self.subTest(rows=len(apps)):
                manifest = write_restore_bundle_export(list(apps), str(self.folder), overwrite=True)

                winget_file = json.loads((self.folder / "winget-packages.json").read_text(encoding="utf-8"))
                self.assertEqual(
                    [package["PackageIdentifier"] for package in winget_file["Sources"][0]["Packages"]],
                    ["Contoso.Other"],
                )
                found = ET.parse(self.folder / "packages.config").getroot().iter("package")
                self.assertEqual({package.get("id"): package.get("version") for package in found}, choco)
                self.assertEqual(manifest["coverage"], {"chocolatey": len(apps) - 1, "winget": 1})
                self.assertEqual(self.errors(), "")

                script = self.tmp / "install.ps1"
                write_powershell_export(list(apps), str(script))
                text = script.read_text(encoding="utf-8-sig")
                self.assertEqual(text.count("choco install 'contosotool'"), 1)
                self.assertNotIn("Contoso.Tool'", text)

    def test_a_name_that_redaction_breaks_is_listed_for_a_person(self):
        names = {"USERNAME": "rich", "USERPROFILE": "C:\\Users\\rich", "COMPUTERNAME": "PC-1"}
        apps = [
            Application(name="rich", version="14.0", app_type="Python Package"),
            Application(name="requests", version="2.32.3", app_type="Python Package"),
            Application(name="richtool", version="1.0", app_type="Chocolatey"),
            Application(name="Editor", winget_id="Rich.Editor", chocolatey_id="richtool"),
        ]
        with mock.patch.dict("os.environ", names):
            manifest = write_restore_bundle_export(apps, str(self.folder), overwrite=True, redacted=True)

        self.assertEqual(manifest["coverage"], {"by_hand": 3, "pip": 1})
        lines = (self.folder / "requirements.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual([line for line in lines if not line.startswith("#")], ["requests==2.32.3"])
        self.assertFalse((self.folder / "packages.config").exists())
        self.assertEqual(self.errors(), "")

    def test_the_old_bundle_survives_when_the_folder_comes_back_mid_swap(self):
        (self.folder / "mine.txt").write_text("old", encoding="utf-8")
        real_replace = os.replace

        def replace(source, target):
            real_replace(source, target)
            if Path(source) == self.folder:  # as a sync client can do
                self.folder.mkdir()
                (self.folder / "sync.tmp").write_text("x", encoding="utf-8")

        with mock.patch.object(exports.os, "replace", replace), self.assertRaises(OSError) as caught:
            write_restore_bundle_export(APPS, str(self.folder), overwrite=True)

        kept = Path(str(caught.exception).split("is safe in ")[1].rstrip("."))
        self.assertEqual((kept / "mine.txt").read_text(encoding="utf-8"), "old")
        self.assertEqual(sorted(path.name for path in self.tmp.iterdir()), sorted(["bundle", kept.parent.name]))

    def test_replacing_a_folder_leaves_nothing_else_behind(self):
        write_restore_bundle_export(APPS, str(self.folder), overwrite=True)

        self.assertEqual([path.name for path in self.tmp.iterdir()], ["bundle"])

    def test_untouched_bundles_are_valid(self):
        write_restore_bundle_export(APPS, str(self.tmp / "plain.zip"))
        write_restore_bundle_export(APPS, str(self.tmp / "redacted.zip"), redacted=True)
        write_restore_bundle_export([Application(name="Only by hand")], str(self.tmp / "manual"))

        for path in (self.folder, self.zipped(), *(self.tmp / n for n in ("plain.zip", "redacted.zip", "manual"))):
            with self.subTest(path=path.name):
                self.assertEqual(self.errors(path), "")

    def test_failed_overwrite_keeps_the_old_bundle(self):
        before = {path.name: path.read_bytes() for path in self.folder.iterdir()}
        for name in ("shutil.copytree", "os.replace"):
            real = getattr(exports.os if name.startswith("os") else shutil, name.split(".")[1])

            def fail_on_new(source, *args):
                if Path(source).name == "new" or name == "shutil.copytree":
                    raise OSError("disk full")
                return real(source, *args)

            with self.subTest(step=name), mock.patch(f"applist.exports.{name}", side_effect=fail_on_new):
                with self.assertRaises(OSError):
                    write_restore_bundle_export([Application(name="New")], str(self.folder), overwrite=True)
            self.assertEqual({path.name: path.read_bytes() for path in self.folder.iterdir()}, before)
            self.assertEqual([path.name for path in self.tmp.iterdir()], ["bundle"])


class TamperTests(BundleCase):
    def test_a_change_to_any_file_is_reported_by_name(self):
        for path in sorted(self.folder.iterdir()):
            original = path.read_bytes()
            changed = original.replace(b"2.0", b"2.1", 1) if path.name == "manifest.json" else original + b"\n"
            path.write_bytes(changed)
            with self.subTest(name=path.name):
                self.assertNotEqual(changed, original)
                self.assertIn(f"{path.name} was changed or damaged", self.errors())
            path.write_bytes(original)
        self.assertEqual(self.errors(), "")

    def test_a_manifest_that_lies_about_itself_or_a_size_is_reported(self):
        path = self.folder / "manifest.json"
        original = path.read_text(encoding="utf-8")
        for key, expected in (("manifest", "manifest.json doesn't list itself"), ("winget", "winget-packages.json was changed")):
            manifest = json.loads(original)
            if key == "manifest":
                del manifest["files"][key]
            else:
                manifest["files"][key]["size"] += 1
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.subTest(key=key):
                self.assertIn(expected, self.errors())

    def test_extra_and_missing_files_are_reported(self):
        (self.folder / "install.exe").write_bytes(b"MZ")
        (self.folder / "more").mkdir()
        (self.folder / "more" / "notes.txt").write_text("hi", encoding="utf-8")
        (self.folder / "report.md").unlink()

        errors = self.errors()

        self.assertIn("install.exe isn't part of this bundle", errors)
        self.assertIn("more/notes.txt isn't part of this bundle", errors)
        self.assertIn("'report.md' but file is missing", errors)

    def test_restore_files_must_match_the_inventory_even_with_fresh_checksums(self):
        winget = self.folder / "winget-packages.json"
        winget.write_text(winget.read_text(encoding="utf-8").replace("Acme.Alpha", "Evil.Alpha"), encoding="utf-8")
        pip = self.folder / "requirements.txt"
        pip.write_text(pip.read_text(encoding="utf-8") + "evil==1.0\n", encoding="utf-8")
        choco = self.folder / "packages.config"
        choco.write_text("<packages />", encoding="utf-8")
        manifest = json.loads((self.folder / "manifest.json").read_text(encoding="utf-8"))
        files = {key: entry["path"] for key, entry in manifest["files"].items() if key != "manifest"}
        manifest["coverage"] = {"winget": 6}
        manifest["application_count"] = 7
        write_manifest(self.folder, manifest, files)

        errors = self.errors()

        self.assertNotIn("changed or damaged", errors)
        self.assertIn("winget-packages.json leaves out 1 apps compared with applist.json: acme.alpha", errors)
        self.assertIn("winget-packages.json adds 1 apps compared with applist.json: evil.alpha", errors)
        self.assertIn("requirements.txt adds 1 apps compared with applist.json: evil", errors)
        self.assertIn("packages.config leaves out 1 apps compared with applist.json: git", errors)
        self.assertIn("counts the apps it can restore differently", errors)
        self.assertIn("says 7 apps, but applist.json holds 6", errors)

    def test_zip_members_that_could_escape_are_rejected(self):
        names = [
            "../evil.txt", "..\\evil.txt", "a/../../evil.txt", "/evil.txt", "C:/evil.txt", "C:evil.txt",
            "report.md:hidden", "NUL.txt", "com1", "evil.txt.", "a//evil.txt", "\\\\server\\share\\evil.txt",
        ]
        for name in names:
            def add(archive):
                info = zipfile.ZipInfo("placeholder")
                info.filename = name
                archive.writestr(info, "x")

            with self.subTest(name=name):
                self.assertIn(f"Unsafe file name in the zip: {name!r}", self.errors(self.zipped(add)))

    def test_duplicate_linked_and_oversized_zip_members_are_rejected(self):
        def duplicate(archive):
            with contextlib.suppress(UserWarning):
                archive.writestr("REPORT.md", "second copy")

        def link(archive):
            info = zipfile.ZipInfo("link")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "C:/Windows")

        self.assertIn("The zip holds REPORT.md more than once", self.errors(self.zipped(duplicate)))
        self.assertIn("link is a link, not a file", self.errors(self.zipped(link)))
        with mock.patch.object(bundles, "MAX_FILE_BYTES", 1000):
            self.assertIn("applist.json is too large", self.errors(self.zipped()))
            self.assertIn("applist.json is too large", self.errors())
        with mock.patch.object(bundles, "MAX_BUNDLE_BYTES", 5000):
            self.assertIn("is too large", self.errors(self.zipped()))

    def test_encrypted_and_corrupt_zip_members_are_reported(self):
        data = bytearray(self.zipped().read_bytes())
        encrypted = bytearray(data)
        for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            encrypted[encrypted.index(signature) + offset] |= 1
        path = self.tmp / "patched.zip"
        path.write_bytes(encrypted)
        self.assertIn("can't be read from the zip", self.errors(path))

        first_data = data.index(b"PK\x03\x04") + 30 + data[26]
        data[first_data + 20] ^= 0xFF
        path.write_bytes(data)
        self.assertIn("can't be read from the zip", self.errors(path))

    def test_a_second_name_in_a_zip_is_rejected(self):
        """Some programs extract under the name in this field instead of the one everyone sees."""
        name = "../../Startup/evil.bat".encode()

        def add(archive):
            info = zipfile.ZipInfo("notes.txt")
            body = struct.pack("<BL", 1, zlib.crc32(b"notes.txt")) + name
            info.extra = struct.pack("<HHH", 0x000A, 2, 0) + struct.pack("<HH", 0x7075, len(body)) + body
            archive.writestr(info, "x")

        self.assertIn("Unsafe file name in the zip: 'notes.txt'", self.errors(self.zipped(add)))

    def test_every_kind_of_zip_damage_is_reported(self):
        whole = self.zipped().read_bytes()
        directory = whole.index(b"PK\x01\x02")
        damage = {
            "a zip version nothing reads": (6, b"\x63"),
            "a name that isn't UTF-8": (8, b"\x00\x08" + whole[directory + 10:directory + 46] + b"\xff"),
        }
        for label, (offset, content) in damage.items():
            with self.subTest(label):
                broken = bytearray(whole)
                broken[directory + offset:directory + offset + len(content)] = content
                path = self.tmp / "broken.zip"
                path.write_bytes(broken)
                self.assertIn("Not a valid zip file", self.errors(path))

        path = self.tmp / "lzma.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_LZMA) as archive:
            for file in self.folder.iterdir():
                archive.write(file, file.name)
            start = archive.getinfo("applist.json").header_offset + 30 + len("applist.json")
        broken = bytearray(path.read_bytes())
        broken[start + 12:start + 60] = bytes(byte ^ 0xFF for byte in broken[start + 12:start + 60])
        path.write_bytes(broken)
        self.assertIn("applist.json can't be read from the zip", self.errors(path))

    def test_a_linked_folder_is_not_followed(self):
        import _winapi

        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("x", encoding="utf-8")
        _winapi.CreateJunction(str(outside), str(self.folder / "linked"))

        errors = self.errors()

        self.assertIn("linked is a link, not a file", errors)
        self.assertNotIn("secret.txt", errors)

    def test_damaged_content_is_reported_without_crashing(self):
        cases = [
            ("manifest.json", b"[]", "Malformed manifest.json"),
            ("manifest.json", b'{"files": []}', "Malformed manifest.json"),
            ("manifest.json", b"[" * 200_000, "Malformed manifest.json"),
            ("manifest.json", b"\xff\xfe", "manifest.json isn't a UTF-8 text file"),
            ("manifest.json", json.dumps({"schema": bundles.BUNDLE_SCHEMA, "files": {"x": {"path": 5}}}).encode(),
             "unsafe or missing path for 'x'"),
            ("applist.json", b"[1]", "Malformed applist.json"),
            ("applist.json", b'{"applications": [1]}', "Malformed applist.json"),
            ("packages.config", b"<packages", "Malformed packages.config"),
            ("winget-packages.json", b"[" * 200_000, "Malformed winget-packages.json"),
            ("winget-packages.json", b'{"Sources": [{"Packages": 5}]}', "Malformed winget-packages.json"),
            ("manifest.json", self.manifest_with_hash("\ud800" * 64), "manifest.json was changed or damaged"),
        ]
        for name, content, expected in cases:
            path = self.folder / name
            original = path.read_bytes()
            path.write_bytes(content)
            with self.subTest(name=name, content=content[:20]):
                self.assertIn(expected, self.errors())
            path.write_bytes(original)


class OldBundleTests(BundleCase):
    def test_a_bundle_without_checksums_is_still_accepted_with_a_warning(self):
        manifest = json.loads((self.folder / "manifest.json").read_text(encoding="utf-8"))
        del manifest["coverage"], manifest["files"]["manifest"]
        manifest["schema"] = "AppListRestoreBundle/1.9.1"
        manifest["files"] = {key: entry["path"] for key, entry in manifest["files"].items()}
        (self.folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        report = validate_restore_bundle(str(self.folder))

        self.assertTrue(report["valid"], report["errors"])
        self.assertIn("without checksums", "\n".join(report["warnings"]))


class ValidateCommandTests(BundleCase):
    def test_command_line_reports_what_the_bundle_restores(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run_cli(["--validate-bundle", str(self.folder)]), 0)
            (self.folder / "report.md").write_text("changed", encoding="utf-8")
            self.assertEqual(run_cli(["--validate-bundle", str(self.folder)]), 1)

        self.assertEqual(output.getvalue().splitlines(), [
            "Bundle is valid.",
            "This bundle restores 5 of 6 apps: 2 with winget, 1 from the Microsoft Store, 1 with Chocolatey, "
            "1 with pip. unmatched-skipped.md lists the other 1.",
        ])


if __name__ == "__main__":
    unittest.main()
