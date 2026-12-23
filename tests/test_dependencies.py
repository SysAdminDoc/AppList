import re
import subprocess
import unittest
from pathlib import Path


def read_pins(path):
    """Return {package name: version} and fail on any line that isn't an exact pin."""
    pins = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip().rstrip("\\").strip()
        if not line or line.startswith(("#", "--hash=")):
            continue
        match = re.fullmatch(r"([A-Za-z0-9._-]+)==([0-9][0-9A-Za-z.]*)(\s*;.*)?", line)
        if not match:
            raise AssertionError(f"{path}: not an exact pin: {line}")
        pins[match[1].lower()] = match[2]
    return pins


def version_key(version):
    return tuple(int(part) for part in version.split("."))


class DependencyLockTests(unittest.TestCase):
    def test_running_the_app_needs_only_four_pinned_packages(self):
        self.assertEqual(
            sorted(read_pins("requirements.txt")),
            ["customtkinter", "darkdetect", "packaging", "windowsprefetch"],
        )

    def test_build_tools_are_pinned_past_known_advisories(self):
        pins = read_pins("requirements-build.txt")
        first_fixed = {
            "certifi": "2026.10.19",
            "filelock": "4.3.0",
            "msgpack": "1.2.3",
            "pyinstaller": "6.22.3",
            "setuptools": "84.1.0",
            "urllib3": "2.8.0",
        }

        for package, version in first_fixed.items():
            with self.subTest(package=package):
                self.assertGreaterEqual(version_key(pins[package]), version_key(version))

    def test_packages_in_both_files_have_the_same_version(self):
        runtime = read_pins("requirements.txt")
        build = read_pins("requirements-build.txt")

        for package in runtime.keys() & build.keys():
            with self.subTest(package=package):
                self.assertEqual(runtime[package], build[package])

    def test_checked_native_helper_propagates_nonzero_exit_code(self):
        helper = Path("tools/invoke_checked_native.ps1").resolve()
        command = (
            f". '{helper}'; "
            "Invoke-CheckedNative -FilePath 'cmd.exe' "
            "-ArgumentList @('/c', 'exit', '37')"
        )
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exit code 37", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
