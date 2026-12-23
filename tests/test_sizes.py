"""Measuring installed folders: once each, within a time limit, and honest about what's missing."""

import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from time import monotonic
from unittest import mock

import applist.scanner as scanner_module
from applist.cli import run_cli
from applist.constants import READ_FULLY
from applist.models import Application
from applist.scanner import ApplicationScanner


class MeasuredSizeTests(unittest.TestCase):
    def _measure(self, scanner, stub, **limits):
        """Run the step with a stand-in for measuring one folder; return its diagnostic and how long it took."""
        def step():
            scanner._apply_measured_sizes()
            return [app for app in scanner.applications if app.measured_size]

        patches = [mock.patch.object(scanner_module, f"DIRECTORY_SIZE_{name}", value) for name, value in limits.items()]
        for patch in (*patches, mock.patch.object(scanner, "_measure_directory_size_kb", side_effect=stub)):
            patch.start()
            self.addCleanup(patch.stop)
        started = monotonic()
        with mock.patch("sys.stderr"):
            scanner._run_diagnostic_step("sizes", step)
        return scanner.scan_diagnostics[-1], monotonic() - started

    def _scanner(self, *names):
        scanner = ApplicationScanner()
        scanner.applications = [Application(name=name, install_location=rf"C:\Test\{name}") for name in names]
        return scanner

    def _sizes(self, scanner):
        return [app.measured_size for app in scanner.applications]

    def test_every_row_of_a_shared_folder_gets_its_size(self):
        scanner = self._scanner("Suite", "Suite", "suite", "Other")
        diagnostic, _took = self._measure(
            scanner, lambda path, _deadline: (2048 if path.lower().endswith("suite") else 512, True)
        )
        self.assertEqual(self._sizes(scanner), ["2.0 MB"] * 3 + ["512 KB"])
        self.assertEqual(scanner._measure_directory_size_kb.call_count, 2)
        self.assertEqual((diagnostic.status, diagnostic.coverage_reason), ("ok", READ_FULLY))

    def test_a_folder_that_hit_a_limit_shows_a_lower_bound(self):
        scanner = self._scanner("Large", "Small", "Blocked")
        sizes = {"Large": (3 * 1024 * 1024, False), "Small": (10, True), "Blocked": (0, False)}
        diagnostic, _took = self._measure(scanner, lambda path, _deadline: sizes[os.path.basename(path)])
        self.assertEqual(self._sizes(scanner), ["More than 3.00 GB", "10 KB", ""])
        self.assertEqual((diagnostic.status, diagnostic.warnings), ("ok", []))
        self.assertEqual(
            diagnostic.coverage_reason,
            '2 of 3 folders weren\'t counted in full, so their sizes say "More than"',
        )

    def test_the_step_ends_at_its_budget_and_counts_what_it_skipped(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def stub(path, _deadline):
            if "Stuck" in path:
                release.wait(5)
            return 10, True

        scanner = self._scanner("A", "B", "Stuck 1", "Stuck 2", "C", "D")
        diagnostic, took = self._measure(scanner, stub, BUDGET_SECONDS=0.5, WORKERS=2)
        self.assertEqual(self._sizes(scanner), ["10 KB", "10 KB", "", "", "", ""])
        self.assertEqual(diagnostic.warnings, [
            "Measuring folders stopped after 0.5 seconds, so 4 of 6 weren't measured.",
        ])
        self.assertEqual(diagnostic.status, "warning")
        self.assertGreaterEqual(took, 0.5)
        self.assertLess(took, 3)

    def test_cancelling_ends_the_step_within_a_second(self):
        release = threading.Event()
        self.addCleanup(release.set)
        cancelled = []
        scanner = self._scanner("A", "Stuck")

        def stub(path, _deadline):
            if "Stuck" in path:
                scanner.cancel()
                cancelled.append(monotonic())
                release.wait(5)
            return 10, True

        diagnostic, _took = self._measure(scanner, stub)
        self.assertLess(monotonic() - cancelled[0], 1)
        self.assertEqual((diagnostic.status, diagnostic.warnings), ("cancelled", []))

    def test_folders_are_measured_side_by_side(self):
        together = threading.Barrier(scanner_module.DIRECTORY_SIZE_WORKERS)
        scanner = self._scanner(*"ABCD")

        def stub(_path, _deadline):
            together.wait(5)
            return 10, True

        self._measure(scanner, stub)
        self.assertEqual(self._sizes(scanner), ["10 KB"] * 4)

    def test_cancelling_stops_a_folder_partway(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.bin").write_bytes(b"x" * 1024)
            scanner = ApplicationScanner()
            scanner.cancel()
            self.assertEqual(scanner._measure_directory_size_kb(tmp), (0, False))

    def test_a_part_windows_wont_open_makes_the_size_a_lower_bound(self):
        real = os.scandir

        def scandir(path):
            if os.path.basename(path) == "private":
                raise PermissionError(path)
            return real(path)

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.bin").write_bytes(b"x" * 2048)
            Path(tmp, "private").mkdir()
            with mock.patch.object(scanner_module.os, "scandir", scandir):
                self.assertEqual(ApplicationScanner()._measure_directory_size_kb(tmp), (2, False))
            self.assertEqual(ApplicationScanner()._measure_directory_size_kb(tmp), (2, True))
            self.assertEqual(ApplicationScanner()._measure_directory_size_kb(str(Path(tmp, "gone"))), (0, True))


class SkipSizesTests(unittest.TestCase):
    def test_a_scan_can_leave_sizes_out(self):
        for skip, status in ((True, "skipped"), (False, "ok")):
            scanner = ApplicationScanner()
            with self.subTest(skip=skip), mock.patch.object(scanner, "_apply_measured_sizes") as measure:
                scanner.scan_all(set(), skip_hashing=True, skip_last_used=True, skip_sizes=skip)
            self.assertEqual(measure.called, not skip)
            self.assertEqual([d.status for d in scanner.scan_diagnostics if d.key == "sizes"], [status])

    def test_the_command_line_can_leave_sizes_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            required = Path(tmp, "required.txt")
            required.write_text("Alpha\n", encoding="utf-8")
            for arguments, skip in (([], False), (["--skip-sizes"], True)):
                scanner = mock.MagicMock(scan_diagnostics=[])
                scanner.scan_all.return_value = []
                with self.subTest(arguments=arguments), redirect_stdout(StringIO()), \
                        mock.patch("applist.cli.ApplicationScanner", return_value=scanner), \
                        mock.patch("applist.cli.add_to_ledger"):
                    run_cli(["--compliance", str(required), *arguments])
                self.assertIs(scanner.scan_all.call_args.kwargs["skip_sizes"], skip)


if __name__ == "__main__":
    unittest.main()
