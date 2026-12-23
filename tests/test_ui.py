import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from applist.models import Application, ScanDiagnostic, ScanResult
from applist.ui import (
    AppListWindow,
    FILTER_DEBOUNCE_MS,
    describe_shown_scan,
    export_filename,
    get_page_bounds,
    get_source_group_counts,
)


class PaginationTests(unittest.TestCase):
    def test_page_bounds_clamp_and_slice_filtered_rows(self):
        self.assertEqual(get_page_bounds(0, 3, 500), (0, 0, 0))
        self.assertEqual(get_page_bounds(499, 0, 500), (0, 0, 499))
        self.assertEqual(get_page_bounds(501, 0, 500), (0, 0, 500))
        self.assertEqual(get_page_bounds(501, 1, 500), (1, 500, 501))
        self.assertEqual(get_page_bounds(501, 99, 500), (1, 500, 501))
        self.assertEqual(get_page_bounds(501, -5, 500), (0, 0, 500))

    def test_source_group_counts_use_unknown_fallback(self):
        counts = get_source_group_counts(
            [
                Application(name="Alpha", source="HKLM64"),
                Application(name="Beta", source="HKLM64"),
                Application(name="Gamma", source=""),
            ]
        )

        self.assertEqual(counts, {"HKLM64": 2, "Unknown": 1})


class WingetExportTests(unittest.TestCase):
    def _export(self, apps):
        window = SimpleNamespace(
            filtered_apps=apps,
            redact_exports_var=SimpleNamespace(get=lambda: False),
            shown_scan=None,
            _ensure_exportable_rows=lambda: True,
            _update_status=mock.Mock(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "winget.json")
            with mock.patch("applist.ui.filedialog.asksaveasfilename", return_value=path) as ask, \
                    mock.patch("applist.ui.messagebox") as box:
                AppListWindow._export_winget(window)
        return ask, box

    def test_message_says_what_was_left_out_and_how_to_import(self):
        _ask, box = self._export([
            Application(name="Alpha", winget_id="Acme.Alpha"),
            Application(name="Local", winget_id=r"ARP\Machine\X64\Local"),
            Application(name="Manual"),
        ])

        message = box.showinfo.call_args.args[1]
        self.assertIn("Exported 1 matched packages", message)
        self.assertIn("Left out 2 rows", message)
        self.assertIn("--ignore-unavailable", message)

    def test_local_ids_alone_are_not_offered_as_an_export(self):
        ask, box = self._export([Application(name="Local", winget_id=r"ARP\Machine\X64\Local")])

        ask.assert_not_called()
        box.showwarning.assert_called_once()


class ScanTests(unittest.TestCase):
    """Drive the scan methods with a stand-in window, since a real one would open on screen."""

    def _window(self, results):
        window = mock.Mock(
            is_scanning=False, applications=[], shown_scan=None, last_full_scan=None, last_partial_scan=None,
            scan_diagnostics=[], _scan_poll_id=None, statuses=[],
        )
        window._update_status = window.statuses.append
        for name in ("_start_scan", "_poll_scan", "_cancel_scan", "_on_scan_finished", "_show_scan",
                     "_switch_shown_scan", "_on_close"):
            setattr(window, name, getattr(AppListWindow, name).__get__(window))

        class Scanner:
            def __init__(self, progress_callback, status_callback):
                self._cancelled = False
                self.release = threading.Event()
                window.scanners.append(self)
                self.status_callback = status_callback

            def cancel(self):
                self._cancelled = True
                self.release.set()

            def scan(self):
                self.status_callback("Phase 1/18")
                self.release.wait(10)
                return results.pop(0)

        window.scanners = []
        patcher = mock.patch("applist.ui.ApplicationScanner", Scanner)
        patcher.start()
        self.addCleanup(patcher.stop)
        box = mock.patch("applist.ui.messagebox")
        self.box = box.start()
        self.addCleanup(box.stop)
        return window

    def _finish(self, window, cancel=False):
        """Let the scan end, then run the poll the window scheduled."""
        if cancel:
            window._cancel_scan()
        window.scanners[-1].release.set()
        window.scan_thread.join(10)
        _delay, poll, events = window.after.call_args.args
        poll(events)

    def test_cancelled_scan_keeps_the_last_full_one_and_offers_the_partial_rows(self):
        full = ScanResult([Application(name="Alpha"), Application(name="Beta")], [])
        partial = ScanResult([Application(name="Alpha")], [], "The scan was cancelled")
        window = self._window([full, partial])

        window._start_scan()
        self._finish(window)
        window._start_scan()
        self.assertIs(window.shown_scan, full)
        self.assertEqual(window.applications, full.applications)
        self._finish(window, cancel=True)

        self.assertFalse(window.is_scanning)
        self.assertIs(window.shown_scan, full)
        self.assertEqual(window.applications, full.applications)
        self.assertIn("cancelled. It found 1 applications", window.statuses[-1])
        notice, action = describe_shown_scan(full, window.last_full_scan, window.last_partial_scan, False)
        self.assertIn("still looking at the full scan", notice)
        self.assertEqual(action, "Show 1 partial rows")

        window._switch_shown_scan()
        self.assertEqual(window.applications, partial.applications)
        notice, action = describe_shown_scan(partial, full, partial, False)
        self.assertTrue(notice.startswith("PARTIAL."))
        self.assertEqual(action, "Show the last full scan")
        window._switch_shown_scan()
        self.assertEqual(window.applications, full.applications)

    def test_failed_first_scan_shows_its_rows_as_partial(self):
        partial = ScanResult([Application(name="Alpha")], [], "The scan failed: disk error")
        window = self._window([partial])

        window._start_scan()
        self._finish(window)

        self.assertIs(window.shown_scan, partial)
        self.assertIsNone(window.last_full_scan)
        self.assertIn("disk error", self.box.showerror.call_args.args[1])
        self.assertEqual(describe_shown_scan(partial, None, partial, False)[1], "")

    def test_only_one_scan_runs_and_cancel_waits_for_it_to_stop(self):
        window = self._window([ScanResult([], [], "The scan was cancelled")])
        window._start_scan()
        window._start_scan()
        self.assertEqual(len(window.scanners), 1)

        self.addCleanup(window.scanners[0].release.set)
        window.scanners[0].release = mock.Mock()  # The scan is slow to notice.
        window._cancel_scan()
        self.assertTrue(window.is_scanning)
        self.assertEqual(window.statuses[-1], "Stopping the scan...")

    def test_closing_mid_scan_stops_it_and_leaves_no_callback(self):
        window = self._window([ScanResult([], [], "The scan was cancelled")])
        window._start_scan()
        calls = window.after.call_count

        window._on_close()

        self.assertTrue(window.scanners[0]._cancelled)
        self.assertFalse(window.scan_thread.is_alive())
        window.after_cancel.assert_called_once_with(window.after.return_value)
        window.destroy.assert_called_once_with()
        self.assertEqual(window.after.call_count, calls)

    def test_partial_exports_say_so_in_their_name(self):
        partial = ScanResult([], [], "The scan was cancelled")
        self.assertRegex(export_filename("AppList_Export", ".csv", partial), r"^AppList_Export_PARTIAL_\d{8}_\d{6}\.csv$")
        self.assertRegex(export_filename("AppList_Export", ".csv", ScanResult([], [])), r"^AppList_Export_\d{8}_\d{6}\.csv$")

    def test_a_partial_scan_cannot_become_or_meet_a_baseline(self):
        for problem, expected in (("", "normal"), ("The scan was cancelled", "disabled")):
            with self.subTest(problem=problem):
                window = mock.Mock(shown_scan=ScanResult([], [], problem))
                AppListWindow._set_export_buttons_enabled(window, True)
                window.export_csv_btn.configure.assert_called_once_with(state="normal")
                window.baseline_btn.configure.assert_called_once_with(state=expected)
                window.compare_btn.configure.assert_called_once_with(state=expected)

    def test_scan_log_records_every_source_and_whether_the_scan_finished(self):
        result = ScanResult(
            [Application(name="Alpha")], [ScanDiagnostic("Services", "cancelled")], "The scan was cancelled"
        )
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"APPDATA": tmp}):
            AppListWindow._save_scan_log(mock.Mock(), result)
            log = json.loads((Path(tmp) / "AppList" / "last_scan.json").read_text(encoding="utf-8"))

        self.assertFalse(log["complete"])
        self.assertEqual(log["application_count"], 1)
        self.assertEqual(log["diagnostics"][0]["status"], "cancelled")


class UninstallTests(unittest.TestCase):
    MSI = "MsiExec.exe /X{12345678-90AB-CDEF-1234-567890ABCDEF}"

    def _window(self, app):
        window = SimpleNamespace(
            statuses=[],
            scheduled=[],
            _get_selected_app=lambda: app,
            _copy_to_clipboard=mock.Mock(),
            context_menu=mock.Mock(),
        )
        window._update_status = window.statuses.append
        window.after = lambda _delay, callback, *args: window.scheduled.append((callback, args))
        window._watch_uninstall = lambda *args: AppListWindow._watch_uninstall(window, *args)
        window._review_uninstall = lambda row: AppListWindow._review_uninstall(window, row)
        return window

    def test_vendor_commands_are_copied_for_review_and_never_started(self):
        app = Application(name="Vendor", uninstall_command='"C:\\Acme\\unins000.exe" /SILENT')
        window = self._window(app)
        with mock.patch("applist.ui.messagebox") as box, mock.patch("applist.ui.os.startfile") as start, \
                mock.patch("applist.ui.subprocess.Popen") as popen:
            box.askyesno.return_value = True
            AppListWindow._uninstall_app(window)

        popen.assert_not_called()
        window._copy_to_clipboard.assert_called_once_with(app.uninstall_command, "Uninstall command")
        self.assertIn(app.uninstall_command, box.askyesno.call_args.args[1])
        start.assert_called_once_with("ms-settings:appsfeatures")

    def test_msi_uninstall_waits_for_the_result(self):
        for code, expected in ((0, "was uninstalled"), (3010, "Restart Windows"), (1602, "cancelled")):
            with self.subTest(code=code):
                window = self._window(Application(name="Alpha", uninstall_command=self.MSI))
                process = mock.Mock(poll=mock.Mock(side_effect=[None, code]))
                with mock.patch("applist.ui.messagebox") as box, \
                        mock.patch("applist.ui.subprocess.Popen", return_value=process) as popen:
                    AppListWindow._uninstall_app(window)
                    self.assertEqual(window.statuses, ["Uninstalling Alpha..."])
                    callback, args = window.scheduled.pop()
                    callback(*args)

                self.assertTrue(popen.call_args.args[0][0].lower().endswith(r"\system32\msiexec.exe"))
                self.assertIn(expected, window.statuses[-1])
                self.assertEqual(window.scheduled, [])
                box.showerror.assert_not_called()

    def test_failed_uninstall_shows_the_exit_code_and_reason(self):
        window = self._window(None)
        with mock.patch("applist.ui.messagebox") as box:
            AppListWindow._watch_uninstall(
                window, "Alpha", mock.Mock(poll=mock.Mock(return_value=1)), io.BytesIO(b"access denied")
            )

        self.assertIn("exit code 1", box.showerror.call_args.args[1])
        self.assertIn("access denied", box.showerror.call_args.args[1])
        self.assertIn("wasn't uninstalled", window.statuses[-1])

    def test_menu_offers_uninstall_only_where_it_makes_sense(self):
        for app, copy_label, label, state in (
            (Application(name="Msi", uninstall_command=self.MSI), "Copy Uninstall Command", "Uninstall", "normal"),
            (Application(name="Vendor", uninstall_command="x.exe"),
             "Copy Uninstall Command", "Review Uninstall Command", "normal"),
            (Application(name="Tray", app_type="Startup", uninstall_command="tray.exe"),
             "Copy Startup Command", "Uninstall", "disabled"),
            (Application(name="Nothing"), "Copy Uninstall Command", "Uninstall", "disabled"),
        ):
            with self.subTest(app=app.name):
                window = self._window(app)
                AppListWindow._sync_context_menu_state(window, app)
                entries = {call.args[0]: call.kwargs for call in window.context_menu.entryconfig.call_args_list}
                self.assertEqual(entries[3]["label"], copy_label)
                self.assertEqual(entries[11], {"label": label, "state": state})


class FilterDebounceTests(unittest.TestCase):
    def test_dropdown_changes_share_debounced_filter_refresh(self):
        window = SimpleNamespace()
        callbacks = []
        cancelled = []

        def schedule(delay, callback):
            callbacks.append((delay, callback))
            return f"after-{len(callbacks)}"

        window.after = schedule
        window.after_cancel = cancelled.append
        window._apply_filters = mock.Mock()
        window._cancel_filter_debounce = lambda: AppListWindow._cancel_filter_debounce(window)
        window._schedule_filter_apply = lambda: AppListWindow._schedule_filter_apply(window)
        window._run_debounced_filter_apply = lambda: AppListWindow._run_debounced_filter_apply(window)

        AppListWindow._on_search_changed(window)
        AppListWindow._on_filter_changed(window)

        self.assertEqual(
            [delay for delay, _callback in callbacks],
            [FILTER_DEBOUNCE_MS, FILTER_DEBOUNCE_MS],
        )
        self.assertEqual(cancelled, ["after-1"])

        callbacks[-1][1]()

        window._apply_filters.assert_called_once_with()
        self.assertIsNone(window._filter_debounce_id)


if __name__ == "__main__":
    unittest.main()
