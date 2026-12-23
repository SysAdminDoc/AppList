import io
import json
import tempfile
import threading
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk
from types import SimpleNamespace
from unittest import mock

import customtkinter as ctk

from applist.constants import SCAN_SOURCES, SOURCE_FILTERS, TYPE_FILTERS
from applist.models import Application, ScanDiagnostic, ScanResult
from applist.ui import (
    AppListWindow,
    FILTER_DEBOUNCE_MS,
    describe_shown_scan,
    export_filename,
    get_page_bounds,
    get_source_group_counts,
)


# Which colors each widget draws its text in, and what is behind it.
TEXT_PAIRS = {
    ctk.CTkButton: (("text_color", "fg_color"), ("text_color", "hover_color")),
    ctk.CTkLabel: (("text_color", "fg_color"),),
    ctk.CTkEntry: (("text_color", "fg_color"), ("placeholder_text_color", "fg_color")),
    ctk.CTkComboBox: (("text_color", "fg_color"), ("text_color", "button_color"), ("text_color", "button_hover_color")),
    ctk.CTkOptionMenu: (("text_color", "fg_color"), ("text_color", "button_color"), ("text_color", "button_hover_color")),
    ctk.CTkCheckBox: (("text_color", "bg_color"), ("checkmark_color", "fg_color"), ("checkmark_color", "hover_color")),
    ctk.CTkTextbox: (("text_color", "fg_color"),),
    tk.Menu: (("foreground", "background"), ("activeforeground", "activebackground")),
}


class ContrastTests(unittest.TestCase):
    """The real window's colors, against the 4.5:1 that WCAG asks for."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        # Withdrawn from the start, so no window ever shows.
        with mock.patch.dict("os.environ", APPDATA=self.folder.name), \
                mock.patch.object(AppListWindow, "_set_dark_title_bar", AppListWindow.withdraw):
            self.window = AppListWindow()
        self.addCleanup(self.close)

    def close(self):
        # Timers left behind would report an error once their widgets are gone.
        call = self.window.tk.call
        for job in self.window.tk.splitlist(call("after", "info")):
            call("after", "cancel", job)
        self.window.destroy()

    def ratio(self, one, other):
        def luminance(color):
            channels = [value / 65535 for value in self.window.winfo_rgb(color)]
            red, green, blue = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels)
            return 0.2126 * red + 0.7152 * green + 0.0722 * blue

        dark, light = sorted((luminance(one), luminance(other)))
        return (light + 0.05) / (dark + 0.05)

    def pairs(self, widget):
        """Yield (what, text color, color behind it) for a widget and everything in it."""
        kind = next((kind for kind in TEXT_PAIRS if isinstance(widget, kind)), None)
        self.assertTrue(kind or not hasattr(widget, "_text_color"), f"{type(widget).__name__} isn't in TEXT_PAIRS")

        def color(name):
            value = widget.cget(name)
            value = widget.cget("bg_color") if value == "transparent" else value
            return str(value) if kind is tk.Menu else widget._apply_appearance_mode(value)

        if kind:
            what = f"{kind.__name__} {getattr(widget, '_text', '')!r}"
            for text, back in TEXT_PAIRS[kind]:
                yield f"{what} {text} on {back}", color(text), color(back)
            if kind is ctk.CTkButton:
                state = widget.cget("state")
                widget.configure(state="disabled")
                yield f"{what} disabled", color("text_color_disabled"), color("fg_color")
                widget.configure(state=state)
            if kind is tk.Menu and widget.index("end") is not None:
                entries = [entry for entry in range(widget.index("end") + 1) if widget.type(entry) != "separator"]
                if any(widget.entrycget(entry, "state") == "disabled" for entry in entries):
                    yield f"{what} disabled", color("disabledforeground"), color("background")
                if any(widget.type(entry) == "checkbutton" for entry in entries):
                    yield f"{what} check mark", color("selectcolor"), color("background")
        for child in widget.winfo_children():
            yield from self.pairs(child)

    def assert_readable(self, pairs):
        self.assertTrue(pairs)
        poor = [f"{what}: {text} on {back} is {self.ratio(text, back):.2f}:1"
                for what, text, back in pairs if self.ratio(text, back) < 4.5]
        self.assertEqual(poor, [])

    def test_every_widget_is_readable(self):
        pairs = list(self.pairs(self.window))
        for tone in ("idle", "progress", "warning", "error", ""):
            self.window._set_status_tone(tone)
            pairs += self.pairs(self.window.status_dot)
        self.assertEqual({what.split()[0] for what, _text, _back in pairs}, {kind.__name__ for kind in TEXT_PAIRS})
        self.assert_readable(pairs)

    def test_the_column_chooser_is_readable(self):
        with mock.patch.object(ctk.CTkToplevel, "grab_set"):
            self.window._show_column_chooser()
        dialog = next(child for child in self.window.winfo_children() if isinstance(child, ctk.CTkToplevel))
        pairs = list(self.pairs(dialog))
        self.assertEqual({what.split()[0] for what, _text, _back in pairs} - {"CTkLabel"}, {"CTkCheckBox", "CTkButton"})
        self.assert_readable(pairs)

    def test_table_rows_are_readable_in_every_state(self):
        look_up, tree = ttk.Style(self.window).lookup, self.window.tree
        pairs = []
        for style, states in (("Premium.Treeview", ("", "selected")), ("Premium.Treeview.Heading", ("", "active"))):
            for state in states:
                back = look_up(style, "background", (state,))
                pairs.append((f"{style} {state}", look_up(style, "foreground", (state,)), back))
                if style == "Premium.Treeview":
                    pairs += [(f"{tag} row {state}", str(tree.tag_configure(tag, "foreground")), back)
                              for tag in ("ghost", "update", "group")]
        self.assertEqual(len(pairs), 10)
        self.assert_readable(pairs)
        self.assertNotEqual(look_up("Premium.Treeview", "background", ("selected",)), look_up("Premium.Treeview", "background"))

    def test_a_disabled_primary_button_does_not_look_ready(self):
        button = self.window.scan_button
        ready = button.cget("fg_color")
        button.configure(state="disabled")
        self.assertGreater(self.ratio(ready, button.cget("fg_color")), 3)
        button.configure(state="normal")
        self.assertEqual(button.cget("fg_color"), ready)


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


class RowTests(unittest.TestCase):
    def test_a_name_match_is_marked_next_to_the_winget_id(self):
        for match, shown in (("", "Contoso.Alpha"), ("name", "Contoso.Alpha (name match)")):
            app = Application(name="Alpha", winget_id="Contoso.Alpha", winget_match=match)
            values, _tags = AppListWindow._row_values(None, app)
            self.assertIn(shown, values)


    def test_a_last_used_date_names_its_source(self):
        for source, shown in (("UserAssist", "2026-06-27 14:30:05 (UserAssist)"), ("", "2026-06-27 14:30:05")):
            app = Application(name="Alpha", last_used_date="2026-06-27 14:30:05", last_used_source=source)
            self.assertIn(shown, AppListWindow._row_values(None, app)[0])

    def test_an_entry_without_a_folder_shows_where_windows_keeps_it(self):
        task = Application(name="Nightly", app_type="Scheduled Task", entry_path=r"\Vendor\Nightly")
        tool = Application(name="Tool", install_location=r"C:\Tool")
        for app in (task, tool):
            self.assertIn(app.location, AppListWindow._row_values(None, app)[0])
        self.assertEqual([task.location, tool.location], [r"\Vendor\Nightly", r"C:\Tool"])

        other = Application(name="Zeta", app_type="Scheduled Task", entry_path=r"\Alpha\Zeta")
        window = SimpleNamespace(filtered_apps=[tool, task, other], sort_column="install_location", sort_reverse=False)
        AppListWindow._apply_sort(window)
        self.assertEqual(window.filtered_apps, [other, task, tool])


class WingetExportTests(unittest.TestCase):
    def _export(self, apps):
        window = SimpleNamespace(
            filtered_apps=apps,
            redact_exports_var=SimpleNamespace(get=lambda: False),
            exact_versions_var=SimpleNamespace(get=lambda: False),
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
                window.export_button.configure.assert_called_once_with(state="normal")
                window.tools_menu.entryconfigure.assert_any_call("Save Baseline", state=expected)
                window.tools_menu.entryconfigure.assert_any_call("Compare with Baseline", state=expected)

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


class ComparisonTests(unittest.TestCase):
    """Baselines and comparisons, with only the table's widgets left out."""

    def _window(self, names, folder, shown=None, problem="", diagnostics=()):
        apps = [Application(name=name, version="1.0") for name in names]
        window = mock.Mock(
            applications=apps, filtered_apps=apps if shown is None else [a for a in apps if a.name in shown],
            scan_diagnostics=list(diagnostics), shown_scan=ScanResult(apps, list(diagnostics), problem),
            _baseline_path=str(Path(folder) / "AppList" / "baseline.json"),
        )
        window.redact_exports_var.get.return_value = False
        for name in ("_save_baseline", "_compare_baseline", "_compare_files", "_compare_snapshots"):
            setattr(window, name, getattr(AppListWindow, name).__get__(window))
        return window

    def _report(self, window):
        window._show_report.assert_called_once()
        return window._show_report.call_args.args[1]

    def _pick(self, window, *paths):
        with mock.patch("applist.ui.filedialog.askopenfilenames", return_value=paths), \
                mock.patch("applist.ui.messagebox") as box:
            window._compare_files()
        return box

    def test_filters_change_neither_the_baseline_nor_the_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._window(["Alpha", "Beta", "Gamma"], tmp, shown=[])._save_baseline()
            saved = json.loads((Path(tmp) / "AppList" / "baseline.json").read_text(encoding="utf-8"))
            self.assertEqual([app["name"] for app in saved["applications"]], ["Alpha", "Beta", "Gamma"])

            for shown in (None, ["Beta"], []):
                with self.subTest(shown=shown):
                    window = self._window(["Beta", "Gamma", "Delta"], tmp, shown=shown)
                    window._compare_baseline()
                    report = self._report(window)
                    self.assertIn("+1 added, -1 removed, ~0 version changed", report)
                    self.assertIn("+ Delta v1.0", report)
                    self.assertIn("- Alpha v1.0", report)

    def test_a_baseline_that_cannot_be_written_leaves_the_old_one(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("applist.ui.messagebox") as box:
            window = self._window(["Alpha"], tmp)
            window._save_baseline()
            before = Path(window._baseline_path).read_bytes()
            with mock.patch("applist.exports.json.dump", side_effect=OSError("The disk is full")):
                window._save_baseline()

            box.showerror.assert_called_once()
            self.assertEqual(Path(window._baseline_path).read_bytes(), before)

    def test_the_whole_report_opens_however_long_it_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._window(["Alpha"], tmp)._save_baseline()
            names = [f"Contoso Program {number:03d}" for number in range(300)]
            window = self._window(names, tmp)
            window._compare_baseline()

            report = self._report(window)
            self.assertTrue(all(name in report for name in names))

    def test_two_files_compare_with_each_other_oldest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name, machine, day in (("b.json", "PC-NEW", "02"), ("a.json", "PC-OLD", "01")):
                path = Path(tmp) / name
                path.write_text(json.dumps({
                    "machine": machine, "generated": f"2026-12-{day}T10:00:00",
                    "applications": [{"name": f"Only on {machine}"}],
                }), encoding="utf-8")
                paths.append(str(path))
            window = self._window([], tmp)  # No scan has run.

            self._pick(window, *paths)

            report = self._report(window)
            self.assertLess(report.index("PC-OLD"), report.index("PC-NEW"))
            self.assertIn("+ Only on PC-NEW", report)
            self.assertIn("- Only on PC-OLD", report)

    def test_one_file_compares_with_the_scan_and_says_when_that_is_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "other.json"
            path.write_text(json.dumps({"applications": [{"name": "Alpha"}, {"name": "Beta"}]}), encoding="utf-8")
            stopped = [
                ScanDiagnostic("Scan", "cancelled", 1, warnings=["The scan was cancelled. This inventory is partial."]),
                ScanDiagnostic("Services", "cancelled"),
            ]
            window = self._window(["Alpha"], tmp, problem="The scan was cancelled", diagnostics=stopped)

            self._pick(window, str(path))

            report = self._report(window)
            self.assertIn("New: the scan in this window", report)
            self.assertIn("PARTIAL: The scan was cancelled.", report)
            self.assertIn("Has nothing from: Services (cancelled)", report)

    def test_files_that_cannot_be_compared_are_explained(self):
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp) / "packages.json"
            other.write_text('{"Sources": []}', encoding="utf-8")
            good = Path(tmp) / "good.json"
            good.write_text('{"applications": []}', encoding="utf-8")

            window = self._window(["Alpha"], tmp)
            box = self._pick(window, str(other))
            self.assertIn("packages.json isn't an AppList JSON export", box.showerror.call_args.args[1])
            box = self._pick(window, str(good), str(good), str(good))
            box.showwarning.assert_called_once()
            window._show_report.assert_not_called()

            empty = self._window([], tmp)
            box = self._pick(empty, str(good))
            self.assertIn("no scan in the window", box.showwarning.call_args.args[1])
            empty._show_report.assert_not_called()

    def test_saving_a_baseline_needs_a_full_scan_but_no_visible_rows(self):
        for shown, expected in ((None, "disabled"), (ScanResult([], []), "normal")):
            with self.subTest(shown=shown):
                window = mock.Mock(shown_scan=shown)
                AppListWindow._set_export_buttons_enabled(window, False)
                window.export_button.configure.assert_called_once_with(state="disabled")
                window.tools_menu.entryconfigure.assert_any_call("Save Baseline", state=expected)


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
                self.assertTrue(popen.call_args.kwargs["cwd"].lower().endswith(r"\system32"))
                self.assertIn(expected, window.statuses[-1])
                self.assertEqual(window.scheduled, [])
                box.showerror.assert_not_called()

    def test_opening_a_location_never_starts_the_program_recorded_there(self):
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "tool.exe"
            program.write_bytes(b"MZ")
            for location in (tmp, str(program)):
                with self.subTest(location=location), mock.patch("applist.ui.os.startfile") as start:
                    AppListWindow._open_location(self._window(Application(name="Tool", install_location=location)))
                    # The trailing separator keeps Windows from trying "<folder>.exe" too.
                    start.assert_called_once_with(tmp + "\\")

    def test_regedit_opens_through_the_shell_by_full_path(self):
        window = self._window(Application(name="Tool", uninstall_registry_key=r"HKEY_CURRENT_USER\Software\Tool"))
        with mock.patch("applist.ui.os.startfile") as start, mock.patch("applist.ui.winreg") as registry, \
                mock.patch("applist.ui.subprocess.Popen") as popen:
            AppListWindow._open_registry_key(window)

        popen.assert_not_called()
        self.assertRegex(start.call_args.args[0].lower(), r"^[a-z]:\\[^\\]+\\regedit\.exe$")
        self.assertEqual(registry.SetValueEx.call_args.args[-1], r"HKEY_CURRENT_USER\Software\Tool")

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


class ToolbarTests(unittest.TestCase):
    def _menus(self):
        """Build the toolbar on stand-in widgets and return its two menus."""
        window = mock.Mock()
        window._create_menu.side_effect = [mock.Mock(), mock.Mock()]
        with mock.patch("applist.ui.ctk"), mock.patch("applist.ui.tk"), mock.patch("applist.ui.SecondaryButton"):
            AppListWindow._create_toolbar(window)
        return window

    def test_menus_reach_every_export_and_tool_once(self):
        window = self._menus()
        exports = [getattr(window, name) for name in vars(AppListWindow) if name.startswith("_export_")]
        self.assertEqual(len(exports), 11)
        for menu, expected in (
            (window.export_menu, exports),
            (window.tools_menu, [window._show_column_chooser, window._save_baseline,
                                 window._compare_baseline, window._compare_files, window._show_diagnostics]),
        ):
            commands = [call.kwargs["command"] for call in menu.add_command.call_args_list]
            self.assertCountEqual([id(command) for command in commands], [id(command) for command in expected])

    def test_diagnostics_open_only_after_a_scan_recorded_some(self):
        for diagnostics, expected in (([], "disabled"), ([ScanDiagnostic("Services", "ok")], "normal")):
            with self.subTest(diagnostics=diagnostics):
                window = mock.Mock(shown_scan=None, scan_diagnostics=diagnostics)
                AppListWindow._set_export_buttons_enabled(window, False)
                window.tools_menu.entryconfigure.assert_any_call("Scan Diagnostics", state=expected)

    def test_exact_versions_choice_reaches_every_winget_export(self):
        for name, method in (
            ("write_winget_export", "_export_winget"),
            ("write_powershell_export", "_export_ps1"),
            ("write_restore_bundle_export", "_export_bundle"),
        ):
            for exact in (True, False):
                with self.subTest(export=name, exact=exact), \
                        mock.patch("applist.ui.filedialog.asksaveasfilename", return_value="out"), \
                        mock.patch("applist.ui.messagebox"), \
                        mock.patch("applist.ui.describe_coverage"), \
                        mock.patch(f"applist.ui.{name}") as write:
                    write.return_value = mock.MagicMock()
                    window = mock.Mock(shown_scan=None, filtered_apps=[Application(name="A", winget_id="Acme.A")])
                    window.redact_exports_var.get.return_value = False
                    window.exact_versions_var.get.return_value = exact
                    getattr(AppListWindow, method)(window)
                    self.assertIs(write.call_args.kwargs["exact_versions"], exact)


class FilterTests(unittest.TestCase):
    # (type filter, row type, source filter, every Source value the scanner writes for it)
    ROWS = (
        ("Desktop", "Desktop", "Windows Registry", ("HKLM64", "HKLM32", "HKCU")),
        ("Store", "Store App", "Microsoft Store", ("Microsoft Store",)),
        ("Unregistered", "Desktop (Unregistered)", "Program Files", ("Program Files Scan",)),
        ("Chocolatey", "Chocolatey", "Chocolatey", ("Chocolatey",)),
        ("Scoop", "Scoop", "Scoop", ("Scoop",)),
        ("Python (pip)", "Python Package", "Python (pip)", ("Python (pip)",)),
        ("Startup", "Startup", "Startup Items",
         ("HKLM Run", "HKLM RunOnce", "HKLM32 Run", "HKLM32 RunOnce", "HKCU Run", "HKCU RunOnce", "Startup Folder")),
        ("Portable", "Portable", "Portable Apps", ("Portable",)),
        ("Driver", "Driver", "Drivers", ("Driver",)),
        ("Windows Feature", "Windows Feature", "Windows Features", ("Windows Feature",)),
        ("WSL Distro", "WSL Distro", "WSL Distros", ("WSL",)),
        ("Service", "Service", "Services", ("Service",)),
        ("Scheduled Task", "Scheduled Task", "Scheduled Tasks", ("Scheduled Task",)),
        ("Provisioned Package", "Provisioned Package", "Provisioned Packages", ("Provisioned Package",)),
        ("Winget", "Winget", "winget", ("winget",)),
    )

    def _filtered(self, type_filter="All Types", source_filter="All Sources"):
        window = mock.Mock(applications=[
            Application(name=f"{app_type} from {source}", app_type=app_type, source=source)
            for _label, app_type, _name, sources in self.ROWS for source in sources
        ])
        window.search_var.get.return_value = ""
        window.filter_var.get.return_value = type_filter
        window.source_filter_var.get.return_value = source_filter
        window.upgrade_filter_var.get.return_value = "Any Upgrade State"
        AppListWindow._apply_filters(window)
        return {(app.app_type, app.source) for app in window.filtered_apps}

    def test_every_type_and_source_option_shows_only_its_own_rows(self):
        for label, app_type, name, sources in self.ROWS:
            expected = {(app_type, source) for source in sources}
            with self.subTest(type=label):
                self.assertEqual(self._filtered(type_filter=label), expected)
            with self.subTest(source=name):
                self.assertEqual(self._filtered(source_filter=name), expected)
        self.assertEqual(len(self._filtered()), sum(len(row[3]) for row in self.ROWS))
        self.assertEqual(
            self._filtered(source_filter="Package Managers"),
            {("Chocolatey", "Chocolatey"), ("Scoop", "Scoop")},
        )

    def test_options_cover_every_scan_source(self):
        self.assertEqual(TYPE_FILTERS, ["All Types", *(row[0] for row in self.ROWS)])
        self.assertEqual(list(SOURCE_FILTERS), ["All Sources", *SCAN_SOURCES.values(), "Package Managers"])
        self.assertEqual({row[2] for row in self.ROWS}, set(SCAN_SOURCES.values()))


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
