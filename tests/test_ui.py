import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from applist.models import Application
from applist.ui import AppListWindow, FILTER_DEBOUNCE_MS, get_page_bounds, get_source_group_counts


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
