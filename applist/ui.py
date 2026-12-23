"""GUI components for AppList — customtkinter-based dark-themed application window."""

import os
import queue
import subprocess
import tempfile
import threading
import webbrowser
import json
import csv
from collections import Counter
from datetime import datetime
from tkinter import ttk, filedialog, messagebox
import tkinter as tk
from typing import Optional, Dict, List, Any, Tuple

import customtkinter as ctk

from . import APP_NAME, APP_VERSION, APP_SUBTITLE
from .bundles import WINGET_IMPORT_OPTIONS, describe_coverage
from .commands import launchable_uninstall, system_path, windows_path
from .constants import (
    APP_TYPES,
    COLORS,
    TYPE_FILTERS,
    SOURCE_FILTERS,
    UPGRADE_FILTERS,
)
from .ledger import add_to_ledger, build_record, clean_warnings, describe_record, read_ledger, write_ledger
from .models import Application, ScanDiagnostic, ScanResult
from .scanner import ApplicationScanner, keep_known_winget_ids
from .exports import (
    write_txt_export,
    write_csv_export,
    write_markdown_export,
    write_json_export,
    count_without_winget_package,
    describe_gaps,
    write_winget_export,
    write_html_export,
    write_pip_requirements_export,
    write_choco_export,
    write_powershell_export,
    write_removal_script_export,
    write_restore_bundle_export,
    build_snapshot,
    diff_snapshots,
    load_snapshot,
    write_diff_report,
)

PAGE_SIZE = 500
SCAN_POLL_MS = 100
SCAN_CLOSE_SECONDS = 2
FILTER_DEBOUNCE_MS = 150
UNINSTALL_POLL_MS = 500
# Exit codes from Windows Installer. A Store removal ends with 0 or 1.
UNINSTALL_RESULTS = {
    0: "{name} was uninstalled. Scan again to update the list.",
    1602: "You cancelled uninstalling {name}.",
    1605: "{name} was already gone. Scan again to update the list.",
    1614: "{name} was already gone. Scan again to update the list.",
    1641: "{name} was uninstalled. Windows is restarting to finish.",
    3010: "{name} was uninstalled. Restart Windows to finish.",
}


def get_page_bounds(total_rows: int, current_page: int, page_size: int = PAGE_SIZE):
    """Return a clamped page index plus start/end offsets for a filtered row count."""
    if page_size <= 0:
        page_size = PAGE_SIZE
    if total_rows <= 0:
        return 0, 0, 0
    max_page = (total_rows - 1) // page_size
    page = max(0, min(current_page, max_page))
    start = page * page_size
    end = min(start + page_size, total_rows)
    return page, start, end


def get_source_group_counts(apps: List[Application]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for app in apps:
        source = app.source or "Unknown"
        counts[source] = counts.get(source, 0) + 1
    return counts


try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]


# ══════════════════════════════════════════════════════════════════════════════
# CUSTOM WIDGETS
# ══════════════════════════════════════════════════════════════════════════════

class GradientFrame(ctk.CTkFrame):
    """A frame with gradient background effect."""

    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        self.configure(fg_color=COLORS["bg_primary"])


class StatsCard(ctk.CTkFrame):
    """Compact statistics card with a stable visual rhythm."""

    def __init__(
        self,
        master,
        title: str,
        value: str = "0",
        helper: str = "",
        accent: str = COLORS["accent_primary"],
        **kwargs,
    ):
        super().__init__(master, **kwargs)
        self.configure(
            fg_color=COLORS["bg_card"],
            corner_radius=8,
            border_width=1,
            border_color=COLORS["border_subtle"],
        )

        accent_bar = ctk.CTkFrame(self, width=3, fg_color=accent, corner_radius=0)
        accent_bar.pack(side="left", fill="y")

        content = ctk.CTkFrame(self, fg_color="transparent")
        content.pack(side="left", fill="both", expand=True, padx=16, pady=14)

        top_row = ctk.CTkFrame(content, fg_color="transparent")
        top_row.pack(fill="x")

        self.value_label = ctk.CTkLabel(
            top_row,
            text=value,
            font=ctk.CTkFont(family="Segoe UI", size=26, weight="bold"),
            text_color=COLORS["text_primary"],
        )
        self.value_label.pack(side="left")

        self.title_label = ctk.CTkLabel(
            top_row,
            text=title,
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=COLORS["text_secondary"],
        )
        self.title_label.pack(side="left", padx=(12, 0), pady=(7, 0))

        self.helper_label = ctk.CTkLabel(
            content,
            text=helper,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=COLORS["text_muted"],
        )
        self.helper_label.pack(anchor="w", pady=(5, 0))

    def set_value(self, value: str):
        self.value_label.configure(text=value)

    def set_title(self, title: str):
        self.title_label.configure(text=title)

    def set_helper(self, helper: str):
        self.helper_label.configure(text=helper)


class PremiumButton(ctk.CTkButton):
    """Primary action button."""

    def __init__(self, master, **kwargs):
        default_config = {
            "corner_radius": 8,
            "height": 38,
            "font": ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            "fg_color": COLORS["accent_primary"],
            "hover_color": COLORS["accent_secondary"],
            "text_color": COLORS["text_on_accent"],
            "text_color_disabled": COLORS["text_muted"],
        }
        default_config.update(kwargs)
        super().__init__(master, **default_config)

    def configure(self, require_redraw=False, **kwargs):
        if "state" in kwargs:
            # A bright fill would make a disabled button look ready and its label unreadable.
            fill = "bg_elevated" if kwargs["state"] == "disabled" else "accent_primary"
            kwargs.setdefault("fg_color", COLORS[fill])
        super().configure(require_redraw, **kwargs)


class SecondaryButton(ctk.CTkButton):
    """Secondary action button with consistent disabled treatment."""

    def __init__(self, master, **kwargs):
        default_config = {
            "corner_radius": 8,
            "height": 38,
            "font": ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            "fg_color": COLORS["bg_elevated"],
            "hover_color": COLORS["bg_hover"],
            "text_color": COLORS["text_secondary"],
            "text_color_disabled": COLORS["text_muted"],
            "border_width": 1,
            "border_color": COLORS["border_subtle"],
        }
        default_config.update(kwargs)
        super().__init__(master, **default_config)


def describe_shown_scan(
    shown: Optional[ScanResult],
    last_full: Optional[ScanResult],
    last_partial: Optional[ScanResult],
    is_scanning: bool,
) -> Tuple[str, str]:
    """Return the notice above the table and its button's label, '' where there's none."""
    if shown is None:
        return "", ""
    kind = "full" if shown.complete else "partial"
    when = f"{shown.finished:%b} {shown.finished.day}, {shown.finished:%I:%M %p}".replace(", 0", ", ")
    if is_scanning:
        return (f"A new scan is running. These rows are from the {kind} scan on {when}.", "") if shown.applications else ("", "")
    if not shown.complete:
        return (
            f"PARTIAL. {shown.problem}, so some programs are missing here. Exports are marked as partial.",
            "Show the last full scan" if last_full else "",
        )
    if last_partial is None:
        return "", ""
    found = len(last_partial.applications)
    return (
        f"{last_partial.problem}. You're still looking at the full scan from {when}.",
        f"Show {found} partial rows" if found else "",
    )


def export_filename(stem: str, extension: str, scan: Optional[ScanResult]) -> str:
    """Suggest a dated file name that says so when the scan behind it is partial."""
    partial = "_PARTIAL" if scan is not None and not scan.complete else ""
    return f"{stem}{partial}_{datetime.now():%Y%m%d_%H%M%S}{extension}"


def shown_diagnostics(scan: Optional[ScanResult]) -> List[ScanDiagnostic]:
    return scan.diagnostics if scan is not None else []


def gap_note(scan: Optional[ScanResult], export_format: str) -> str:
    """Return a paragraph for an export's message when the scan couldn't read all it's made from."""
    gaps = describe_gaps(shown_diagnostics(scan), export_format)
    return f"\n\n{gaps}" if gaps else ""


# ══════════════════════════════════════════════════════════════════════════════
# MAIN APPLICATION WINDOW
# ══════════════════════════════════════════════════════════════════════════════

class AppListWindow(ctk.CTk):
    """Main application window."""

    def __init__(self):
        super().__init__()

        # Window configuration
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1400x900")
        self.minsize(1200, 700)

        # Set dark title bar on Windows
        self._set_dark_title_bar()

        # Configure appearance
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.configure(fg_color=COLORS["bg_primary"])

        # State
        self.scanner = None
        self.applications: List[Application] = []
        self.filtered_apps: List[Application] = []
        self.scan_diagnostics: List[ScanDiagnostic] = []
        self.ledger_problem = ""  # why the last scan isn't in the scan ledger
        self.report_scans: List[Dict[str, Any]] = []  # recorded scans the open report can save as JSON
        self.tree_iid_to_index: Dict[str, int] = {}
        self.scan_thread = None
        self.shown_scan: Optional[ScanResult] = None
        self.last_full_scan: Optional[ScanResult] = None
        self.last_partial_scan: Optional[ScanResult] = None
        self._scan_poll_id = None
        self.sort_column = "name"
        self.sort_reverse = False
        self.current_page = 0
        self.page_size = PAGE_SIZE
        self.group_by_source_var = tk.BooleanVar(value=False)
        self.group_by_var = tk.StringVar(value="None")
        self.redact_exports_var = tk.BooleanVar(value=False)
        self.exact_versions_var = tk.BooleanVar(value=False)
        self.is_scanning = False
        self.scan_has_run = False
        self._filter_debounce_id = None
        self._baseline_path = os.path.join(os.environ.get("APPDATA", ""), "AppList", "baseline.json")
        self._layout_path = os.path.join(os.environ.get("APPDATA", ""), "AppList", "layout.json")
        self._all_columns = (
            "name", "publisher", "version", "install_date", "last_used_date",
            "type", "source", "upgrade_available", "pin_status", "winget_id",
            "sha256_hash", "virustotal", "consistency", "size", "architecture",
            "install_location", "registry_key", "measured_size", "bloatware",
            "startup_impact",
        )
        self._default_visible = {
            "name", "publisher", "version", "install_date", "type", "source",
            "upgrade_available", "winget_id", "size",
        }
        self._visible_columns = self._load_column_layout()

        # Build UI
        self._create_header()
        self._create_stats_panel()
        self._create_toolbar()
        self._create_main_content()
        self._create_status_bar()
        self._set_export_buttons_enabled(False)
        self._update_pagination_controls(0, 0)
        self._show_empty_state(
            "No inventory yet",
            "Run a scan to discover installed apps, package inventory, and recent-use signals.",
            action_text="Scan System",
            action_command=self._start_scan,
        )

        # Configure treeview style
        self._configure_treeview_style()

        # Bind events
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _set_dark_title_bar(self):
        """Enable dark title bar on Windows 10/11."""
        try:
            import ctypes as _ctypes
            self.update()
            hwnd = _ctypes.windll.user32.GetParent(self.winfo_id())
            DWMWA_USE_IMMERSIVE_DARK_MODE = 20
            _ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE,
                _ctypes.byref(_ctypes.c_int(1)), _ctypes.sizeof(_ctypes.c_int)
            )
        except (AttributeError, OSError, ValueError, tk.TclError):
            pass

    def _configure_treeview_style(self):
        """Configure premium treeview styling."""
        style = ttk.Style()

        style.theme_use("clam")

        # Treeview configuration
        style.configure(
            "Premium.Treeview",
            background=COLORS["bg_secondary"],
            foreground=COLORS["text_primary"],
            fieldbackground=COLORS["bg_secondary"],
            borderwidth=0,
            bordercolor=COLORS["bg_secondary"],
            lightcolor=COLORS["bg_secondary"],
            darkcolor=COLORS["bg_secondary"],
            relief="flat",
            font=("Segoe UI", 10),
            rowheight=34,
        )
        style.layout("Premium.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])

        style.configure(
            "Premium.Treeview.Heading",
            background=COLORS["table_header"],
            foreground=COLORS["text_primary"],
            borderwidth=0,
            font=("Segoe UI", 10, "bold"),
            relief="flat",
        )

        style.map(
            "Premium.Treeview",
            background=[("selected", COLORS["table_selected"])],
            foreground=[("selected", COLORS["text_primary"])],
        )

        style.map(
            "Premium.Treeview.Heading",
            background=[("active", COLORS["bg_elevated"])],
            foreground=[("active", COLORS["text_primary"])],
        )

        # Scrollbar styling
        style.configure(
            "Premium.Vertical.TScrollbar",
            background=COLORS["bg_elevated"],
            troughcolor=COLORS["bg_secondary"],
            borderwidth=0,
            arrowsize=0,
        )
        style.configure(
            "Premium.Horizontal.TScrollbar",
            background=COLORS["bg_elevated"],
            troughcolor=COLORS["bg_secondary"],
            borderwidth=0,
            arrowsize=0,
        )

    def _create_header(self):
        """Create the premium header section."""
        header_frame = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_secondary"],
            corner_radius=0,
            height=88,
        )
        header_frame.pack(fill="x", padx=0, pady=0)
        header_frame.pack_propagate(False)

        # Inner container
        inner = ctk.CTkFrame(header_frame, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=30, pady=17)

        # Left side - branding
        brand_frame = ctk.CTkFrame(inner, fg_color="transparent")
        brand_frame.pack(side="left", fill="y")

        # App icon placeholder
        icon_label = ctk.CTkLabel(
            brand_frame,
            text="◈",
            font=ctk.CTkFont(size=32),
            text_color=COLORS["accent_primary"],
        )
        icon_label.pack(side="left", padx=(0, 14))

        # Title stack
        title_stack = ctk.CTkFrame(brand_frame, fg_color="transparent")
        title_stack.pack(side="left", fill="y", pady=2)

        title_row = ctk.CTkFrame(title_stack, fg_color="transparent")
        title_row.pack(anchor="w")

        title_label = ctk.CTkLabel(
            title_row,
            text=APP_NAME,
            font=ctk.CTkFont(family="Segoe UI", size=23, weight="bold"),
            text_color=COLORS["text_primary"],
        )
        title_label.pack(side="left")

        version_label = ctk.CTkLabel(
            title_row,
            text=f"v{APP_VERSION}",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=COLORS["text_muted"],
        )
        version_label.pack(side="left", padx=(10, 0), pady=(4, 0))

        subtitle_label = ctk.CTkLabel(
            title_stack,
            text=APP_SUBTITLE,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=COLORS["text_secondary"],
        )
        subtitle_label.pack(anchor="w")

        # Right side - primary actions
        actions_frame = ctk.CTkFrame(inner, fg_color="transparent")
        actions_frame.pack(side="right", fill="y")

        self.scan_button = PremiumButton(
            actions_frame,
            text="Scan System",
            width=150,
            command=self._start_scan,
        )
        self.scan_button.pack(side="left", padx=(0, 10))

        self.cancel_button = SecondaryButton(
            actions_frame,
            text="Cancel",
            width=96,
            command=self._cancel_scan,
            state="disabled",
        )
        self.cancel_button.pack(side="left")

    def _create_stats_panel(self):
        """Create the statistics dashboard panel."""
        stats_frame = ctk.CTkFrame(
            self,
            fg_color="transparent",
            height=102,
        )
        stats_frame.pack(fill="x", padx=30, pady=(18, 0))
        stats_frame.pack_propagate(False)

        # Stats cards
        self.stats_total = StatsCard(
            stats_frame,
            "Total",
            "0",
            "All applications found",
            COLORS["accent_primary"],
        )
        self.stats_total.pack(side="left", fill="both", expand=True, padx=(0, 10))

        self.stats_desktop = StatsCard(
            stats_frame,
            "Desktop",
            "0",
            "Registry and desktop entries",
            COLORS["accent_secondary"],
        )
        self.stats_desktop.pack(side="left", fill="both", expand=True, padx=(0, 10))

        self.stats_store = StatsCard(
            stats_frame,
            "Store",
            "0",
            "Microsoft Store packages",
            COLORS["accent_success"],
        )
        self.stats_store.pack(side="left", fill="both", expand=True, padx=(0, 10))

        self.stats_unregistered = StatsCard(
            stats_frame,
            "Other",
            "0",
            "Packages, drivers, services and more",
            COLORS["accent_warning"],
        )
        self.stats_unregistered.pack(side="left", fill="both", expand=True)

    def _create_toolbar(self):
        """Create the toolbar with search and export options."""
        toolbar_frame = ctk.CTkFrame(
            self,
            fg_color="transparent",
            height=92,
        )
        toolbar_frame.pack(fill="x", padx=30, pady=(18, 12))
        toolbar_frame.pack_propagate(False)

        top_row = ctk.CTkFrame(toolbar_frame, fg_color="transparent")
        top_row.pack(fill="x")

        bottom_row = ctk.CTkFrame(toolbar_frame, fg_color="transparent")
        bottom_row.pack(fill="x", pady=(10, 0))

        self.search_var = tk.StringVar()
        self.search_var.trace("w", self._on_search_changed)

        search_label = ctk.CTkLabel(
            top_row,
            text="Search",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=COLORS["text_muted"],
        )
        search_label.pack(side="left", padx=(0, 8))

        self.search_entry = ctk.CTkEntry(
            top_row,
            placeholder_text="Search applications...",
            textvariable=self.search_var,
            width=300,
            height=38,
            font=ctk.CTkFont(family="Segoe UI", size=13),
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border_subtle"],
            placeholder_text_color=COLORS["text_muted"],
            corner_radius=8,
        )
        self.search_entry.pack(side="left", fill="x", expand=True)

        self.filter_var = tk.StringVar(value="All Types")
        self.filter_dropdown = ctk.CTkComboBox(
            top_row,
            values=TYPE_FILTERS,
            variable=self.filter_var,
            width=180,
            height=38,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border_subtle"],
            button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_hover"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_elevated"],
            corner_radius=8,
            state="readonly",
            command=self._on_filter_changed,
        )
        self.filter_dropdown.pack(side="left", padx=(10, 0))

        self.source_filter_var = tk.StringVar(value="All Sources")
        self.source_filter_dropdown = ctk.CTkComboBox(
            top_row,
            values=list(SOURCE_FILTERS),
            variable=self.source_filter_var,
            width=190,
            height=38,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border_subtle"],
            button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_hover"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_elevated"],
            corner_radius=8,
            state="readonly",
            command=self._on_filter_changed,
        )
        self.source_filter_dropdown.pack(side="left", padx=(10, 0))

        self.upgrade_filter_var = tk.StringVar(value="Any Upgrade State")
        self.upgrade_filter_dropdown = ctk.CTkComboBox(
            top_row,
            values=UPGRADE_FILTERS,
            variable=self.upgrade_filter_var,
            width=190,
            height=38,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border_subtle"],
            button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_hover"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_elevated"],
            corner_radius=8,
            state="readonly",
            command=self._on_filter_changed,
        )
        self.upgrade_filter_dropdown.pack(side="left", padx=(10, 0))

        group_label = ctk.CTkLabel(
            top_row,
            text="Group:",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=COLORS["text_secondary"],
        )
        group_label.pack(side="left", padx=(10, 4))

        self.group_by_dropdown = ctk.CTkOptionMenu(
            top_row,
            values=["None", "Source", "Publisher", "Install Year", "Drive"],
            variable=self.group_by_var,
            command=lambda _: self._on_grouping_changed(),
            width=130,
            height=38,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_hover"],
            text_color=COLORS["text_primary"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_text_color=COLORS["text_primary"],
            dropdown_hover_color=COLORS["bg_elevated"],
        )
        self.group_by_dropdown.pack(side="left")

        export_hint = ctk.CTkLabel(
            bottom_row,
            text="Exports use the current filtered view.",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=COLORS["text_muted"],
        )
        export_hint.pack(side="left")

        self.pagination_frame = ctk.CTkFrame(bottom_row, fg_color="transparent")
        self.pagination_frame.pack(side="left", padx=(18, 0))

        self.prev_page_btn = SecondaryButton(
            self.pagination_frame, text="Previous", width=92, command=self._previous_page
        )
        self.prev_page_btn.pack(side="left", padx=(0, 6))

        self.page_label = ctk.CTkLabel(
            self.pagination_frame,
            text="Page 0/0",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color=COLORS["text_muted"],
        )
        self.page_label.pack(side="left", padx=(0, 6))

        self.next_page_btn = SecondaryButton(
            self.pagination_frame, text="Next", width=72, command=self._next_page
        )
        self.next_page_btn.pack(side="left")

        export_frame = ctk.CTkFrame(bottom_row, fg_color="transparent")
        export_frame.pack(side="right")

        self.redact_exports_checkbox = ctk.CTkCheckBox(
            export_frame,
            text="Redact machine data",
            variable=self.redact_exports_var,
            width=132,
            height=28,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=COLORS["text_secondary"],
            fg_color=COLORS["accent_primary"],
            hover_color=COLORS["accent_secondary"],
            checkmark_color=COLORS["text_on_accent"],
        )
        self.redact_exports_checkbox.pack(side="left", padx=(0, 10))

        self.export_menu = self._create_menu()
        for group in (
            (
                ("Text", self._export_txt),
                ("CSV", self._export_csv),
                ("Markdown", self._export_markdown),
                ("JSON", self._export_json),
                ("HTML Dashboard", self._export_html),
            ),
            (
                ("Winget Packages", self._export_winget),
                ("pip Requirements", self._export_pip),
                ("Chocolatey Packages", self._export_choco),
                ("Restore Bundle", self._export_bundle),
            ),
            (
                ("PowerShell Install Script", self._export_ps1),
                ("Removal Script", self._export_removal),
            ),
        ):
            for label, command in group:
                self.export_menu.add_command(label=label, command=command)
            self.export_menu.add_separator()
        self.export_menu.add_checkbutton(label="Use Exact Winget Versions", variable=self.exact_versions_var)
        self.export_button = SecondaryButton(
            export_frame, text="Export ▾", width=100,
            command=lambda: self._open_menu(self.export_menu, self.export_button),
        )
        self.export_button.pack(side="left", padx=(0, 6))

        self.tools_menu = self._create_menu()
        self.tools_menu.add_command(label="Choose Columns", command=self._show_column_chooser)
        self.tools_menu.add_separator()
        self.tools_menu.add_command(label="Save Baseline", command=self._save_baseline)
        self.tools_menu.add_command(label="Compare with Baseline", command=self._compare_baseline)
        self.tools_menu.add_command(label="Compare with File", command=self._compare_files)
        self.tools_menu.add_separator()
        self.tools_menu.add_command(label="Scan Diagnostics", command=self._show_diagnostics)
        self.tools_button = SecondaryButton(
            export_frame, text="Tools ▾", width=92,
            command=lambda: self._open_menu(self.tools_menu, self.tools_button),
        )
        self.tools_button.pack(side="left")

    def _create_menu(self) -> tk.Menu:
        return tk.Menu(
            self, tearoff=0,
            bg=COLORS["bg_card"], fg=COLORS["text_primary"],
            activebackground=COLORS["bg_hover"], activeforeground=COLORS["text_primary"],
            disabledforeground=COLORS["text_muted"], selectcolor=COLORS["accent_primary"],
        )

    def _open_menu(self, menu: tk.Menu, button: SecondaryButton):
        """Drop a menu down from its button."""
        try:
            menu.tk_popup(button.winfo_rootx(), button.winfo_rooty() + button.winfo_height())
        finally:
            menu.grab_release()

    def _create_main_content(self):
        """Create the main content area with treeview."""
        content_frame = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=8,
            border_width=1,
            border_color=COLORS["border_subtle"],
        )
        content_frame.pack(fill="both", expand=True, padx=30, pady=(0, 14))

        # Treeview columns
        columns = (
            "name", "publisher", "version", "install_date", "last_used_date",
            "type", "source", "upgrade_available", "pin_status", "winget_id",
            "sha256_hash", "virustotal", "consistency", "size", "architecture",
            "install_location", "registry_key", "measured_size", "bloatware",
            "startup_impact",
        )

        # Says which scan the rows come from when that isn't obvious
        self.scan_notice = ctk.CTkFrame(
            content_frame, fg_color=COLORS["bg_primary"], corner_radius=6,
            border_width=1, border_color=COLORS["border_strong"],
        )
        self.scan_notice_label = ctk.CTkLabel(
            self.scan_notice, text="",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=COLORS["accent_warning"],
        )
        self.scan_notice_label.pack(side="left", padx=12, pady=8)
        self.scan_notice_button = SecondaryButton(
            self.scan_notice, text="", width=170, command=self._switch_shown_scan,
        )

        # Create treeview with scrollbar
        tree_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        tree_frame.pack(fill="both", expand=True, padx=2, pady=2)
        self.tree_frame = tree_frame

        # Scrollbars
        y_scroll = ctk.CTkScrollbar(
            tree_frame, orientation="vertical", width=12, corner_radius=4,
            fg_color=COLORS["bg_secondary"], button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_hover"],
        )
        x_scroll = ctk.CTkScrollbar(
            tree_frame, orientation="horizontal", height=12, corner_radius=4,
            fg_color=COLORS["bg_secondary"], button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_hover"],
        )

        self.tree = ttk.Treeview(
            tree_frame, columns=columns, show="tree headings",
            style="Premium.Treeview",
            yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set,
        )

        y_scroll.configure(command=self.tree.yview)
        x_scroll.configure(command=self.tree.xview)

        # Configure columns
        column_config = {
            "name": ("Application", 260),
            "publisher": ("Publisher", 180),
            "version": ("Version", 100),
            "install_date": ("Installed", 105),
            "last_used_date": ("Last Used", 215),
            "type": ("Type", 132),
            "source": ("Source", 132),
            "upgrade_available": ("Upgrade", 175),
            "pin_status": ("Pin", 120),
            "winget_id": ("Winget ID", 200),
            "sha256_hash": ("SHA-256", 240),
            "virustotal": ("VirusTotal", 105),
            "consistency": ("Consistency", 170),
            "size": ("Size", 90),
            "architecture": ("Arch", 80),
            "install_location": ("Location", 280),
            "registry_key": ("Registry Key", 320),
            "measured_size": ("Measured Size", 110),
            "bloatware": ("Bloatware", 140),
            "startup_impact": ("Startup Impact", 120),
        }

        for col, (heading, width) in column_config.items():
            self.tree.heading(col, text=heading, anchor="w", command=lambda c=col: self._sort_by_column(c))
            self.tree.column(col, width=width, minwidth=80, anchor="w")
        self.tree.heading("#0", text="Group", anchor="w")
        self.tree.column("#0", width=0, minwidth=0, stretch=False, anchor="w")

        self._apply_column_visibility()

        # Pack treeview and scrollbars
        y_scroll.pack(side="right", fill="y")
        x_scroll.pack(side="bottom", fill="x")
        self.tree.pack(side="left", fill="both", expand=True)

        self.tree.tag_configure("ghost", foreground=COLORS["accent_warning"])
        self.tree.tag_configure("update", foreground=COLORS["accent_secondary"])
        self.tree.tag_configure("group", foreground=COLORS["accent_primary"])

        self.empty_state_frame = ctk.CTkFrame(content_frame, fg_color="transparent", corner_radius=0, border_width=0)
        self.empty_icon = ctk.CTkLabel(
            self.empty_state_frame, text="AppList",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=COLORS["accent_primary"],
        )
        self.empty_icon.pack(padx=28, pady=(24, 8))

        self.empty_title = ctk.CTkLabel(
            self.empty_state_frame, text="No inventory yet",
            font=ctk.CTkFont(family="Segoe UI", size=20, weight="bold"),
            text_color=COLORS["text_primary"],
        )
        self.empty_title.pack(padx=28)

        self.empty_body = ctk.CTkLabel(
            self.empty_state_frame, text="Run a scan to discover installed applications.",
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=COLORS["text_secondary"], wraplength=420, justify="center",
        )
        self.empty_body.pack(padx=28, pady=(8, 18))

        self.empty_action = SecondaryButton(
            self.empty_state_frame, text="Scan System", width=142, command=self._start_scan,
        )
        self.empty_action.pack(padx=28, pady=(0, 24))

        self._create_report_panel(content_frame)

        # Context menu
        self.context_menu = self._create_menu()
        self.context_menu.add_command(label="Copy Name", command=self._copy_name)
        self.context_menu.add_command(label="Copy Install Location", command=self._copy_location)
        self.context_menu.add_command(label="Copy Registry Key", command=self._copy_registry)
        self.context_menu.add_command(label="Copy Uninstall Command", command=self._copy_uninstall)
        self.context_menu.add_command(label="Copy SHA-256", command=self._copy_sha256)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Open Install Location", command=self._open_location)
        self.context_menu.add_command(label="Open Registry Key in Regedit", command=self._open_registry_key)
        self.context_menu.add_command(label="Lookup on Winget", command=self._lookup_winget)
        self.context_menu.add_command(label="Open VirusTotal Report", command=self._open_virustotal)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Uninstall", command=self._uninstall_app)

        self.tree.bind("<Button-3>", self._show_context_menu)
        self.tree.bind("<Double-1>", self._on_double_click)

    def _create_report_panel(self, parent):
        """Create the panel that covers the table while a report is open."""
        self.report_frame = ctk.CTkFrame(parent, fg_color=COLORS["bg_card"], corner_radius=0)
        header = ctk.CTkFrame(self.report_frame, fg_color="transparent")
        header.pack(fill="x", padx=12, pady=(10, 8))
        self.report_title = ctk.CTkLabel(
            header, text="",
            font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"),
            text_color=COLORS["text_primary"],
        )
        self.report_title.pack(side="left")
        for text, command in (
            ("Close", self._close_report), ("Save As", self._save_report), ("Copy", self._copy_report),
        ):
            SecondaryButton(header, text=text, width=88, command=command).pack(side="right", padx=(6, 0))
        self.report_text = ctk.CTkTextbox(
            self.report_frame, wrap="word",
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color=COLORS["bg_primary"], text_color=COLORS["text_primary"],
            border_width=1, border_color=COLORS["border_subtle"],
        )
        self.report_text.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.report_text.bind("<Escape>", lambda _event: self._close_report())
        # Someone who changes a filter wants to see the table.
        for choice in (
            self.search_var, self.filter_var, self.source_filter_var, self.upgrade_filter_var, self.group_by_var,
        ):
            choice.trace_add("write", lambda *_: self._close_report())

    def _create_status_bar(self):
        """Create the status bar at the bottom."""
        status_frame = ctk.CTkFrame(self, fg_color=COLORS["bg_secondary"], corner_radius=0, height=52)
        status_frame.pack(fill="x", side="bottom")
        status_frame.pack_propagate(False)

        inner = ctk.CTkFrame(status_frame, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=30)

        self.status_dot = ctk.CTkLabel(inner, text="●", font=ctk.CTkFont(size=12), text_color=COLORS["accent_success"])
        self.status_dot.pack(side="left", pady=13, padx=(0, 10))

        self.status_label = ctk.CTkLabel(
            inner, text="Ready to scan",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=COLORS["text_secondary"],
        )
        self.status_label.pack(side="left", pady=13)

        self.count_label = ctk.CTkLabel(
            inner, text="No scan performed yet",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=COLORS["text_muted"],
        )
        self.count_label.pack(side="left", padx=(22, 0), pady=13)

        self.progress_percent_label = ctk.CTkLabel(
            inner, text="0%",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=COLORS["accent_primary"],
        )
        self.progress_percent_label.pack(side="right", pady=13)

        self.progress_bar = ctk.CTkProgressBar(
            inner, width=260, height=6,
            fg_color=COLORS["bg_tertiary"], progress_color=COLORS["accent_primary"], corner_radius=3,
        )
        self.progress_bar.pack(side="right", padx=(12, 12), pady=13)
        self.progress_bar.set(0)

        progress_label = ctk.CTkLabel(
            inner, text="Progress",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=COLORS["text_muted"],
        )
        progress_label.pack(side="right", pady=13)

    # ══════════════════════════════════════════════════════════════════════════
    # STATE HELPERS
    # ══════════════════════════════════════════════════════════════════════════

    def _set_export_buttons_enabled(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        self.export_button.configure(state=state)
        # Baselines hold the whole scan, so filters don't matter. Half a scan
        # would report everything it missed as removed.
        state = "normal" if self.shown_scan is not None and self.shown_scan.complete else "disabled"
        self.tools_menu.entryconfigure("Save Baseline", state=state)
        self.tools_menu.entryconfigure("Compare with Baseline", state=state)
        self.tools_menu.entryconfigure("Scan Diagnostics", state="normal" if self.scan_diagnostics else "disabled")

    def _update_pagination_controls(self, start: int, end: int):
        total = len(self.filtered_apps)
        page_count = 0 if total == 0 else ((total - 1) // self.page_size) + 1
        if total == 0:
            self.page_label.configure(text="Page 0/0")
        else:
            self.page_label.configure(
                text=f"Page {self.current_page + 1}/{page_count} ({start + 1}-{end})"
            )

        can_page = total > self.page_size and not self.is_scanning
        self.prev_page_btn.configure(state="normal" if can_page and self.current_page > 0 else "disabled")
        self.next_page_btn.configure(
            state="normal" if can_page and self.current_page < page_count - 1 else "disabled"
        )

    def _set_status_tone(self, tone: str):
        color_map = {
            "idle": COLORS["accent_success"],
            "progress": COLORS["accent_primary"],
            "warning": COLORS["accent_warning"],
            "error": COLORS["accent_error"],
        }
        self.status_dot.configure(text_color=color_map.get(tone, COLORS["text_muted"]))

    def _show_empty_state(self, title: str, body: str,
                          action_text: Optional[str] = None, action_command: Optional[Any] = None,
                          tone: str = "idle"):
        self.empty_icon.configure(text="AppList", text_color=COLORS["accent_primary"])
        self.empty_title.configure(text=title)
        self.empty_body.configure(text=body)
        if action_text and action_command:
            self.empty_action.configure(text=action_text, command=action_command, state="normal")
            if not self.empty_action.winfo_ismapped():
                self.empty_action.pack(padx=28, pady=(0, 24))
        else:
            self.empty_action.pack_forget()
        self._set_status_tone(tone)
        self.empty_state_frame.place(relx=0.5, rely=0.52, anchor="center")
        self.empty_state_frame.lift()
        self.report_frame.lift()  # An open report stays on top.

    def _hide_empty_state(self):
        self.empty_state_frame.place_forget()

    def _clear_filters(self):
        self.search_var.set("")
        self.filter_var.set("All Types")
        self.source_filter_var.set("All Sources")
        self.upgrade_filter_var.set("Any Upgrade State")
        self.current_page = 0
        self._cancel_filter_debounce()
        self._apply_filters()

    # ══════════════════════════════════════════════════════════════════════════
    # SCANNING LOGIC
    # ══════════════════════════════════════════════════════════════════════════

    def _start_scan(self):
        if self.is_scanning:
            return
        self.is_scanning = True
        self._set_status_tone("progress")
        self.scan_button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self._show_progress(0)
        self._refresh_scan_view()
        if not self.applications:
            self.count_label.configure(text="Scanning all configured sources")
            for card in (self.stats_total, self.stats_desktop, self.stats_store, self.stats_unregistered):
                card.set_value("...")

        # The scan thread only writes to this queue. Tk isn't safe to call from there.
        events = queue.SimpleQueue()
        scanner = ApplicationScanner(
            progress_callback=lambda value, maximum: events.put(("progress", value, maximum)),
            status_callback=lambda status: events.put(("status", status)),
        )
        self.scanner = scanner
        self.scan_thread = threading.Thread(
            target=lambda: events.put(("finished", scanner.scan())), daemon=True
        )
        self.scan_thread.start()
        self._poll_scan(events)

    def _poll_scan(self, events: queue.SimpleQueue):
        """Show what the scan thread reported since the last look."""
        while True:
            try:
                kind, *details = events.get_nowait()
            except queue.Empty:
                break
            if kind == "finished":
                self._scan_poll_id = None
                self._on_scan_finished(*details)
                return
            if self.scanner._cancelled:
                continue
            if kind == "progress":
                self._show_progress(*details)
            else:
                self._update_status(*details)
        self._scan_poll_id = self.after(SCAN_POLL_MS, self._poll_scan, events)

    def _cancel_scan(self):
        if self.scanner and self.is_scanning:
            self.scanner.cancel()
            self.cancel_button.configure(state="disabled")
            self._update_status("Stopping the scan...")
            self._set_status_tone("warning")

    def _on_scan_finished(self, result: ScanResult):
        self.is_scanning = False
        self.scan_has_run = True
        self.scan_button.configure(state="normal")
        self.cancel_button.configure(state="disabled")
        found = len(result.applications)

        if result.complete:
            keep_known_winget_ids(result, self.last_full_scan)
        # First, since it marks sources that found far less than in the last scan.
        self._save_scan_log(result)
        if result.complete:
            self.last_full_scan, self.last_partial_scan = result, None
            self._show_scan(result)
            self._show_progress(100)
            notices = sum(
                1 for diagnostic in result.diagnostics
                if diagnostic.status in {"skipped", "warning", "failed"} or diagnostic.warnings
            )
            if notices:
                self._update_status(
                    f"Scan complete with {notices} diagnostic notices. Found {found} applications."
                )
            else:
                self._update_status(f"Scan complete. Found {found} applications.")
            self._set_status_tone("warning" if notices else "idle")
        else:
            self.last_partial_scan = result
            self._show_scan(self.last_full_scan or result)
            self._show_progress(0)
            cancelled = self.scanner._cancelled
            self._update_status(
                f"Scan {'cancelled' if cancelled else 'failed'}. It found {found} applications before it stopped."
            )
            self._set_status_tone("warning" if cancelled else "error")
        if not result.complete and not self.scanner._cancelled:
            messagebox.showerror("Scan Error", f"{result.problem}\n\nThe last full scan is still here if you had one.")

    def _show_scan(self, result: ScanResult):
        """Put a scan's rows in the table, or redraw them if they're already there."""
        if result is self.shown_scan:
            self._refresh_scan_view()
            return
        self.shown_scan = result
        self.applications = result.applications
        self.scan_diagnostics = result.diagnostics
        kinds = Counter(app.app_type for app in self.applications)
        self.stats_total.set_value(str(len(self.applications)))
        self.stats_desktop.set_value(str(kinds["Desktop"]))
        self.stats_store.set_value(str(kinds["Store App"]))
        self.stats_unregistered.set_value(str(len(self.applications) - kinds["Desktop"] - kinds["Store App"]))
        self._apply_filters()
        self._refresh_scan_notice()

    def _refresh_scan_view(self):
        self._populate_treeview()
        self._refresh_scan_notice()

    def _refresh_scan_notice(self):
        notice, action = describe_shown_scan(
            self.shown_scan, self.last_full_scan, self.last_partial_scan, self.is_scanning
        )
        self.scan_notice_label.configure(text=notice)
        self.scan_notice_button.configure(text=action)
        if action:
            self.scan_notice_button.pack(side="right", padx=8, pady=6)
        else:
            self.scan_notice_button.pack_forget()
        if notice:
            self.scan_notice.pack(fill="x", padx=6, pady=(6, 2), before=self.tree_frame)
        else:
            self.scan_notice.pack_forget()

    def _switch_shown_scan(self):
        """Go between the last full scan and the partial one after it."""
        self._show_scan(self.last_partial_scan if self.shown_scan.complete else self.last_full_scan)

    def _show_progress(self, value: float, maximum: float = 100):
        ratio = 0 if maximum <= 0 else max(0, min(value / maximum, 1))
        self.progress_bar.set(ratio)
        self.progress_percent_label.configure(text=f"{round(ratio * 100)}%")

    def _update_status(self, status: str):
        self.status_label.configure(text=status)

    # ══════════════════════════════════════════════════════════════════════════
    # FILTERING & SORTING
    # ══════════════════════════════════════════════════════════════════════════

    def _get_group_key_func(self):
        mode = self.group_by_var.get()
        if mode == "Source":
            return lambda app: app.source or "Unknown"
        elif mode == "Publisher":
            return lambda app: app.publisher or "(No Publisher)"
        elif mode == "Install Year":
            return lambda app: app.install_date[:4] if app.install_date and len(app.install_date) >= 4 else "(Unknown Year)"
        elif mode == "Drive":
            return lambda app: (app.install_location[:3] if app.install_location and len(app.install_location) >= 3 and app.install_location[1] == ":" else "(No Location)")
        return None

    def _populate_treeview(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.tree_iid_to_index = {}

        self.current_page, start, end = get_page_bounds(
            len(self.filtered_apps), self.current_page, self.page_size
        )
        page_apps = self.filtered_apps[start:end]

        self._sync_group_column()
        group_key_func = self._get_group_key_func()
        if group_key_func is not None:
            self._populate_grouped_rows(page_apps, start, group_key_func)
        else:
            self._populate_flat_rows(page_apps, start)

        if self.applications:
            if self.filtered_apps:
                self.count_label.configure(
                    text=f"Showing {start + 1}-{end} of {len(self.filtered_apps)} filtered / {len(self.applications)} total"
                )
            else:
                self.count_label.configure(text=f"Showing 0 of {len(self.applications)}")
        elif self.scan_has_run:
            self.count_label.configure(text="0 applications found")
        else:
            self.count_label.configure(text="No scan performed yet")

        self._set_export_buttons_enabled(bool(self.filtered_apps) and not self.is_scanning)
        self._update_pagination_controls(start, end)

        if self.is_scanning and not self.applications:
            self._show_empty_state(
                "Scanning system",
                "Collecting registry, Store, package-manager, winget, and recent-use details.",
                tone="progress",
            )
        elif not self.applications and self.shown_scan is not None and not self.shown_scan.complete:
            self._show_empty_state(
                "No inventory yet",
                f"{self.shown_scan.problem} before it found anything. Run it again when you're ready.",
                action_text="Scan System", action_command=self._start_scan, tone="warning",
            )
        elif not self.applications and self.scan_has_run:
            self._show_empty_state(
                "No applications found",
                "The scan completed, but no matching applications were detected from the enabled sources.",
                action_text="Scan Again", action_command=self._start_scan, tone="warning",
            )
        elif not self.applications:
            self._show_empty_state(
                "No inventory yet",
                "Run a scan to discover installed apps, package inventory, and recent-use signals.",
                action_text="Scan System", action_command=self._start_scan,
            )
        elif not self.filtered_apps:
            self._show_empty_state(
                "No matches",
                "Clear the search or filters to return to the full inventory.",
                action_text="Clear filters", action_command=self._clear_filters, tone="warning",
            )
        else:
            self._hide_empty_state()

    def _sync_group_column(self):
        if self.group_by_source_var.get():
            self.tree.column("#0", width=190, minwidth=130, stretch=False, anchor="w")
        else:
            self.tree.column("#0", width=0, minwidth=0, stretch=False, anchor="w")

    def _row_values(self, app: Application):
        status = ""
        row_tags = ()
        if app.ghost:
            status = "Missing path"
            row_tags = ("ghost",)
        elif app.upgrade_available:
            status = app.upgrade_available
            row_tags = ("update",)

        values = (
            app.name, app.publisher, app.version, app.install_date,
            app.last_used,
            app.app_type, app.source, status, app.pin_status,
            f"{app.winget_id} (name match)" if app.winget_match else app.winget_id,
            app.sha256_hash, "Report" if app.virustotal_url else "",
            app.consistency_status,
            app.estimated_size, app.architecture,
            app.location, app.uninstall_registry_key,
            app.measured_size, app.bloatware, app.startup_impact,
        )
        return values, row_tags

    def _populate_flat_rows(self, page_apps: List[Application], start: int):
        for offset, app in enumerate(page_apps):
            index = start + offset
            values, row_tags = self._row_values(app)
            iid = f"app-{index}"
            self.tree_iid_to_index[iid] = index
            self.tree.insert("", "end", iid=iid, text="", values=values, tags=row_tags)

    def _populate_grouped_rows(self, page_apps: List[Application], start: int, key_func=None):
        if key_func is None:
            key_func = lambda app: app.source or "Unknown"

        group_counts: Dict[str, int] = {}
        for app in self.filtered_apps:
            g = key_func(app)
            group_counts[g] = group_counts.get(g, 0) + 1

        group_nodes: Dict[str, str] = {}
        blank_values = ("",) * 19

        for offset, app in enumerate(page_apps):
            index = start + offset
            group = key_func(app)
            if group not in group_nodes:
                group_iid = f"group-{len(group_nodes)}-{self._normalize_tree_iid(group)}"
                group_nodes[group] = group_iid
                self.tree.insert(
                    "",
                    "end",
                    iid=group_iid,
                    text=f"{group} ({group_counts.get(group, 0)})",
                    values=blank_values,
                    open=True,
                    tags=("group",),
                )

            values, row_tags = self._row_values(app)
            iid = f"app-{index}"
            self.tree_iid_to_index[iid] = index
            self.tree.insert(group_nodes[group], "end", iid=iid, text="", values=values, tags=row_tags)

    def _normalize_tree_iid(self, value: str) -> str:
        return "".join(ch if ch.isalnum() else "-" for ch in value.lower())[:40] or "unknown"

    def _previous_page(self):
        if self.current_page > 0:
            self.current_page -= 1
            self._populate_treeview()

    def _next_page(self):
        page_count = 0 if not self.filtered_apps else ((len(self.filtered_apps) - 1) // self.page_size) + 1
        if self.current_page < page_count - 1:
            self.current_page += 1
            self._populate_treeview()

    def _apply_filters(self):
        self.current_page = 0
        search_text = self.search_var.get().lower()
        app_type = APP_TYPES.get(self.filter_var.get())
        sources = SOURCE_FILTERS[self.source_filter_var.get()]
        upgrade_filter = self.upgrade_filter_var.get()

        self.filtered_apps = []

        for app in self.applications:
            if search_text:
                searchable = (
                    f"{app.name} {app.publisher} {app.version} {app.install_location} "
                    f"{app.uninstall_registry_key} {app.source} {app.app_type} {app.winget_id} {app.service_name} "
                    f"{app.package_family} {app.signature_kind} {app.entry_path} "
                    f"{app.last_used} {app.executable_path} {app.sha256_hash} {app.virustotal_url} "
                    f"{app.consistency_status}"
                ).lower()
                if search_text not in searchable:
                    continue

            if app_type and app.app_type != app_type:
                continue
            if sources is not None and app.source not in sources:
                continue

            if upgrade_filter == "Updates Available" and not app.upgrade_available:
                continue
            elif upgrade_filter == "Pinned" and not app.pin_status:
                continue
            elif upgrade_filter == "Missing Install Path" and not app.ghost:
                continue
            elif upgrade_filter == "Winget Matched" and not app.winget_id:
                continue
            elif upgrade_filter == "No Winget Match" and app.winget_id:
                continue

            self.filtered_apps.append(app)

        self._apply_sort()
        self._populate_treeview()

    def _on_search_changed(self, *args):
        self._schedule_filter_apply()

    def _on_filter_changed(self, *args):
        self._schedule_filter_apply()

    def _cancel_filter_debounce(self):
        debounce_id = getattr(self, "_filter_debounce_id", None)
        if debounce_id is None:
            return
        try:
            self.after_cancel(debounce_id)
        except tk.TclError:
            pass
        self._filter_debounce_id = None

    def _schedule_filter_apply(self):
        self._cancel_filter_debounce()
        self._filter_debounce_id = self.after(
            FILTER_DEBOUNCE_MS,
            self._run_debounced_filter_apply,
        )

    def _run_debounced_filter_apply(self):
        self._filter_debounce_id = None
        self._apply_filters()

    def _on_grouping_changed(self):
        self.group_by_source_var.set(self.group_by_var.get() != "None")
        self.current_page = 0
        self._populate_treeview()

    def _sort_by_column(self, column: str):
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = False
        self._apply_sort()
        self._populate_treeview()

    def _apply_sort(self):
        attr_map = {
            "name": "name", "publisher": "publisher", "version": "version",
            "install_date": "install_date", "last_used_date": "last_used_date",
            "install_location": "location",
            "registry_key": "uninstall_registry_key", "type": "app_type",
            "source": "source", "size": "estimated_size", "architecture": "architecture",
            "winget_id": "winget_id", "upgrade_available": "upgrade_available",
            "pin_status": "pin_status", "sha256_hash": "sha256_hash",
            "virustotal": "virustotal_url", "consistency": "consistency_status",
            "measured_size": "measured_size", "bloatware": "bloatware",
            "startup_impact": "startup_impact",
        }
        attr = attr_map.get(self.sort_column, "name")
        self.filtered_apps.sort(key=lambda x: str(getattr(x, attr, "")).lower(), reverse=self.sort_reverse)

    def _ensure_exportable_rows(self) -> bool:
        if not self.applications:
            self._update_status("Run a scan before exporting an inventory.")
            messagebox.showwarning("No Inventory", "Run a scan before exporting an inventory.")
            return False
        if not self.filtered_apps:
            self._update_status("No filtered rows available to export.")
            messagebox.showwarning(
                "No Matching Rows",
                "The current search and filters have no rows to export. Clear filters or search again.",
            )
            return False
        return True

    # ══════════════════════════════════════════════════════════════════════════
    # EXPORT FUNCTIONS
    # ══════════════════════════════════════════════════════════════════════════

    def _export_txt(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Export", ".txt", self.shown_scan), title="Export as Text File",
        )
        if not filepath:
            return
        try:
            write_txt_export(self.filtered_apps, filepath, self.scan_diagnostics, redacted=self.redact_exports_var.get())
            self._update_status(f"Exported {len(self.filtered_apps)} rows to TXT.")
            messagebox.showinfo("Export Complete", f"Successfully exported {len(self.filtered_apps)} applications to:\n{filepath}")
        except OSError as e:
            self._update_status("TXT export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_csv(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Export", ".csv", self.shown_scan), title="Export as CSV File",
        )
        if not filepath:
            return
        try:
            write_csv_export(self.filtered_apps, filepath, redacted=self.redact_exports_var.get())
            self._update_status(f"Exported {len(self.filtered_apps)} rows to CSV.")
            messagebox.showinfo("Export Complete", f"Successfully exported {len(self.filtered_apps)} applications to:\n{filepath}")
        except (OSError, csv.Error) as e:
            self._update_status("CSV export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_markdown(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".md", filetypes=[("Markdown Files", "*.md"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Export", ".md", self.shown_scan), title="Export as Markdown Report",
        )
        if not filepath:
            return
        try:
            write_markdown_export(self.filtered_apps, filepath, self.scan_diagnostics, redacted=self.redact_exports_var.get())
            self._update_status(f"Exported {len(self.filtered_apps)} rows to Markdown.")
            messagebox.showinfo("Export Complete", f"Successfully exported {len(self.filtered_apps)} applications to:\n{filepath}")
        except OSError as e:
            self._update_status("Markdown export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_json(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Export", ".json", self.shown_scan), title="Export as JSON",
        )
        if not filepath:
            return
        try:
            write_json_export(self.filtered_apps, filepath, self.scan_diagnostics, redacted=self.redact_exports_var.get())
            self._update_status(f"Exported {len(self.filtered_apps)} rows to JSON.")
            messagebox.showinfo("Export Complete", f"Successfully exported {len(self.filtered_apps)} applications to:\n{filepath}")
        except (OSError, TypeError, ValueError) as e:
            self._update_status("JSON export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_html(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".html", filetypes=[("HTML Files", "*.html"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Dashboard", ".html", self.shown_scan), title="Export as HTML Dashboard",
        )
        if not filepath:
            return
        try:
            write_html_export(self.filtered_apps, filepath, self.scan_diagnostics, redacted=self.redact_exports_var.get())
            self._update_status(f"Exported {len(self.filtered_apps)} rows to HTML.")
            messagebox.showinfo("Export Complete",
                f"Successfully exported {len(self.filtered_apps)} applications to:\n{filepath}\n\n"
                "Open the file in any browser to view the interactive dashboard.")
        except OSError as e:
            self._update_status("HTML export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_winget(self):
        if not self._ensure_exportable_rows():
            return
        left_out = count_without_winget_package(self.filtered_apps, self.redact_exports_var.get())
        if left_out == len(self.filtered_apps):
            self._update_status("No winget package IDs in the current filtered view.")
            messagebox.showwarning("No Winget IDs",
                "None of the scanned applications could be matched to a winget package ID.\n\n"
                f"Ensure winget is installed and run a fresh scan.{gap_note(self.shown_scan, 'winget')}")
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
            initialfile=export_filename("WingetPackages", ".json", self.shown_scan), title="Export Winget Package List",
        )
        if not filepath:
            return
        try:
            exported_count = write_winget_export(
                self.filtered_apps, filepath, shown_diagnostics(self.shown_scan),
                redacted=self.redact_exports_var.get(), exact_versions=self.exact_versions_var.get(),
            )
            self._update_status(f"Exported {exported_count} winget packages.")
            messagebox.showinfo("Export Complete",
                f"Exported {exported_count} matched packages to:\n{filepath}\n\n"
                f"Left out {left_out} rows that winget has no package for.{gap_note(self.shown_scan, 'winget')}\n\n"
                f"To restore, run:\n  winget import -i \"{filepath}\" {WINGET_IMPORT_OPTIONS}")
        except (OSError, TypeError, ValueError) as e:
            self._update_status("Winget export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_pip(self):
        if not self._ensure_exportable_rows():
            return
        pip_apps = [a for a in self.filtered_apps if a.app_type == "Python Package"]
        if not pip_apps:
            self._update_status("No Python (pip) packages in the current filtered view.")
            messagebox.showwarning("No pip Packages",
                "None of the filtered applications are Python (pip) packages.\n\n"
                f"Include pip packages in your scan or clear filters.{gap_note(self.shown_scan, 'pip')}")
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
            initialfile=export_filename("requirements", ".txt", self.shown_scan), title="Export pip Requirements",
        )
        if not filepath:
            return
        try:
            count = write_pip_requirements_export(
                self.filtered_apps, filepath, shown_diagnostics(self.shown_scan), redacted=self.redact_exports_var.get()
            )
            self._update_status(f"Exported {count} pip packages to requirements.txt.")
            messagebox.showinfo("Export Complete",
                f"Exported {count} pip packages to:\n{filepath}{gap_note(self.shown_scan, 'pip')}\n\n"
                f"To restore, run:\n  pip install -r \"{filepath}\"")
        except (OSError, ValueError) as e:
            self._update_status("pip export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_choco(self):
        if not self._ensure_exportable_rows():
            return
        choco_apps = [a for a in self.filtered_apps if a.app_type == "Chocolatey"]
        if not choco_apps:
            self._update_status("No Chocolatey packages in the current filtered view.")
            messagebox.showwarning("No Chocolatey Packages",
                "None of the filtered applications are Chocolatey packages.\n\n"
                f"Include Chocolatey packages in your scan or clear filters.{gap_note(self.shown_scan, 'choco')}")
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".config",
            filetypes=[("Config Files", "*.config"), ("XML Files", "*.xml"), ("All Files", "*.*")],
            initialfile=export_filename("packages", ".config", self.shown_scan), title="Export Chocolatey Packages",
        )
        if not filepath:
            return
        try:
            count = write_choco_export(
                self.filtered_apps, filepath, shown_diagnostics(self.shown_scan), redacted=self.redact_exports_var.get()
            )
            self._update_status(f"Exported {count} Chocolatey packages.")
            messagebox.showinfo("Export Complete",
                f"Exported {count} Chocolatey packages to:\n{filepath}{gap_note(self.shown_scan, 'choco')}\n\n"
                f"To restore, run:\n  choco install packages.config")
        except (OSError, ValueError) as e:
            self._update_status("Chocolatey export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_ps1(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".ps1",
            filetypes=[("PowerShell Scripts", "*.ps1"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Install", ".ps1", self.shown_scan),
            title="Export PowerShell Install Script",
        )
        if not filepath:
            return
        try:
            count = write_powershell_export(
                self.filtered_apps, filepath, shown_diagnostics(self.shown_scan),
                redacted=self.redact_exports_var.get(), exact_versions=self.exact_versions_var.get(),
            )
            self._update_status(f"Exported {count} install commands to PS1.")
            messagebox.showinfo("Export Complete",
                f"Exported {count} install commands to:\n{filepath}{gap_note(self.shown_scan, 'ps1')}\n\n"
                "It's a dry run until you add -Run.")
        except (OSError, ValueError) as e:
            self._update_status("PowerShell export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _export_removal(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".ps1",
            filetypes=[("PowerShell Scripts", "*.ps1"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Removal", ".ps1", self.shown_scan),
            title="Export Removal / Disable Script",
        )
        if not filepath:
            return
        try:
            count = write_removal_script_export(self.filtered_apps, filepath, redacted=self.redact_exports_var.get())
            self._update_status(f"Exported {count} removal commands to PS1 (dry run).")
            messagebox.showinfo("Export Complete",
                f"Exported {count} removal/disable commands to:\n{filepath}\n\n"
                "It's a dry run until you add -Run. Package manager steps also need "
                "-AllowPackageManagers. Lines marked REVIEW never run.")
        except (OSError, ValueError) as e:
            self._update_status("Removal export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    # ══════════════════════════════════════════════════════════════════════════
    # CONTEXT MENU ACTIONS
    # ══════════════════════════════════════════════════════════════════════════

    def _export_bundle(self):
        if not self._ensure_exportable_rows():
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".zip",
            filetypes=[("Zip Files", "*.zip"), ("All Files", "*.*")],
            initialfile=export_filename("AppList_Restore", ".zip", self.shown_scan),
            title="Export Restore Bundle",
        )
        if not filepath:
            return
        try:
            manifest = write_restore_bundle_export(
                self.filtered_apps,
                filepath,
                self.scan_diagnostics,
                redacted=self.redact_exports_var.get(),
                exact_versions=self.exact_versions_var.get(),
            )
            self._update_status(f"Exported restore bundle with {manifest['application_count']} applications.")
            messagebox.showinfo(
                "Export Complete",
                f"Successfully exported restore bundle to:\n{filepath}\n\n"
                f"{describe_coverage(manifest['coverage'])}{gap_note(self.shown_scan, 'bundle')}\n\n"
                "Read unmatched-skipped.md and restore-commands.ps1 before reinstalling. "
                "The script is a dry run until you add -Run.",
            )
        except (OSError, TypeError, ValueError) as e:
            self._update_status("Restore bundle export failed.")
            messagebox.showerror("Export Error", f"Failed to export:\n{e}")

    def _lookup_winget(self):
        app = self._get_selected_app()
        if not app:
            return
        if app.winget_id:
            url = f"https://winstall.app/apps/{app.winget_id}"
        else:
            query = app.name.replace(" ", "+")
            url = f"https://winget.run/?q={query}"
        webbrowser.open(url)
        self._update_status(f"Opened winget lookup for {app.name}.")

    def _uninstall_app(self):
        app = self._get_selected_app()
        if not app:
            return
        command = launchable_uninstall(app)
        if not command:
            self._review_uninstall(app)
            return
        if not messagebox.askyesno(
            "Confirm Uninstall",
            f"Uninstall {app.name}?\n\nAppList will run:\n{subprocess.list2cmdline(command)}",
        ):
            return
        # A file, because a full pipe would leave the command waiting forever.
        errors = tempfile.TemporaryFile()
        try:
            process = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors,
                cwd=system_path(), creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except OSError as e:
            errors.close()
            messagebox.showerror("Uninstall Error", f"Couldn't start the uninstall:\n{e}")
            return
        self._update_status(f"Uninstalling {app.name}...")
        self._watch_uninstall(app.name, process, errors)

    def _watch_uninstall(self, name: str, process, errors):
        code = process.poll()
        if code is None:
            self.after(UNINSTALL_POLL_MS, self._watch_uninstall, name, process, errors)
            return
        with errors:
            errors.seek(0)
            details = errors.read().decode("oem", errors="replace").strip()
        if code in UNINSTALL_RESULTS:
            self._update_status(UNINSTALL_RESULTS[code].format(name=name))
            return
        self._update_status(f"{name} wasn't uninstalled.")
        messagebox.showerror(
            "Uninstall Error",
            f"{name} wasn't uninstalled (exit code {code})." + (f"\n\n{details[:1500]}" if details else ""),
        )

    def _review_uninstall(self, app: Application):
        """Show a recorded command for review. AppList never runs these itself."""
        if not app.uninstall_command or app.app_type == "Startup":
            messagebox.showwarning("No Uninstall", f"Windows has no uninstall command for {app.name}.")
            return
        self._copy_to_clipboard(app.uninstall_command, "Uninstall command")
        if app.app_type in {"Service", "Scheduled Task", "Provisioned Package", "Store App"}:
            messagebox.showinfo(
                "Review Uninstall Command",
                f"This command is on your clipboard:\n\n{app.uninstall_command}\n\n"
                "Check it, then paste it into PowerShell opened as administrator.",
            )
        elif messagebox.askyesno(
            "Review Uninstall Command",
            f"{app.name} has its own uninstall command. AppList doesn't run those, "
            f"so it's on your clipboard to check:\n\n{app.uninstall_command}\n\n"
            "Open Installed apps in Windows Settings to uninstall it there?",
        ):
            os.startfile("ms-settings:appsfeatures")

    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            app = self._get_selected_app()
            if not app:
                return
            self._sync_context_menu_state(app)
            self.context_menu.post(event.x_root, event.y_root)

    def _sync_context_menu_state(self, app: Optional[Application]):
        if not app:
            return
        has_location = bool(app.install_location and os.path.exists(app.install_location))
        has_registry = bool(app.uninstall_registry_key)
        # A startup row records what it starts, which isn't an uninstall command.
        is_startup = app.app_type == "Startup"
        has_uninstall = bool(app.uninstall_command) and not is_startup
        has_hash = bool(app.sha256_hash)
        has_virustotal = bool(app.virustotal_url)
        self.context_menu.entryconfig(1, state="normal" if app.install_location else "disabled")
        self.context_menu.entryconfig(2, state="normal" if has_registry else "disabled")
        self.context_menu.entryconfig(
            3,
            label="Copy Startup Command" if is_startup else "Copy Uninstall Command",
            state="normal" if app.uninstall_command else "disabled",
        )
        self.context_menu.entryconfig(4, state="normal" if has_hash else "disabled")
        self.context_menu.entryconfig(6, state="normal" if has_location else "disabled")
        self.context_menu.entryconfig(7, state="normal" if has_registry else "disabled")
        self.context_menu.entryconfig(9, state="normal" if has_virustotal else "disabled")
        self.context_menu.entryconfig(
            11,
            label="Uninstall" if launchable_uninstall(app) or not has_uninstall else "Review Uninstall Command",
            state="normal" if has_uninstall else "disabled",
        )

    def _get_selected_app(self) -> Optional[Application]:
        selection = self.tree.selection()
        if not selection:
            return None
        index = self.tree_iid_to_index.get(selection[0])
        if index is not None and 0 <= index < len(self.filtered_apps):
            return self.filtered_apps[index]
        return None

    def _copy_name(self):
        app = self._get_selected_app()
        if app:
            self._copy_to_clipboard(app.name, "Application name")

    def _copy_location(self):
        app = self._get_selected_app()
        if app and app.install_location:
            self._copy_to_clipboard(app.install_location, "Install location")

    def _copy_registry(self):
        app = self._get_selected_app()
        if app and app.uninstall_registry_key:
            self._copy_to_clipboard(app.uninstall_registry_key, "Registry key")

    def _copy_sha256(self):
        app = self._get_selected_app()
        if app and app.sha256_hash:
            self._copy_to_clipboard(app.sha256_hash, "SHA-256 hash")

    def _copy_to_clipboard(self, value: str, label: str):
        self.clipboard_clear()
        self.clipboard_append(value)
        self._update_status(f"{label} copied to clipboard.")

    def _open_location(self):
        app = self._get_selected_app()
        if app and app.install_location and os.path.exists(app.install_location):
            # Opening a file would run it, and so would a folder with a program of the same name beside it.
            folder = app.install_location if os.path.isdir(app.install_location) else os.path.dirname(app.install_location)
            os.startfile(os.path.join(folder, ""))
            self._update_status(f"Opened install location for {app.name}.")
        else:
            messagebox.showinfo("Not Available", "Install location not available or does not exist.")

    def _copy_uninstall(self):
        app = self._get_selected_app()
        if app and app.uninstall_command:
            label = "Startup command" if app.app_type == "Startup" else "Uninstall command"
            self._copy_to_clipboard(app.uninstall_command, label)
        else:
            messagebox.showinfo("Not Available", "No uninstall command available for this application.")

    def _open_virustotal(self):
        app = self._get_selected_app()
        if app and app.virustotal_url:
            webbrowser.open(app.virustotal_url)
            self._update_status(f"Opened VirusTotal report for {app.name}.")

    def _open_registry_key(self):
        app = self._get_selected_app()
        if not app or not app.uninstall_registry_key:
            messagebox.showinfo("Not Available", "No registry key available for this application.")
            return
        reg_key = app.uninstall_registry_key
        try:
            if winreg:
                with winreg.CreateKeyEx(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit",
                    0, winreg.KEY_SET_VALUE,
                ) as key:
                    winreg.SetValueEx(key, "LastKey", 0, winreg.REG_SZ, reg_key)
            # Regedit needs admin rights, which only the shell can ask for.
            os.startfile(windows_path("regedit.exe"), cwd=system_path())
            self._update_status(f"Opened registry key for {app.name}.")
        except OSError:
            self.clipboard_clear()
            self.clipboard_append(reg_key)
            self._update_status("Registry key copied to clipboard.")
            messagebox.showinfo("Registry Key Copied",
                f"Could not open Regedit automatically.\n\n"
                f"Key copied to clipboard:\n{reg_key}")

    def _save_baseline(self):
        """Save every scanned row, whatever the filters show."""
        if not self.applications:
            self._update_status("Run a scan before saving a baseline.")
            return
        unfinished = f"{self._baseline_path}.tmp"
        try:
            os.makedirs(os.path.dirname(self._baseline_path), exist_ok=True)
            write_json_export(self.applications, unfinished, self.scan_diagnostics)
            os.replace(unfinished, self._baseline_path)
        except OSError as e:
            self._update_status("The baseline wasn't saved.")
            messagebox.showerror("Baseline Error", f"Failed to save baseline:\n{e}")
            return
        self._update_status(
            f"Baseline saved with all {len(self.applications)} apps. "
            "Scan again after a change, then pick Compare with Baseline."
        )

    def _compare_baseline(self):
        if not os.path.isfile(self._baseline_path):
            messagebox.showwarning("No Baseline",
                "No baseline snapshot found.\n\n"
                "Pick Save Baseline in the Tools menu first.")
            return
        self._compare_snapshots([self._baseline_path])

    def _compare_files(self):
        paths = filedialog.askopenfilenames(
            title="Pick one snapshot to compare with this scan, or two to compare with each other",
            filetypes=[("AppList JSON", "*.json"), ("All Files", "*.*")],
        )
        if not paths:
            return
        if len(paths) > 2 or (len(paths) == 1 and not self.applications):
            messagebox.showwarning("Compare with File",
                "Pick one JSON export to compare with the scan in this window, "
                "or two to compare with each other."
                + ("" if self.applications else "\n\nThere's no scan in the window yet."))
            return
        self._compare_snapshots(list(paths))

    def _compare_snapshots(self, paths: List[str]):
        """Compare two saved snapshots, or one with the scan in the window."""
        try:
            snapshots = [(load_snapshot(path), path) for path in paths]
        except (OSError, ValueError) as e:
            messagebox.showerror("Compare Error", f"That snapshot can't be read:\n{e}")
            return
        if len(snapshots) == 1:
            current = build_snapshot(self.applications, self.scan_diagnostics)
            current["generated"] = self.shown_scan.finished.isoformat()
            snapshots.append((current, "the scan in this window"))
        else:
            snapshots.sort(key=lambda snapshot: str(snapshot[0].get("generated", "")))
        (old, old_label), (new, new_label) = snapshots
        diff = diff_snapshots(old, new, old_label, new_label, redacted=self.redact_exports_var.get())
        s = diff["summary"]
        self._update_status(
            f"Diff: +{s['added']} added, -{s['removed']} removed, ~{s['version_changed']} changed"
        )
        self._show_report("Before vs After", write_diff_report(diff), "AppList_Comparison")

    def _show_diagnostics(self):
        """Show what the scan in the table covered, from the scan ledger when it's in there."""
        record = build_record(self.shown_scan)
        try:
            scans = read_ledger()
        except (OSError, ValueError):
            scans = []
        # The ledger's copy also knows when each source last worked.
        saved = next((scan for scan in reversed(scans) if scan.get("ended") == record["ended"]), None)
        if saved is None:
            scans = [*scans, record]
        text = describe_record(saved or record) + "\n"
        if self.ledger_problem:
            text += f"The scan ledger couldn't be saved: {self.ledger_problem}\n"
        text += f"Save this as JSON to export the ledger. Scans in it: {len(scans)}\n"
        self._show_report("Scan Diagnostics", text, "AppList_Diagnostics", scans)

    def _show_report(self, title: str, text: str, file_stem: str, scans: Optional[List[Dict[str, Any]]] = None):
        """Open a report over the table. It stays until it's closed or the filters change."""
        self.report_title.configure(text=title)
        self.report_file_stem = file_stem
        self.report_scans = scans or []
        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", "end")
        self.report_text.insert("1.0", text)
        self.report_text.configure(state="disabled")
        self.report_frame.place(in_=self.tree_frame, relx=0, rely=0, relwidth=1, relheight=1)
        self.report_frame.lift()
        self.report_text.focus_set()

    def _close_report(self):
        self.report_frame.place_forget()

    def _copy_report(self):
        self._copy_to_clipboard(self.report_text.get("1.0", "end-1c"), "Report")

    def _save_report(self):
        kinds = [("Text Files", "*.txt"), *([("JSON Files", "*.json")] if self.report_scans else []), ("All Files", "*.*")]
        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=kinds,
            initialfile=export_filename(self.report_file_stem, ".txt", None), title="Save Report",
        )
        if not filepath:
            return
        try:
            if self.report_scans and filepath.lower().endswith(".json"):
                write_ledger(self.report_scans, filepath)
            else:
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(self.report_text.get("1.0", "end-1c"))
            self._update_status(f"Report saved to {filepath}.")
        except OSError as e:
            self._update_status("The report wasn't saved.")
            messagebox.showerror("Save Error", f"Failed to save the report:\n{e}")

    def _save_scan_log(self, result: ScanResult):
        """Add the scan to the ledger, and leave its own log beside it."""
        self.ledger_problem = ""
        try:
            add_to_ledger(result)
        except OSError as e:
            self.ledger_problem = str(e)
        try:
            appdata = os.environ.get("APPDATA", "")
            if not appdata:
                return
            log_dir = os.path.join(appdata, "AppList")
            os.makedirs(log_dir, exist_ok=True)
            log_path = os.path.join(log_dir, "last_scan.json")
            log_data = {
                "generated": result.finished.isoformat(),
                "complete": result.complete,
                "application_count": len(result.applications),
                "diagnostics": [{**d.to_dict(), "warnings": clean_warnings(d.warnings)} for d in result.diagnostics],
            }
            with open(log_path, "w", encoding="utf-8") as f:
                json.dump(log_data, f, indent=2, ensure_ascii=False)
        except OSError:
            pass

    def _load_column_layout(self) -> set:
        try:
            if os.path.isfile(self._layout_path):
                with open(self._layout_path, encoding="utf-8") as f:
                    data = json.load(f)
                visible = set(data.get("visible_columns", []))
                if visible:
                    return visible & set(self._all_columns)
        except (OSError, json.JSONDecodeError, TypeError):
            pass
        return set(self._default_visible)

    def _save_column_layout(self):
        try:
            os.makedirs(os.path.dirname(self._layout_path), exist_ok=True)
            with open(self._layout_path, "w", encoding="utf-8") as f:
                json.dump({"visible_columns": sorted(self._visible_columns)}, f, indent=2)
        except OSError:
            pass

    def _apply_column_visibility(self):
        self.tree.configure(displaycolumns=[col for col in self._all_columns if col in self._visible_columns])

    def _show_column_chooser(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title("Column Chooser")
        dialog.geometry("320x500")
        dialog.resizable(False, True)
        dialog.transient(self)
        dialog.grab_set()

        heading_names = {
            "name": "Application", "publisher": "Publisher", "version": "Version",
            "install_date": "Installed", "last_used_date": "Last Used", "type": "Type",
            "source": "Source", "upgrade_available": "Upgrade", "pin_status": "Pin",
            "winget_id": "Winget ID", "sha256_hash": "SHA-256", "virustotal": "VirusTotal",
            "consistency": "Consistency", "size": "Size", "architecture": "Arch",
            "install_location": "Location", "registry_key": "Registry Key",
            "measured_size": "Measured Size", "bloatware": "Bloatware",
            "startup_impact": "Startup Impact",
        }

        check_vars = {}
        scroll = ctk.CTkScrollableFrame(dialog, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=10, pady=(10, 5))
        for col in self._all_columns:
            var = tk.BooleanVar(value=col in self._visible_columns)
            check_vars[col] = var
            ctk.CTkCheckBox(
                scroll, text=heading_names.get(col, col),
                variable=var, width=280,
                font=ctk.CTkFont(family="Segoe UI", size=12),
                fg_color=COLORS["accent_primary"],
                hover_color=COLORS["accent_secondary"],
                checkmark_color=COLORS["text_on_accent"],
                text_color=COLORS["text_primary"],
            ).pack(anchor="w", pady=2)

        def apply():
            self._visible_columns = {col for col, var in check_vars.items() if var.get()}
            if not self._visible_columns:
                self._visible_columns = {"name"}
            self._apply_column_visibility()
            self._save_column_layout()
            dialog.destroy()

        btn_frame = ctk.CTkFrame(dialog, fg_color="transparent")
        btn_frame.pack(fill="x", padx=10, pady=(0, 10))
        PremiumButton(btn_frame, text="Apply", command=apply, width=100).pack(side="right", padx=5)
        SecondaryButton(btn_frame, text="Cancel", command=dialog.destroy, width=100).pack(side="right")

    def _on_double_click(self, event):
        self._open_location()

    def _on_close(self):
        self._cancel_filter_debounce()
        if self._scan_poll_id is not None:
            self.after_cancel(self._scan_poll_id)
        if self.is_scanning:
            # Give a running command time to be stopped, or it outlives the window.
            self.scanner.cancel()
            self.withdraw()
            self.scan_thread.join(SCAN_CLOSE_SECONDS)
        self.destroy()
