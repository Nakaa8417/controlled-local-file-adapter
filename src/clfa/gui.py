from __future__ import annotations

import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .contract import create_contract, load_contract, write_contract
from .core import validate_scope
from .privacy import create_redaction_key, load_redaction_key, write_redaction_key


TEXT = {
    "ar": {
        "title": "CLFA — فحص الملفات المحلي المضبوط",
        "language": "اللغة",
        "inventory_tab": "فحص مجلد",
        "compare_tab": "مقارنة تقريرين",
        "source": "المجلد المطلوب فحصه",
        "output": "مجلد حفظ النتائج",
        "browse": "اختيار…",
        "task": "اسم المهمة",
        "hash": "فحص شامل: قراءة المحتوى لكشف النسخ المتطابقة",
        "privacy": "إخفاء أسماء الملفات والمجلدات في التقارير",
        "safety": "لن تُنقل أو تُحذف أو تُعدّل ملفات المصدر. تعمل الأداة محليًا فقط.",
        "start": "بدء الفحص",
        "cancel": "إيقاف آمن",
        "ready": "جاهز",
        "running": "الفحص جارٍ… يمكن إيقافه بأمان.",
        "cancel_requested": "تم طلب الإيقاف؛ انتظري حفظ آخر نقطة مكتملة.",
        "completed": "اكتمل الفحص بنجاح.",
        "failed": "تعذر إكمال العملية.",
        "missing": "اختاري جميع الملفات والمجلدات المطلوبة أولًا.",
        "same_output": "يجب أن يكون مجلد النتائج خارج المجلد المراد فحصه.",
        "before": "تقرير النسخة الأصلية (manifest.json)",
        "after": "تقرير النسخة المنظمة (manifest.json)",
        "comparison": "ملف نتيجة المقارنة",
        "compare": "بدء المقارنة",
        "compare_done": "اكتملت المقارنة بنجاح.",
        "privacy_note": "مفتاح الخصوصية والعقد محفوظان محليًا في إعدادات الأداة، وليس داخل الأرشيف.",
        "details": "التفاصيل",
    },
    "en": {
        "title": "CLFA — Controlled Local File Review",
        "language": "Language",
        "inventory_tab": "Inventory folder",
        "compare_tab": "Compare reports",
        "source": "Folder to review",
        "output": "Results folder",
        "browse": "Browse…",
        "task": "Task name",
        "hash": "Thorough scan: read content to find exact duplicates",
        "privacy": "Hide file and folder names in reports",
        "safety": "Source files will not be moved, deleted, or changed. The tool stays local.",
        "start": "Start inventory",
        "cancel": "Safe stop",
        "ready": "Ready",
        "running": "Inventory is running… it can be stopped safely.",
        "cancel_requested": "Stop requested; waiting for the last completed checkpoint.",
        "completed": "Inventory completed successfully.",
        "failed": "The operation could not be completed.",
        "missing": "Select all required files and folders first.",
        "same_output": "The results folder must be outside the reviewed folder.",
        "before": "Original manifest (manifest.json)",
        "after": "Organised manifest (manifest.json)",
        "comparison": "Comparison result file",
        "compare": "Compare reports",
        "compare_done": "Comparison completed successfully.",
        "privacy_note": "The privacy key and contract stay in the local app settings, not in the archive.",
        "details": "Details",
    },
}


def config_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA")
    return Path(local) / "CLFA" if local else Path.home() / ".config" / "clfa"


def default_task_id() -> str:
    return datetime.now().strftime("TASK-%Y%m%d-%H%M%S")


def contract_slot(source: Path, output: Path, hash_files: bool, path_mode: str) -> Path:
    identity = f"{source.resolve()}|{output.resolve()}|{hash_files}|{path_mode}"
    token = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    return config_dir() / "contracts" / f"{token}.json"


class CLFAApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.language = tk.StringVar(value="ar")
        self.source = tk.StringVar()
        self.output = tk.StringVar()
        self.task = tk.StringVar(value=default_task_id())
        self.hash_files = tk.BooleanVar(value=False)
        self.private_paths = tk.BooleanVar(value=True)
        self.before = tk.StringVar()
        self.after = tk.StringVar()
        self.comparison = tk.StringVar()
        self.status = tk.StringVar()
        self.detail = tk.StringVar()
        self.active_output: Path | None = None
        self.events: queue.Queue[tuple[bool, str, str]] = queue.Queue()
        self.labels: dict[str, ttk.Label] = {}
        self.buttons: dict[str, ttk.Button] = {}
        self._build()
        self._apply_language()
        self.root.after(100, self._poll_events)

    def tr(self, key: str) -> str:
        return TEXT[self.language.get()][key]

    def _build(self) -> None:
        self.root.geometry("820x570")
        self.root.minsize(720, 520)
        outer = ttk.Frame(self.root, padding=18)
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x", pady=(0, 12))
        self.labels["language"] = ttk.Label(top)
        self.labels["language"].pack(side="right", padx=6)
        language = ttk.Combobox(
            top, textvariable=self.language, values=("ar", "en"), width=7, state="readonly"
        )
        language.pack(side="right")
        language.bind("<<ComboboxSelected>>", lambda _event: self._apply_language())

        self.notebook = ttk.Notebook(outer)
        self.inventory_frame = ttk.Frame(self.notebook, padding=18)
        self.compare_frame = ttk.Frame(self.notebook, padding=18)
        self.notebook.add(self.inventory_frame)
        self.notebook.add(self.compare_frame)
        self.notebook.pack(fill="both", expand=True)
        self._build_inventory()
        self._build_compare()

        ttk.Separator(outer).pack(fill="x", pady=(12, 8))
        ttk.Label(outer, textvariable=self.status, font=("Segoe UI", 11, "bold")).pack(
            anchor="e"
        )
        ttk.Label(outer, textvariable=self.detail, wraplength=760).pack(anchor="e", pady=(4, 0))

    def _row(self, parent: ttk.Frame, row: int, key: str, variable: tk.StringVar, command) -> None:
        label = ttk.Label(parent)
        label.grid(row=row, column=0, sticky="e", padx=(0, 12), pady=8)
        self.labels[key] = label
        ttk.Entry(parent, textvariable=variable).grid(row=row, column=1, sticky="ew", pady=8)
        button = ttk.Button(parent, command=command)
        button.grid(row=row, column=2, padx=(10, 0), pady=8)
        self.buttons[f"browse-{key}"] = button

    def _build_inventory(self) -> None:
        frame = self.inventory_frame
        frame.columnconfigure(1, weight=1)
        self._row(frame, 0, "source", self.source, self._choose_source)
        self._row(frame, 1, "output", self.output, self._choose_output)
        self.labels["task"] = ttk.Label(frame)
        self.labels["task"].grid(row=2, column=0, sticky="e", padx=(0, 12), pady=8)
        ttk.Entry(frame, textvariable=self.task).grid(row=2, column=1, sticky="ew", pady=8)
        self.hash_check = ttk.Checkbutton(frame, variable=self.hash_files)
        self.hash_check.grid(row=3, column=1, columnspan=2, sticky="w", pady=8)
        self.privacy_check = ttk.Checkbutton(frame, variable=self.private_paths)
        self.privacy_check.grid(row=4, column=1, columnspan=2, sticky="w", pady=8)
        self.labels["safety"] = ttk.Label(frame, wraplength=650)
        self.labels["safety"].grid(row=5, column=0, columnspan=3, sticky="e", pady=(14, 4))
        self.labels["privacy_note"] = ttk.Label(frame, wraplength=650)
        self.labels["privacy_note"].grid(row=6, column=0, columnspan=3, sticky="e", pady=4)
        actions = ttk.Frame(frame)
        actions.grid(row=7, column=0, columnspan=3, sticky="e", pady=(18, 0))
        self.buttons["start"] = ttk.Button(actions, command=self._start_inventory)
        self.buttons["start"].pack(side="right", padx=5)
        self.buttons["cancel"] = ttk.Button(actions, command=self._cancel, state="disabled")
        self.buttons["cancel"].pack(side="right", padx=5)

    def _build_compare(self) -> None:
        frame = self.compare_frame
        frame.columnconfigure(1, weight=1)
        self._row(frame, 0, "before", self.before, lambda: self._choose_json(self.before))
        self._row(frame, 1, "after", self.after, lambda: self._choose_json(self.after))
        self._row(frame, 2, "comparison", self.comparison, self._choose_comparison)
        self.buttons["compare"] = ttk.Button(frame, command=self._start_compare)
        self.buttons["compare"].grid(row=3, column=2, sticky="e", pady=(18, 0))

    def _apply_language(self) -> None:
        self.root.title(self.tr("title"))
        for key in ("language", "source", "output", "task", "safety", "privacy_note", "before", "after", "comparison"):
            self.labels[key].configure(text=self.tr(key))
        for key, button in self.buttons.items():
            if key.startswith("browse-"):
                button.configure(text=self.tr("browse"))
        self.buttons["start"].configure(text=self.tr("start"))
        self.buttons["cancel"].configure(text=self.tr("cancel"))
        self.buttons["compare"].configure(text=self.tr("compare"))
        self.hash_check.configure(text=self.tr("hash"))
        self.privacy_check.configure(text=self.tr("privacy"))
        self.notebook.tab(0, text=self.tr("inventory_tab"))
        self.notebook.tab(1, text=self.tr("compare_tab"))
        if not self.status.get():
            self.status.set(self.tr("ready"))

    def _choose_source(self) -> None:
        value = filedialog.askdirectory()
        if value:
            self.source.set(value)

    def _choose_output(self) -> None:
        value = filedialog.askdirectory()
        if value:
            self.output.set(value)

    def _choose_json(self, variable: tk.StringVar) -> None:
        value = filedialog.askopenfilename(filetypes=[("JSON", "*.json"), ("All files", "*")])
        if value:
            variable.set(value)

    def _choose_comparison(self) -> None:
        value = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON", "*.json")]
        )
        if value:
            self.comparison.set(value)

    def _set_running(self, running: bool, *, cancellable: bool = False) -> None:
        self.buttons["start"].configure(state="disabled" if running else "normal")
        self.buttons["compare"].configure(state="disabled" if running else "normal")
        self.buttons["cancel"].configure(
            state="normal" if running and cancellable else "disabled"
        )

    def _start_inventory(self) -> None:
        if not self.source.get() or not self.output.get() or not self.task.get().strip():
            messagebox.showerror(self.tr("failed"), self.tr("missing"))
            return
        source = Path(self.source.get())
        output = Path(self.output.get())
        try:
            validate_scope(source, output)
        except ValueError:
            messagebox.showerror(self.tr("failed"), self.tr("same_output"))
            return
        self.active_output = output.resolve(strict=False)
        self._set_running(True, cancellable=True)
        self.status.set(self.tr("running"))
        self.detail.set("")
        plan = {
            "source": self.source.get(),
            "output": self.output.get(),
            "task": self.task.get().strip(),
            "hash_files": self.hash_files.get(),
            "private_paths": self.private_paths.get(),
            "completed": self.tr("completed"),
            "failed": self.tr("failed"),
        }
        threading.Thread(target=self._inventory_worker, args=(plan,), daemon=True).start()

    def _inventory_worker(self, plan: dict) -> None:
        try:
            source = Path(plan["source"]).expanduser().resolve(strict=True)
            output = Path(plan["output"]).expanduser().resolve(strict=False)
            output.mkdir(parents=True, exist_ok=True)
            cancel = output / "CANCEL"
            if cancel.exists():
                archived = output / f"CANCEL.previous-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
                os.replace(cancel, archived)

            mode = "tokenized" if plan["private_paths"] else "relative"
            app_config = config_dir()
            app_config.mkdir(parents=True, exist_ok=True)
            try:
                app_config.chmod(0o700)
            except OSError:
                pass
            key_path = app_config / "redaction-key.json"
            key = None
            if mode == "tokenized":
                if not key_path.exists():
                    write_redaction_key(create_redaction_key(), key_path)
                key = load_redaction_key(key_path)

            contract_path = contract_slot(source, output, plan["hash_files"], mode)
            reuse = False
            if contract_path.exists():
                try:
                    existing = load_contract(contract_path)
                    reuse = (
                        Path(existing["source_root"]).resolve() == source
                        and existing["permissions"]["read_file_content_for_sha256"]
                        == plan["hash_files"]
                        and existing["path_privacy"]["mode"] == mode
                    )
                except (ValueError, OSError, json.JSONDecodeError):
                    reuse = False

            if not reuse:
                checkpoint = output / "hash-checkpoint.json"
                if checkpoint.exists():
                    archived = output / (
                        "hash-checkpoint.incompatible-"
                        + datetime.now().strftime("%Y%m%d-%H%M%S")
                        + ".json"
                    )
                    os.replace(checkpoint, archived)
                contract = create_contract(
                    task_id=plan["task"],
                    source_root=source,
                    expires_at=datetime.now(timezone.utc) + timedelta(days=7),
                    hash_files=plan["hash_files"],
                    max_files=500_000,
                    max_bytes_read=2 * 1024**4,
                    path_mode=mode,
                    redaction_key=key,
                )
                write_contract(contract, contract_path)

            command = [
                sys.executable,
                "-m",
                "clfa.cli",
                "inventory",
                str(contract_path),
                "--output",
                str(output),
            ]
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=flags,
                check=False,
            )
            if result.returncode not in (0, 2):
                raise RuntimeError(result.stderr.strip() or result.stdout.strip())
            self.events.put((True, plan["completed"], result.stdout.strip()))
        except Exception as error:
            self.events.put((False, plan["failed"], str(error)))

    def _cancel(self) -> None:
        if self.active_output is None:
            return
        self.active_output.mkdir(parents=True, exist_ok=True)
        (self.active_output / "CANCEL").touch(exist_ok=True)
        self.status.set(self.tr("cancel_requested"))

    def _start_compare(self) -> None:
        if not self.before.get() or not self.after.get() or not self.comparison.get():
            messagebox.showerror(self.tr("failed"), self.tr("missing"))
            return
        self._set_running(True, cancellable=False)
        self.status.set(self.tr("running"))
        plan = {
            "before": self.before.get(),
            "after": self.after.get(),
            "comparison": self.comparison.get(),
            "completed": self.tr("compare_done"),
            "failed": self.tr("failed"),
        }
        threading.Thread(target=self._compare_worker, args=(plan,), daemon=True).start()

    def _compare_worker(self, plan: dict) -> None:
        try:
            command = [
                sys.executable,
                "-m",
                "clfa.cli",
                "compare",
                plan["before"],
                plan["after"],
                "--output",
                plan["comparison"],
            ]
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=flags,
                check=False,
            )
            if result.returncode != 0:
                raise RuntimeError(result.stderr.strip() or result.stdout.strip())
            self.events.put((True, plan["completed"], result.stdout.strip()))
        except Exception as error:
            self.events.put((False, plan["failed"], str(error)))

    def _poll_events(self) -> None:
        try:
            while True:
                self._finish(*self.events.get_nowait())
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    def _finish(self, success: bool, headline: str, detail: str) -> None:
        self._set_running(False)
        self.active_output = None
        self.status.set(headline)
        self.detail.set(detail)
        if not success:
            messagebox.showerror(headline, detail)


def self_check() -> dict:
    required = set(TEXT["en"])
    return {
        "languages": sorted(TEXT),
        "translation_keys_match": all(set(values) == required for values in TEXT.values()),
        "config_directory": str(config_dir()),
    }


def main() -> None:
    if "--check" in sys.argv:
        print(json.dumps(self_check(), ensure_ascii=False))
        return
    root = tk.Tk()
    CLFAApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

