#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sealward 的 PyQt5 图形界面。

运行：
    ./run_gui.sh
或：
    source .venv/bin/activate
    python sealward_gui.py
"""

from __future__ import annotations

import html
import os
import sys
import threading
import time
from pathlib import Path

from PyQt5.QtCore import QSettings, Qt, QThread, QUrl, pyqtSignal
from PyQt5.QtGui import QColor, QFontDatabase, QIcon, QKeySequence, QPainter, QPen, QPixmap
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QShortcut,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

import sealward


# ---------------------------------------------------------------------------
# 后台工作线程
# ---------------------------------------------------------------------------
class CryptWorker(QThread):
    progressChanged = pyqtSignal(int, int, str, int, int)  # 序号, 总数, 文件名, done, total
    logMessage = pyqtSignal(str, str)                      # 文本, 类型
    statusMessage = pyqtSignal(str)
    done = pyqtSignal(int, int, bool, str)                 # 成功, 失败, 是否取消, 最后输出目录

    def __init__(self, mode: str, files: list[Path], password: bytes,
                 out_dir: Path | None, force: bool, remove: bool,
                 bundle: bool = False,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.mode = mode
        self.files = files
        self.password = password
        self.out_dir = out_dir
        self.force = force
        self.remove = remove
        self.bundle = bundle
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:
        ok = 0
        failed = 0
        cancelled = False
        last_out = ""
        count = len(self.files)
        if self.bundle:
            self.logMessage.emit(
                f"[1/1] 打包加密：{count} 个文件", "info"
            )

            def on_bundle_progress(done: int, total: int) -> None:
                pct = int(done * 100 / total) if total else 100
                now = time.monotonic()
                if (pct != last_bundle["pct"]
                        or now - last_bundle["time"] >= 0.2
                        or done >= total):
                    last_bundle["pct"] = pct
                    last_bundle["time"] = now
                    self.progressChanged.emit(
                        1, 1, f"{count} 个文件", done, total
                    )

            last_bundle = {"pct": -1, "time": 0.0}
            started = time.monotonic()
            try:
                dst = sealward.encrypt_bundle(
                    self.files,
                    self.out_dir,
                    self.password,
                    force=self.force,
                    remove=self.remove,
                    on_progress=on_bundle_progress,
                    on_status=self.statusMessage.emit,
                    cancel=self._cancel,
                )
            except sealward.SealwardError as exc:
                if self._cancel.is_set():
                    self.logMessage.emit("已取消打包。", "muted")
                    cancelled = True
                else:
                    failed = count
                    self.logMessage.emit(f"打包失败 —— {exc}", "err")
            except OSError as exc:
                failed = count
                self.logMessage.emit(f"打包失败 —— 文件操作错误：{exc}", "err")
            except Exception as exc:
                failed = count
                self.logMessage.emit(f"打包失败 —— 未预期的错误：{exc}", "err")
            else:
                ok = count
                last_out = str(dst.parent)
                elapsed = time.monotonic() - started
                self.logMessage.emit(
                    f"完成：{dst}（{count} 个文件，{elapsed:.2f}s）", "ok"
                )
                self.progressChanged.emit(1, 1, dst.name, 1, 1)

            self.password = b""
            self.done.emit(ok, failed, cancelled, last_out)
            return

        action = "加密" if self.mode == "encrypt" else "解密"

        for index, src in enumerate(self.files, 1):
            if self._cancel.is_set():
                cancelled = True
                break

            self.logMessage.emit(f"[{index}/{count}] {action}：{src}", "info")
            try:
                size = src.stat().st_size
            except OSError:
                size = 0

            started = time.monotonic()
            last = {"pct": -1, "time": 0.0}

            def on_progress(done: int, total: int,
                            _index: int = index, _name: str = src.name) -> None:
                pct = int(done * 100 / total) if total else 100
                now = time.monotonic()
                if (pct != last["pct"] or now - last["time"] >= 0.2
                        or done >= total):
                    last["pct"] = pct
                    last["time"] = now
                    self.progressChanged.emit(_index, count, _name, done, total)

            try:
                if self.mode == "encrypt":
                    results = [sealward.encrypt_file(
                        src,
                        self.out_dir,
                        self.password,
                        force=self.force,
                        remove=self.remove,
                        on_progress=on_progress,
                        on_status=self.statusMessage.emit,
                        cancel=self._cancel,
                    )]
                else:
                    results = sealward.decrypt_path(
                        src,
                        self.out_dir,
                        self.password,
                        force=self.force,
                        remove=self.remove,
                        on_progress=on_progress,
                        on_status=self.statusMessage.emit,
                        cancel=self._cancel,
                    )
            except sealward.SealwardError as exc:
                if self._cancel.is_set():
                    cancelled = True
                    self.logMessage.emit(f"已取消：{src.name}", "muted")
                    break
                failed += 1
                self.logMessage.emit(f"失败：{src.name} —— {exc}", "err")
            except OSError as exc:
                failed += 1
                self.logMessage.emit(f"失败：{src.name} —— 文件操作错误：{exc}", "err")
            except Exception as exc:  # 避免线程因意外异常直接崩溃
                failed += 1
                self.logMessage.emit(f"失败：{src.name} —— 未预期的错误：{exc}", "err")
            else:
                ok += 1
                last_out = str(results[-1].parent)
                elapsed = time.monotonic() - started
                if len(results) == 1:
                    self.logMessage.emit(
                        f"完成：{results[0]}（{sealward.format_size(size)}，"
                        f"{elapsed:.2f}s）",
                        "ok",
                    )
                else:
                    self.logMessage.emit(
                        f"完成：已解包 {len(results)} 个文件到 {last_out}"
                        f"（{elapsed:.2f}s）",
                        "ok",
                    )
                self.progressChanged.emit(index, count, src.name, 1, 1)

        # 工作线程结束前尽快释放内存中的密码引用。
        self.password = b""
        self.done.emit(ok, failed, cancelled, last_out)


# ---------------------------------------------------------------------------
# 文件扫描线程
# ---------------------------------------------------------------------------
class ScanWorker(QThread):
    resultReady = pyqtSignal(list, int, list)  # (文件, 大小), 缺失路径, 警告

    def __init__(self, mode: str, paths: list[str],
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.mode = mode
        self.paths = paths

    def run(self) -> None:
        entries: list[tuple[str, int]] = []
        missing = 0
        warnings: list[str] = []

        def add_file(path: Path) -> None:
            try:
                if not path.is_file():
                    return
                size = path.stat().st_size
            except OSError as exc:
                warnings.append(f"无法读取文件 {path}：{exc}")
                return
            entries.append((str(path), size))

        for raw in self.paths:
            if self.isInterruptionRequested():
                return
            path = Path(raw).expanduser()
            if path.is_file():
                if self.mode == "encrypt" and path.name.endswith(
                    sealward.SUFFIX
                ):
                    continue
                if (
                    self.mode == "decrypt"
                    and not path.name.endswith(sealward.SUFFIX)
                ):
                    continue
                add_file(path)
            else:
                missing += 1

        self.resultReady.emit(entries, missing, warnings)


# ---------------------------------------------------------------------------
# 支持拖拽的文件列表
# ---------------------------------------------------------------------------
class FileDropList(QListWidget):
    filesDropped = pyqtSignal(list)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setDragDropMode(QAbstractItemView.DropOnly)
        self.setSelectionMode(QAbstractItemView.ExtendedSelection)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dropEvent(self, event) -> None:
        paths = [
            url.toLocalFile()
            for url in event.mimeData().urls()
            if url.isLocalFile()
        ]
        if paths:
            self.filesDropped.emit(paths)
            event.acceptProposedAction()
        else:
            super().dropEvent(event)


# ---------------------------------------------------------------------------
# 主窗口
# ---------------------------------------------------------------------------
class MainWindow(QMainWindow):
    LOG_COLORS = {
        "info": "#334155",
        "ok": "#15803d",
        "err": "#b91c1c",
        "muted": "#94a3b8",
    }

    def __init__(self):
        super().__init__()
        self.worker: CryptWorker | None = None
        self.scan_worker: ScanWorker | None = None
        self._running = False
        self._scanning = False
        self._shortcuts: list[QShortcut] = []
        self._current_mode = "encrypt"
        self._bundle_prompted = False
        self._bundling = False
        self._settings = QSettings("Sealward", "gui")

        self.setWindowTitle("Sealward 文件加密工具")
        self.setWindowIcon(_make_icon())
        self.resize(900, 810)
        self.setMinimumSize(760, 700)
        saved_geometry = self._settings.value("geometry")
        if saved_geometry:
            self.restoreGeometry(saved_geometry)

        self._build_ui()
        self._connect_signals()
        self.setStyleSheet(_STYLE_SHEET)
        self._update_mode_ui()
        self._update_count()
        self._append_log(
            "就绪。密码仅在本次操作中保存在内存里；加密文件后缀为 .pmx。", "muted"
        )

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        central = QWidget()
        central.setObjectName("central")
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(22, 16, 22, 16)
        root.setSpacing(10)

        # 顶部标题与模式
        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        title = QLabel("Sealward")
        title.setObjectName("title")
        subtitle = QLabel("scrypt 密钥派生 + AES-256-GCM 分块认证加密")
        subtitle.setObjectName("subtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box)
        header.addStretch(1)

        right_box = QVBoxLayout()
        right_box.setSpacing(2)
        mode_row = QHBoxLayout()
        mode_row.setSpacing(16)
        mode_label = QLabel("模式")
        mode_label.setObjectName("hint")
        self.radio_encrypt = QRadioButton("加密文件")
        self.radio_decrypt = QRadioButton("解密文件")
        self.radio_encrypt.setChecked(True)
        self._mode_group = QButtonGroup(self)
        self._mode_group.addButton(self.radio_encrypt, 0)
        self._mode_group.addButton(self.radio_decrypt, 1)
        mode_row.addWidget(mode_label)
        mode_row.addWidget(self.radio_encrypt)
        mode_row.addWidget(self.radio_decrypt)
        right_box.addLayout(mode_row)

        self.mode_hint = QLabel("加密会生成 .pmx 文件，解密会自动恢复原文件名")
        self.mode_hint.setObjectName("hint")
        self.mode_hint.setAlignment(Qt.AlignRight)
        right_box.addWidget(self.mode_hint)
        header.addLayout(right_box)
        root.addLayout(header)

        # 文件列表
        files_box = QGroupBox("待处理文件")
        files_layout = QHBoxLayout(files_box)
        files_layout.setSpacing(10)

        left = QVBoxLayout()
        left.setSpacing(4)
        self.file_list = FileDropList()
        self.file_list.setMinimumHeight(170)
        self.file_list.setAlternatingRowColors(True)
        left.addWidget(self.file_list, 1)
        self.count_label = QLabel("共 0 个文件")
        self.count_label.setObjectName("hint")
        left.addWidget(self.count_label)
        files_layout.addLayout(left, 1)

        buttons = QGridLayout()
        buttons.setHorizontalSpacing(8)
        buttons.setVerticalSpacing(8)
        self.add_files_btn = QPushButton("添加文件…")
        self.remove_btn = QPushButton("移除选中")
        self.clear_btn = QPushButton("清空列表")
        buttons.addWidget(self.add_files_btn, 0, 0)
        buttons.addWidget(self.remove_btn, 0, 1)
        buttons.addWidget(self.clear_btn, 1, 0, 1, 2)
        buttons.setRowStretch(2, 1)
        for button in (
            self.add_files_btn,
            self.remove_btn,
            self.clear_btn,
        ):
            button.setMinimumHeight(34)
        files_layout.addLayout(buttons)
        root.addWidget(files_box)

        # 设置
        settings_box = QGroupBox("设置")
        grid = QGridLayout(settings_box)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 1)

        grid.addWidget(QLabel("密码"), 0, 0)
        self.pw_edit = QLineEdit()
        self.pw_edit.setEchoMode(QLineEdit.Password)
        self.pw_edit.setPlaceholderText("请输入密码")
        self.pw_edit.setClearButtonEnabled(True)
        self.pw_edit.setMinimumHeight(32)
        grid.addWidget(self.pw_edit, 0, 1)
        self.show_pw_check = QCheckBox("显示")
        grid.addWidget(self.show_pw_check, 0, 2)

        self.confirm_label = QLabel("确认密码")
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.Password)
        self.confirm_edit.setPlaceholderText("请再次输入密码")
        self.confirm_edit.setClearButtonEnabled(True)
        self.confirm_edit.setMinimumHeight(32)
        grid.addWidget(self.confirm_label, 1, 0)
        grid.addWidget(self.confirm_edit, 1, 1)

        grid.addWidget(QLabel("输出目录"), 2, 0)
        self.out_edit = QLineEdit()
        self.out_edit.setPlaceholderText("留空则输出到源文件所在目录")
        self.out_edit.setClearButtonEnabled(True)
        self.out_edit.setMinimumHeight(32)
        grid.addWidget(self.out_edit, 2, 1)
        self.out_btn = QPushButton("浏览…")
        self.out_btn.setMinimumHeight(32)
        grid.addWidget(self.out_btn, 2, 2)

        options = QHBoxLayout()
        options.setSpacing(18)
        self.bundle_check = QCheckBox("将选中的多个文件打包成一个 .pmx")
        self.bundle_check.setVisible(False)
        self.force_check = QCheckBox("覆盖已存在的输出文件")
        self.remove_check = QCheckBox("成功后删除源文件")
        self.remove_check.setObjectName("dangerCheck")
        self.remove_check.setToolTip("警告：直接删除源文件，无法撤销")
        options.addWidget(self.bundle_check)
        options.addWidget(self.force_check)
        options.addWidget(self.remove_check)
        options.addStretch(1)
        grid.addLayout(options, 3, 1, 1, 2)

        self.pw_edit.setToolTip("密码只保存在内存中，不会被记录")
        root.addWidget(settings_box)

        # 状态与进度
        self.status_label = QLabel("就绪")
        self.status_label.setObjectName("status")
        self.status_label.setTextFormat(Qt.PlainText)
        root.addWidget(self.status_label)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(10)
        root.addWidget(self.progress)

        # 日志
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(130)
        self.log.setPlaceholderText("处理日志会显示在这里")
        self.log.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        root.addWidget(self.log, 1)

        # 操作按钮
        actions = QHBoxLayout()
        self.cancel_btn = QPushButton("取消")
        self.cancel_btn.setEnabled(False)
        self.start_btn = QPushButton("开始加密")
        self.start_btn.setObjectName("primary")
        self.start_btn.setMinimumWidth(160)
        self.start_btn.setMinimumHeight(38)
        actions.addWidget(self.cancel_btn)
        actions.addStretch(1)
        actions.addWidget(self.start_btn)
        root.addLayout(actions)

    def _connect_signals(self) -> None:
        self.radio_encrypt.toggled.connect(self._update_mode_ui)
        self.add_files_btn.clicked.connect(self.choose_files)
        self.remove_btn.clicked.connect(self.remove_selected)
        self.clear_btn.clicked.connect(self.clear_list)
        self.out_btn.clicked.connect(self.choose_output_dir)
        self.show_pw_check.toggled.connect(self._toggle_password_visibility)
        self.start_btn.clicked.connect(self.start_processing)
        self.cancel_btn.clicked.connect(self.cancel_processing)
        self.file_list.filesDropped.connect(self.add_paths)

        self._shortcuts = [
            QShortcut(
                QKeySequence("Ctrl+O"), self, activated=self.choose_files
            ),
            QShortcut(
                QKeySequence("Ctrl+Return"), self,
                activated=self.start_processing,
            ),
            QShortcut(
                QKeySequence("Ctrl+Enter"), self,
                activated=self.start_processing,
            ),
            QShortcut(
                QKeySequence("Delete"), self.file_list,
                activated=self.remove_selected,
            ),
        ]

    def _update_mode_ui(self) -> None:
        encrypt = self.radio_encrypt.isChecked()
        new_mode = "encrypt" if encrypt else "decrypt"
        mode_changed = new_mode != self._current_mode
        self._current_mode = new_mode
        self.confirm_label.setVisible(encrypt)
        self.confirm_edit.setVisible(encrypt)
        self.start_btn.setText("开始加密" if encrypt else "开始解密")
        self.pw_edit.setPlaceholderText(
            f"设置加密密码（至少 {sealward.MIN_PASSWORD_LENGTH} 个字符）"
            if encrypt
            else "输入解密密码"
        )
        self.mode_hint.setText(
            "加密会生成 .pmx 文件，解密会自动恢复原文件名"
            if encrypt
            else "仅解密 .pmx 文件，输出名取自加密文件头"
        )
        if not encrypt and hasattr(self, "bundle_check"):
            self.bundle_check.setChecked(False)
            self._bundle_prompted = False
        if mode_changed and hasattr(self, "file_list"):
            self._filter_file_list_for_mode()
        if hasattr(self, "bundle_check"):
            self._update_bundle_option()

    def _filter_file_list_for_mode(self) -> None:
        removed = 0
        for row in range(self.file_list.count() - 1, -1, -1):
            item = self.file_list.item(row)
            key = item.data(Qt.UserRole)
            is_pmx = str(key).endswith(sealward.SUFFIX)
            matches = is_pmx if self._current_mode == "decrypt" else not is_pmx
            if not matches:
                self.file_list.takeItem(row)
                removed += 1
        if removed:
            self._update_count()
            self._append_log(
                f"切换模式后移除了 {removed} 个不匹配的文件。", "muted"
            )

    def _toggle_password_visibility(self, checked: bool) -> None:
        mode = QLineEdit.Normal if checked else QLineEdit.Password
        self.pw_edit.setEchoMode(mode)
        self.confirm_edit.setEchoMode(mode)

    # ------------------------------------------------------------- 文件列表
    def choose_files(self) -> None:
        encrypt = self._current_mode == "encrypt"
        title = "选择要加密的文件" if encrypt else "选择要解密的文件"
        file_filter = "所有文件 (*)" if encrypt else "加密文件 (*.pmx);;所有文件 (*)"
        files, _ = QFileDialog.getOpenFileNames(
            self, title, self._last_dir(), file_filter
        )
        if files:
            self.add_paths(files)
            self._settings.setValue("lastDir", str(Path(files[0]).parent))

    def choose_output_dir(self) -> None:
        start = self.out_edit.text().strip() or self._last_dir()
        folder = QFileDialog.getExistingDirectory(self, "选择输出目录", start)
        if folder:
            self.out_edit.setText(folder)

    def _last_dir(self) -> str:
        value = self._settings.value("lastDir", "")
        if value and Path(str(value)).is_dir():
            return str(value)
        return str(Path.home())

    def add_paths(self, paths: list[str]) -> None:
        if self._running or self._scanning or not paths:
            return
        files: list[str] = []
        rejected_folders = 0
        for raw in paths:
            try:
                is_folder = Path(raw).expanduser().is_dir()
            except OSError:
                is_folder = False
            if is_folder:
                rejected_folders += 1
            else:
                files.append(raw)
        if rejected_folders:
            self._append_log(
                "不能选择文件夹，请直接选择文件夹中的文件。", "err"
            )
        if not files:
            return
        self._set_scanning(True)
        self.scan_worker = ScanWorker(self._current_mode, files, self)
        self.scan_worker.resultReady.connect(self._on_scan_result)
        self.scan_worker.finished.connect(self._on_scan_finished)
        self.scan_worker.finished.connect(self.scan_worker.deleteLater)
        self.scan_worker.start()

    def _on_scan_result(
        self,
        entries: list[tuple[str, int]],
        missing: int,
        warnings: list[str],
    ) -> None:
        mode = self._current_mode
        existing = {
            self.file_list.item(i).data(Qt.UserRole)
            for i in range(self.file_list.count())
        }
        added = 0
        for raw, size in entries:
            item = Path(raw)
            try:
                key = str(item.resolve())
            except OSError:
                key = str(item.absolute())
            if key in existing:
                continue
            existing.add(key)
            shown = sealward.display_text(item)
            row = QListWidgetItem(shown)
            row.setData(Qt.UserRole, key)
            row.setData(Qt.UserRole + 1, size)
            row.setToolTip(html.escape(shown))
            self.file_list.addItem(row)
            added += 1

        if added:
            self._update_count()
            self._append_log(f"已添加 {added} 个文件。", "info")
        elif entries:
            self._append_log("这些文件已经在列表中。", "muted")

        if missing:
            self._append_log(f"有 {missing} 个路径不存在，已跳过。", "muted")
        for warning in warnings:
            self._append_log(f"警告：{warning}", "err")
        if not entries and not missing and not warnings:
            if mode == "decrypt":
                self._append_log("没有找到可解密的 .pmx 文件。", "muted")
            else:
                self._append_log("没有找到可加密的文件。", "muted")
        if added:
            self._maybe_prompt_bundle()

    def _on_scan_finished(self) -> None:
        self._set_scanning(False)
        if self.sender() is self.scan_worker:
            self.scan_worker = None

    def _set_scanning(self, scanning: bool) -> None:
        self._scanning = scanning
        self.status_label.setText("正在扫描文件…" if scanning else "就绪")
        for widget in (
            self.radio_encrypt,
            self.radio_decrypt,
            self.file_list,
            self.add_files_btn,
            self.remove_btn,
            self.clear_btn,
            self.bundle_check,
            self.start_btn,
        ):
            widget.setEnabled(not scanning)
        if scanning:
            QApplication.setOverrideCursor(Qt.WaitCursor)
        else:
            QApplication.restoreOverrideCursor()

    def remove_selected(self) -> None:
        if self._running:
            return
        rows = sorted(
            {self.file_list.row(item) for item in self.file_list.selectedItems()},
            reverse=True,
        )
        for row in rows:
            self.file_list.takeItem(row)
        if rows:
            self._update_count()

    def clear_list(self) -> None:
        if self._running:
            return
        self.file_list.clear()
        self._update_count()

    def _update_count(self) -> None:
        count = self.file_list.count()
        total = 0
        for i in range(count):
            item = self.file_list.item(i)
            size = item.data(Qt.UserRole + 1)
            if size is not None:
                total += int(size)
            else:
                key = item.data(Qt.UserRole)
                try:
                    total += os.path.getsize(key)
                except OSError:
                    pass
        if count:
            self.count_label.setText(
                f"共 {count} 个文件，合计 {sealward.format_size(total)}"
            )
        else:
            self.count_label.setText("共 0 个文件（支持拖拽文件到上方）")
        self.remove_btn.setEnabled(bool(count) and not self._running)
        self.clear_btn.setEnabled(bool(count) and not self._running)
        if count < 2:
            self._bundle_prompted = False
        self._update_bundle_option()

    def _update_bundle_option(self) -> None:
        count = self.file_list.count()
        show = self._current_mode == "encrypt" and count >= 2
        self.bundle_check.setVisible(show)
        self.bundle_check.setEnabled(
            show and not self._running and not self._scanning
        )
        if not show:
            self.bundle_check.setChecked(False)
            return
        self.bundle_check.setText(
            f"将选中的 {count} 个文件打包成一个 .pmx"
        )

    def _maybe_prompt_bundle(self) -> None:
        count = self.file_list.count()
        if (
            self._current_mode != "encrypt"
            or count < 2
            or self._bundle_prompted
        ):
            return
        self._bundle_prompted = True
        reply = QMessageBox.question(
            self,
            "多文件打包",
            f"已选择 {count} 个文件。\n\n"
            "是否将它们打包加密成一个 .pmx 文件？\n"
            "选择“否”会分别加密每个文件。",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        bundle = reply == QMessageBox.Yes
        self.bundle_check.setChecked(bundle)
        if bundle:
            self._append_log(
                f"已选择将 {count} 个文件打包加密为一个文件。", "info"
            )
        else:
            self._append_log("已选择分别加密这些文件。", "muted")

    # --------------------------------------------------------------- 执行
    def start_processing(self) -> None:
        if self._running or (
            self.worker is not None and self.worker.isRunning()
        ):
            return

        files = [
            Path(self.file_list.item(i).data(Qt.UserRole))
            for i in range(self.file_list.count())
        ]
        if not files:
            QMessageBox.warning(self, "提示", "请先添加要处理的文件。")
            return

        password = self.pw_edit.text()
        if not password:
            QMessageBox.warning(self, "提示", "请输入密码。")
            self.pw_edit.setFocus()
            return
        if (self._current_mode == "encrypt"
                and len(password) < sealward.MIN_PASSWORD_LENGTH):
            QMessageBox.warning(
                self,
                "提示",
                f"加密密码至少需要 {sealward.MIN_PASSWORD_LENGTH} 个字符。",
            )
            self.pw_edit.setFocus()
            return
        if self._current_mode == "encrypt" and password != self.confirm_edit.text():
            QMessageBox.warning(self, "提示", "两次输入的密码不一致。")
            self.confirm_edit.setFocus()
            return

        out_dir: Path | None = None
        out_text = self.out_edit.text().strip()
        if out_text:
            out_dir = Path(out_text).expanduser()
            try:
                out_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                QMessageBox.warning(
                    self, "提示", f"无法创建输出目录：\n{exc}"
                )
                return
            if not out_dir.is_dir():
                QMessageBox.warning(
                    self, "提示", f"输出路径不是目录：\n{out_dir}"
                )
                return

        risky_options: list[str] = []
        if self.force_check.isChecked():
            risky_options.append("覆盖已存在的输出文件")
        if self.remove_check.isChecked():
            risky_options.append("成功后删除源文件")
        if risky_options:
            detail = "\n".join(f"• {option}" for option in risky_options)
            extra = (
                "\n\n解密时覆盖文件可能替换同目录中的现有文件，"
                "请只对可信的 .pmx 文件启用此选项。"
                if (
                    self._current_mode == "decrypt"
                    and self.force_check.isChecked()
                )
                else ""
            )
            reply = QMessageBox.question(
                self,
                "确认危险操作",
                f"本次将处理 {len(files)} 个文件，并启用：\n\n"
                f"{detail}{extra}\n\n这些操作可能不可撤销，是否继续？",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                return

        self.log.clear()
        self.progress.setValue(0)
        bundle = (
            self._current_mode == "encrypt"
            and len(files) >= 2
            and self.bundle_check.isChecked()
        )
        self._bundling = bundle
        action = (
            "打包加密"
            if bundle
            else ("加密" if self._current_mode == "encrypt" else "解密")
        )
        if bundle:
            log_text = f"开始打包加密 {len(files)} 个文件"
        else:
            log_text = f"开始{action} {len(files)} 个文件"
        self._append_log(
            log_text + (f"，输出到 {out_dir}" if out_dir else "。"),
            "info",
        )
        self.status_label.setStyleSheet("")
        self.status_label.setText(f"准备{action}…")
        self._set_running(True)

        self.worker = CryptWorker(
            self._current_mode,
            files,
            password.encode("utf-8"),
            out_dir,
            self.force_check.isChecked(),
            self.remove_check.isChecked(),
            bundle,
            self,
        )
        self.worker.progressChanged.connect(self._on_progress)
        self.worker.logMessage.connect(self._append_log)
        self.worker.statusMessage.connect(self._on_status)
        self.worker.done.connect(self._on_done)
        self.worker.finished.connect(self._on_worker_finished)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.start()

        # 密码已经复制到工作线程，清空输入框，降低泄露风险
        self.pw_edit.clear()
        self.confirm_edit.clear()

    def cancel_processing(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.worker.cancel()
            self.cancel_btn.setEnabled(False)
            self.status_label.setText("正在取消…")

    def _set_running(self, running: bool) -> None:
        self._running = running
        for widget in (
            self.radio_encrypt,
            self.radio_decrypt,
            self.file_list,
            self.add_files_btn,
            self.out_edit,
            self.out_btn,
            self.pw_edit,
            self.confirm_edit,
            self.show_pw_check,
            self.force_check,
            self.remove_check,
            self.bundle_check,
        ):
            widget.setEnabled(not running)
        self.start_btn.setEnabled(not running)
        self.cancel_btn.setEnabled(running)
        self.remove_btn.setEnabled(bool(self.file_list.count()) and not running)
        self.clear_btn.setEnabled(bool(self.file_list.count()) and not running)
        self._update_bundle_option()

    def _on_progress(self, index: int, count: int, name: str,
                     done: int, total: int) -> None:
        pct = int(done * 100 / total) if total else 100
        self.progress.setValue(pct * 10)
        action = (
            "打包加密"
            if self._bundling
            else ("加密" if self._current_mode == "encrypt" else "解密")
        )
        shown_name = sealward.display_text(name)
        self.status_label.setText(
            f"正在{action} {index}/{count}：{shown_name}（{pct}%）"
        )

    def _on_status(self, text: str) -> None:
        self.status_label.setText(text)

    def _on_done(self, ok: int, failed: int, cancelled: bool,
                 last_out: str) -> None:
        was_bundling = self._bundling
        self._set_running(False)

        if cancelled:
            self.status_label.setText(f"已取消：成功 {ok} 个，失败 {failed} 个")
            self.status_label.setStyleSheet("color:#b45309;font-weight:600;")
            self._append_log(
                f"操作已取消。成功 {ok} 个，失败 {failed} 个。", "muted"
            )
        elif failed:
            self.status_label.setText(f"完成：成功 {ok} 个，失败 {failed} 个")
            self.status_label.setStyleSheet("color:#b91c1c;font-weight:600;")
            self._append_log(
                f"处理结束。成功 {ok} 个，失败 {failed} 个。", "err"
            )
        else:
            self.status_label.setText(f"完成：成功 {ok} 个")
            self.status_label.setStyleSheet("color:#15803d;font-weight:600;")
            self.progress.setValue(1000)
            if was_bundling:
                self._append_log("全部完成，已生成一个打包加密文件。", "ok")
            else:
                self._append_log(f"全部完成，共 {ok} 个文件。", "ok")
        self._bundling = False

    def _on_worker_finished(self) -> None:
        if self.sender() is self.worker:
            self.worker = None

    def _append_log(self, text: str, kind: str = "info") -> None:
        color = self.LOG_COLORS.get(kind, self.LOG_COLORS["info"])
        clean = sealward.display_text(text, keep_newlines=True)
        safe = html.escape(clean).replace("\n", "<br>")
        self.log.append(
            f'<span style="color:{color};white-space:pre-wrap;">{safe}</span>'
        )
        scrollbar = self.log.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    # --------------------------------------------------------------- 窗口
    def closeEvent(self, event) -> None:
        if self.scan_worker is not None and self.scan_worker.isRunning():
            self.scan_worker.requestInterruption()
            if not self.scan_worker.wait(5000):
                QMessageBox.warning(self, "提示", "文件扫描尚未停止，请稍后再试。")
                event.ignore()
                return
        if self.worker is not None and self.worker.isRunning():
            if self._running:
                reply = QMessageBox.question(
                    self,
                    "退出",
                    "文件正在处理中，确定要取消并退出吗？",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                if reply != QMessageBox.Yes:
                    event.ignore()
                    return
                self.worker.cancel()
            if not self.worker.wait(5000):
                QMessageBox.warning(self, "提示", "后台任务尚未停止，请稍后再试。")
                event.ignore()
                return
        self._settings.setValue("geometry", self.saveGeometry())
        event.accept()


# ---------------------------------------------------------------------------
# 外观
# ---------------------------------------------------------------------------
_STYLE_SHEET = """
QWidget {
    font-size: 13px;
    color: #1f2937;
}
QWidget#central {
    background: #f3f5f9;
}
QLabel#title {
    font-size: 24px;
    font-weight: 700;
    color: #0f172a;
}
QLabel#subtitle {
    font-size: 12px;
    color: #64748b;
}
QLabel#badge {
    background: #e8f0ff;
    color: #2563eb;
    border-radius: 10px;
    padding: 4px 10px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#hint {
    color: #7b8794;
    font-size: 12px;
}
QLabel#status {
    font-weight: 600;
    color: #334155;
    padding: 2px 2px 0 2px;
}
QGroupBox {
    background: #ffffff;
    border: 1px solid #e2e6ee;
    border-radius: 10px;
    margin-top: 12px;
    padding: 14px 12px 12px 12px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 4px;
    color: #334155;
    background: #ffffff;
}
QLineEdit {
    background: #ffffff;
    border: 1px solid #d5dae2;
    border-radius: 8px;
    padding: 7px 10px;
    selection-background-color: #bfdbfe;
}
QLineEdit:focus {
    border-color: #3b82f6;
}
QLineEdit:disabled {
    background: #f1f3f6;
    color: #9aa5b1;
}
QListWidget {
    background: #ffffff;
    border: 1px solid #e2e6ee;
    border-radius: 8px;
    padding: 4px;
    outline: none;
}
QListWidget::item {
    padding: 5px 7px;
    border-radius: 5px;
}
QListWidget::item:selected {
    background: #dbeafe;
    color: #1e3a8a;
}
QListWidget::item:hover {
    background: #eff6ff;
}
QPushButton {
    background: #ffffff;
    border: 1px solid #d5dae2;
    border-radius: 8px;
    padding: 7px 14px;
}
QPushButton:hover {
    background: #eef4ff;
    border-color: #b6cdf5;
}
QPushButton:pressed {
    background: #e0ebff;
}
QPushButton:disabled {
    color: #a8b1bd;
    background: #f4f5f7;
    border-color: #e4e8ee;
}
QPushButton#primary {
    background: #2563eb;
    border: none;
    color: #ffffff;
    font-weight: 600;
}
QPushButton#primary:hover {
    background: #1d4ed8;
}
QPushButton#primary:pressed {
    background: #1e40af;
}
QPushButton#primary:disabled {
    background: #9db8f5;
    color: #eef2ff;
}
QCheckBox {
    spacing: 7px;
}
QCheckBox#dangerCheck {
    color: #b91c1c;
}
QProgressBar {
    background: #ffffff;
    border: 1px solid #dfe4ec;
    border-radius: 5px;
}
QProgressBar::chunk {
    background: #2563eb;
    border-radius: 4px;
}
QTextEdit {
    background: #ffffff;
    border: 1px solid #e2e6ee;
    border-radius: 8px;
    padding: 6px;
}
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #cbd5e1;
    border-radius: 5px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: #94a3b8;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
"""


def _make_icon() -> QIcon:
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor("#2563eb"))
    painter.drawRoundedRect(6, 6, 52, 52, 13, 13)
    painter.setBrush(Qt.NoBrush)
    painter.setPen(QPen(QColor("#ffffff"), 5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    painter.drawArc(20, 14, 24, 24, 0, 180 * 16)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor("#ffffff"))
    painter.drawRoundedRect(18, 29, 28, 22, 5, 5)
    painter.setBrush(QColor("#2563eb"))
    painter.drawEllipse(29, 35, 6, 6)
    painter.end()
    return QIcon(pixmap)


def main() -> int:
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    app.setApplicationName("Sealward")
    app.setOrganizationName("Sealward")

    window = MainWindow()
    window.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
