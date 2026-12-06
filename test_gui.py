#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GUI 的 offscreen 冒烟测试；未安装 PyQt5 时自动跳过。"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PyQt5.QtWidgets import QApplication

    from pmxcrypt_gui import MainWindow
except ImportError:
    QApplication = None
    MainWindow = None


@unittest.skipIf(QApplication is None, "未安装 PyQt5")
class GuiSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.window = MainWindow()

    def tearDown(self) -> None:
        self.window.close()
        self.window.deleteLater()
        self.app.processEvents()
        self._tmp.cleanup()

    def test_switching_mode_filters_incompatible_files(self) -> None:
        plain = self.dir / "only.txt"
        plain.write_bytes(b"plain")
        self.window._on_scan_result([(str(plain), plain.stat().st_size)], 0, [])
        self.assertEqual(self.window.file_list.count(), 1)

        self.window.radio_decrypt.setChecked(True)
        self.assertEqual(self.window._current_mode, "decrypt")
        self.assertEqual(self.window.file_list.count(), 0)

        encrypted = self.dir / "data.pmx"
        encrypted.write_bytes(b"not parsed during listing")
        self.window._on_scan_result(
            [(str(encrypted), encrypted.stat().st_size)], 0, []
        )
        self.assertEqual(self.window.file_list.count(), 1)

        self.window.radio_encrypt.setChecked(True)
        self.assertEqual(self.window._current_mode, "encrypt")
        self.assertEqual(self.window.file_list.count(), 0)

    def test_offscreen_window_builds(self) -> None:
        self.assertTrue(self.window.start_btn.isEnabled())
        self.assertEqual(self.window.file_list.count(), 0)
        self.assertEqual(
            self.window.file_list.item(0),
            None,
        )


if __name__ == "__main__":
    unittest.main()
