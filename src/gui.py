"""Графическое меню антивируса на PyQt6.

Современный Windows-интерфейс (боковое меню, карточки, тёмная тема).
Собирается PyInstaller в один .exe, который запускается без Python.
"""
from __future__ import annotations

import csv
import os
import sys
import threading
from pathlib import Path
from typing import List

from PyQt6.QtCore import Qt, QThread, pyqtSignal, QSize
from PyQt6.QtGui import QAction, QIcon, QColor
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QFileDialog, QMessageBox, QTableWidget,
    QTableWidgetItem, QHeaderView, QFrame, QScrollArea, QSplitter,
    QProgressBar, QLineEdit, QSpinBox, QDoubleSpinBox, QCheckBox,
    QTextEdit, QTabWidget, QDialog, QDialogButtonBox, QInputDialog,
)

from .detector import MalwareDetector, SignatureDB
from .config import MODEL_PATH, THREAT_THRESHOLD, TRAINING_DATA, QUARANTINE_DIR
from .quarantine import quarantine_file as q_file, list_quarantined, restore as q_restore

SIGNATURES_PATH = MODEL_PATH.parent / "signatures.json"

# --- Палитра цветов (современный Windows стиль) ---
COLOR_BG = "#f5f7fa"
COLOR_SIDEBAR = "#1e293b"
COLOR_SIDEBAR_HOVER = "#334155"
COLOR_SIDEBAR_ACTIVE = "#3b82f6"
COLOR_CARD = "#ffffff"
COLOR_TEXT = "#0f172a"
COLOR_TEXT_MUTED = "#64748b"
COLOR_BORDER = "#e2e8f0"
COLOR_DANGER = "#ef4444"
COLOR_SUCCESS = "#22c55e"
COLOR_WARNING = "#f59e0b"
COLOR_PRIMARY = "#3b82f6"


class ScanThread(QThread):
    """Фоновое сканирование, чтобы GUI не фризился."""
    result_ready = pyqtSignal(list)
    progress = pyqtSignal(str)
    finished = pyqtSignal(int, int)

    def __init__(self, detector: MalwareDetector, paths: List[str], recursive: bool) -> None:
        super().__init__()
        self.detector = detector
        self.paths = paths
        self.recursive = recursive

    def run(self) -> None:
        results: List[dict] = []
        threats = 0

        for p in self.paths:
            self.progress.emit(f"Сканирование: {p}")
            try:
                r = self.detector.scan_file(p)
                results.append(r)
                if r["is_threat"]:
                    threats += 1
            except Exception as exc:  # noqa: BLE001
                self.progress.emit(f"Ошибка {p}: {exc}")

        # Если передан folder — сканируем рекурсивно
        if len(self.paths) == 1 and os.path.isdir(self.paths[0]):
            results = self.detector.scan_directory(self.paths[0], recursive=self.recursive)
            threats = sum(1 for r in results if r["is_threat"])

        self.result_ready.emit(results)
        self.finished.emit(len(results), threats)


class SidebarButton(QPushButton):
    def __init__(self, text: str, icon_text: str, parent=None) -> None:
        super().__init__(f"{icon_text}  {text}", parent)
        self.setCheckable(True)
        self.setFixedHeight(48)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: {COLOR_TEXT_MUTED};
                border: none;
                text-align: left;
                padding: 0 20px;
                font-size: 13px;
                font-weight: 500;
            }}
            QPushButton:checked {{
                background: {COLOR_SIDEBAR_ACTIVE};
                color: white;
                border-left: 4px solid {COLOR_PRIMARY};
            }}
            QPushButton:hover:!checked {{
                background: {COLOR_SIDEBAR_HOVER};
                color: white;
            }}
        """)


class StatCard(QFrame):
    def __init__(self, title: str, value: str, color: str, icon: str) -> None:
        super().__init__()
        self.setFixedSize(200, 110)
        self.setStyleSheet(f"""
            QFrame {{
                background: {COLOR_CARD};
                border: 1px solid {COLOR_BORDER};
                border-radius: 12px;
            }}
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)

        top = QHBoxLayout()
        icon_lbl = QLabel(icon)
        icon_lbl.setStyleSheet("font-size: 18px; background: transparent; border: none;")
        top.addWidget(icon_lbl)
        top.addStretch()
        layout.addLayout(top)

        val = QLabel(value)
        val.setStyleSheet(f"font-size: 24px; font-weight: 700; color: {color}; background: transparent; border: none;")
        layout.addWidget(val)

        title_lbl = QLabel(title)
        title_lbl.setStyleSheet(f"font-size: 12px; color: {COLOR_TEXT_MUTED}; background: transparent; border: none;")
        layout.addWidget(title_lbl)

        self.value_lbl = val

    def set_value(self, text: str) -> None:
        self.value_lbl.setText(text)


class AntiVirusWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("ML Antivirus — Local Protection")
        self.resize(1100, 700)
        self.setMinimumSize(850, 600)

        self.detector = MalwareDetector()
        self.signatures = SignatureDB(SIGNATURES_PATH)

        self.scan_results: List[dict] = []
        self.scan_thread: ScanThread | None = None

        self._apply_style()
        self._build_ui()

        self.statusBar().showMessage("Готов. Локальная защита активна (офлайн).")

    # ------------------------------------------------------------------ #
    # Стиль
    # ------------------------------------------------------------------ #
    def _apply_style(self) -> None:
        self.setStyleSheet(f"""
            QMainWindow {{
                background: {COLOR_BG};
            }}
            QTableWidget {{
                background: {COLOR_CARD};
                border: 1px solid {COLOR_BORDER};
                border-radius: 8px;
                gridline-color: {COLOR_BORDER};
                font-size: 13px;
            }}
            QTableWidget::item {{
                padding: 8px;
                border-bottom: 1px solid {COLOR_BORDER};
            }}
            QHeaderView::section {{
                background: {COLOR_BG};
                color: {COLOR_TEXT_MUTED};
                font-weight: 600;
                font-size: 12px;
                border: none;
                border-bottom: 2px solid {COLOR_BORDER};
                padding: 8px;
            }}
            QPushButton {{
                background: {COLOR_PRIMARY};
                color: white;
                border: none;
                border-radius: 6px;
                padding: 8px 16px;
                font-size: 13px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background: #2563eb;
            }}
            QPushButton:pressed {{
                background: #1d4ed8;
            }}
            QPushButton:disabled {{
                background: #94a3b8;
            }}
            QPushButton#danger {{
                background: {COLOR_DANGER};
            }}
            QPushButton#danger:hover {{
                background: #dc2626;
            }}
            QPushButton#success {{
                background: {COLOR_SUCCESS};
            }}
            QPushButton#success:hover {{
                background: #16a34a;
            }}
            QLineEdit, QDoubleSpinBox, QSpinBox {{
                background: {COLOR_CARD};
                border: 1px solid {COLOR_BORDER};
                border-radius: 6px;
                padding: 6px 10px;
                font-size: 13px;
                color: {COLOR_TEXT};
            }}
            QLabel#muted {{
                color: {COLOR_TEXT_MUTED};
                font-size: 12px;
            }}
            QTextEdit {{
                background: {COLOR_CARD};
                border: 1px solid {COLOR_BORDER};
                border-radius: 6px;
                font-family: 'Consolas', 'Monaco', monospace;
                font-size: 12px;
            }}
        """)

    # ------------------------------------------------------------------ #
    # Интерфейс
    # ------------------------------------------------------------------ #
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main = QHBoxLayout(central)
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)

        # ----- Боковая панель -----
        sidebar = QFrame()
        sidebar.setFixedWidth(200)
        sidebar.setStyleSheet(f"background: {COLOR_SIDEBAR}; border: none;")
        s_layout = QVBoxLayout(sidebar)
        s_layout.setContentsMargins(0, 20, 0, 20)
        s_layout.setSpacing(4)

        logo = QLabel("ML ANTIVIRUS")
        logo.setStyleSheet(f"color: {COLOR_PRIMARY}; font-size: 14px; font-weight: 800; letter-spacing: 2px; padding: 0 20px; background: transparent; border: none;")
        s_layout.addWidget(logo)
        s_layout.addSpacing(20)

        self.btn_scan = SidebarButton("Сканирование", "🛡️")
        self.btn_quarantine = SidebarButton("Карантин", "📦")
        self.btn_signatures = SidebarButton("Сигнатуры", "🏷️")
        self.btn_train = SidebarButton("Обучение", "🧠")
        self.btn_log = SidebarButton("Лог", "📋")

        for b in (self.btn_scan, self.btn_quarantine, self.btn_signatures, self.btn_train, self.btn_log):
            s_layout.addWidget(b)

        s_layout.addStretch()

        btn_about = QPushButton("О программе")
        btn_about.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: {COLOR_TEXT_MUTED};
                border: none;
                text-align: left;
                padding: 0 20px;
                font-size: 12px;
            }}
            QPushButton:hover {{
                color: white;
            }}
        """)
        btn_about.clicked.connect(self.show_about)
        s_layout.addWidget(btn_about)

        # ----- Основная область -----
        self.stack = QTabWidget()
        self.stack.setTabShape(QTabWidget.TabShape.Rounded)
        self.stack.setStyleSheet(f"""
            QTabWidget::pane {{
                border: none;
                background: {COLOR_BG};
            }}
            QTabBar::tab {{
                background: transparent;
                color: {COLOR_TEXT_MUTED};
                padding: 10px 20px;
                font-size: 13px;
            }}
            QTabBar::tab:selected {{
                color: {COLOR_PRIMARY};
                font-weight: 600;
                border-bottom: 2px solid {COLOR_PRIMARY};
            }}
        """)
        self.stack.tabBar().hide()

        self.tab_scan = self._build_scan_tab()
        self.tab_quarantine = self._build_quarantine_tab()
        self.tab_signatures = self._build_signatures_tab()
        self.tab_train = self._build_train_tab()
        self.tab_log = self._build_log_tab()

        self.stack.addTab(self.tab_scan, "scan")
        self.stack.addTab(self.tab_quarantine, "quarantine")
        self.stack.addTab(self.tab_signatures, "signatures")
        self.stack.addTab(self.tab_train, "train")
        self.stack.addTab(self.tab_log, "log")

        main.addWidget(sidebar)
        main.addWidget(self.stack)

        # Связи кнопок
        self.btn_scan.clicked.connect(lambda: self.stack.setCurrentIndex(0))
        self.btn_quarantine.clicked.connect(lambda: self.stack.setCurrentIndex(1))
        self.btn_signatures.clicked.connect(lambda: self.stack.setCurrentIndex(2))
        self.btn_train.clicked.connect(lambda: self.stack.setCurrentIndex(3))
        self.btn_log.clicked.connect(lambda: self.stack.setCurrentIndex(4))

        self.btn_scan.setChecked(True)

    # ------------------------------------------------------------------ #
    # Вкладка сканирования
    # ------------------------------------------------------------------ #
    def _build_scan_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(20)

        # Заголовок
        title = QLabel("Сканирование файлов и папок")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #0f172a; background: transparent; border: none;")
        layout.addWidget(title)

        subtitle = QLabel("Локальное сканирование без отправки файлов в сеть")
        subtitle.setStyleSheet("color: #64748b; font-size: 14px; background: transparent; border: none;")
        layout.addWidget(subtitle)

        # Карточки статистики
        stats = QHBoxLayout()
        self.card_files = StatCard("Файлов", "0", COLOR_TEXT, "📄")
        self.card_threats = StatCard("Угроз", "0", COLOR_DANGER, "🚨")
        self.card_clean = StatCard("Чистых", "0", COLOR_SUCCESS, "✅")
        stats.addWidget(self.card_files)
        stats.addWidget(self.card_threats)
        stats.addWidget(self.card_clean)
        stats.addStretch()
        layout.addLayout(stats)

        # Кнопки действий
        btn_row = QHBoxLayout()
        self.btn_scan_file = QPushButton("📂 Выбрать файл")
        self.btn_scan_folder = QPushButton("📁 Выбрать папку")
        self.btn_quarantine_sel = QPushButton("📦 Карантинить угрозы")
        self.btn_clear = QPushButton("🗑️ Очистить результаты")

        self.btn_scan_file.clicked.connect(self.scan_file_dialog)
        self.btn_scan_folder.clicked.connect(self.scan_folder_dialog)
        self.btn_quarantine_sel.clicked.connect(self.quarantine_selected)
        self.btn_clear.clicked.connect(self.clear_results)

        btn_row.addWidget(self.btn_scan_file)
        btn_row.addWidget(self.btn_scan_folder)
        btn_row.addStretch()
        btn_row.addWidget(self.btn_quarantine_sel)
        btn_row.addWidget(self.btn_clear)
        layout.addLayout(btn_row)

        # Настройки
        settings = QFrame()
        settings.setStyleSheet(f"background: {COLOR_CARD}; border: 1px solid {COLOR_BORDER}; border-radius: 8px;")
        settings_layout = QHBoxLayout(settings)
        settings_layout.setContentsMargins(16, 12, 16, 12)

        settings_layout.addWidget(QLabel("Порог угрозы (ML):"))
        self.threshold_spin = QDoubleSpinBox()
        self.threshold_spin.setRange(0.0, 1.0)
        self.threshold_spin.setSingleStep(0.05)
        self.threshold_spin.setValue(THREAT_THRESHOLD)
        self.threshold_spin.setDecimals(2)
        settings_layout.addWidget(self.threshold_spin)

        self.recursive_cb = QCheckBox("Рекурсивно (подпапки)")
        self.recursive_cb.setChecked(True)
        settings_layout.addWidget(self.recursive_cb)

        settings_layout.addStretch()

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedWidth(200)
        settings_layout.addWidget(self.progress_bar)

        layout.addWidget(settings)

        # Таблица результатов
        self.results_table = QTableWidget(0, 5)
        self.results_table.setHorizontalHeaderLabels(["Статус", "Файл", "Вероятность", "Причина", "Размер"])
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        layout.addWidget(self.results_table, stretch=1)

        # Статус сканирования
        self.scan_status = QLabel("")
        self.scan_status.setStyleSheet("color: #64748b; font-size: 12px; background: transparent; border: none;")
        layout.addWidget(self.scan_status)

        return w

    # ------------------------------------------------------------------ #
    # Вкладка карантина
    # ------------------------------------------------------------------ #
    def _build_quarantine_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(16)

        title = QLabel("Карантин")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #0f172a; background: transparent; border: none;")
        layout.addWidget(title)

        btn_row = QHBoxLayout()
        self.btn_q_refresh = QPushButton("🔄 Обновить")
        self.btn_q_restore = QPushButton("🔙 Восстановить выбранное")
        self.btn_q_delete = QPushButton("❌ Удалить из карантина")
        self.btn_q_delete.setProperty("danger", True)
        self.btn_q_delete.setStyleSheet("QPushButton#danger { background: #ef4444; } QPushButton#danger:hover { background: #dc2626; }")

        self.btn_q_refresh.clicked.connect(self.refresh_quarantine)
        self.btn_q_restore.clicked.connect(self.restore_selected)
        self.btn_q_delete.clicked.connect(self.delete_quarantine_selected)

        btn_row.addWidget(self.btn_q_refresh)
        btn_row.addWidget(self.btn_q_restore)
        btn_row.addWidget(self.btn_q_delete)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.q_table = QTableWidget(0, 5)
        self.q_table.setHorizontalHeaderLabels(["Имя в карантине", "Исходный путь", "Причина", "Вероятность", "Дата"])
        self.q_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.q_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.q_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        layout.addWidget(self.q_table, stretch=1)

        self.refresh_quarantine()
        return w

    # ------------------------------------------------------------------ #
    # Вкладка сигнатур
    # ------------------------------------------------------------------ #
    def _build_signatures_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(16)

        title = QLabel("Сигнатуры (чёрный список)")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #0f172a; background: transparent; border: none;")
        layout.addWidget(title)

        subtitle = QLabel("Локальная база SHA-256 хешей известных угроз. Ничего не уходит в сеть.")
        subtitle.setStyleSheet("color: #64748b; font-size: 14px; background: transparent; border: none;")
        layout.addWidget(subtitle)

        btn_row = QHBoxLayout()
        self.btn_sig_add = QPushButton("➕ Добавить файл в чёрный список")
        self.btn_sig_del = QPushButton("🗑️ Удалить выбранное")
        self.btn_sig_exp = QPushButton("📤 Экспорт JSON")
        self.btn_sig_imp = QPushButton("📥 Импорт JSON")

        self.btn_sig_add.clicked.connect(self.add_signature_dialog)
        self.btn_sig_del.clicked.connect(self.delete_signature_selected)
        self.btn_sig_exp.clicked.connect(self.export_signatures_dialog)
        self.btn_sig_imp.clicked.connect(self.import_signatures_dialog)

        btn_row.addWidget(self.btn_sig_add)
        btn_row.addWidget(self.btn_sig_del)
        btn_row.addStretch()
        btn_row.addWidget(self.btn_sig_exp)
        btn_row.addWidget(self.btn_sig_imp)
        layout.addLayout(btn_row)

        self.s_table = QTableWidget(0, 3)
        self.s_table.setHorizontalHeaderLabels(["SHA-256", "Имя угрозы", "Тип"])
        self.s_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.s_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.s_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.s_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.s_table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        layout.addWidget(self.s_table, stretch=1)

        self.refresh_signatures()
        return w

    # ------------------------------------------------------------------ #
    # Вкладка обучения
    # ------------------------------------------------------------------ #
    def _build_train_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(16)

        title = QLabel("Обучение ML-модели")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #0f172a; background: transparent; border: none;")
        layout.addWidget(title)

        card = QFrame()
        card.setStyleSheet(f"background: {COLOR_CARD}; border: 1px solid {COLOR_BORDER}; border-radius: 8px;")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 20, 20, 20)

        card_layout.addWidget(QLabel("CSV файл с данными (заголовки: path,label):"))
        csv_row = QHBoxLayout()
        self.train_csv_edit = QLineEdit()
        self.train_csv_edit.setPlaceholderText("Выберите файл...")
        self.train_csv_edit.setText(str(TRAINING_DATA))
        btn_csv = QPushButton("Обзор")
        btn_csv.clicked.connect(self.browse_train_csv)
        csv_row.addWidget(self.train_csv_edit)
        csv_row.addWidget(btn_csv)
        card_layout.addLayout(csv_row)

        self.btn_train = QPushButton("🧠 Начать обучение")
        self.btn_train.setProperty("success", True)
        self.btn_train.setStyleSheet("QPushButton#success { background: #22c55e; } QPushButton#success:hover { background: #16a34a; }")
        self.btn_train.clicked.connect(self.train_model_thread)
        card_layout.addWidget(self.btn_train)

        self.train_progress = QProgressBar()
        self.train_progress.setRange(0, 0)
        self.train_progress.setVisible(False)
        card_layout.addWidget(self.train_progress)

        self.train_log = QTextEdit()
        self.train_log.setReadOnly(True)
        self.train_log.setMaximumHeight(150)
        card_layout.addWidget(self.train_log)

        layout.addWidget(card)
        layout.addStretch()
        return w

    # ------------------------------------------------------------------ #
    # Вкладка лога
    # ------------------------------------------------------------------ #
    def _build_log_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(30, 30, 30, 30)

        self.log_edit = QTextEdit()
        self.log_edit.setReadOnly(True)
        layout.addWidget(self.log_edit)

        btn_clear = QPushButton("Очистить лог")
        btn_clear.clicked.connect(self.log_edit.clear)
        layout.addWidget(btn_clear, alignment=Qt.AlignmentFlag.AlignRight)
        return w

    # ------------------------------------------------------------------ #
    # Логи
    # ------------------------------------------------------------------ #
    def log(self, message: str) -> None:
        self.log_edit.append(message)
        self.statusBar().showMessage(message)

    # ------------------------------------------------------------------ #
    # Сканирование
    # ------------------------------------------------------------------ #
    def scan_file_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Выберите файл для сканирования")
        if path:
            self._run_scan([path])

    def scan_folder_dialog(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Выберите папку для сканирования")
        if folder:
            self.log(f"Сканирование папки: {folder}")
            self._start_scan_thread([folder], recursive=True)

    def _run_scan(self, paths: List[str]) -> None:
        self._start_scan_thread(paths, recursive=self.recursive_cb.isChecked())

    def _start_scan_thread(self, paths: List[str], recursive: bool) -> None:
        self.btn_scan_file.setEnabled(False)
        self.btn_scan_folder.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.scan_status.setText("Сканирование...")
        self.results_table.setRowCount(0)

        self.scan_thread = ScanThread(self.detector, paths, recursive)
        self.scan_thread.progress.connect(self.scan_status.setText)
        self.scan_thread.result_ready.connect(self._display_results)
        self.scan_thread.finished.connect(self._scan_finished)
        self.scan_thread.start()

    def _scan_finished(self, total: int, threats: int) -> None:
        self.btn_scan_file.setEnabled(True)
        self.btn_scan_folder.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.card_files.set_value(str(total))
        self.card_threats.set_value(str(threats))
        self.card_clean.set_value(str(total - threats))
        self.scan_status.setText(f"Готово. Сканировано: {total}, угроз: {threats}")
        self.log(f"Сканирование завершено: {total} файлов, {threats} угроз")

    def _display_results(self, results: List[dict]) -> None:
        self.results_table.setRowCount(0)
        self.scan_results = results
        threats = 0

        for r in results:
            row = self.results_table.rowCount()
            self.results_table.insertRow(row)

            is_threat = r["is_threat"]
            if is_threat:
                threats += 1
                status = "УГРОЗА"
                status_color = COLOR_DANGER
            else:
                status = "Чисто"
                status_color = COLOR_SUCCESS

            prob = f"{r['threat_probability']:.3f}"
            reason = r["threat_reason"]
            if r.get("signature_match"):
                reason = f"signature:{r.get('signature_name','?')}"

            size = self._format_size(r.get("size", 0))

            items = [
                QTableWidgetItem(status),
                QTableWidgetItem(r["file"]),
                QTableWidgetItem(prob),
                QTableWidgetItem(reason),
                QTableWidgetItem(size),
            ]

            for i, it in enumerate(items):
                it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
                if i == 0:
                    it.setForeground(QColor(status_color))
                    it.setFont(it.font().bold())
                self.results_table.setItem(row, i, it)

            if is_threat:
                for i in range(5):
                    self.results_table.item(row, i).setBackground(QColor("#fef2f2"))

    def _format_size(self, size: int) -> str:
        for unit in ("Б", "КБ", "МБ", "ГБ"):
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} ТБ"

    def clear_results(self) -> None:
        self.results_table.setRowCount(0)
        self.scan_results = []
        self.card_files.set_value("0")
        self.card_threats.set_value("0")
        self.card_clean.set_value("0")
        self.scan_status.setText("")
        self.log("Результаты очищены.")

    def quarantine_selected(self) -> None:
        rows = sorted({i.row() for i in self.results_table.selectionModel().selectedRows()}, reverse=True)
        if not rows:
            QMessageBox.warning(self, "Внимание", "Выберите файлы в результатах сканирования.")
            return

        count = 0
        for row in rows:
            file_path = self.results_table.item(row, 1).text()
            prob_text = self.results_table.item(row, 2).text()
            try:
                prob = float(prob_text)
            except ValueError:
                prob = 0.0
            try:
                q_file(file_path, reason="user_quarantine", threat_probability=prob)
                count += 1
            except Exception as exc:  # noqa: BLE001
                self.log(f"Не удалось карантировать {file_path}: {exc}")

        self.log(f"В карантин перемещено: {count}")
        QMessageBox.information(self, "Карантин", f"Перемещено в карантин: {count} файл(ов).")
        self.refresh_quarantine()
        # Удалим строки из таблицы
        for row in rows:
            self.results_table.removeRow(row)

    # ------------------------------------------------------------------ #
    # Карантин
    # ------------------------------------------------------------------ #
    def refresh_quarantine(self) -> None:
        entries = list_quarantined()
        self.q_table.setRowCount(0)
        for e in entries:
            row = self.q_table.rowCount()
            self.q_table.insertRow(row)
            vals = [
                e.get("quarantined_name", "?"),
                e.get("original_path", "?"),
                e.get("reason", "?"),
                str(e.get("threat_probability", "?")),
                e.get("quarantined_at", "?"),
            ]
            for col, v in enumerate(vals):
                it = QTableWidgetItem(str(v))
                it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.q_table.setItem(row, col, it)

    def restore_selected(self) -> None:
        rows = sorted({i.row() for i in self.q_table.selectionModel().selectedRows()})
        if not rows:
            QMessageBox.warning(self, "Внимание", "Выберите файлы для восстановления.")
            return

        dest = QFileDialog.getExistingDirectory(self, "Выберите папку для восстановления")
        if not dest:
            return

        count = 0
        for row in rows:
            qname = self.q_table.item(row, 0).text()
            try:
                q_restore(qname, dest)
                count += 1
            except Exception as exc:  # noqa: BLE001
                self.log(f"Не удалось восстановить {qname}: {exc}")

        self.log(f"Восстановлено: {count}")
        self.refresh_quarantine()
        QMessageBox.information(self, "Карантин", f"Восстановлено: {count} файл(ов).")

    def delete_quarantine_selected(self) -> None:
        rows = sorted({i.row() for i in self.q_table.selectionModel().selectedRows()}, reverse=True)
        if not rows:
            return
        if not QMessageBox.question(self, "Подтверждение", "Удалить выбранные файлы из карантина навсегда?"):
            return

        import shutil
        count = 0
        for row in rows:
            qname = self.q_table.item(row, 0).text()
            qfile = QUARANTINE_DIR / qname
            meta = qfile.with_suffix(qfile.suffix + ".meta.json")
            try:
                if qfile.exists():
                    qfile.unlink()
                if meta.exists():
                    meta.unlink()
                count += 1
            except Exception as exc:  # noqa: BLE001
                self.log(f"Не удалось удалить {qname}: {exc}")

        self.log(f"Удалено из карантина: {count}")
        self.refresh_quarantine()

    # ------------------------------------------------------------------ #
    # Сигнатуры
    # ------------------------------------------------------------------ #
    def refresh_signatures(self) -> None:
        self.signatures = SignatureDB(SIGNATURES_PATH)
        self.s_table.setRowCount(0)
        for digest in sorted(self.signatures.hashes):
            row = self.s_table.rowCount()
            self.s_table.insertRow(row)
            vals = [
                digest,
                self.signatures.names.get(digest, "unknown"),
                self.signatures.types.get(digest, "unknown"),
            ]
            for col, v in enumerate(vals):
                it = QTableWidgetItem(str(v))
                it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.s_table.setItem(row, col, it)

    def add_signature_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Выберите файл для добавления в чёрный список")
        if not path:
            return
        name, ok = QInputDialog.getText(self, "Имя угрозы", "Имя угрозы (например, Trojan.Generic):")
        if not ok or not name:
            name = "unknown"
        ftype, ok2 = QInputDialog.getText(self, "Тип", "Тип угрозы (trojan / virus / worm / ransom / other):", text="unknown")
        if not ok2:
            ftype = "unknown"

        try:
            digest = self.detector.add_signature(path, name, ftype)
            self.log(f"Добавлена сигнатура: {name} ({digest[:16]}...)")
            self.refresh_signatures()
            QMessageBox.information(self, "Сигнатура", f"Добавлено в чёрный список:\n{name}\n{digest}")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Ошибка", str(exc))

    def delete_signature_selected(self) -> None:
        rows = sorted({i.row() for i in self.s_table.selectionModel().selectedRows()}, reverse=True)
        if not rows:
            return
        if not QMessageBox.question(self, "Подтверждение", "Удалить выбранные сигнатуры из базы?"):
            return

        for row in rows:
            digest = self.s_table.item(row, 0).text()
            self.signatures.hashes.discard(digest)
            self.signatures.names.pop(digest, None)
            self.signatures.types.pop(digest, None)

        self.signatures.save()
        self.refresh_signatures()
        self.log(f"Удалено сигнатур: {len(rows)}")

    def export_signatures_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Экспорт сигнатур", "", "JSON (*.json)")
        if not path:
            return
        try:
            self.signatures.export(path)
            self.log(f"Сигнатуры экспортированы: {path}")
            QMessageBox.information(self, "Экспорт", f"Сигнатуры сохранены в:\n{path}")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Ошибка экспорта", str(exc))

    def import_signatures_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Импорт сигнатур", "", "JSON (*.json)")
        if not path:
            return
        try:
            count = self.signatures.import_file(path)
            self.refresh_signatures()
            self.log(f"Импортировано сигнатур: {count}")
            QMessageBox.information(self, "Импорт", f"Импортировано сигнатур: {count}")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Ошибка импорта", str(exc))

    # ------------------------------------------------------------------ #
    # Обучение
    # ------------------------------------------------------------------ #
    def browse_train_csv(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Выберите CSV с данными", "", "CSV (*.csv)")
        if path:
            self.train_csv_edit.setText(path)

    def train_model_thread(self) -> None:
        csv_path = self.train_csv_edit.text()
        if not csv_path or not os.path.exists(csv_path):
            QMessageBox.critical(self, "Ошибка", "Укажите существующий CSV файл.")
            return

        self.btn_train.setEnabled(False)
        self.train_progress.setVisible(True)
        self.train_log.clear()
        self.log("Начало обучения модели...")

        def work() -> None:
            try:
                samples = []
                with open(csv_path, newline="", encoding="utf-8") as fh:
                    reader = csv.DictReader(fh)
                    for row in reader:
                        p = row.get("path") or row.get("file")
                        label = int(row.get("label", "0"))
                        if p and os.path.exists(p):
                            samples.append((p, label))

                if not samples:
                    QMessageBox.warning(self, "Внимание", "Не найдено валидных образцов в CSV.")
                    self.train_progress.setVisible(False)
                    self.btn_train.setEnabled(True)
                    return

                self.detector.train(samples)
                self.train_log.append(f"Обучение завершено. Образцов: {len(samples)}")
                self.train_log.append(f"Модель сохранена: {MODEL_PATH}")
                self.log(f"Обучение завершено. Образцов: {len(samples)}")
            except Exception as exc:  # noqa: BLE001
                self.train_log.append(f"Ошибка: {exc}")
                QMessageBox.critical(self, "Ошибка обучения", str(exc))
            finally:
                self.train_progress.setVisible(False)
                self.btn_train.setEnabled(True)

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------ #
    # Прочее
    # ------------------------------------------------------------------ #
    def show_about(self) -> None:
        QMessageBox.information(
            self,
            "О программе",
            "ML Antivirus — локальная защита от вредоносного ПО.\n\n"
            "• Без внешних API-ключей (всё офлайн)\n"
            "• Сигнатурный уровень + ML-эвристика\n"
            "• Анализ PE-файлов Windows (.exe, .dll, .sys)\n"
            "• Карантин и восстановление файлов\n\n"
            "Внимание: это демонстрационный антивирус.\n"
            "Для реальной защиты используйте профессиональные решения.",
        )


def main() -> None:
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = AntiVirusWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
