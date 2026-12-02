"""GUI PySide6 per analisi ELF e laboratorio di Binary Exploitation CTF."""

from __future__ import annotations

import sys
import tempfile
from threading import Event
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QThread, Signal, Slot, Qt
from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout, QHBoxLayout,
    QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox, QPushButton,
    QPlainTextEdit, QSplitter, QTabWidget, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget, QFrame, QTextBrowser, QListWidgetItem,
)

from .core import analyze
from .cheatsheet import get_cheatsheet_entries
from .knowledge import get_knowledge
from .models import AnalysisResult
from .report import ensure_output_not_source, render_markdown, save_markdown
from .symbolic import SymbolicExecutionError, SymbolicInputResult, find_input_to_symbol
from .solver import (
    ExploitGenerationError,
    build_ret2libc_script,
    build_ret2win_script,
    build_format_string_write_script,
    discover_offset_local,
    save_exploit_script,
)
from .templates import build_validation_worksheet


APP_STYLESHEET = r"""
QMainWindow, QWidget#appRoot { background: #0b1220; }
QWidget {
    color: #e7eef8;
    font-family: "Inter", "Segoe UI", "Noto Sans", sans-serif;
    font-size: 10pt;
}
QFrame#topHeader {
    background: #101c2e; border: 1px solid #263750; border-radius: 14px;
}
QFrame#inputCard, QFrame#detectorPanel, QFrame#logPanel, QFrame#cheatHeader {
    background: #111d30; border: 1px solid #263750; border-radius: 12px;
}
QLabel#appEyebrow { color: #65d6c3; font-size: 9pt; font-weight: 700; letter-spacing: 1px; }
QLabel#appTitle { color: #f3f7fc; font-size: 19pt; font-weight: 750; }
QLabel#appSubtitle { color: #a7b6ca; font-size: 9pt; }
QLabel#panelTitle { color: #f3f7fc; font-size: 11pt; font-weight: 700; }
QLabel#statusLabel { color: #9ee6d7; background: #12362f; border: 1px solid #236457; border-radius: 10px; padding: 6px 11px; font-weight: 650; }
QLabel { background: transparent; }
QLineEdit, QComboBox, QPlainTextEdit, QTextBrowser, QListWidget, QTableWidget {
    background: #0c1728; color: #e7eef8; border: 1px solid #2a3b54;
    border-radius: 8px; padding: 7px; selection-background-color: #245a83;
    selection-color: #ffffff;
}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QTextBrowser:focus, QListWidget:focus {
    border: 1px solid #42b8d5;
}
QLineEdit::placeholder { color: #74869e; }
QComboBox::drop-down { border: 0; width: 24px; }
QComboBox QAbstractItemView { background: #122037; color: #e7eef8; selection-background-color: #245a83; border: 1px solid #2a3b54; }
QPushButton {
    background: #1b2b42; color: #eaf2fb; border: 1px solid #344964;
    border-radius: 8px; padding: 8px 13px; font-weight: 600;
}
QPushButton:hover { background: #263d5b; border-color: #4a789b; }
QPushButton:pressed { background: #14243a; }
QPushButton:disabled { color: #6f8097; background: #172235; border-color: #26344a; }
QPushButton#primaryButton { background: #146b85; border: 1px solid #258ba6; color: white; font-weight: 750; padding: 9px 18px; }
QPushButton#primaryButton:hover { background: #17829e; }
QPushButton#secondaryButton { background: #173c3b; border: 1px solid #28665f; }
QTabWidget::pane { background: #0e1929; border: 1px solid #263750; border-radius: 10px; top: -1px; }
QTabBar::tab {
    background: #142238; color: #9eafc4; border: 1px solid #263750;
    padding: 9px 15px; margin-right: 4px; border-top-left-radius: 8px; border-top-right-radius: 8px;
}
QTabBar::tab:selected { background: #203954; color: #ffffff; border-bottom: 3px solid #43c4d8; }
QTabBar::tab:hover:!selected { background: #1a2e49; color: #e7eef8; }
QListWidget::item { padding: 8px 7px; border-radius: 6px; margin: 2px 0; }
QListWidget::item:selected { background: #1d4564; color: #ffffff; }
QListWidget::item:hover:!selected { background: #162a43; }
QHeaderView::section { background: #17283e; color: #c9d7e8; border: 0; border-bottom: 1px solid #2a3b54; padding: 8px; font-weight: 700; }
QTableWidget { gridline-color: #263750; alternate-background-color: #111f33; }
QSplitter::handle { background: #263750; width: 4px; height: 4px; }
QSplitter::handle:hover { background: #43c4d8; }
QScrollBar:vertical { background: #0b1423; width: 12px; margin: 2px; }
QScrollBar::handle:vertical { background: #344a64; min-height: 28px; border-radius: 5px; }
QScrollBar::handle:vertical:hover { background: #4d6d8e; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal { background: #0b1423; height: 12px; margin: 2px; }
QScrollBar::handle:horizontal { background: #344a64; min-width: 28px; border-radius: 5px; }
"""


class DropLineEdit(QLineEdit):
    """Campo che accetta il drag&drop di un singolo file."""

    def __init__(self, placeholder: str = "Trascina qui un file…") -> None:
        super().__init__()
        self.setAcceptDrops(True)
        self.setPlaceholderText(placeholder)

    def dragEnterEvent(self, event) -> None:  # noqa: N802 - API Qt
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event) -> None:  # noqa: N802 - API Qt
        urls = event.mimeData().urls()
        if urls:
            self.setText(urls[0].toLocalFile())
            event.acceptProposedAction()


class AnalysisWorker(QObject):
    finished = Signal(object)
    failed = Signal(str)
    log = Signal(str)

    def __init__(self, binary: str, libc: str | None, level: str) -> None:
        super().__init__()
        self.binary = binary
        self.libc = libc
        self.level = level

    @Slot()
    def run(self) -> None:
        try:
            result = analyze(self.binary, self.libc, self.level, log=self.log.emit)
            self.finished.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class OffsetWorker(QObject):
    finished = Signal(int)
    failed = Signal(str)
    log = Signal(str)

    def __init__(self, binary: str, bits: int, prompt: str) -> None:
        super().__init__()
        self.binary = binary
        self.bits = bits
        self.prompt = prompt

    @Slot()
    def run(self) -> None:
        try:
            self.log.emit("Avvio del challenge locale con pattern cyclic…")
            offset = discover_offset_local(self.binary, self.bits, prompt=self.prompt)
            self.finished.emit(offset)
        except Exception as exc:
            self.failed.emit(str(exc))


class SymbolicWorker(QObject):
    finished = Signal(object)
    failed = Signal(str)
    log = Signal(str)

    def __init__(self, binary: str, symbol: str, max_input: int) -> None:
        super().__init__()
        self.binary = binary
        self.symbol = symbol
        self.max_input = max_input
        self.cancel_event = Event()

    @Slot()
    def run(self) -> None:
        try:
            self.log.emit(f"Avvio angr: ricerca percorso verso {self.symbol}…")
            result = find_input_to_symbol(
                self.binary, self.symbol, max_input=self.max_input, cancel_event=self.cancel_event
            )
            self.finished.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class CodeHighlighter(QSyntaxHighlighter):
    """Evidenziazione semplice per Python/Markdown, senza plugin esterni."""

    def __init__(self, document) -> None:
        super().__init__(document)
        self.heading_format = QTextCharFormat()
        self.heading_format.setForeground(QColor("#4da3ff"))
        self.heading_format.setFontWeight(QFont.Bold)
        self.keyword_format = QTextCharFormat()
        self.keyword_format.setForeground(QColor("#c792ea"))
        self.string_format = QTextCharFormat()
        self.string_format.setForeground(QColor("#c3e88d"))
        self.comment_format = QTextCharFormat()
        self.comment_format.setForeground(QColor("#7f9f7f"))

    def highlightBlock(self, text: str) -> None:  # noqa: N802 - API Qt
        if text.startswith("#"):
            self.setFormat(0, len(text), self.heading_format)
            return
        if text.lstrip().startswith(("#",)):
            start = text.index("#")
            self.setFormat(start, len(text) - start, self.comment_format)
        for token in ("def ", "class ", "import ", "from ", "return ", "if ", "else:", "try:", "except "):
            start = text.find(token)
            if start >= 0:
                self.setFormat(start, len(token), self.keyword_format)
        for quote in ('"', "'"):
            start = text.find(quote)
            if start >= 0:
                end = text.find(quote, start + 1)
                if end > start:
                    self.setFormat(start, end - start + 1, self.string_format)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Pwntool CTF Lab — Binary Exploitation didattico")
        self.resize(1500, 980)
        self.setMinimumSize(1120, 760)
        self.setStyleSheet(APP_STYLESHEET)
        self.result: AnalysisResult | None = None
        self.analysis_thread: QThread | None = None
        self.analysis_worker: AnalysisWorker | None = None
        self.offset_thread: QThread | None = None
        self.offset_worker: OffsetWorker | None = None
        self.symbolic_thread: QThread | None = None
        self.symbolic_worker: SymbolicWorker | None = None
        self.symbolic_payload: bytes | None = None
        self.exploit_process: QProcess | None = None
        self.runtime_script_path: Path | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        central = QWidget()
        central.setObjectName("appRoot")
        root = QVBoxLayout(central)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(12)

        # Intestazione: rende subito riconoscibile l'applicazione e il suo stato.
        header = QFrame()
        header.setObjectName("topHeader")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(18, 14, 18, 14)
        title_column = QVBoxLayout()
        eyebrow = QLabel("LABORATORIO DIDATTICO • ELF • BINARY EXPLOITATION")
        eyebrow.setObjectName("appEyebrow")
        title = QLabel("Pwntool CTF Lab")
        title.setObjectName("appTitle")
        subtitle = QLabel("Analizza, comprendi e verifica le challenge in un ambiente di laboratorio autorizzato.")
        subtitle.setObjectName("appSubtitle")
        title_column.addWidget(eyebrow)
        title_column.addWidget(title)
        title_column.addWidget(subtitle)
        header_layout.addLayout(title_column, 1)
        self.status_label = QLabel("In attesa di una challenge")
        self.status_label.setObjectName("statusLabel")
        self.status_label.setAlignment(Qt.AlignCenter)
        header_layout.addWidget(self.status_label, 0, Qt.AlignVCenter)
        root.addWidget(header)

        # Scheda file e azioni principali.
        input_card = QFrame()
        input_card.setObjectName("inputCard")
        input_layout = QVBoxLayout(input_card)
        input_layout.setContentsMargins(16, 12, 16, 14)
        input_layout.setSpacing(10)
        file_form = QFormLayout()
        file_form.setHorizontalSpacing(14)
        file_form.setVerticalSpacing(9)
        binary_row = QHBoxLayout()
        self.binary_edit = DropLineEdit("Percorso binario ELF (oppure trascina il file qui)")
        binary_button = QPushButton("Sfoglia…")
        binary_button.clicked.connect(self._choose_binary)
        binary_row.addWidget(self.binary_edit, 1)
        binary_row.addWidget(binary_button)
        file_form.addRow("Binario", binary_row)

        libc_row = QHBoxLayout()
        self.libc_edit = DropLineEdit("Libc opzionale/esatta del laboratorio")
        libc_button = QPushButton("Sfoglia…")
        libc_button.clicked.connect(self._choose_libc)
        libc_row.addWidget(self.libc_edit, 1)
        libc_row.addWidget(libc_button)
        file_form.addRow("Libc", libc_row)

        self.level_combo = QComboBox()
        self.level_combo.addItems(["base", "intermedio", "avanzato"])
        self.level_combo.setCurrentText("base")
        file_form.addRow("Livello spiegazioni", self.level_combo)
        input_layout.addLayout(file_form)

        actions = QHBoxLayout()
        self.analyze_button = QPushButton("Analizza challenge")
        self.analyze_button.setObjectName("primaryButton")
        self.analyze_button.clicked.connect(self._start_analysis)
        self.save_button = QPushButton("Salva report Markdown…")
        self.save_button.clicked.connect(self._save_report)
        self.save_button.setEnabled(False)
        self.worksheet_button = QPushButton("Esporta scheda verifica…")
        self.worksheet_button.clicked.connect(self._save_worksheet)
        self.worksheet_button.setEnabled(False)
        actions.addWidget(self.analyze_button)
        actions.addWidget(self.save_button)
        actions.addWidget(self.worksheet_button)
        actions.addStretch(1)
        input_layout.addLayout(actions)
        root.addWidget(input_card)

        split = QSplitter(Qt.Horizontal)
        split.setChildrenCollapsible(False)
        detector_panel = QFrame()
        detector_panel.setObjectName("detectorPanel")
        detector_layout = QVBoxLayout(detector_panel)
        detector_layout.setContentsMargins(12, 12, 12, 12)
        detector_heading = QLabel("Risultati detector")
        detector_heading.setObjectName("panelTitle")
        detector_hint = QLabel("Seleziona un indizio per leggerne la spiegazione.")
        detector_hint.setObjectName("appSubtitle")
        detector_hint.setWordWrap(True)
        self.detector_list = QListWidget()
        self.detector_list.setMinimumWidth(245)
        self.detector_list.currentRowChanged.connect(self._show_finding)
        detector_layout.addWidget(detector_heading)
        detector_layout.addWidget(detector_hint)
        detector_layout.addWidget(self.detector_list, 1)
        split.addWidget(detector_panel)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setMovable(False)
        self.recon_table = QTableWidget(0, 2)
        self.recon_table.setHorizontalHeaderLabels(["Voce", "Valore"])
        self.recon_table.horizontalHeader().setStretchLastSection(True)
        self.recon_table.setAlternatingRowColors(True)
        self.recon_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tabs.addTab(self.recon_table, "Ricognizione")

        self._build_cheatsheet_tab()

        self.kb_view = QPlainTextEdit()
        self.kb_view.setReadOnly(True)
        self.tabs.addTab(self.kb_view, "Knowledge base")

        self.abi_view = QPlainTextEdit()
        self.abi_view.setReadOnly(True)
        self.abi_view.setPlainText(get_knowledge("architecture_abi", "base"))
        self.tabs.addTab(self.abi_view, "ABI multi-arch")

        self.disasm_view = QPlainTextEdit()
        self.disasm_view.setReadOnly(True)
        self.disasm_view.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.disasm_view.setFont(QFont("DejaVu Sans Mono", 9))
        self.tabs.addTab(self.disasm_view, "Disassembly")

        self.report_view = QPlainTextEdit()
        self.report_view.setReadOnly(True)
        CodeHighlighter(self.report_view.document())
        self.tabs.addTab(self.report_view, "Report")

        self.notes_view = QPlainTextEdit()
        self.notes_view.setPlaceholderText("Appunti manuali di analisi del laboratorio…")
        self.tabs.addTab(self.notes_view, "Appunti")

        self._build_exploit_tab()
        split.addWidget(self.tabs)
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 5)
        split.setSizes([280, 1160])
        root.addWidget(split, 1)

        log_panel = QFrame()
        log_panel.setObjectName("logPanel")
        log_layout = QVBoxLayout(log_panel)
        log_layout.setContentsMargins(12, 8, 12, 10)
        log_title = QLabel("Registro attività")
        log_title.setObjectName("panelTitle")
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(1500)
        self.log_view.setMaximumHeight(82)
        self.log_view.setPlaceholderText("Qui compariranno i passaggi dell'analisi e le eventuali avvertenze…")
        self.log_view.setFont(QFont("DejaVu Sans Mono", 9))
        log_layout.addWidget(log_title)
        log_layout.addWidget(self.log_view)
        root.addWidget(log_panel)
        self.setCentralWidget(central)

    def _build_cheatsheet_tab(self) -> None:
        """Crea il cheat sheet consultabile, con linguaggio adatto a studenti."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        intro = QFrame()
        intro.setObjectName("cheatHeader")
        intro_layout = QVBoxLayout(intro)
        intro_layout.setContentsMargins(14, 10, 14, 10)
        title = QLabel("Cheat Sheet — Binary Exploitation senza gergo inutile")
        title.setObjectName("panelTitle")
        subtitle = QLabel(
            "Spiegazioni brevi, esempi visivi e procedure da seguire in una challenge CTF. "
            "Parti dalle basi e apri un argomento alla volta."
        )
        subtitle.setObjectName("appSubtitle")
        subtitle.setWordWrap(True)
        intro_layout.addWidget(title)
        intro_layout.addWidget(subtitle)
        layout.addWidget(intro)

        filters = QHBoxLayout()
        self.cheat_search = QLineEdit()
        self.cheat_search.setPlaceholderText("Cerca un argomento, una parola o una tecnica…")
        self.cheat_search.textChanged.connect(lambda _text: self._filter_cheatsheet())
        self.cheat_category_combo = QComboBox()
        self.cheat_category_combo.addItem("Tutte le categorie", "*")
        entries = get_cheatsheet_entries()
        self._cheatsheet_entries = entries
        for category in sorted({entry["category"] for entry in entries}):
            self.cheat_category_combo.addItem(category, category)
        self.cheat_category_combo.currentIndexChanged.connect(lambda _index: self._filter_cheatsheet())
        filters.addWidget(self.cheat_search, 1)
        filters.addWidget(self.cheat_category_combo)
        layout.addLayout(filters)

        sheet_split = QSplitter(Qt.Horizontal)
        sheet_split.setChildrenCollapsible(False)
        self.cheat_list = QListWidget()
        self.cheat_list.setMinimumWidth(240)
        self.cheat_list.currentRowChanged.connect(self._show_cheatsheet_entry)
        self.cheat_view = QTextBrowser()
        self.cheat_view.setOpenExternalLinks(False)
        self.cheat_view.setOpenLinks(False)
        self.cheat_view.setMarkdown(
            "# Benvenuto nel Cheat Sheet\n\n"
            "Scegli un argomento nell'elenco a sinistra. Le schede sono statiche e pensate "
            "per accompagnare lo studio, non per sostituire la verifica pratica."
        )
        sheet_split.addWidget(self.cheat_list)
        sheet_split.addWidget(self.cheat_view)
        sheet_split.setStretchFactor(0, 1)
        sheet_split.setStretchFactor(1, 3)
        sheet_split.setSizes([300, 850])
        layout.addWidget(sheet_split, 1)

        footer = QLabel(
            "Suggerimento: leggi la procedura, poi ripeti i passaggi su una challenge locale. "
            "Un indizio statico non equivale a una vulnerabilità verificata."
        )
        footer.setObjectName("appSubtitle")
        footer.setWordWrap(True)
        layout.addWidget(footer)
        self.tabs.addTab(tab, "Cheat Sheet")
        self._filter_cheatsheet()

    def _filter_cheatsheet(self) -> None:
        """Filtra le schede per testo e categoria, senza modificare i contenuti."""
        if not hasattr(self, "cheat_list"):
            return
        query = self.cheat_search.text().strip().casefold()
        category = self.cheat_category_combo.currentData()
        self.cheat_list.clear()
        for index, entry in enumerate(self._cheatsheet_entries):
            searchable = f"{entry['title']} {entry['category']} {entry['content']}".casefold()
            if category not in (None, "*") and entry["category"] != category:
                continue
            if query and query not in searchable:
                continue
            item = QListWidgetItem(entry["title"])
            item.setData(Qt.UserRole, index)
            self.cheat_list.addItem(item)
        if self.cheat_list.count():
            self.cheat_list.setCurrentRow(0)
        else:
            self.cheat_view.setMarkdown("# Nessun risultato\n\nProva un'altra parola o seleziona tutte le categorie.")

    def _show_cheatsheet_entry(self, row: int) -> None:
        if row < 0:
            return
        item = self.cheat_list.item(row)
        if item is None:
            return
        index = item.data(Qt.UserRole)
        if not isinstance(index, int) or not 0 <= index < len(self._cheatsheet_entries):
            return
        entry = self._cheatsheet_entries[index]
        self.cheat_view.setMarkdown(entry["content"])

    def _build_exploit_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        form = QFormLayout()
        self.technique_combo = QComboBox()
        self.technique_combo.addItem("ret2win (funzione win/flag)", "ret2win")
        self.technique_combo.addItem("ret2libc (leak puts a due stadi)", "ret2libc")
        self.technique_combo.addItem("Format string write (%n)", "format-write")
        form.addRow("Tecnica:", self.technique_combo)

        self.offset_edit = QLineEdit()
        self.offset_edit.setPlaceholderText("Offset overflow oppure indice argomenti format string")
        form.addRow("Offset:", self.offset_edit)

        self.symbol_edit = QLineEdit("win")
        form.addRow("Simbolo ret2win:", self.symbol_edit)

        self.prompt_edit = QLineEdit()
        self.prompt_edit.setPlaceholderText("Prompt prima dell'input, es. Input: ")
        form.addRow("Prompt:", self.prompt_edit)

        self.base_edit = QLineEdit()
        self.base_edit.setPlaceholderText("Base PIE verificata, es. 0x555555554000")
        form.addRow("Base PIE:", self.base_edit)

        self.align_check = QCheckBox("Inserisci gadget ret per stack alignment amd64")
        form.addRow("Opzioni ret2win:", self.align_check)
        self.address_adjustment_edit = QLineEdit("0")
        self.address_adjustment_edit.setPlaceholderText("Adjustment indirizzo ABI, es. -8; default 0")
        form.addRow("Adjustment ABI (non x86):", self.address_adjustment_edit)

        self.fmt_address_edit = QLineEdit()
        self.fmt_address_edit.setPlaceholderText("Indirizzo scrivibile, es. 0x404040")
        form.addRow("Target format string:", self.fmt_address_edit)
        self.fmt_value_edit = QLineEdit()
        self.fmt_value_edit.setPlaceholderText("Valore, es. 0xcafebabe")
        form.addRow("Valore da scrivere:", self.fmt_value_edit)
        self.fmt_size_combo = QComboBox()
        for size in ("byte", "short", "int", "long"):
            self.fmt_size_combo.addItem(size, size)
        self.fmt_size_combo.setCurrentText("short")
        form.addRow("Granularità scrittura:", self.fmt_size_combo)

        self.symbolic_max_input_edit = QLineEdit("128")
        self.symbolic_max_input_edit.setPlaceholderText("Byte stdin simbolici, 1–4096")
        form.addRow("Angr max input:", self.symbolic_max_input_edit)
        layout.addLayout(form)

        control_row = QHBoxLayout()
        self.find_offset_button = QPushButton("Trova offset (solo locale)")
        self.find_offset_button.clicked.connect(self._find_offset)
        self.generate_button = QPushButton("Genera script")
        self.generate_button.setObjectName("secondaryButton")
        self.generate_button.clicked.connect(self._generate_exploit)
        self.symbolic_button = QPushButton("Angr: cerca input per simbolo")
        self.symbolic_button.clicked.connect(self._find_symbolic_input)
        self.export_input_button = QPushButton("Esporta input .bin…")
        self.export_input_button.clicked.connect(self._export_symbolic_input)
        self.export_input_button.setEnabled(False)
        self.export_exploit_button = QPushButton("Esporta exploit .py…")
        self.export_exploit_button.clicked.connect(self._export_exploit)
        self.export_exploit_button.setEnabled(False)
        control_row.addWidget(self.find_offset_button)
        control_row.addWidget(self.symbolic_button)
        control_row.addWidget(self.generate_button)
        control_row.addWidget(self.export_exploit_button)
        control_row.addWidget(self.export_input_button)
        control_row.addStretch(1)
        layout.addLayout(control_row)

        self.exploit_editor = QPlainTextEdit()
        self.exploit_editor.setPlaceholderText("Lo script pwntools generato apparirà qui. Puoi modificarlo prima di eseguirlo.")
        self.exploit_editor.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.exploit_editor.setFont(QFont("DejaVu Sans Mono", 10))
        CodeHighlighter(self.exploit_editor.document())
        layout.addWidget(QLabel("Editor exploit pwntools"))
        layout.addWidget(self.exploit_editor, 3)

        run_row = QHBoxLayout()
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("Locale", "local")
        self.mode_combo.addItem("Remoto (target CTF esplicito)", "remote")
        self.remote_edit = QLineEdit()
        self.remote_edit.setPlaceholderText("host:porta — nessuna discovery/scansione")
        self.qemu_edit = QLineEdit()
        self.qemu_edit.setPlaceholderText("QEMU user-mode opzionale, es. qemu-aarch64")
        self.sysroot_edit = QLineEdit()
        self.sysroot_edit.setPlaceholderText("Sysroot target opzionale, es. /usr/aarch64-linux-gnu")
        form.addRow("QEMU locale:", self.qemu_edit)
        form.addRow("QEMU sysroot:", self.sysroot_edit)
        self.run_button = QPushButton("Esegui exploit")
        self.run_button.clicked.connect(self._run_exploit)
        self.run_button.setEnabled(False)
        self.stop_button = QPushButton("Interrompi")
        self.stop_button.clicked.connect(self._stop_exploit)
        self.stop_button.setEnabled(False)
        run_row.addWidget(self.mode_combo)
        run_row.addWidget(self.remote_edit, 1)
        run_row.addWidget(self.run_button)
        run_row.addWidget(self.stop_button)
        layout.addLayout(run_row)

        layout.addWidget(QLabel("Terminale integrato — output e input interattivo"))
        self.terminal_view = QPlainTextEdit()
        self.terminal_view.setReadOnly(True)
        self.terminal_view.setMaximumBlockCount(4000)
        self.terminal_view.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.terminal_view.setFont(QFont("DejaVu Sans Mono", 9))
        layout.addWidget(self.terminal_view, 2)
        input_row = QHBoxLayout()
        self.terminal_input = QLineEdit()
        self.terminal_input.setPlaceholderText("Input per il processo / shell ottenuta…")
        self.terminal_input.returnPressed.connect(self._send_terminal_input)
        self.send_input_button = QPushButton("Invia")
        self.send_input_button.clicked.connect(self._send_terminal_input)
        input_row.addWidget(self.terminal_input, 1)
        input_row.addWidget(self.send_input_button)
        layout.addLayout(input_row)

        note = QLabel(
            "Nota: ret2libc richiede libc corrispondente e binario non-PIE con puts/main e gadget adatti; "
            "format-string write richiede indice argomenti e indirizzo scrivibile verificati. "
            "Per il remoto indicare manualmente un endpoint CTF autorizzato."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        self.tabs.addTab(tab, "Exploit Lab")

    def _choose_binary(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Seleziona binario")
        if path:
            self.binary_edit.setText(path)

    def _choose_libc(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Seleziona libc")
        if path:
            self.libc_edit.setText(path)

    def _log(self, message: str) -> None:
        self.log_view.appendPlainText(message)

    def _start_analysis(self) -> None:
        binary = self.binary_edit.text().strip()
        if not binary:
            QMessageBox.warning(self, "Dato mancante", "Seleziona un binario ELF da analizzare.")
            return
        self.analyze_button.setEnabled(False)
        self.status_label.setText("Analisi in corso…")
        self.save_button.setEnabled(False)
        self.worksheet_button.setEnabled(False)
        self.detector_list.clear()
        self.log_view.clear()
        self._log("Avvio ricognizione statica. Il file non viene eseguito in questa fase.")

        self.analysis_thread = QThread(self)
        self.analysis_worker = AnalysisWorker(
            binary, self.libc_edit.text().strip() or None, self.level_combo.currentText()
        )
        self.analysis_worker.moveToThread(self.analysis_thread)
        self.analysis_thread.started.connect(self.analysis_worker.run)
        self.analysis_worker.log.connect(self._log)
        self.analysis_worker.finished.connect(self._analysis_finished)
        self.analysis_worker.failed.connect(self._analysis_failed)
        self.analysis_worker.finished.connect(self.analysis_thread.quit)
        self.analysis_worker.failed.connect(self.analysis_thread.quit)
        self.analysis_thread.finished.connect(self._cleanup_analysis_worker)
        self.analysis_thread.start()

    @Slot(object)
    def _analysis_finished(self, result: AnalysisResult) -> None:
        self.result = result
        r = result.recon
        rows = [
            ("Percorso", r.path), ("Dimensione", f"{r.file_size:,} byte"),
            ("Tipo ELF", r.file_type), ("Architettura", r.architecture),
            ("Machine ELF", r.machine), ("ABI", r.abi),
            ("Registri argomento", ", ".join(r.argument_registers) or "stack / ABI-specific"),
            ("Registro risultato", r.return_register or "n/d"),
            ("Stack pointer", r.stack_pointer or "n/d"),
            ("Link register", r.link_register or "n/d"),
            ("Allineamento stack", str(r.stack_alignment or "da verificare")),
            ("Supporto architettura", r.architecture_support),
            ("Nota control-flow", r.control_flow_note),
            ("Bit", str(r.bits)), ("Endianness", r.endian),
            ("Dinamico", "sì" if r.is_dynamic else "no/non rilevato"),
            ("Interprete", r.interpreter or "non presente"),
            ("NX", r.checksec.nx), ("PIE", r.checksec.pie),
            ("RELRO", r.checksec.relro), ("Canary", r.checksec.canary),
            ("Fortify", r.checksec.fortify),
            ("Simboli importati", str(len(r.imported_symbols))),
            ("Stringhe estratte", str(len(r.strings))),
        ]
        if r.libc_path:
            rows.append(("Libc", r.libc_path))
            rows.append(("Versioni GLIBC", ", ".join(r.libc_versions) or "non rilevate"))
        rows.extend(("Avvertenza", item) for item in r.warnings)
        self.recon_table.setRowCount(len(rows))
        for row, (key, value) in enumerate(rows):
            self.recon_table.setItem(row, 0, QTableWidgetItem(key))
            self.recon_table.setItem(row, 1, QTableWidgetItem(value))
        self.recon_table.resizeColumnsToContents()

        for item in result.findings:
            status = "INDIZIO" if item.trovata else "nessun indizio"
            self.detector_list.addItem(f"{item.confidenza:>3.0%}  {status} — {item.title}")
        self.disasm_view.setPlainText("\n".join(result.disassembly))
        self.abi_view.setPlainText(get_knowledge("architecture_abi", result.level))
        self.report_view.setPlainText(result.report_markdown)
        self.save_button.setEnabled(True)
        self.worksheet_button.setEnabled(True)
        if r.architecture in {"Intel 80386", "AMD x86-64"}:
            offset_hint = f"Offset per {r.bits}-bit; Trova offset esegue un test locale"
        else:
            offset_hint = f"Offset manuale per {r.architecture}: leggere PC/LR/RA nel debugger"
        self.offset_edit.setPlaceholderText(offset_hint)
        if result.findings:
            self.detector_list.setCurrentRow(0)
        self._log("Ricognizione completata; seleziona un detector o apri Exploit Lab.")
        self.status_label.setText("Analisi completata")
        self.analyze_button.setEnabled(True)

    @Slot(str)
    def _analysis_failed(self, message: str) -> None:
        self._log(f"ERRORE: {message}")
        self.status_label.setText("Analisi non riuscita")
        QMessageBox.critical(self, "Analisi non riuscita", message)
        self.analyze_button.setEnabled(True)

    @Slot()
    def _cleanup_analysis_worker(self) -> None:
        if self.analysis_worker is not None:
            self.analysis_worker.deleteLater()
        if self.analysis_thread is not None:
            self.analysis_thread.deleteLater()
        self.analysis_worker = None
        self.analysis_thread = None

    def _show_finding(self, row: int) -> None:
        if self.result is None or row < 0 or row >= len(self.result.findings):
            return
        finding = self.result.findings[row]
        text = get_knowledge(finding.key, self.result.level)
        details = "\n\n## Evidenze del detector\n" + "\n".join(f"- {d}" for d in finding.dettagli)
        details += f"\n\n**Confidenza euristica:** {finding.confidenza:.0%}\n\n**Limite:** {finding.limitazione}"
        self.kb_view.setPlainText(text + details)
        self.tabs.setCurrentWidget(self.kb_view)

    def _find_offset(self) -> None:
        if self.technique_combo.currentData() == "format-write":
            QMessageBox.information(
                self, "Offset format string",
                "Per una format string serve l'indice dell'argomento controllato (es. con un probe %p); "
                "il cyclic/corefile misura invece l'offset del return address.",
            )
            return
        if self.result is None:
            QMessageBox.warning(self, "Analisi necessaria", "Analizza prima un binario ELF.")
            return
        if self.result.recon.architecture not in {"Intel 80386", "AMD x86-64"}:
            QMessageBox.warning(
                self, "Offset da verificare manualmente",
                "La ricerca automatica cyclic/corefile è implementata solo per x86/x86-64. "
                "Per questa architettura usa il debugger per leggere PC/LR/RA e verifica il pattern cyclic.",
            )
            return
        self.find_offset_button.setEnabled(False)
        self._log("Ricerca offset: verrà eseguito il challenge selezionato esclusivamente in locale.")
        self.offset_thread = QThread(self)
        self.offset_worker = OffsetWorker(
            self.result.recon.path, self.result.recon.bits, self.prompt_edit.text()
        )
        self.offset_worker.moveToThread(self.offset_thread)
        self.offset_thread.started.connect(self.offset_worker.run)
        self.offset_worker.log.connect(self._log)
        self.offset_worker.finished.connect(self._offset_found)
        self.offset_worker.failed.connect(self._offset_failed)
        self.offset_worker.finished.connect(self.offset_thread.quit)
        self.offset_worker.failed.connect(self.offset_thread.quit)
        self.offset_thread.finished.connect(self._cleanup_offset_worker)
        self.offset_thread.start()

    @Slot(int)
    def _offset_found(self, offset: int) -> None:
        self.offset_edit.setText(str(offset))
        self._log(f"Offset candidato: {offset} byte. Confermare con GDB prima di generare/eseguire.")
        self.find_offset_button.setEnabled(True)

    @Slot(str)
    def _offset_failed(self, message: str) -> None:
        self._log(f"Ricerca offset non riuscita: {message}")
        QMessageBox.warning(self, "Offset non determinato", message)
        self.find_offset_button.setEnabled(True)

    @Slot()
    def _cleanup_offset_worker(self) -> None:
        if self.offset_worker is not None:
            self.offset_worker.deleteLater()
        if self.offset_thread is not None:
            self.offset_thread.deleteLater()
        self.offset_worker = None
        self.offset_thread = None

    def _find_symbolic_input(self) -> None:
        if self.result is None:
            QMessageBox.warning(self, "Analisi necessaria", "Analizza prima un binario ELF.")
            return
        if self.symbolic_thread is not None:
            QMessageBox.warning(self, "Ricerca già attiva", "Attendere il completamento della ricerca simbolica.")
            return
        try:
            max_input = int(self.symbolic_max_input_edit.text().strip(), 0)
        except ValueError:
            QMessageBox.warning(self, "Parametro non valido", "Angr max input deve essere un intero.")
            return
        target = self.symbol_edit.text().strip() or "win"
        self.symbolic_button.setEnabled(False)
        self.symbolic_thread = QThread(self)
        self.symbolic_worker = SymbolicWorker(self.result.recon.path, target, max_input)
        self.symbolic_worker.moveToThread(self.symbolic_thread)
        self.symbolic_thread.started.connect(self.symbolic_worker.run)
        self.symbolic_worker.log.connect(self._log)
        self.symbolic_worker.finished.connect(self._symbolic_finished)
        self.symbolic_worker.failed.connect(self._symbolic_failed)
        self.symbolic_worker.finished.connect(self.symbolic_thread.quit)
        self.symbolic_worker.failed.connect(self.symbolic_thread.quit)
        self.symbolic_thread.finished.connect(self._cleanup_symbolic_worker)
        self.symbolic_thread.start()

    @Slot(object)
    def _symbolic_finished(self, result: SymbolicInputResult) -> None:
        self.symbolic_payload = result.payload
        if self.result is not None:
            self.result.symbolic_target = result.target_symbol
            self.result.symbolic_input_hex = result.payload.hex()
            self.result.symbolic_steps = result.steps
            self.result.report_markdown = render_markdown(self.result)
            self.report_view.setPlainText(self.result.report_markdown)
        self.export_input_button.setEnabled(True)
        self.terminal_view.appendPlainText(
            f"\n[angr] target={result.target_symbol} @ {hex(result.target_address)}; "
            f"{len(result.payload)} byte; {result.steps} step\n"
            f"[angr] input hex: {result.payload.hex()}\n{result.note}"
        )
        self._log(f"Angr ha trovato un input candidato ({len(result.payload)} byte). Verificarlo localmente.")
        self.symbolic_button.setEnabled(True)

    @Slot(str)
    def _symbolic_failed(self, message: str) -> None:
        self._log(f"Ricerca angr non riuscita: {message}")
        QMessageBox.warning(self, "Ricerca simbolica non riuscita", message)
        self.symbolic_button.setEnabled(True)

    @Slot()
    def _cleanup_symbolic_worker(self) -> None:
        if self.symbolic_worker is not None:
            self.symbolic_worker.deleteLater()
        if self.symbolic_thread is not None:
            self.symbolic_thread.deleteLater()
        self.symbolic_worker = None
        self.symbolic_thread = None

    def _export_symbolic_input(self) -> None:
        if self.symbolic_payload is None:
            QMessageBox.warning(self, "Nessun input", "Eseguire prima una ricerca simbolica.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Esporta input simbolico", "input.bin", "File binario (*.bin);;Tutti i file (*)")
        if not path:
            return
        try:
            if self.result is not None:
                ensure_output_not_source(self.result, path)
            Path(path).write_bytes(self.symbolic_payload)
            self._log(f"Input simbolico esportato: {path}")
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Esportazione non riuscita", str(exc))

    def _generate_exploit(self) -> None:
        if self.result is None:
            QMessageBox.warning(self, "Analisi necessaria", "Analizza prima un binario ELF.")
            return
        try:
            offset_text = self.offset_edit.text().strip()
            if not offset_text:
                raise ExploitGenerationError("Inserire l'offset oppure usare 'Trova offset (solo locale)'.")
            offset = int(offset_text, 0)
            technique = self.technique_combo.currentData()
            if technique == "ret2win":
                base_text = self.base_edit.text().strip()
                pie_base = int(base_text, 0) if base_text else None
                code = build_ret2win_script(
                    self.result.recon.path, offset,
                    symbol=self.symbol_edit.text().strip() or "win",
                    prompt=self.prompt_edit.text(), pie_base=pie_base,
                    align_stack=self.align_check.isChecked(),
                    address_adjustment=int(self.address_adjustment_edit.text().strip() or "0", 0),
                )
            elif technique == "ret2libc":
                libc_path = self.libc_edit.text().strip()
                if not libc_path:
                    raise ExploitGenerationError("Selezionare la libc esatta del challenge per generare ret2libc.")
                code = build_ret2libc_script(
                    self.result.recon.path, libc_path, offset, prompt=self.prompt_edit.text()
                )
            else:
                address_text = self.fmt_address_edit.text().strip()
                value_text = self.fmt_value_edit.text().strip()
                if not address_text or not value_text:
                    raise ExploitGenerationError("Inserire indirizzo target e valore da scrivere.")
                code = build_format_string_write_script(
                    self.result.recon.path, offset, int(address_text, 0), int(value_text, 0),
                    write_size=self.fmt_size_combo.currentData(), prompt=self.prompt_edit.text(),
                )
            self.exploit_editor.setPlainText(code)
            self.result.exploit_technique = technique
            self.result.exploit_script = code
            self.result.report_markdown = render_markdown(self.result)
            self.report_view.setPlainText(self.result.report_markdown)
            self.export_exploit_button.setEnabled(True)
            self.run_button.setEnabled(True)
            self.tabs.setCurrentIndex(self.tabs.count() - 1)
            self._log(f"Template {technique} generato. Rivedere parametri e commenti prima dell'esecuzione.")
        except (ValueError, OSError, ExploitGenerationError) as exc:
            QMessageBox.warning(self, "Generazione non riuscita", str(exc))
            self._log(f"Generazione exploit non riuscita: {exc}")

    def _export_exploit(self) -> None:
        code = self.exploit_editor.toPlainText()
        if not code.strip():
            QMessageBox.warning(self, "Nessun codice", "Genera prima uno script exploit.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Esporta exploit", "exploit.py", "Python (*.py)")
        if not path:
            return
        try:
            protected = (self.result.recon.path, self.libc_edit.text().strip()) if self.result else ()
            saved = save_exploit_script(code, path, protected_paths=protected)
            if self.result is not None:
                self.result.exploit_script = code
                self.result.report_markdown = render_markdown(self.result)
                self.report_view.setPlainText(self.result.report_markdown)
            self._log(f"Exploit esportato: {saved}")
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Esportazione non riuscita", str(exc))

    def _remote_arguments(self) -> list[str] | None:
        target = self.remote_edit.text().strip()
        if ":" not in target:
            QMessageBox.warning(self, "Target non valido", "Inserire un target CTF nel formato host:porta.")
            return None
        host, port_text = target.rsplit(":", 1)
        try:
            port = int(port_text)
        except ValueError:
            QMessageBox.warning(self, "Porta non valida", "La porta deve essere numerica.")
            return None
        if not host or not 1 <= port <= 65535:
            QMessageBox.warning(self, "Target non valido", "Host o porta non validi.")
            return None
        answer = QMessageBox.question(
            self, "Conferma target remoto",
            f"Confermi che {host}:{port} è un servizio CTF/laboratorio per cui hai autorizzazione?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        return ["--remote", f"{host}:{port}"] if answer == QMessageBox.Yes else None

    def _run_exploit(self) -> None:
        code = self.exploit_editor.toPlainText()
        if not code.strip():
            QMessageBox.warning(self, "Nessuno script", "Genera o incolla uno script prima di eseguirlo.")
            return
        args: list[str] = []
        if self.mode_combo.currentData() == "remote":
            if "LOCAL_ONLY_TEMPLATE = True" in code:
                QMessageBox.warning(
                    self, "Template solo locale",
                    "Il template ABI multi-architettura è intenzionalmente locale e non supporta l'esecuzione remota.",
                )
                return
            remote_args = self._remote_arguments()
            if remote_args is None:
                return
            args.extend(remote_args)
        elif "LOCAL_ONLY_TEMPLATE = True" in code:
            qemu = self.qemu_edit.text().strip()
            sysroot = self.sysroot_edit.text().strip()
            if qemu:
                args.extend(["--qemu", qemu])
            if sysroot:
                if not qemu:
                    QMessageBox.warning(self, "Sysroot senza QEMU", "Indicare anche il percorso dell'emulatore QEMU user-mode.")
                    return
                args.extend(["--sysroot", sysroot])
        if self.exploit_process is not None and self.exploit_process.state() != QProcess.NotRunning:
            QMessageBox.warning(self, "Processo attivo", "Interrompere il processo corrente prima di avviarne un altro.")
            return

        try:
            temp = tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".py", delete=False)
            with temp:
                temp.write(code)
            self.runtime_script_path = Path(temp.name)
        except OSError as exc:
            QMessageBox.critical(self, "Impossibile preparare lo script", str(exc))
            return

        self.terminal_view.clear()
        self.terminal_view.appendPlainText("$ " + " ".join([sys.executable, str(self.runtime_script_path), *args]))
        self.exploit_process = QProcess(self)
        self.exploit_process.setProgram(sys.executable)
        self.exploit_process.setArguments(["-u", str(self.runtime_script_path), *args])
        if self.result is not None:
            self.exploit_process.setWorkingDirectory(str(Path(self.result.recon.path).parent))
        self.exploit_process.setProcessChannelMode(QProcess.SeparateChannels)
        self.exploit_process.readyReadStandardOutput.connect(self._read_process_stdout)
        self.exploit_process.readyReadStandardError.connect(self._read_process_stderr)
        self.exploit_process.started.connect(self._process_started)
        self.exploit_process.errorOccurred.connect(self._process_error)
        self.exploit_process.finished.connect(self._process_finished)
        self.exploit_process.start()

    @Slot()
    def _process_started(self) -> None:
        self._log("Script exploit avviato.")
        self.run_button.setEnabled(False)
        self.stop_button.setEnabled(True)

    @Slot()
    def _read_process_stdout(self) -> None:
        if self.exploit_process is not None:
            data = bytes(self.exploit_process.readAllStandardOutput()).decode("utf-8", errors="replace")
            if data:
                cursor = self.terminal_view.textCursor()
                cursor.movePosition(QTextCursor.End)
                self.terminal_view.setTextCursor(cursor)
                self.terminal_view.insertPlainText(data)
                self.terminal_view.ensureCursorVisible()

    @Slot()
    def _read_process_stderr(self) -> None:
        if self.exploit_process is not None:
            data = bytes(self.exploit_process.readAllStandardError()).decode("utf-8", errors="replace")
            if data:
                cursor = self.terminal_view.textCursor()
                cursor.movePosition(QTextCursor.End)
                self.terminal_view.setTextCursor(cursor)
                self.terminal_view.insertPlainText(data)
                self.terminal_view.ensureCursorVisible()

    def _send_terminal_input(self) -> None:
        if self.exploit_process is None or self.exploit_process.state() == QProcess.NotRunning:
            return
        value = self.terminal_input.text()
        self.exploit_process.write((value + "\n").encode("utf-8"))
        self.terminal_input.clear()

    def _stop_exploit(self) -> None:
        if self.exploit_process is not None and self.exploit_process.state() != QProcess.NotRunning:
            self.exploit_process.kill()
            self._log("Richiesta interruzione processo inviata.")

    @Slot(int, QProcess.ExitStatus)
    def _process_finished(self, exit_code: int, _exit_status) -> None:
        self._read_process_stdout()
        self._read_process_stderr()
        self.terminal_view.appendPlainText(f"\n[processo terminato, exit code {exit_code}]")
        self._log(f"Script terminato con exit code {exit_code}.")
        self.run_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        if self.runtime_script_path is not None:
            try:
                self.runtime_script_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.runtime_script_path = None

    @Slot(QProcess.ProcessError)
    def _process_error(self, error) -> None:
        if self.exploit_process is not None:
            self.terminal_view.appendPlainText(f"\n[errore processo: {self.exploit_process.errorString()}]")
        self.run_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        if self.runtime_script_path is not None:
            try:
                self.runtime_script_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.runtime_script_path = None

    def _save_report(self) -> None:
        if self.result is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Salva report", "report.md", "Markdown (*.md)")
        if not path:
            return
        try:
            if self.result.exploit_technique:
                self.result.exploit_script = self.exploit_editor.toPlainText() or None
            self.result.report_markdown = render_markdown(self.result)
            self.report_view.setPlainText(self.result.report_markdown)
            target = save_markdown(self.result, path)
            self._log(f"Report salvato: {target}")
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Salvataggio non riuscito", str(exc))

    def _save_worksheet(self) -> None:
        if self.result is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Esporta scheda", "verifica.md", "Markdown (*.md)")
        if not path:
            return
        try:
            target = ensure_output_not_source(self.result, path)
            target.write_text(build_validation_worksheet(self.result), encoding="utf-8")
            self._log(f"Scheda di verifica salvata: {target}")
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Salvataggio non riuscito", str(exc))

    def closeEvent(self, event) -> None:  # noqa: N802 - API Qt
        if self.exploit_process is not None and self.exploit_process.state() != QProcess.NotRunning:
            self.exploit_process.kill()
            self.exploit_process.waitForFinished(1000)
        if self.symbolic_worker is not None:
            self.symbolic_worker.cancel_event.set()
        for thread in (self.analysis_thread, self.offset_thread, self.symbolic_thread):
            if thread is not None and thread.isRunning():
                thread.quit()
                if not thread.wait(5000):
                    QMessageBox.warning(
                        self, "Operazione ancora attiva",
                        "Un worker non ha ancora terminato. Attendere la conclusione e riprovare a chiudere; "
                        "la finestra resta aperta per evitare di terminare un QThread in esecuzione.",
                    )
                    event.ignore()
                    return
        if self.runtime_script_path is not None:
            try:
                self.runtime_script_path.unlink(missing_ok=True)
            except OSError:
                pass
        event.accept()


def main() -> int:
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
