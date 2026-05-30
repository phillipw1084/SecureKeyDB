import base64
import ctypes
import json
import os
import re
import struct
import sys
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

from PySide6.QtCore import Qt, QAbstractTableModel, QModelIndex, QTimer
from PySide6.QtGui import QAction, QIcon, QValidator
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QPlainTextEdit,
    QTableView,
    QVBoxLayout,
    QWidget,
)


APP_TITLE = "Encrypted Key Storage"
APP_ICON_FILE = "app_icon.ico"
FILE_MAGIC = b"CKDB1"
FILE_VERSION = 1
PBKDF2_ITERATIONS = 600_000
ALG_CHOICES = ["RC4", "DES-OFB", "AES256"]

# Binary file format:
# 0-4      magic: CKDB1
# 5        version: 1 byte
# 6-9      PBKDF2 iterations: unsigned 32-bit big endian
# 10       salt length: 1 byte
# 11       nonce length: 1 byte
# 12..     salt bytes
# next..   nonce bytes
# rest     AES-GCM ciphertext/tag


@dataclass
class KeyRecord:
    index: int
    ckr: int
    name: str
    key_id: str
    alg: str
    key: str
    notes: str = ""

class HexUpperValidator(QValidator):
    def validate(self, input_str, pos):
        upper = input_str.upper()
        if all(c in "0123456789ABCDEF" for c in upper):
            return QValidator.Acceptable, upper, pos
        return QValidator.Invalid, input_str, pos

class KeyTableModel(QAbstractTableModel):
    HEADERS = ["ID", "CKR", "Name", "Key ID", "Alg", "Key", "Notes"]

    def __init__(self, records: Optional[List[KeyRecord]] = None):
        super().__init__()
        self.records: List[KeyRecord] = records or []

    def rowCount(self, parent=QModelIndex()):
        return len(self.records)

    def columnCount(self, parent=QModelIndex()):
        return len(self.HEADERS)

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or role not in (Qt.DisplayRole, Qt.EditRole):
            return None

        rec = self.records[index.row()]
        col = index.column()

        if col == 0:
            return str(rec.index)
        if col == 1:
            return str(rec.ckr)
        if col == 2:
            return str(rec.name)
        if col == 3:
            return rec.key_id
        if col == 4:
            return rec.alg
        if col == 5:
            return rec.key
        if col == 6:
            return rec.notes.replace("\n", " ")
        return None

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.HEADERS[section]
        return None

    def set_records(self, records: List[KeyRecord]):
        self.beginResetModel()
        self.records = records
        self.endResetModel()

    def record_at(self, row: int) -> Optional[KeyRecord]:
        if 0 <= row < len(self.records):
            return self.records[row]
        return None


class PasswordDialog(QDialog):
    def __init__(self, parent=None, title="Password", confirm=False):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.confirm = confirm
        self.password: Optional[str] = None

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.pass1 = QLineEdit()
        self.pass1.setEchoMode(QLineEdit.Password)
        form.addRow("Password:", self.pass1)

        self.pass2 = None
        if confirm:
            self.pass2 = QLineEdit()
            self.pass2.setEchoMode(QLineEdit.Password)
            form.addRow("Confirm:", self.pass2)

        layout.addLayout(form)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def accept(self):
        p1 = self.pass1.text()
        if not p1:
            QMessageBox.warning(self, "Password required", "Please enter a password.")
            return
        if self.confirm:
            p2 = self.pass2.text() if self.pass2 else ""
            if p1 != p2:
                QMessageBox.warning(self, "Password mismatch", "Passwords do not match.")
                return
            if len(p1) < 8:
                QMessageBox.warning(self, "Weak password", "Use at least 8 characters.")
                return
        self.password = p1
        super().accept()


class KeyStorageQt(QMainWindow):
    def apply_windows_titlebar_icon(self):
        """Force the Windows title-bar icon after the HWND exists.

        In a PyInstaller build, --icon embeds the icon into the EXE as a Windows
        resource.  This uses that embedded resource first, so app_icon.ico does
        not need to exist beside the finished EXE.
        """
        if sys.platform != "win32":
            return

        hwnd = int(self.winId())
        if not hwnd:
            return

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32

        IMAGE_ICON = 1
        LR_DEFAULTCOLOR = 0x00000000
        LR_LOADFROMFILE = 0x00000010
        WM_SETICON = 0x0080
        ICON_SMALL = 0
        ICON_BIG = 1

        user32.LoadImageW.restype = ctypes.c_void_p
        user32.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        kernel32.GetModuleHandleW.restype = ctypes.c_void_p

        small_icon = None
        big_icon = None

        # First choice: load icon resource ID 1 from the running EXE.
        # PyInstaller normally stores the --icon resource here.
        if getattr(sys, "frozen", False):
            hinst = kernel32.GetModuleHandleW(None)
            resource_id = ctypes.c_void_p(1)
            small_icon = user32.LoadImageW(hinst, resource_id, IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR)
            big_icon = user32.LoadImageW(hinst, resource_id, IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR)

        # Source-code fallback: load app_icon.ico from disk while developing.
        if not small_icon or not big_icon:
            icon_path = find_icon_path()
            if icon_path:
                if not small_icon:
                    small_icon = user32.LoadImageW(None, ctypes.c_wchar_p(str(icon_path)), IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
                if not big_icon:
                    big_icon = user32.LoadImageW(None, ctypes.c_wchar_p(str(icon_path)), IMAGE_ICON, 32, 32, LR_LOADFROMFILE)

        if small_icon:
            user32.SendMessageW(ctypes.c_void_p(hwnd), WM_SETICON, ctypes.c_void_p(ICON_SMALL), ctypes.c_void_p(small_icon))
        if big_icon:
            user32.SendMessageW(ctypes.c_void_p(hwnd), WM_SETICON, ctypes.c_void_p(ICON_BIG), ctypes.c_void_p(big_icon))

    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        app_icon = get_app_icon()
        if not app_icon.isNull():
            self.setWindowIcon(app_icon)
        self.resize(1120, 720)
        self.setMinimumSize(980, 600)

        self.records: List[KeyRecord] = []
        self.current_file: Optional[str] = None
        self.password: Optional[str] = None
        self.modified = False
        self.selected_index: Optional[int] = None

        self.model = KeyTableModel(self.records)

        self._build_actions()
        self._build_ui()
        self._apply_theme()
        self._set_status("Create a new encrypted database or open an existing .ckdb file.")

    def _build_actions(self):
        file_menu = self.menuBar().addMenu("File")

        new_action = QAction("New encrypted database", self)
        new_action.triggered.connect(self.new_database)
        file_menu.addAction(new_action)

        open_action = QAction("Open encrypted database", self)
        open_action.triggered.connect(self.open_database)
        file_menu.addAction(open_action)

        file_menu.addSeparator()

        save_action = QAction("Save", self)
        save_action.triggered.connect(self.save_database)
        file_menu.addAction(save_action)

        save_as_action = QAction("Save As", self)
        save_as_action.triggered.connect(self.save_database_as)
        file_menu.addAction(save_as_action)

        file_menu.addSeparator()

        exit_action = QAction("Exit", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        record_menu = self.menuBar().addMenu("Records")

        add_update_action = QAction("Add / Update record", self)
        add_update_action.triggered.connect(self.add_or_update_record)
        record_menu.addAction(add_update_action)

        delete_action = QAction("Delete selected record", self)
        delete_action.triggered.connect(self.delete_selected_record)
        record_menu.addAction(delete_action)

        clear_action = QAction("Clear form", self)
        clear_action.triggered.connect(self.clear_form)
        record_menu.addAction(clear_action)

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(14, 14, 14, 10)
        root.setSpacing(12)

        record_panel = QFrame()
        record_panel.setObjectName("Panel")
        record_layout = QVBoxLayout(record_panel)
        record_layout.setContentsMargins(14, 14, 14, 14)
        record_layout.setSpacing(10)

        title = QLabel("KEY RECORD")
        title.setObjectName("SectionTitle")
        record_layout.addWidget(title)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)

        self.ckr_input = QLineEdit()
        self.ckr_input.setMaximumWidth(90)
        self.ckr_input.setPlaceholderText("Decimal")

        self.key_id_input = QLineEdit()
        self.key_id_input.setValidator(HexUpperValidator(self))
        self.key_id_input.setMaximumWidth(90)
        self.key_id_input.setPlaceholderText("Hex")

        self.alg_input = QComboBox()
        self.alg_input.addItems(ALG_CHOICES)
        self.alg_input.setMaximumWidth(120)

        self.name_input = QLineEdit()
        self.name_input.setMaximumWidth(150)
        self.name_input.setPlaceholderText("Key Name")

        grid.addWidget(QLabel("CKR #"), 0, 0)
        grid.addWidget(self.ckr_input, 0, 1)
        grid.addWidget(QLabel("Key ID hex"), 0, 2)
        grid.addWidget(self.key_id_input, 0, 3)
        grid.addWidget(QLabel("Algorithm"), 0, 4)
        grid.addWidget(self.alg_input, 0, 5)
        grid.addWidget(QLabel("Name"), 0, 6)
        grid.addWidget(self.name_input, 0, 7)
        grid.setColumnStretch(8, 1)

        self.key_input = QLineEdit()
        self.key_input.setValidator(HexUpperValidator(self))
        self.key_input.setPlaceholderText("Hex key material")
        grid.addWidget(QLabel("Key hex"), 1, 0)
        grid.addWidget(self.key_input, 1, 1, 1, 8)

        self.notes_input = QPlainTextEdit()
        self.notes_input.setFixedHeight(92)
        self.notes_input.setPlaceholderText("Notes about this key")
        grid.addWidget(QLabel("Notes"), 2, 0, alignment=Qt.AlignTop)
        grid.addWidget(self.notes_input, 2, 1, 1, 8)

        record_layout.addLayout(grid)

        button_row = QHBoxLayout()
        button_row.addStretch(1)

        self.clear_button = QPushButton("Clear")
        self.clear_button.clicked.connect(self.clear_form)
        button_row.addWidget(self.clear_button)

        self.delete_button = QPushButton("Delete Selected")
        self.delete_button.clicked.connect(self.delete_selected_record)
        button_row.addWidget(self.delete_button)

        self.add_update_button = QPushButton("Add / Update")
        self.add_update_button.setObjectName("PrimaryButton")
        self.add_update_button.clicked.connect(self.add_or_update_record)
        button_row.addWidget(self.add_update_button)

        record_layout.addLayout(button_row)
        root.addWidget(record_panel)

        table_panel = QFrame()
        table_panel.setObjectName("Panel")
        table_layout = QVBoxLayout(table_panel)
        table_layout.setContentsMargins(14, 14, 14, 14)
        table_layout.setSpacing(10)

        table_title = QLabel("DATABASE RECORDS")
        table_title.setObjectName("SectionTitle")
        table_layout.addWidget(table_title)

        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setSelectionMode(QTableView.SingleSelection)
        self.table.setAlternatingRowColors(False)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(False)

        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        header.setSectionResizeMode(1, QHeaderView.Fixed)
        header.setSectionResizeMode(2, QHeaderView.Fixed)
        header.setSectionResizeMode(3, QHeaderView.Fixed)
        header.setSectionResizeMode(4, QHeaderView.Fixed)
        header.setSectionResizeMode(5, QHeaderView.Stretch)
        header.setSectionResizeMode(6, QHeaderView.Stretch)

        self.table.setColumnWidth(0, 52)
        self.table.setColumnWidth(1, 62)
        self.table.setColumnWidth(2, 78)
        self.table.setColumnWidth(3, 78)
        self.table.setColumnWidth(4, 82)

        self.table.selectionModel().selectionChanged.connect(self.on_table_select)
        table_layout.addWidget(self.table)
        root.addWidget(table_panel, stretch=1)

        self.status_label = QLabel()
        self.status_label.setObjectName("StatusLabel")
        root.addWidget(self.status_label)

    def _apply_theme(self):
        self.setStyleSheet(
            """
            QMainWindow {
                background: #2f3136;
            }

            QMenuBar {
                background: #34373c;
                color: #e5e2dc;
                border-bottom: 1px solid #292b30;
                padding: 3px;
            }

            QMenuBar::item {
                background: transparent;
                padding: 5px 10px;
                border-radius: 4px;
            }

            QMenuBar::item:selected {
                background: #4b5058;
            }

            QMenu {
                background: #383b40;
                color: #e5e2dc;
                border: 1px solid #292b30;
                padding: 4px;
            }

            QMenu::item {
                padding: 6px 24px 6px 18px;
                border-radius: 4px;
            }

            QMenu::item:selected {
                background: #4b5058;
            }

            QLabel {
                color: #e5e2dc;
            }

            QLabel#SectionTitle {
                color: #74a8d8;
                font-size: 10pt;
                font-weight: 700;
                letter-spacing: 1px;
            }

            QLabel#StatusLabel {
                color: #b9b4aa;
                padding: 2px 2px 0 2px;
            }

            QFrame#Panel {
                background: #383b40;
                border: 1px solid #292b30;
                border-radius: 10px;
            }

            QLineEdit, QPlainTextEdit {
                background: #42464d;
                color: #e5e2dc;
                border: 1px solid #292b30;
                border-radius: 6px;
                padding: 6px 8px;
                selection-background-color: #3f6f9f;
                selection-color: #ffffff;
            }

            QPlainTextEdit {
                padding: 8px;
            }

            QLineEdit:focus, QPlainTextEdit:focus {
                border: 1px solid #74a8d8;
            }


            QPushButton {
                background: #4b5058;
                color: #e5e2dc;
                border: 1px solid #292b30;
                border-radius: 7px;
                padding: 7px 14px;
            }

            QPushButton:hover {
                background: #5a606a;
            }

            QPushButton:pressed {
                background: #3f6f9f;
            }

            QPushButton#PrimaryButton {
                background: #3f6f9f;
                border: 1px solid #292b30;
                font-weight: 600;
            }

            QPushButton#PrimaryButton:hover {
                background: #4d82b8;
            }

            QTableView {
                background: #42464d;
                color: #e5e2dc;
                border: none;
                border-radius: 6px;
                gridline-color: transparent;
                selection-background-color: #3f6f9f;
                selection-color: #ffffff;
                outline: none;
                padding: 0px;
            }

            QTableView::viewport {
                background: #42464d;
                border-radius: 6px;
            }

            QTableCornerButton::section {
                background: #3f434a;
                border: none;
                border-top: 1px solid #292b30;
                border-bottom: 1px solid #292b30;
                border-left: 1px solid #292b30;
                border-top-left-radius: 6px;
            }

            QTableView::item {
                padding-left: 6px;
                border: none;
            }

            QHeaderView::section {
                background: #3f434a;
                color: #e5e2dc;
                border: none;
                border-top: 1px solid #292b30;
                border-bottom: 1px solid #292b30;
                border-left: 0px;
                border-right: 1px solid #292b30;
                padding: 2px 6px;
                min-height: 18px;
                max-height: 18px;
                font-weight: 600;
            }

            QHeaderView::section:first {
                border-left: 1px solid #292b30;
                border-right: 1px solid #292b30;
                border-top-left-radius: 6px;
            }

            QHeaderView::section:last {
                border-top-right-radius: 6px;
            }

            QTableView::item {
                border: none;
            }

            QTableView::item:first {
                border-bottom-left-radius: 6px;
            }

            QTableView::item:last {
                border-bottom-right-radius: 6px;
            }

            QScrollBar:vertical {
                background: #2f3136;
                width: 12px;
                margin: 0;
                border: none;
            }

            QScrollBar::handle:vertical {
                background: #5a606a;
                min-height: 24px;
                border-radius: 5px;
            }

            QScrollBar::handle:vertical:hover {
                background: #6b7280;
            }

            QScrollBar::add-line:vertical,
            QScrollBar::sub-line:vertical {
                height: 0;
            }

            QScrollBar:horizontal {
                background: #2f3136;
                height: 12px;
                margin: 0;
                border: none;
            }

            QScrollBar::handle:horizontal {
                background: #5a606a;
                min-width: 24px;
                border-radius: 5px;
            }

            QScrollBar::handle:horizontal:hover {
                background: #6b7280;
            }

            QScrollBar::add-line:horizontal,
            QScrollBar::sub-line:horizontal {
                width: 0;
            }
            """
        )

    def _derive_key(self, password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
            backend=default_backend(),
        )
        return kdf.derive(password.encode("utf-8"))

    def _payload_from_records(self) -> dict:
        return {"version": 1, "records": [asdict(r) for r in self.records]}

    def _records_from_payload(self, payload: dict):
        loaded = []
        for item in payload.get("records", []):
            loaded.append(
                KeyRecord(
                    index=int(item["index"]),
                    ckr=int(item["ckr"]),
                    name=str(item["name"]),
                    key_id=str(item["key_id"]).upper(),
                    alg=str(item["alg"]),
                    key=str(item["key"]).upper(),
                    notes=str(item.get("notes", "")),
                )
            )
        loaded.sort(key=lambda r: r.index)
        self.records = loaded
        self.model.set_records(self.records)

    def _encrypt_payload_binary(self, payload: dict, password: str) -> bytes:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = self._derive_key(password, salt, PBKDF2_ITERATIONS)
        aesgcm = AESGCM(key)
        plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        aad = FILE_MAGIC + bytes([FILE_VERSION])
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

        header = (
            FILE_MAGIC
            + bytes([FILE_VERSION])
            + struct.pack(">I", PBKDF2_ITERATIONS)
            + bytes([len(salt), len(nonce)])
            + salt
            + nonce
        )
        return header + ciphertext

    def _decrypt_file_json_legacy(self, data: bytes, password: str) -> dict:
        """Open older prototype .ckdb files saved as readable JSON wrappers."""
        wrapper = json.loads(data.decode("utf-8"))

        if wrapper.get("magic") != FILE_MAGIC.decode("ascii"):
            raise ValueError("Not a valid legacy CKDB file.")
        if wrapper.get("cipher") != "AES-256-GCM":
            raise ValueError("Unsupported legacy cipher.")

        salt = base64.b64decode(wrapper["salt"])
        nonce = base64.b64decode(wrapper["nonce"])
        ciphertext = base64.b64decode(wrapper["ciphertext"])
        iterations = int(wrapper.get("iterations", PBKDF2_ITERATIONS))

        key = self._derive_key(password, salt, iterations)
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, FILE_MAGIC)
        return json.loads(plaintext.decode("utf-8"))

    def _decrypt_file_binary(self, path: str, password: str) -> dict:
        with open(path, "rb") as f:
            data = f.read()

        # Backward compatibility: early Tk/prototype builds saved a JSON wrapper.
        # New Qt builds save a compact binary file.  Support both.
        if data.lstrip().startswith(b"{"):
            return self._decrypt_file_json_legacy(data, password)

        minimum_len = len(FILE_MAGIC) + 1 + 4 + 1 + 1
        if len(data) < minimum_len:
            raise ValueError("File is too small to be a CKDB file.")

        pos = 0
        magic = data[pos : pos + len(FILE_MAGIC)]
        pos += len(FILE_MAGIC)
        if magic != FILE_MAGIC:
            raise ValueError("Not a valid CKDB file.")

        version = data[pos]
        pos += 1
        if version != FILE_VERSION:
            raise ValueError(f"Unsupported CKDB version: {version}")

        iterations = struct.unpack(">I", data[pos : pos + 4])[0]
        pos += 4
        salt_len = data[pos]
        pos += 1
        nonce_len = data[pos]
        pos += 1

        salt = data[pos : pos + salt_len]
        pos += salt_len
        nonce = data[pos : pos + nonce_len]
        pos += nonce_len
        ciphertext = data[pos:]

        if len(salt) != salt_len or len(nonce) != nonce_len or not ciphertext:
            raise ValueError("Invalid or damaged CKDB file.")

        key = self._derive_key(password, salt, iterations)
        aesgcm = AESGCM(key)
        aad = FILE_MAGIC + bytes([version])
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
        return json.loads(plaintext.decode("utf-8"))

    def _set_status(self, text: str):
        file_part = self.current_file if self.current_file else "No file open"
        self.status_label.setText(f"{file_part} | {text}")

    def _confirm_discard_changes(self) -> bool:
        if not self.modified:
            return True
        result = QMessageBox.question(
            self,
            "Unsaved changes",
            "Save changes before continuing?",
            QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel,
        )
        if result == QMessageBox.Cancel:
            return False
        if result == QMessageBox.Yes:
            self.save_database()
            return not self.modified
        return True

    def _next_index(self) -> int:
        if not self.records:
            return 1
        return max(r.index for r in self.records) + 1

    def _validate_record_input(self):
        ckr_text = self.ckr_input.text().strip()
        key_id = self.key_id_input.text().strip().upper().replace(" ", "")
        name = self.name_input.text().strip()
        alg = self.alg_input.currentText().strip()
        key = self.key_input.text().strip().upper().replace(" ", "")
        notes = self.notes_input.toPlainText().strip()

        if not ckr_text.isdecimal():
            raise ValueError("CKR # must be a decimal number.")
        ckr = int(ckr_text)

        if not key_id or not re.fullmatch(r"[0-9A-F]+", key_id):
            raise ValueError("Key ID must be hex characters only.")
        if len(key_id) % 2 != 0:
            key_id = "0" + key_id

        if alg not in ALG_CHOICES:
            raise ValueError("Algorithm must be RC4, DES-OFB, or AES256.")

        if not key or not re.fullmatch(r"[0-9A-F]+", key):
            raise ValueError("Key must be hex characters only.")
        if len(key) % 2 != 0:
            raise ValueError("Key hex must have an even number of characters.")

        return ckr, key_id, alg, key, notes

    def new_database(self):
        if not self._confirm_discard_changes():
            return
        dialog = PasswordDialog(self, "Set database password", confirm=True)
        if dialog.exec() != QDialog.Accepted or not dialog.password:
            return
        self.records = []
        self.model.set_records(self.records)
        self.current_file = None
        self.password = dialog.password
        self.modified = False
        self.clear_form()
        self._set_status("New encrypted database created. Use Save As to choose the database file.")

    def open_database(self):
        if not self._confirm_discard_changes():
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open encrypted database",
            "",
            "CKDB encrypted database (*.ckdb);;All files (*.*)",
        )
        if not path:
            return
        dialog = PasswordDialog(self, "Enter database password", confirm=False)
        if dialog.exec() != QDialog.Accepted or not dialog.password:
            return
        try:
            payload = self._decrypt_file_binary(path, dialog.password)
            self._records_from_payload(payload)
            self.current_file = path
            self.password = dialog.password
            self.modified = False
            self.clear_form()
            self._set_status("Database opened successfully.")
        except Exception as e:
            QMessageBox.critical(self, "Open failed", f"Could not open database.\n\n{e}")

    def save_database(self):
        if not self.password:
            QMessageBox.information(self, "No password", "Create or open a database first.")
            return
        if not self.current_file:
            self.save_database_as()
            return
        try:
            data = self._encrypt_payload_binary(self._payload_from_records(), self.password)
            with open(self.current_file, "wb") as f:
                f.write(data)
            self.modified = False
            self._set_status("Database saved.")
        except Exception as e:
            QMessageBox.critical(self, "Save failed", f"Could not save database.\n\n{e}")

    def save_database_as(self):
        if not self.password:
            QMessageBox.information(self, "No password", "Create or open a database first.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save encrypted database as",
            "",
            "CKDB encrypted database (*.ckdb);;All files (*.*)",
        )
        if not path:
            return
        if not path.lower().endswith(".ckdb"):
            path += ".ckdb"
        self.current_file = path
        self.save_database()

    def add_or_update_record(self):
        if not self.password:
            QMessageBox.information(self, "No database", "Create or open a database first.")
            return
        try:
            ckr, name, key_id, alg, key, notes = self._validate_record_input()
        except ValueError as e:
            QMessageBox.warning(self, "Invalid record", str(e))
            return

        if self.selected_index is not None:
            idx = self.selected_index
            for i, rec in enumerate(self.records):
                if rec.index == idx:
                    self.records[i] = KeyRecord(idx, ckr, name, key_id, alg, key, notes)
                    break
            else:
                self.records.append(KeyRecord(idx, ckr, name, key_id, alg, key, notes))
            status_text = f"Record {idx} updated."
        else:
            idx = self._next_index()
            self.records.append(KeyRecord(idx, ckr, name, key_id, alg, key, notes))
            status_text = f"Record {idx} added."

        self.records.sort(key=lambda r: r.index)
        self.model.set_records(self.records)
        self.modified = True
        self.clear_form()
        self._set_status(status_text)

    def delete_selected_record(self):
        if self.selected_index is None:
            return
        idx = self.selected_index
        result = QMessageBox.question(self, "Delete record", f"Delete record {idx}?")
        if result != QMessageBox.Yes:
            return
        self.records = [r for r in self.records if r.index != idx]
        self.model.set_records(self.records)
        self.modified = True
        self.clear_form()
        self._set_status(f"Record {idx} deleted.")

    def clear_form(self):
        self.selected_index = None
        self.ckr_input.clear()
        self.name_input.clear()
        self.key_id_input.clear()
        self.alg_input.setCurrentIndex(0)
        self.key_input.clear()
        self.notes_input.clear()
        self.table.clearSelection()

    def on_table_select(self):
        selected = self.table.selectionModel().selectedRows()
        if not selected:
            return
        row = selected[0].row()
        rec = self.model.record_at(row)
        if not rec:
            return
        self.selected_index = rec.index
        self.ckr_input.setText(str(rec.ckr))
        self.name_input.setText(rec.name)
        self.key_id_input.setText(rec.key_id)
        self.alg_input.setCurrentText(rec.alg)
        self.key_input.setText(rec.key)
        self.notes_input.setPlainText(rec.notes)

    def closeEvent(self, event):
        if self._confirm_discard_changes():
            event.accept()
        else:
            event.ignore()


def get_resource_path(filename: str) -> Path:
    """Return the preferred PyInstaller/source resource path."""
    base_path = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base_path / filename


def find_icon_path() -> Optional[Path]:
    """Find app_icon.ico in common source and PyInstaller locations."""
    candidates = []

    # PyInstaller one-file extraction folder, or source folder when not frozen.
    candidates.append(get_resource_path(APP_ICON_FILE))

    # Folder containing the running EXE.
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / APP_ICON_FILE)

    # Folder containing this script.
    try:
        candidates.append(Path(__file__).resolve().parent / APP_ICON_FILE)
    except NameError:
        pass

    # Current working directory.
    candidates.append(Path.cwd() / APP_ICON_FILE)

    for path in candidates:
        if path.exists():
            return path
    return None


def get_app_icon() -> QIcon:
    """Load app_icon.ico from source, PyInstaller bundle, EXE folder, or CWD."""
    icon_path = find_icon_path()
    if icon_path:
        icon = QIcon(str(icon_path))
        if not icon.isNull():
            return icon
    return QIcon()


def main():
    app = QApplication(sys.argv)
    app_icon = get_app_icon()
    if not app_icon.isNull():
        app.setWindowIcon(app_icon)
    window = KeyStorageQt()
    window.show()
    QTimer.singleShot(0, window.apply_windows_titlebar_icon)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
