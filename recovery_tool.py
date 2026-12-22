# -*- coding: utf-8 -*-
"""
Recovery Tool: утилита для восстановления работоспособности Windows.

Функции: исправление реестра (безопасные проверки + бэкап .reg),
диспетчер задач с живыми графиками, редактор реестра, автозагрузки.

Зависимости:  pip install PyQt6 psutil
Запуск:       python recovery_tool.py   (лучше от имени администратора)
"""
import ctypes
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

try:
    import winreg
except ImportError:
    print("Recovery Tool работает только в Windows.")
    sys.exit(1)

try:
    import psutil
    from PyQt6.QtCore import (QEasingCurve, QPointF, QPropertyAnimation, QRectF,
                              QSize, Qt, QThread, QTimer, QVariantAnimation,
                              pyqtSignal)
    from PyQt6.QtGui import (QBrush, QColor, QFont, QFontMetrics,
                             QLinearGradient, QPainter, QPainterPath,
                             QPalette, QPen, QPixmap, QPolygonF)
    from PyQt6.QtWidgets import (
        QAbstractItemView, QApplication, QCheckBox, QFileDialog, QFrame,
        QGraphicsOpacityEffect, QHBoxLayout, QHeaderView, QInputDialog, QLabel,
        QLineEdit, QMainWindow, QMessageBox, QSplitter, QStackedLayout,
        QStackedWidget, QStyledItemDelegate, QTableWidget, QTableWidgetItem,
        QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget, QPushButton,
    )
except ImportError:
    print("Установите зависимости:  pip install PyQt6 psutil")
    sys.exit(1)


# ----------------------------------------------------------------- реестр: база
HIVES = {
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKCR": winreg.HKEY_CLASSES_ROOT,
    "HKU": winreg.HKEY_USERS,
    "HKCC": winreg.HKEY_CURRENT_CONFIG,
}
WOW = winreg.KEY_WOW64_64KEY
CREATE_NO_WINDOW = 0x08000000
BACKUP_ROOT = os.path.join(os.path.expanduser("~"), "RecoveryTool_Backups")

TYPE_NAMES = {
    winreg.REG_NONE: "REG_NONE",
    winreg.REG_SZ: "REG_SZ",
    winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
    winreg.REG_BINARY: "REG_BINARY",
    winreg.REG_DWORD: "REG_DWORD",
    winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
    winreg.REG_QWORD: "REG_QWORD",
}
DEFAULT_NAME = "(По умолчанию)"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def reg_values(hive, path):
    out = []
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | WOW) as k:
            i = 0
            while True:
                try:
                    out.append(winreg.EnumValue(k, i))
                except OSError:
                    break
                i += 1
    except OSError:
        pass
    return out


def reg_subkeys(hive, path):
    out = []
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | WOW) as k:
            i = 0
            while True:
                try:
                    out.append(winreg.EnumKey(k, i))
                except OSError:
                    break
                i += 1
    except OSError:
        pass
    return out


def delete_value(hive, path, name):
    with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_SET_VALUE | WOW) as k:
        winreg.DeleteValue(k, name)


def delete_tree(hive, path):
    with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_ALL_ACCESS | WOW) as k:
        while True:
            try:
                sub = winreg.EnumKey(k, 0)
            except OSError:
                break
            delete_tree(hive, path + "\\" + sub)
    parent, _, name = path.rpartition("\\")
    with winreg.OpenKey(HIVES[hive], parent, 0, winreg.KEY_ALL_ACCESS | WOW) as pk:
        winreg.DeleteKeyEx(pk, name, WOW)


def backup_keys(keys):
    """Экспортирует ключи в .reg. Возвращает папку бэкапа или бросает RuntimeError."""
    folder = os.path.join(BACKUP_ROOT, datetime.now().strftime("%Y-%m-%d_%H-%M-%S"))
    os.makedirs(folder, exist_ok=True)
    seen, n = set(), 0
    for hive, path in keys:
        if (hive, path) in seen:
            continue
        seen.add((hive, path))
        n += 1
        safe = re.sub(r"[^\w.-]+", "_", f"{hive}_{path}")[-100:]
        target = os.path.join(folder, f"{n:02d}_{safe}.reg")
        full = f"{hive}\\{path}" if path else hive
        r = subprocess.run(["reg", "export", full, target, "/y"],
                           capture_output=True, creationflags=CREATE_NO_WINDOW)
        if r.returncode != 0:
            raise RuntimeError(f"Не удалось сохранить копию ключа {full}")
    return folder


def make_restore_point() -> bool:
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             'Checkpoint-Computer -Description "Recovery Tool" '
             '-RestorePointType MODIFY_SETTINGS'],
            capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=180)
        return r.returncode == 0
    except Exception:
        return False


# ------------------------------------------------------ разбор путей и проверки
def extract_path(cmd: str) -> Optional[str]:
    """Достаёт путь к исполняемому файлу из командной строки или None, если неясно."""
    cmd = os.path.expandvars((cmd or "").strip())
    if not cmd:
        return None
    if cmd[0] == '"':
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    m = re.match(r"^(.*?\.(?:exe|bat|cmd|com|lnk|msc|cpl|scr))(?:\s|$|,)", cmd, re.I)
    return m.group(1) if m else None


def missing_path(cmd: str) -> Optional[str]:
    """Возвращает путь, только если он абсолютный, на доступном диске и точно не существует.
    Спорные случаи считаются нормальными: лучше не найти ошибку, чем сломать систему."""
    p = extract_path(cmd)
    if not p:
        return None
    p = p.strip().strip('"')
    if not re.match(r"^[A-Za-z]:\\", p):
        return None
    if os.path.exists(p):
        return None
    if not os.path.exists(p[:3]):
        return None
    return p


CV = r"Microsoft\Windows\CurrentVersion"
RUN_KEYS = [
    ("HKCU", rf"Software\{CV}\Run"),
    ("HKLM", rf"SOFTWARE\{CV}\Run"),
    ("HKLM", rf"SOFTWARE\WOW6432Node\{CV}\Run"),
]
APP_PATHS = [
    ("HKLM", rf"SOFTWARE\{CV}\App Paths"),
    ("HKLM", rf"SOFTWARE\WOW6432Node\{CV}\App Paths"),
    ("HKCU", rf"Software\{CV}\App Paths"),
]
UNINSTALL = [
    ("HKLM", rf"SOFTWARE\{CV}\Uninstall"),
    ("HKLM", rf"SOFTWARE\WOW6432Node\{CV}\Uninstall"),
    ("HKCU", rf"Software\{CV}\Uninstall"),
]


@dataclass
class Issue:
    category: str
    hive: str
    path: str                 # для значения: ключ-контейнер; для ключа: сам ключ
    value: Optional[str]      # имя значения или None, если удаляется ключ целиком
    where: str
    reason: str


def scan_registry(progress=None):
    """Ищет безопасные проблемы. progress(доля 0..1, подпись) вызывается по ходу работы."""
    issues = []
    total = len(RUN_KEYS) + len(APP_PATHS) + len(UNINSTALL)
    done = [0]

    def step(label):
        done[0] += 1
        if progress:
            progress(done[0] / total, label)

    # 1. Автозагрузка: записи Run, ведущие на несуществующие файлы
    for hive, path in RUN_KEYS:
        for name, data, typ in reg_values(hive, path):
            if typ in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(data, str):
                miss = missing_path(data)
                if miss:
                    issues.append(Issue("Автозагрузка", hive, path, name,
                                        f"{hive}\\{path} → {name}",
                                        f"Файл не найден: {miss}"))
        step("Проверка автозагрузки")

    # 2. App Paths: пути приложений на несуществующие файлы
    for hive, base in APP_PATHS:
        for sub in reg_subkeys(hive, base):
            full = f"{base}\\{sub}"
            default = next((d for n, d, t in reg_values(hive, full)
                            if n == "" and isinstance(d, str)), None)
            if default:
                miss = missing_path(default)
                if miss:
                    issues.append(Issue("Путь приложения", hive, full, None,
                                        f"{hive}\\{full}",
                                        f"Файл не найден: {miss}"))
        step("Проверка путей приложений")

    # 3. Uninstall: записи удаления, чей деинсталлятор отсутствует
    for hive, base in UNINSTALL:
        for sub in reg_subkeys(hive, base):
            full = f"{base}\\{sub}"
            vals = {n: d for n, d, t in reg_values(hive, full)}
            us = vals.get("UninstallString")
            if (not isinstance(us, str) or vals.get("SystemComponent") == 1
                    or "msiexec" in us.lower() or vals.get("WindowsInstaller") == 1):
                continue
            miss = missing_path(us)
            if miss:
                title = vals.get("DisplayName") or sub
                issues.append(Issue("Список программ", hive, full, None,
                                    f"{title}  ({hive}\\{full})",
                                    f"Деинсталлятор не найден: {miss}"))
        step("Проверка списка программ")
    return issues


# ===================================================================== ТЕМА / UI
BG, SIDE, CARD, RAISED = "#0a0a0a", "#000000", "#111111", "#1a1a1a"
TXT, SEC, MUT = "#f2f2f2", "#b0b0b0", "#808080"
HAIR = 26  # прозрачность белой линии-границы, около 10%
MONO = ["Cascadia Mono", "Consolas"]


def mono(size=10.0, weight=QFont.Weight.Normal):
    f = QFont()
    f.setFamilies(MONO)
    f.setStyleHint(QFont.StyleHint.Monospace)
    f.setPointSizeF(size)
    f.setWeight(weight)
    return f


STYLE = """
QWidget { font-family: "Segoe UI"; font-size: 13px; color: __TXT__; }
QLabel { background: transparent; }
QLabel#h1 { font-size: 24px; font-weight: 500; }
QLabel#h2 { font-size: 18px; font-weight: 500; }
QLabel#sec { color: __SEC__; }
QLabel#muted { color: __MUT__; }
QLabel#fig { font-family: "Cascadia Mono", "Consolas"; font-size: 26px; font-weight: 500; }
QLabel#mono { font-family: "Cascadia Mono", "Consolas"; font-size: 12px; color: __MUT__; }
QLabel#empty { color: __MUT__; font-size: 14px; border: 1px dashed rgba(255, 255, 255, 38);
    border-radius: 12px; }
QFrame#card { background: __CARD__; border: 1px solid rgba(255, 255, 255, 26); border-radius: 12px; }
QToolTip { background: __RAISED__; color: __TXT__; border: 1px solid rgba(255, 255, 255, 38);
    padding: 4px 8px; }

QDialog, QMessageBox, QInputDialog { background: __CARD__; }
QDialog QPushButton, QMessageBox QPushButton {
    background: __RAISED__; border: 1px solid rgba(255, 255, 255, 38); border-radius: 8px;
    padding: 8px 16px; min-width: 72px; }
QDialog QPushButton:hover, QMessageBox QPushButton:hover { background: #242424; }
QDialog QPushButton:focus, QMessageBox QPushButton:focus { border: 1px solid __TXT__; }

QLineEdit, QPlainTextEdit { background: __RAISED__; border: 1px solid rgba(255, 255, 255, 26);
    border-radius: 8px; padding: 8px 12px; selection-background-color: __TXT__;
    selection-color: __BG__; }
QLineEdit:focus, QPlainTextEdit:focus { border: 1px solid rgba(255, 255, 255, 140); }
QComboBox { background: __RAISED__; border: 1px solid rgba(255, 255, 255, 26);
    border-radius: 8px; padding: 8px 12px; }

QCheckBox { spacing: 8px; background: transparent; }
QCheckBox::indicator, QTableView::indicator { width: 16px; height: 16px; border-radius: 4px;
    border: 1px solid rgba(255, 255, 255, 90); background: transparent; }
QCheckBox::indicator:hover { border-color: __TXT__; }
QCheckBox::indicator:checked, QTableView::indicator:checked {
    background: __TXT__; border-color: __TXT__; image: url(__CHECK__); }

QTableView, QTreeView { background: __BG__; border: 1px solid rgba(255, 255, 255, 26);
    border-radius: 12px; gridline-color: transparent;
    selection-background-color: rgba(255, 255, 255, 40); selection-color: __TXT__; outline: 0; }
QTableView::item { padding: 2px 8px; border: none; }
QTableView::item:hover { background: rgba(255, 255, 255, 14); }
QTreeView::item { padding: 4px 4px; border: none; }
QTreeView::item:hover { background: rgba(255, 255, 255, 14); }
QHeaderView { background: transparent; }
QHeaderView::section { background: __CARD__; color: __MUT__; border: none;
    border-bottom: 1px solid rgba(255, 255, 255, 26); padding: 8px 12px; font-weight: 500; }
QTableCornerButton::section { background: __CARD__; border: none; }

QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: #2a2a2a; border-radius: 4px; min-height: 32px; }
QScrollBar::handle:vertical:hover { background: #3d3d3d; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: #2a2a2a; border-radius: 4px; min-width: 32px; }
QScrollBar::handle:horizontal:hover { background: #3d3d3d; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QSplitter::handle { background: transparent; }
"""


def build_style(check_path):
    s = STYLE
    for k, v in {"__TXT__": TXT, "__SEC__": SEC, "__MUT__": MUT, "__CARD__": CARD,
                 "__RAISED__": RAISED, "__BG__": BG, "__CHECK__": check_path}.items():
        s = s.replace(k, v)
    return s


def make_check_icon():
    pm = QPixmap(16, 16)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QPen(QColor(BG), 2.0, Qt.PenStyle.SolidLine,
                  Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawPolyline(QPolygonF([QPointF(3.5, 8.5), QPointF(6.8, 11.8), QPointF(12.5, 4.8)]))
    p.end()
    path = os.path.join(tempfile.gettempdir(), "recovery_tool_check.png")
    pm.save(path)
    return path.replace("\\", "/")


def qc(hex_, a=255):
    c = QColor(hex_)
    c.setAlpha(a)
    return c


def lerp_color(c1, c2, t):
    c1, c2 = QColor(c1), QColor(c2)
    t = max(0.0, min(1.0, t))
    return QColor(int(c1.red() + (c2.red() - c1.red()) * t),
                  int(c1.green() + (c2.green() - c1.green()) * t),
                  int(c1.blue() + (c2.blue() - c1.blue()) * t),
                  int(c1.alpha() + (c2.alpha() - c1.alpha()) * t))


def plural(n, one, few, many):
    n = abs(n) % 100
    if 11 <= n <= 14:
        return many
    n %= 10
    return one if n == 1 else few if 2 <= n <= 4 else many


def draw_icon(p, kind, cx, cy, color, scale=1.0):
    p.save()
    p.translate(cx, cy)
    p.scale(scale, scale)
    p.setPen(QPen(color, 1.5 / max(scale, 0.01), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                  Qt.PenJoinStyle.RoundJoin))
    p.setBrush(Qt.BrushStyle.NoBrush)
    if kind == "fix":
        path = QPainterPath()
        path.moveTo(0, -10)
        path.lineTo(8, -7)
        path.lineTo(8, 1)
        path.cubicTo(8, 6, 4, 9, 0, 11)
        path.cubicTo(-4, 9, -8, 6, -8, 1)
        path.lineTo(-8, -7)
        path.closeSubpath()
        p.drawPath(path)
        p.drawPolyline(QPolygonF([QPointF(-3.5, 0.5), QPointF(-1, 3.5), QPointF(4, -3)]))
    elif kind == "tasks":
        p.drawPolyline(QPolygonF([QPointF(-10, 0), QPointF(-5, 0), QPointF(-2, -8),
                                  QPointF(2, 8), QPointF(5, 0), QPointF(10, 0)]))
    elif kind == "reg":
        p.drawEllipse(QPointF(-7, -7), 2.4, 2.4)
        p.drawLine(QPointF(-7, -4.6), QPointF(-7, 6))
        p.drawLine(QPointF(-7, 0), QPointF(4, 0))
        p.drawLine(QPointF(-7, 6), QPointF(4, 6))
        p.drawRoundedRect(QRectF(4, -2.6, 5.2, 5.2), 1.5, 1.5)
        p.drawRoundedRect(QRectF(4, 3.4, 5.2, 5.2), 1.5, 1.5)
    elif kind == "startup":
        p.drawArc(QRectF(-8, -7, 16, 16), 130 * 16, 280 * 16)
        p.drawLine(QPointF(0, -10), QPointF(0, -1))
    elif kind == "check":
        p.drawPolyline(QPolygonF([QPointF(-9, 0), QPointF(-3, 6), QPointF(9, -7)]))
    p.restore()


def fade_in(w, ms=300):
    eff = QGraphicsOpacityEffect(w)
    eff.setOpacity(0.0)
    w.setGraphicsEffect(eff)
    token = getattr(w, "_fade_token", 0) + 1
    w._fade_token = token
    anim = QPropertyAnimation(eff, b"opacity", w)
    anim.setDuration(ms)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def done():
        if getattr(w, "_fade_token", 0) == token:
            w.setGraphicsEffect(None)
    anim.finished.connect(done)
    anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


# ------------------------------------------------------------- кастомные виджеты
class AnimButton(QPushButton):
    """Кнопка с плавной сменой поверхности. kind: primary | ghost | outline (danger = outline)."""

    def __init__(self, text, kind="ghost"):
        super().__init__(text)
        self.kind = "outline" if kind == "danger" else kind
        self._h = 0.0
        self._kbd = False
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(150)
        self._anim.valueChanged.connect(self._set_h)

    def _set_h(self, v):
        self._h = float(v)
        self.update()

    def _to(self, end):
        self._anim.stop()
        self._anim.setStartValue(self._h)
        self._anim.setEndValue(end)
        self._anim.start()

    def enterEvent(self, e):
        self._to(1.0)
        super().enterEvent(e)

    def leaveEvent(self, e):
        self._to(0.0)
        super().leaveEvent(e)

    def focusInEvent(self, e):
        self._kbd = e.reason() in (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason)
        super().focusInEvent(e)
        self.update()

    def focusOutEvent(self, e):
        self._kbd = False
        super().focusOutEvent(e)
        self.update()

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.click()
        else:
            super().keyPressEvent(e)

    def sizeHint(self):
        f = QFont(self.font())
        f.setWeight(QFont.Weight.Medium)
        return QSize(QFontMetrics(f).horizontalAdvance(self.text()) + 32, 36)

    def minimumSizeHint(self):
        return self.sizeHint()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        h = self._h
        r = QRectF(self.rect()).adjusted(1.5, 1.5, -1.5, -1.5)
        if self.isDown():
            r = r.adjusted(0.5, 0.5, -0.5, -0.5)
        font = QFont(self.font())
        font.setWeight(QFont.Weight.Medium)
        p.setFont(font)

        if not self.isEnabled():
            p.setPen(QPen(qc("#ffffff", 16), 1))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r, 8, 8)
            p.setPen(qc(MUT, 140))
        elif self.kind == "primary":
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(lerp_color(TXT, "#ffffff", h))
            p.drawRoundedRect(r, 8, 8)
            p.setPen(QColor(BG))
        elif self.kind == "outline":
            p.setPen(QPen(qc("#ffffff", int(80 + 50 * h)), 1))
            p.setBrush(qc("#ffffff", int(18 * h)))
            p.drawRoundedRect(r, 8, 8)
            p.setPen(qc(TXT))
        else:
            p.setPen(QPen(qc("#ffffff", int(HAIR + 30 * h)), 1))
            p.setBrush(lerp_color(RAISED, "#262626", h))
            p.drawRoundedRect(r, 8, 8)
            p.setPen(qc(TXT))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, self.text())

        if self._kbd:
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(qc(TXT, 200), 2))
            p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), 9, 9)


class ToggleSwitch(QWidget):
    toggled = pyqtSignal(bool)

    def __init__(self, on=True):
        super().__init__()
        self.setFixedSize(44, 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self._on = on
        self._pos = 1.0 if on else 0.0
        self._kbd = False
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(150)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._set_pos)

    def _set_pos(self, v):
        self._pos = float(v)
        self.update()

    def isChecked(self):
        return self._on

    def setChecked(self, on, animate=True):
        self._on = on
        end = 1.0 if on else 0.0
        if animate:
            self._anim.stop()
            self._anim.setStartValue(self._pos)
            self._anim.setEndValue(end)
            self._anim.start()
        else:
            self._pos = end
            self.update()

    def _flip(self):
        self.setChecked(not self._on)
        self.toggled.emit(self._on)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._flip()

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self._flip()
        else:
            super().keyPressEvent(e)

    def focusInEvent(self, e):
        self._kbd = e.reason() in (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason)
        super().focusInEvent(e)
        self.update()

    def focusOutEvent(self, e):
        self._kbd = False
        super().focusOutEvent(e)
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(lerp_color("#2a2a2a", TXT, self._pos))
        p.drawRoundedRect(QRectF(0, 0, 44, 24), 12, 12)
        p.setBrush(lerp_color(MUT, BG, self._pos))
        p.drawEllipse(QRectF(3 + self._pos * 20, 3, 18, 18))
        if self._kbd:
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(qc(TXT, 200), 2))
            p.drawRoundedRect(QRectF(1, 1, 42, 22), 11, 11)


class LineChart(QWidget):
    """Главный график: две линии на шкале 0–100, плавно прокручивается влево."""

    def __init__(self, series, n=60):
        super().__init__()
        self.series = series  # [(цвет, толщина, заливка)]
        self.data = [deque([0.0] * n, maxlen=n) for _ in series]
        self._off = 0.0
        self.setMinimumHeight(120)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(950)
        self._anim.setStartValue(1.0)
        self._anim.setEndValue(0.0)
        self._anim.valueChanged.connect(self._set_off)

    def _set_off(self, v):
        self._off = float(v)
        self.update()

    def push(self, *vals):
        for d, v in zip(self.data, vals):
            d.append(float(v))
        self._anim.stop()
        self._anim.start()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        plot = QRectF(36, 8, w - 36 - 2, h - 16)

        p.setFont(mono(8))
        for k in (0, 25, 50, 75, 100):
            y = plot.bottom() - plot.height() * k / 100
            p.setPen(QPen(qc("#ffffff", 14 if k % 50 else 26), 1))
            p.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            if k % 50 == 0:
                p.setPen(qc(MUT))
                p.drawText(QRectF(0, y - 8, 28, 16),
                           Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(k))

        p.setClipRect(plot.adjusted(0, -2, 0, 2))
        for d, (color, width, fill) in zip(self.data, self.series):
            n = len(d)
            step = plot.width() / (n - 3)
            pts = [QPointF(plot.right() - (n - 1 - i) * step + self._off * step,
                           plot.bottom() - plot.height() * min(max(v, 0.0), 100.0) / 100)
                   for i, v in enumerate(d)]
            path = QPainterPath(pts[0])
            for a, b in zip(pts, pts[1:]):
                mx = (a.x() + b.x()) / 2
                path.cubicTo(QPointF(mx, a.y()), QPointF(mx, b.y()), b)
            if fill:
                area = QPainterPath(path)
                area.lineTo(QPointF(pts[-1].x(), plot.bottom()))
                area.lineTo(QPointF(pts[0].x(), plot.bottom()))
                area.closeSubpath()
                g = QLinearGradient(QPointF(0, plot.top()), QPointF(0, plot.bottom()))
                g.setColorAt(0, qc(color, 48))
                g.setColorAt(1, qc(color, 0))
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(g))
                p.drawPath(area)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(qc(color), width, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                          Qt.PenJoinStyle.RoundJoin))
            p.drawPath(path)


class StatCard(QFrame):
    """Компактная карточка: подпись, число, пояснение. Без графиков и значков."""

    def __init__(self, title, fmt):
        super().__init__()
        self.setObjectName("card")
        self.fmt = fmt
        self._shown = 0.0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 12, 20, 12)
        lay.setSpacing(0)
        t = QLabel(title)
        t.setObjectName("sec")
        self.value = QLabel(fmt(0))
        self.value.setObjectName("fig")
        self.sub = QLabel("")
        self.sub.setObjectName("mono")
        lay.addWidget(t)
        lay.addWidget(self.value)
        lay.addWidget(self.sub)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(350)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._tick)

    def _tick(self, v):
        self._shown = float(v)
        self.value.setText(self.fmt(self._shown))

    def update_value(self, v, sub=""):
        self._anim.stop()
        self._anim.setStartValue(self._shown)
        self._anim.setEndValue(float(v))
        self._anim.start()
        self.sub.setText(sub)


class RingGauge(QWidget):
    """Кольцо результата. Вращается только пока идёт работа."""

    def __init__(self):
        super().__init__()
        self.setFixedSize(168, 168)
        self.state = "idle"
        self.angle = 0.0
        self.target = 0.0
        self.shown = 0.0
        self.sweep = 0.0
        self.count = 0

        self.timer = QTimer(self)
        self.timer.setInterval(16)
        self.timer.timeout.connect(self._tick)

        self.sw = QVariantAnimation(self)
        self.sw.setDuration(700)
        self.sw.setStartValue(0.0)
        self.sw.setEndValue(1.0)
        self.sw.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.sw.valueChanged.connect(self._set_sweep)

    def _set_sweep(self, v):
        self.sweep = float(v)
        self.update()

    def _tick(self):
        self.angle = (self.angle + 4.0) % 360
        self.shown += (self.target - self.shown) * 0.08
        self.update()

    def start_scan(self):
        self.sw.stop()
        self.state = "scanning"
        self.target = 0.0
        self.shown = 0.0
        self.timer.start()

    def set_progress(self, frac):
        self.target = max(0.0, min(1.0, frac))

    def finish(self, count):
        self.timer.stop()
        self.count = count
        self.state = "done"
        self.sw.stop()
        self.sw.start()

    def reset(self):
        self.timer.stop()
        self.sw.stop()
        self.state = "idle"
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(12, 12, -12, -12)

        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(qc("#ffffff", 22), 6))
        p.drawEllipse(r)

        figure, caption = "", ""
        if self.state == "scanning":
            p.setPen(QPen(qc(TXT), 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(r, int(-self.angle * 16), 100 * 16)
            figure, caption = f"{int(self.shown * 100)}%", "проверка"
        elif self.state == "done":
            p.setPen(QPen(qc(TXT), 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(r, 90 * 16, -int(360 * 16 * self.sweep))
            figure = str(int(self.count * self.sweep))
            caption = plural(self.count, "проблема", "проблемы", "проблем")
        else:
            caption = "готов"

        if figure:
            p.setPen(qc(TXT))
            p.setFont(mono(26, QFont.Weight.Medium))
            p.drawText(QRectF(r.left(), r.center().y() - 34, r.width(), 40),
                       Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignBottom, figure)
            cap_top = r.center().y() + 8
        else:
            cap_top = r.center().y() - 10
        p.setPen(qc(MUT))
        p.setFont(QFont("Segoe UI", 10))
        p.drawText(QRectF(r.left(), cap_top, r.width(), 20),
                   Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop, caption)


class Sidebar(QWidget):
    changed = pyqtSignal(int)
    ITEMS = [("Исправление реестра", "fix"), ("Диспетчер задач", "tasks"),
             ("Редактор реестра", "reg"), ("Автозагрузка", "startup")]
    TOP, ITEM_H, GAP = 88, 36, 4

    def __init__(self):
        super().__init__()
        self.setMouseTracking(True)
        self.setFixedWidth(240)
        n = len(self.ITEMS)
        self.cur = 0
        self.hv = [0.0] * n
        self.hover = -1
        self.ind_y = float(self.TOP)
        self._hanims = []
        for i in range(n):
            a = QVariantAnimation(self)
            a.setDuration(150)
            a.valueChanged.connect(lambda v, i=i: self._set_hv(i, v))
            self._hanims.append(a)
        self._ianim = QVariantAnimation(self)
        self._ianim.setDuration(250)
        self._ianim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._ianim.valueChanged.connect(self._set_ind)

    def _set_hv(self, i, v):
        self.hv[i] = float(v)
        self.update()

    def _set_ind(self, v):
        self.ind_y = float(v)
        self.update()

    def item_rect(self, i):
        return QRectF(12, self.TOP + i * (self.ITEM_H + self.GAP), self.width() - 24, self.ITEM_H)

    def _index_at(self, y):
        for i in range(len(self.ITEMS)):
            r = self.item_rect(i)
            if r.top() <= y <= r.bottom():
                return i
        return -1

    def _hover_to(self, idx):
        if idx == self.hover:
            return
        for i, a in enumerate(self._hanims):
            want = 1.0 if i == idx else 0.0
            if abs(self.hv[i] - want) > 0.001:
                a.stop()
                a.setStartValue(self.hv[i])
                a.setEndValue(want)
                a.start()
        self.hover = idx
        self.setCursor(Qt.CursorShape.PointingHandCursor if idx >= 0 else Qt.CursorShape.ArrowCursor)

    def mouseMoveEvent(self, e):
        self._hover_to(self._index_at(e.position().y()))

    def leaveEvent(self, e):
        self._hover_to(-1)

    def mousePressEvent(self, e):
        i = self._index_at(e.position().y())
        if i >= 0 and e.button() == Qt.MouseButton.LeftButton:
            self.set_current(i)

    def set_current(self, i, emit=True):
        if i == self.cur:
            return
        self.cur = i
        self._ianim.stop()
        self._ianim.setStartValue(self.ind_y)
        self._ianim.setEndValue(float(self.item_rect(i).top()))
        self._ianim.start()
        if emit:
            self.changed.emit(i)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        # логотип: плоский знак и название
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc(TXT))
        p.drawRoundedRect(QRectF(20, 24, 28, 28), 8, 8)
        draw_icon(p, "fix", 34, 38, qc(BG), 0.7)
        p.setPen(qc(TXT))
        p.setFont(QFont("Segoe UI", 11, QFont.Weight.Medium))
        p.drawText(QRectF(60, 24, 160, 28), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                   "Recovery Tool")

        # активный пункт: ступень поверхности и тонкая линия
        ir = QRectF(12, self.ind_y, self.width() - 24, self.ITEM_H)
        p.setPen(QPen(qc("#ffffff", HAIR), 1))
        p.setBrush(qc(RAISED))
        p.drawRoundedRect(ir.adjusted(0.5, 0.5, -0.5, -0.5), 8, 8)

        for i, (label, icon) in enumerate(self.ITEMS):
            r = self.item_rect(i)
            if self.hv[i] > 0 and i != self.cur:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc("#ffffff", int(12 * self.hv[i])))
                p.drawRoundedRect(r, 8, 8)
            sel = i == self.cur
            col = QColor(TXT) if sel else lerp_color(MUT, TXT, self.hv[i])
            draw_icon(p, icon, r.left() + 20, r.center().y(), col, 0.8)
            p.setPen(col)
            p.setFont(QFont("Segoe UI", 10))
            p.drawText(QRectF(r.left() + 44, r.top(), r.width() - 52, r.height()),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, label)


class LeftPanel(QWidget):
    def paintEvent(self, e):
        p = QPainter(self)
        p.fillRect(self.rect(), QBrush(qc(SIDE)))
        p.setPen(QPen(qc("#ffffff", HAIR), 1))
        p.drawLine(self.width() - 1, 0, self.width() - 1, self.height())


class BgWidget(QWidget):
    def paintEvent(self, e):
        QPainter(self).fillRect(self.rect(), QBrush(qc(BG)))


class FadeStack(QStackedWidget):
    def go(self, i):
        if i == self.currentIndex():
            return
        self.setCurrentIndex(i)
        fade_in(self.currentWidget(), 200)


class Worker(QThread):
    done = pyqtSignal(object)
    failed = pyqtSignal(str)
    progress = pyqtSignal(float, str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.done.emit(self.fn(self.progress.emit))
        except Exception as e:  # noqa: BLE001
            self.failed.emit(str(e))


class BarDelegate(QStyledItemDelegate):
    """Рисует тонкую полосу нагрузки под числом в ячейке."""

    def __init__(self, parent, max_fn):
        super().__init__(parent)
        self.max_fn = max_fn

    def paint(self, p, opt, idx):
        super().paint(p, opt, idx)
        try:
            v = float(idx.data(Qt.ItemDataRole.DisplayRole))
        except (TypeError, ValueError):
            return
        t = max(0.0, min(1.0, v / max(self.max_fn(), 1e-9)))
        r = opt.rect
        track = QRectF(r.left() + 8, r.bottom() - 6, r.width() - 16, 2)
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc("#ffffff", 16))
        p.drawRoundedRect(track, 1, 1)
        if track.width() * t >= 1:
            p.setBrush(qc(TXT, 190))
            p.drawRoundedRect(QRectF(track.left(), track.top(), track.width() * t, 2), 1, 1)
        p.restore()


# ------------------------------------------------------------------- помощники
def make_table(headers, row_h=36):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setDefaultSectionSize(row_h)
    t.setShowGrid(False)
    t.setAlternatingRowColors(False)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    t.setFrameShape(QFrame.Shape.NoFrame)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setHighlightSections(False)
    return t


def muted(text):
    lb = QLabel(text)
    lb.setObjectName("muted")
    lb.setWordWrap(True)
    return lb


def page_header(title, sub):
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(2)
    t = QLabel(title)
    t.setObjectName("h1")
    lay.addWidget(t)
    lay.addWidget(muted(sub))
    return w


def ask(parent, text, title="Подтверждение"):
    return QMessageBox.question(
        parent, title, text,
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes


def cell(text, color=None):
    it = QTableWidgetItem(str(text))
    it.setToolTip(str(text))
    if color:
        it.setForeground(QColor(color))
    return it


# ------------------------------------------------------------ вкладка: исправление


class FixTab(QWidget):
    def __init__(self):
        super().__init__()
        self.issues = []
        self.worker = None
        self.t0 = 0.0
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(16)
        root.addWidget(page_header(
            "Исправление реестра",
            "Безопасный поиск битых записей, перед правками создаётся копия .reg"))

        hero = QFrame()
        hero.setObjectName("card")
        hl = QHBoxLayout(hero)
        hl.setContentsMargins(24, 20, 24, 20)
        hl.setSpacing(24)
        self.ring = RingGauge()
        hl.addWidget(self.ring)

        col = QVBoxLayout()
        col.setSpacing(4)
        self.status = QLabel("Готов к проверке")
        self.status.setObjectName("h2")
        self.status_sub = muted("Проверяются автозагрузка, пути приложений и список программ")
        col.addStretch()
        col.addWidget(self.status)
        col.addWidget(self.status_sub)
        col.addSpacing(12)

        btns = QHBoxLayout()
        btns.setSpacing(10)
        self.scan_btn = AnimButton("Сканировать", "primary")
        self.fix_btn = AnimButton("Исправить выбранное", "ghost")
        self.fix_btn.setEnabled(False)
        self.import_btn = AnimButton("Импорт .reg", "ghost")
        for b in (self.scan_btn, self.fix_btn, self.import_btn):
            btns.addWidget(b)
        btns.addStretch()
        col.addLayout(btns)

        opts = QHBoxLayout()
        opts.setSpacing(18)
        self.all_cb = QCheckBox("Выбрать все")
        self.all_cb.setChecked(True)
        self.restore_cb = QCheckBox("Создать точку восстановления")
        opts.addWidget(self.all_cb)
        opts.addWidget(self.restore_cb)
        opts.addStretch()
        col.addSpacing(8)
        col.addLayout(opts)
        col.addStretch()
        hl.addLayout(col, 1)
        root.addWidget(hero)

        holder = QWidget()
        self.stack = QStackedLayout(holder)
        self.stack.setContentsMargins(0, 0, 0, 0)
        self.empty = QLabel("Нажмите «Сканировать», чтобы проверить реестр")
        self.empty.setObjectName("empty")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.table = make_table(["", "Тип", "Где", "Проблема"])
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 40)
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        h.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.stack.addWidget(self.empty)
        self.stack.addWidget(self.table)
        root.addWidget(holder, 1)

        self.scan_btn.clicked.connect(self.scan)
        self.fix_btn.clicked.connect(self.fix)
        self.import_btn.clicked.connect(self.import_reg)
        self.all_cb.toggled.connect(self.toggle_all)

    # --- служебное
    def _busy(self, on):
        self.scan_btn.setEnabled(not on)
        self.import_btn.setEnabled(not on)
        self.fix_btn.setEnabled(not on and bool(self.issues))

    def _on_progress(self, frac, label):
        self.ring.set_progress(frac)
        self.status_sub.setText(label + "…")

    def _failed(self, msg):
        self.ring.reset()
        self._busy(False)
        self.status.setText("Что-то пошло не так")
        self.status_sub.setText("Изменения не внесены")
        QMessageBox.critical(self, "Ошибка",
                             f"{msg}\n\nИзменения не внесены. Для записей HKLM нужны права администратора.")

    def toggle_all(self, on):
        state = Qt.CheckState.Checked if on else Qt.CheckState.Unchecked
        for r in range(self.table.rowCount()):
            self.table.item(r, 0).setCheckState(state)

    # --- сканирование
    def scan(self):
        if self.worker and self.worker.isRunning():
            return
        self._busy(True)
        self.ring.start_scan()
        self.status.setText("Идёт проверка…")
        self.status_sub.setText("Подготовка…")
        self.t0 = time.time()
        self.worker = Worker(scan_registry)
        self.worker.progress.connect(self._on_progress)
        self.worker.done.connect(self._scan_done)
        self.worker.failed.connect(self._failed)
        self.worker.start()

    def _scan_done(self, issues):
        self.ring.set_progress(1.0)
        delay = max(0, int((1.2 - (time.time() - self.t0)) * 1000))  # даём анимации доиграть
        QTimer.singleShot(delay, lambda: self._show_results(issues))

    def _show_results(self, issues):
        self.issues = issues
        self.table.setRowCount(len(issues))
        for r, i in enumerate(issues):
            chk = QTableWidgetItem()
            chk.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled
                         | Qt.ItemFlag.ItemIsSelectable)
            chk.setCheckState(Qt.CheckState.Checked if self.all_cb.isChecked()
                              else Qt.CheckState.Unchecked)
            self.table.setItem(r, 0, chk)
            self.table.setItem(r, 1, cell(i.category, SEC))
            self.table.setItem(r, 2, cell(i.where))
            self.table.setItem(r, 3, cell(i.reason))
        self.ring.finish(len(issues))
        if issues:
            n = len(issues)
            self.status.setText(f"Найдено {n} {plural(n, 'проблема', 'проблемы', 'проблем')}")
            self.status_sub.setText("Отметьте нужные пункты и нажмите «Исправить выбранное»")
            self.stack.setCurrentWidget(self.table)
        else:
            self.status.setText("Всё в порядке")
            self.status_sub.setText("Битых записей не обнаружено")
            self.empty.setText("Проблем не найдено, реестр в порядке")
            self.stack.setCurrentWidget(self.empty)
        self._busy(False)

    # --- исправление
    def fix(self):
        sel = [i for r, i in enumerate(self.issues)
               if self.table.item(r, 0).checkState() == Qt.CheckState.Checked]
        if not sel:
            self.status_sub.setText("Ничего не выбрано")
            return
        if not ask(self, f"Исправить выбранное: {len(sel)} шт.?\n\n"
                         f"Сначала будет сохранена копия .reg в\n{BACKUP_ROOT}"):
            return
        use_rp = self.restore_cb.isChecked()

        def job(progress):
            folder = backup_keys([(i.hive, i.path) for i in sel])
            progress(0.15, "Копия сохранена")
            restore_ok = None
            if use_rp:
                progress(0.2, "Создание точки восстановления")
                restore_ok = make_restore_point()
            errors = []
            for k, i in enumerate(sel):
                try:
                    if i.value is not None:
                        delete_value(i.hive, i.path, i.value)
                    else:
                        delete_tree(i.hive, i.path)
                except OSError as e:
                    errors.append(f"{i.where}: {e}")
                progress(0.3 + 0.7 * (k + 1) / len(sel), "Исправление")
            return folder, restore_ok, errors, len(sel)

        self._busy(True)
        self.ring.start_scan()
        self.status.setText("Исправление…")
        self.status_sub.setText("Создаётся резервная копия…")
        self.worker = Worker(job)
        self.worker.progress.connect(self._on_progress)
        self.worker.done.connect(self._fix_done)
        self.worker.failed.connect(self._failed)
        self.worker.start()

    def _fix_done(self, res):
        folder, restore_ok, errors, total = res
        self.ring.set_progress(1.0)
        msg = f"Исправлено: {total - len(errors)} из {total}.\nКопия: {folder}"
        if restore_ok is False:
            msg += "\nТочку восстановления создать не удалось."
        if errors:
            msg += "\n\nОшибки (возможно, нужны права администратора):\n" + "\n".join(errors[:8])
        QMessageBox.information(self, "Готово", msg)
        self.scan()

    def import_reg(self):
        f, _ = QFileDialog.getOpenFileName(self, "Выберите .reg для восстановления",
                                           BACKUP_ROOT, "Файлы реестра (*.reg)")
        if f and ask(self, f"Импортировать в реестр?\n{f}"):
            r = subprocess.run(["reg", "import", f], capture_output=True,
                               creationflags=CREATE_NO_WINDOW)
            if r.returncode == 0:
                QMessageBox.information(self, "Готово", "Копия восстановлена.")
                self.scan()
            else:
                QMessageBox.critical(self, "Ошибка", "Не удалось импортировать файл.")


# ------------------------------------------------------- вкладка: диспетчер задач
PROTECTED = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
             "winlogon.exe", "services.exe", "lsass.exe", "memcompression"}


class TaskTab(QWidget):
    def __init__(self):
        super().__init__()
        self.ncpu = psutil.cpu_count() or 1
        self.sysdrive = os.environ.get("SystemDrive", "C:") + "\\"
        self.last_io = psutil.disk_io_counters()
        self.last_t = time.time()
        self.tick = 0
        self.max_cpu = 10.0
        self.max_mem = 100.0
        psutil.cpu_percent(None)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)
        lay.addWidget(page_header("Диспетчер задач", "Нагрузка в реальном времени и список процессов"))

        cards = QHBoxLayout()
        cards.setSpacing(16)
        self.cpu_card = StatCard("Процессор", lambda v: f"{v:.0f}%")
        self.mem_card = StatCard("Память", lambda v: f"{v:.0f}%")
        self.disk_card = StatCard("Диск", lambda v: f"{v:.1f} МБ/с")
        for c in (self.cpu_card, self.mem_card, self.disk_card):
            c.setFixedHeight(96)
            cards.addWidget(c)
        lay.addLayout(cards)

        chart_card = QFrame()
        chart_card.setObjectName("card")
        cl = QVBoxLayout(chart_card)
        cl.setContentsMargins(20, 16, 20, 12)
        cl.setSpacing(8)
        head = QHBoxLayout()
        title = QLabel("Нагрузка за 60 секунд")
        title.setObjectName("sec")
        legend = QLabel(f'<span style="color:{TXT}">—</span> Процессор'
                        f'&nbsp;&nbsp;&nbsp;<span style="color:{MUT}">—</span> Память')
        legend.setObjectName("muted")
        head.addWidget(title)
        head.addStretch()
        head.addWidget(legend)
        cl.addLayout(head)
        self.chart = LineChart([(MUT, 1.5, False), (TXT, 2.0, True)])
        cl.addWidget(self.chart)
        lay.addWidget(chart_card)

        top = QHBoxLayout()
        top.setSpacing(12)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Поиск")
        self.kill_btn = AnimButton("Завершить процесс", "outline")
        top.addWidget(self.search, 1)
        top.addWidget(self.kill_btn)
        lay.addLayout(top)

        self.table = make_table(["Имя", "PID", "ЦП, %", "Память, МБ"], row_h=32)
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        h.setStretchLastSection(False)
        for c in (1, 2, 3):
            h.setSectionResizeMode(c, QHeaderView.ResizeMode.Interactive)
            self.table.setColumnWidth(c, 112)
        self.table.setItemDelegateForColumn(2, BarDelegate(self.table, lambda: self.max_cpu))
        self.table.setItemDelegateForColumn(3, BarDelegate(self.table, lambda: self.max_mem))
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(2, Qt.SortOrder.DescendingOrder)
        lay.addWidget(self.table, 1)

        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.on_tick)
        self.kill_btn.clicked.connect(self.kill)
        self.search.textChanged.connect(self.apply_filter)

    def showEvent(self, e):
        super().showEvent(e)
        self.tick = 0
        self.on_tick()
        self.timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self.timer.stop()

    def on_tick(self):
        self.update_stats()
        if self.tick % 2 == 0:
            self.refresh_processes()
        self.tick += 1

    def update_stats(self):
        cpu = psutil.cpu_percent(None)
        vm = psutil.virtual_memory()
        now = time.time()
        io = psutil.disk_io_counters()
        dt = max(now - self.last_t, 0.001)
        rd = wr = 0.0
        if io and self.last_io:
            rd = (io.read_bytes - self.last_io.read_bytes) / dt / 1048576
            wr = (io.write_bytes - self.last_io.write_bytes) / dt / 1048576
        self.last_io, self.last_t = io, now
        try:
            du = psutil.disk_usage(self.sysdrive).percent
        except OSError:
            du = 0
        self.cpu_card.update_value(cpu, f"{self.ncpu} логич. ядер")
        self.mem_card.update_value(vm.percent, f"{vm.used / 2**30:.1f} из {vm.total / 2**30:.1f} ГБ")
        self.disk_card.update_value(rd + wr, f"чтение {rd:.1f} · запись {wr:.1f} · занято {du:.0f}%")
        self.chart.push(vm.percent, cpu)

    def refresh_processes(self):
        rows = []
        for p in psutil.process_iter():
            try:
                if p.pid == 0:
                    continue
                with p.oneshot():
                    name = p.name()
                    c = p.cpu_percent(None) / self.ncpu
                    try:
                        mem = p.memory_info().rss / 1048576
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        mem = 0.0
                rows.append((name, p.pid, round(c, 1), round(mem, 1)))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        self.max_cpu = max(10.0, max((r[2] for r in rows), default=10.0))
        self.max_mem = max(100.0, max((r[3] for r in rows), default=100.0))

        keep = self.selected_pid()
        scroll = self.table.verticalScrollBar().value()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, val in enumerate(row):
                it = QTableWidgetItem()
                it.setData(Qt.ItemDataRole.DisplayRole, val)
                if c > 0:
                    it.setFont(mono(9))
                    it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.table.setItem(r, c, it)
        self.table.setSortingEnabled(True)
        if keep is not None:
            for r in range(self.table.rowCount()):
                if self.table.item(r, 1).data(Qt.ItemDataRole.DisplayRole) == keep:
                    self.table.selectRow(r)
                    break
        self.table.verticalScrollBar().setValue(scroll)
        self.apply_filter()

    def apply_filter(self):
        q = self.search.text().strip().lower()
        for r in range(self.table.rowCount()):
            name = self.table.item(r, 0).text().lower()
            self.table.setRowHidden(r, bool(q) and q not in name)

    def selected_pid(self):
        items = self.table.selectedItems()
        if not items:
            return None
        return self.table.item(items[0].row(), 1).data(Qt.ItemDataRole.DisplayRole)

    def kill(self):
        pid = self.selected_pid()
        if pid is None:
            return
        try:
            p = psutil.Process(pid)
            name = p.name()
            if name.lower() in PROTECTED:
                QMessageBox.warning(self, "Недоступно", f"{name} — критический системный процесс.")
                return
            if not ask(self, f"Завершить «{name}» (PID {pid})?\n"
                             "Несохранённые данные программы будут потеряны."):
                return
            p.terminate()
            try:
                p.wait(3)
            except psutil.TimeoutExpired:
                p.kill()
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied:
            QMessageBox.warning(self, "Нет доступа",
                                "Недостаточно прав. Запустите утилиту от имени администратора.")
        self.refresh_processes()


# -------------------------------------------------------- вкладка: редактор реестра
ROLE = Qt.ItemDataRole.UserRole


def fmt_data(typ, data):
    if typ == winreg.REG_BINARY and isinstance(data, (bytes, bytearray)):
        s = " ".join(f"{b:02x}" for b in data[:64])
        return s + (" …" if len(data) > 64 else "")
    if typ == winreg.REG_DWORD and isinstance(data, int):
        return f"0x{data:08x} ({data})"
    if typ == winreg.REG_QWORD and isinstance(data, int):
        return f"0x{data:016x} ({data})"
    if typ == winreg.REG_MULTI_SZ and isinstance(data, list):
        return "; ".join(data)
    return "" if data is None else str(data)


class RegEditTab(QWidget):
    def __init__(self):
        super().__init__()
        self.cur = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        lay.addWidget(page_header("Редактор реестра",
                                  "Для опытных пользователей, перед изменением ключ сохраняется в .reg"))
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.pathbox = QLineEdit()
        self.pathbox.setReadOnly(True)
        self.new_btn = AnimButton("Создать", "ghost")
        self.edit_btn = AnimButton("Изменить", "ghost")
        self.del_btn = AnimButton("Удалить", "danger")
        self.exp_btn = AnimButton("Экспорт .reg", "ghost")
        bar.addWidget(self.pathbox, 1)
        for b in (self.new_btn, self.edit_btn, self.del_btn, self.exp_btn):
            bar.addWidget(b)
        lay.addLayout(bar)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setFrameShape(QFrame.Shape.NoFrame)
        self.tree.setAnimated(True)
        self.table = make_table(["Имя", "Тип", "Данные"])
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setColumnWidth(0, 200)
        split.addWidget(self.tree)
        split.addWidget(self.table)
        split.setSizes([300, 560])
        lay.addWidget(split, 1)

        for hive in HIVES:
            it = QTreeWidgetItem([hive])
            it.setData(0, ROLE, (hive, ""))
            it.addChild(QTreeWidgetItem([""]))
            self.tree.addTopLevelItem(it)

        self.tree.itemExpanded.connect(self.populate)
        self.tree.currentItemChanged.connect(self.load_values)
        self.new_btn.clicked.connect(self.new_value)
        self.edit_btn.clicked.connect(self.edit_value)
        self.del_btn.clicked.connect(self.delete_selected)
        self.exp_btn.clicked.connect(self.export_key)
        self.table.doubleClicked.connect(self.edit_value)

    def populate(self, item):
        if item.childCount() == 1 and item.child(0).data(0, ROLE) is None:
            item.takeChildren()
            hive, path = item.data(0, ROLE)
            for sk in sorted(reg_subkeys(hive, path), key=str.lower):
                ch = QTreeWidgetItem([sk])
                ch.setData(0, ROLE, (hive, f"{path}\\{sk}" if path else sk))
                ch.addChild(QTreeWidgetItem([""]))
                item.addChild(ch)

    def load_values(self, item, _prev=None):
        self.table.setRowCount(0)
        if item is None:
            self.cur = None
            return
        self.cur = item.data(0, ROLE)
        hive, path = self.cur
        self.pathbox.setText(f"{hive}\\{path}" if path else hive)
        vals = reg_values(hive, path)
        self.table.setRowCount(len(vals))
        for r, (name, data, typ) in enumerate(vals):
            n = cell(name or DEFAULT_NAME)
            n.setData(ROLE, (name, typ, data))
            self.table.setItem(r, 0, n)
            self.table.setItem(r, 1, cell(TYPE_NAMES.get(typ, str(typ)), MUT))
            d = cell(fmt_data(typ, data))
            d.setFont(mono(9))
            self.table.setItem(r, 2, d)

    def _row(self):
        items = self.table.selectedItems()
        return items[0].row() if items else None

    def _guard(self):
        if not self.cur or not self.cur[1]:
            QMessageBox.information(self, "Выберите ключ", "Выберите раздел внутри куста.")
            return False
        return True

    def _backup(self):
        try:
            backup_keys([self.cur])
            return True
        except RuntimeError as e:
            QMessageBox.critical(self, "Копия не создана", f"{e}\n\nИзменение отменено.")
            return False

    def _write(self, name, typ, data):
        hive, path = self.cur
        try:
            with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_SET_VALUE | WOW) as k:
                winreg.SetValueEx(k, name, 0, typ, data)
        except OSError as e:
            QMessageBox.critical(self, "Ошибка записи", f"{e}\n\nВозможно, нужны права администратора.")
            return
        self.load_values(self.tree.currentItem())

    def _ask_data(self, typ, current=None):
        """Возвращает (ok, значение)."""
        if typ in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            s, ok = QInputDialog.getText(self, "Значение", "Данные:", text=str(current or ""))
            return ok, s
        if typ == winreg.REG_MULTI_SZ:
            s, ok = QInputDialog.getMultiLineText(self, "Значение", "Строки (по одной в строке):",
                                                  "\n".join(current or []))
            return ok, [x for x in s.splitlines() if x]
        if typ in (winreg.REG_DWORD, winreg.REG_QWORD):
            bits = 32 if typ == winreg.REG_DWORD else 64
            s, ok = QInputDialog.getText(self, "Значение", "Число (десятичное или 0x…):",
                                         text=str(current if current is not None else 0))
            if not ok:
                return False, None
            try:
                v = int(s.strip(), 0)
                if not 0 <= v < 2 ** bits:
                    raise ValueError
                return True, v
            except ValueError:
                QMessageBox.warning(self, "Ошибка", "Некорректное число.")
        return False, None

    def new_value(self):
        if not self._guard():
            return
        types = ["REG_SZ", "REG_EXPAND_SZ", "REG_DWORD", "REG_QWORD", "REG_MULTI_SZ"]
        t, ok = QInputDialog.getItem(self, "Новое значение", "Тип:", types, 0, False)
        if not ok:
            return
        name, ok = QInputDialog.getText(self, "Новое значение", "Имя:")
        if not ok:
            return
        typ = getattr(winreg, t)
        ok, data = self._ask_data(typ)
        if ok and self._backup():
            self._write(name, typ, data)

    def edit_value(self, *_):
        if not self._guard():
            return
        r = self._row()
        if r is None:
            return
        name, typ, data = self.table.item(r, 0).data(ROLE)
        if typ not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ, winreg.REG_DWORD,
                       winreg.REG_QWORD, winreg.REG_MULTI_SZ):
            QMessageBox.information(self, "Недоступно",
                                    "Редактирование этого типа данных не поддерживается.")
            return
        ok, new = self._ask_data(typ, data)
        if ok and self._backup():
            self._write(name, typ, new)

    def delete_selected(self):
        if not self._guard():
            return
        r = self._row()
        if r is None:
            return
        name = self.table.item(r, 0).data(ROLE)[0]
        if not ask(self, f"Удалить значение «{name or DEFAULT_NAME}»?"):
            return
        if not self._backup():
            return
        try:
            delete_value(*self.cur, name)
        except OSError as e:
            QMessageBox.critical(self, "Ошибка", f"{e}\n\nВозможно, нужны права администратора.")
        self.load_values(self.tree.currentItem())

    def export_key(self):
        if not self.cur:
            return
        hive, path = self.cur
        full = f"{hive}\\{path}" if path else hive
        f, _ = QFileDialog.getSaveFileName(self, "Экспорт ветки", "export.reg", "Файлы реестра (*.reg)")
        if f:
            r = subprocess.run(["reg", "export", full, f, "/y"], capture_output=True,
                               creationflags=CREATE_NO_WINDOW)
            if r.returncode != 0:
                QMessageBox.critical(self, "Ошибка", "Не удалось экспортировать ключ.")


# ------------------------------------------------------------ вкладка: автозагрузки
APPROVED = rf"Software\{CV}\Explorer\StartupApproved"


def startup_sources():
    appdata = os.environ.get("APPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", "")
    sub = r"Microsoft\Windows\Start Menu\Programs\Startup"
    return [
        # (подпись, куст, ключ Run, куст approved, ключ approved, папка)
        ("HKCU Run", "HKCU", RUN_KEYS[0][1], "HKCU", APPROVED + r"\Run", None),
        ("HKLM Run", "HKLM", RUN_KEYS[1][1], "HKLM", APPROVED + r"\Run", None),
        ("HKLM Run (32-бит)", "HKLM", RUN_KEYS[2][1], "HKLM", APPROVED + r"\Run32", None),
        ("Папка пользователя", None, None, "HKCU", APPROVED + r"\StartupFolder",
         os.path.join(appdata, sub)),
        ("Общая папка", None, None, "HKLM", APPROVED + r"\StartupFolder",
         os.path.join(progdata, sub)),
    ]


def is_enabled(ahive, apath, name):
    try:
        with winreg.OpenKey(HIVES[ahive], apath, 0, winreg.KEY_READ | WOW) as k:
            data, _ = winreg.QueryValueEx(k, name)
            return not (data and data[0] & 1)
    except OSError:
        return True


def set_enabled(ahive, apath, name, enabled):
    with winreg.CreateKeyEx(HIVES[ahive], apath, 0, winreg.KEY_SET_VALUE | WOW) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_BINARY,
                          bytes([2 if enabled else 3]) + bytes(11))


class StartupTab(QWidget):
    def __init__(self):
        super().__init__()
        self.entries = []
        self.missing = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)
        lay.addWidget(page_header(
            "Автозагрузка",
            "Запускаются вместе с Windows, отключение обратимо, записи не удаляются"))
        top = QHBoxLayout()
        top.setSpacing(10)
        self.refresh_btn = AnimButton("Обновить", "primary")
        self.open_btn = AnimButton("Показать файл", "ghost")
        top.addWidget(self.refresh_btn)
        top.addWidget(self.open_btn)
        top.addStretch()
        self.count_lbl = muted("")
        top.addWidget(self.count_lbl)
        lay.addLayout(top)

        self.table = make_table(["Имя", "Команда", "Источник", "Статус", ""], row_h=44)
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        h.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        h.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        h.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        h.setStretchLastSection(False)
        self.table.setColumnWidth(4, 76)
        lay.addWidget(self.table, 1)

        self.refresh_btn.clicked.connect(self.load)
        self.open_btn.clicked.connect(self.show_file)
        self.load()

    def load(self):
        self.entries = []
        for label, hive, run, ahive, apath, folder in startup_sources():
            if hive:
                for name, data, typ in reg_values(hive, run):
                    if isinstance(data, str):
                        self.entries.append((name, data, label, ahive, apath, name))
            elif folder and os.path.isdir(folder):
                for f in sorted(os.listdir(folder)):
                    if f.lower() != "desktop.ini":
                        self.entries.append((f, os.path.join(folder, f), label, ahive, apath, f))
        self.table.setRowCount(len(self.entries))
        self.missing = []
        for r, (name, cmd, label, ahive, apath, key) in enumerate(self.entries):
            on = is_enabled(ahive, apath, key)
            miss = missing_path(cmd) or (cmd if os.path.isabs(cmd) and not os.path.exists(cmd)
                                         and os.path.exists(cmd[:3]) else None)
            self.missing.append(bool(miss))
            for c, val in enumerate((name, cmd, label, "")):
                self.table.setItem(r, c, cell(val))
            self._apply_state(r, on)

            sw = ToggleSwitch(on)
            box = QWidget()
            bl = QHBoxLayout(box)
            bl.setContentsMargins(0, 0, 0, 0)
            bl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            bl.addWidget(sw)
            sw.toggled.connect(lambda state, r=r, sw=sw: self.on_toggle(r, sw, state))
            self.table.setCellWidget(r, 4, box)
        self.count_lbl.setText(f"Записей: {len(self.entries)}")

    def _apply_state(self, r, on):
        text = ("●  Включено" if on else "○  Отключено")
        if self.missing[r]:
            text += " · файл не найден"
        for c in range(4):
            it = self.table.item(r, c)
            if not it:
                continue
            if c == 3:
                it.setText(text)
                it.setToolTip(text)
            it.setForeground(QColor(TXT if on else MUT))

    def on_toggle(self, row, sw, state):
        _, _, _, ahive, apath, key = self.entries[row]
        try:
            set_enabled(ahive, apath, key, state)
        except OSError:
            sw.setChecked(not state)
            QMessageBox.warning(self, "Нет доступа",
                                "Недостаточно прав. Для записей HKLM запустите утилиту "
                                "от имени администратора.")
            return
        self._apply_state(row, state)

    def show_file(self):
        items = self.table.selectedItems()
        if not items:
            return
        e = self.entries[items[0].row()]
        p = (extract_path(e[1]) or e[1]).strip('"')
        if os.path.exists(p):
            subprocess.Popen(["explorer", "/select,", os.path.normpath(p)])
        else:
            QMessageBox.information(self, "Файл не найден", p)


# ----------------------------------------------------------------- главное окно
def set_dark_titlebar(win):
    try:
        hwnd = int(win.winId())
        val = ctypes.c_int(1)
        for attr in (20, 19):
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), 4) == 0:
                break
    except Exception:
        pass


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Recovery Tool")
        self.resize(1200, 800)
        self.setMinimumSize(1040, 700)
        self._styled = False

        root = BgWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        left = LeftPanel()
        left.setFixedWidth(240)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        self.sidebar = Sidebar()
        ll.addWidget(self.sidebar, 1)

        foot = QVBoxLayout()
        foot.setContentsMargins(16, 0, 16, 16)
        foot.setSpacing(8)
        admin = is_admin()
        dot = QLabel("●  Права администратора" if admin else "○  Ограниченный режим")
        dot.setObjectName("muted")
        foot.addWidget(dot)
        if not admin:
            btn = AnimButton("Запустить от администратора", "ghost")
            btn.clicked.connect(self.relaunch_admin)
            foot.addWidget(btn)
        ll.addLayout(foot)
        outer.addWidget(left)

        self.stack = FadeStack()
        self.stack.addWidget(self._wrap(FixTab()))
        self.stack.addWidget(self._wrap(TaskTab()))
        self.stack.addWidget(self._wrap(RegEditTab()))
        self.stack.addWidget(self._wrap(StartupTab()))
        outer.addWidget(self.stack, 1)
        self.sidebar.changed.connect(self.stack.go)

    @staticmethod
    def _wrap(page):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(32, 28, 32, 24)
        lay.addWidget(page)
        return w

    def showEvent(self, e):
        super().showEvent(e)
        if not self._styled:
            self._styled = True
            set_dark_titlebar(self)

    def relaunch_admin(self):
        params = " ".join(f'"{a}"' for a in sys.argv)
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        if ret > 32:
            QApplication.quit()


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    pal = QPalette()
    for role, col in ((QPalette.ColorRole.Window, CARD), (QPalette.ColorRole.WindowText, TXT),
                      (QPalette.ColorRole.Base, BG), (QPalette.ColorRole.AlternateBase, CARD),
                      (QPalette.ColorRole.Text, TXT), (QPalette.ColorRole.Button, RAISED),
                      (QPalette.ColorRole.ButtonText, TXT), (QPalette.ColorRole.Highlight, TXT),
                      (QPalette.ColorRole.HighlightedText, BG),
                      (QPalette.ColorRole.ToolTipBase, RAISED), (QPalette.ColorRole.ToolTipText, TXT)):
        pal.setColor(role, QColor(col))
    app.setPalette(pal)
    app.setFont(QFont("Segoe UI", 10))
    app.setStyleSheet(build_style(make_check_icon()))
    w = MainWindow()
    w.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
