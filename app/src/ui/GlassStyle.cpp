#include "ui/GlassStyle.h"

namespace wcd {

QString glassStyleSheet()
{
    static const QString sheet = QString::fromUtf8(
// 液态玻璃深蓝 QSS：深蓝渐变底 + 半透明卡片 + 青色强调。
R"QSS(
QMainWindow, QWidget#central {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #071633, stop:0.55 #0a2450, stop:1 #0d3a6e);
    color: #eaf4ff;
    font-family: "Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", sans-serif;
    font-size: 13px;
}
QGroupBox {
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid rgba(140, 200, 255, 0.35);
    border-radius: 14px;
    margin-top: 12px;
    padding: 12px 10px 10px 10px;
    font-weight: bold;
    color: #bfe3ff;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 14px;
    padding: 0 6px;
    color: #8fd8ff;
}
QLabel { color: #eaf4ff; background: transparent; }
QLabel#statusValue { color: #cfe9ff; font-weight: normal; }
QPushButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(120, 210, 255, 0.38), stop:1 rgba(40, 110, 220, 0.38));
    border: 1px solid rgba(150, 220, 255, 0.65);
    border-radius: 10px;
    padding: 7px 14px;
    color: #ffffff;
    font-weight: bold;
}
QPushButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(150, 225, 255, 0.55), stop:1 rgba(60, 140, 240, 0.55));
}
QPushButton:pressed { background: rgba(30, 90, 190, 0.65); }
QPushButton:disabled {
    background: rgba(255, 255, 255, 0.08);
    border-color: rgba(160, 190, 220, 0.30);
    color: rgba(220, 235, 250, 0.45);
}
QPushButton#dangerButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(255, 150, 130, 0.40), stop:1 rgba(210, 70, 60, 0.40));
    border-color: rgba(255, 180, 160, 0.70);
}
QPushButton#dangerButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(255, 175, 155, 0.58), stop:1 rgba(230, 90, 75, 0.58));
}
QTableWidget {
    background: rgba(6, 22, 52, 0.55);
    alternate-background-color: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(140, 200, 255, 0.30);
    border-radius: 10px;
    gridline-color: rgba(140, 200, 255, 0.16);
    selection-background-color: rgba(64, 170, 255, 0.45);
    selection-color: #ffffff;
    color: #eaf4ff;
}
QHeaderView::section {
    background: rgba(20, 70, 140, 0.75);
    color: #bfe3ff;
    border: none;
    border-right: 1px solid rgba(140, 200, 255, 0.22);
    padding: 6px;
    font-weight: bold;
}
QLineEdit, QComboBox {
    background: rgba(6, 22, 52, 0.60);
    border: 1px solid rgba(140, 200, 255, 0.40);
    border-radius: 8px;
    padding: 6px 8px;
    color: #eaf4ff;
    selection-background-color: rgba(64, 170, 255, 0.55);
}
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView {
    background: #0b2a57;
    color: #eaf4ff;
    border: 1px solid rgba(140, 200, 255, 0.45);
    selection-background-color: rgba(64, 170, 255, 0.50);
}
QCheckBox { color: #eaf4ff; spacing: 6px; background: transparent; }
QCheckBox::indicator {
    width: 16px; height: 16px;
    border: 1px solid rgba(150, 220, 255, 0.65);
    border-radius: 5px;
    background: rgba(6, 22, 52, 0.60);
}
QCheckBox::indicator:checked { background: #2fa8ff; }
QPlainTextEdit {
    background: rgba(4, 16, 40, 0.72);
    border: 1px solid rgba(140, 200, 255, 0.30);
    border-radius: 10px;
    color: #c9ecff;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 12px;
    padding: 6px;
}
QSplitter::handle { background: rgba(140, 200, 255, 0.25); }
QScrollBar:vertical {
    background: rgba(255, 255, 255, 0.05);
    width: 10px; border-radius: 5px;
}
QScrollBar::handle:vertical {
    background: rgba(120, 200, 255, 0.45);
    border-radius: 5px; min-height: 30px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal {
    background: rgba(255, 255, 255, 0.05);
    height: 10px; border-radius: 5px;
}
QScrollBar::handle:horizontal {
    background: rgba(120, 200, 255, 0.45);
    border-radius: 5px; min-width: 30px;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QStatusBar { background: rgba(4, 16, 40, 0.65); color: #bfe3ff; }
QToolTip {
    background: #0b2a57;
    color: #eaf4ff;
    border: 1px solid rgba(150, 220, 255, 0.70);
    border-radius: 8px;
    padding: 6px 8px;
}
)QSS");
    return sheet;
}

} // namespace wcd
