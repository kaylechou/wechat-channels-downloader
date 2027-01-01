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
/* 捕获详情面板：封面框深底描边（占位图同底色），标题加粗放大，
   元信息与条数用次级浅蓝，避免与正文抢层级。 */
QLabel#detailCover {
    background: rgba(6, 22, 52, 0.65);
    border: 1px solid rgba(140, 200, 255, 0.35);
    border-radius: 10px;
    color: #8fb8dd;
}
QLabel#detailTitle { color: #ffffff; font-size: 15px; font-weight: bold; }
QLabel#detailMeta { color: #cfe9ff; }
QLabel#captureCount { color: #8fd8ff; }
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
/* 弹窗（真机白底白字修复）：本样式表设在 MainWindow 上，靠父子级联进
   以 this 为 parent 的 QMessageBox/QFileDialog，QLabel/PushButton 的
   浅色字会进去，但上面的背景只覆盖 QMainWindow/QWidget#central，
   弹窗底色仍是默认白，于是白字看不见。所有 QDialog 子类弹窗一律
   深蓝底 + 浅字；弹窗内控件逐个给深底，避免默认白底控件配浅字。
   QFileDialog 在 Windows/macOS 走原生对话框时不吃 QSS、用系统配色，
   本身可读；非原生（Qt 渲染）时走下面这套深蓝。 */
QDialog, QMessageBox, QFileDialog, QInputDialog, QProgressDialog,
QColorDialog, QFontDialog, QErrorMessage {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #071633, stop:0.55 #0a2450, stop:1 #0d3a6e);
    color: #eaf4ff;
    font-family: "Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", sans-serif;
    font-size: 13px;
}
QDialog QLabel, QMessageBox QLabel, QFileDialog QLabel {
    color: #eaf4ff;
    background: transparent;
}
/* QMessageBox 的详细文本区是 QTextEdit，默认白底，须单独压深。 */
QDialog QTextEdit, QMessageBox QTextEdit {
    background: rgba(4, 16, 40, 0.72);
    border: 1px solid rgba(140, 200, 255, 0.30);
    border-radius: 8px;
    color: #eaf4ff;
    selection-background-color: rgba(64, 170, 255, 0.55);
    selection-color: #ffffff;
    padding: 6px;
}
/* 弹窗按钮底色比主窗更实，保证白字对比度，不靠半透明叠白底。 */
QDialog QPushButton, QMessageBox QPushButton,
QDialogButtonBox QPushButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(45, 120, 215, 0.92), stop:1 rgba(20, 75, 165, 0.95));
    border: 1px solid rgba(150, 220, 255, 0.75);
    border-radius: 10px;
    padding: 7px 16px;
    min-width: 84px;
    color: #ffffff;
    font-weight: bold;
}
QDialog QPushButton:hover, QMessageBox QPushButton:hover,
QDialogButtonBox QPushButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(60, 140, 230, 0.95), stop:1 rgba(30, 95, 190, 0.95));
}
QDialog QPushButton:pressed, QMessageBox QPushButton:pressed,
QDialogButtonBox QPushButton:pressed { background: rgba(20, 70, 155, 0.95); }
QDialog QPushButton:default, QMessageBox QPushButton:default,
QDialogButtonBox QPushButton:default { border: 2px solid #8fd8ff; }
QDialog QPushButton:disabled, QMessageBox QPushButton:disabled,
QDialogButtonBox QPushButton:disabled {
    background: rgba(255, 255, 255, 0.10);
    border-color: rgba(160, 190, 220, 0.35);
    color: rgba(220, 235, 250, 0.50);
}
/* 文件框内部：侧栏/文件列表/表头默认白底，浅字会白底白字。 */
QDialog QAbstractItemView, QFileDialog QAbstractItemView,
QFileDialog QListView, QFileDialog QTreeView {
    background: rgba(6, 22, 52, 0.85);
    alternate-background-color: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(140, 200, 255, 0.30);
    color: #eaf4ff;
    selection-background-color: rgba(64, 170, 255, 0.50);
    selection-color: #ffffff;
}
QDialog QAbstractItemView::item:selected,
QFileDialog QAbstractItemView::item:selected {
    background: rgba(64, 170, 255, 0.50);
    color: #ffffff;
}
QDialog QAbstractItemView::item:hover,
QFileDialog QAbstractItemView::item:hover {
    background: rgba(64, 170, 255, 0.25);
    color: #ffffff;
}
QDialog QHeaderView::section, QFileDialog QHeaderView::section {
    background: rgba(20, 70, 140, 0.85);
    color: #bfe3ff;
}
/* 文件框工具栏按钮（后退/新建文件夹/视图切换等 QToolButton）。 */
QDialog QToolButton, QFileDialog QToolButton {
    background: rgba(40, 110, 220, 0.35);
    border: 1px solid rgba(150, 220, 255, 0.45);
    border-radius: 8px;
    padding: 4px 8px;
    color: #ffffff;
}
QDialog QToolButton:hover, QFileDialog QToolButton:hover {
    background: rgba(70, 150, 235, 0.55);
}
QDialog QToolButton:pressed, QDialog QToolButton:checked,
QFileDialog QToolButton:pressed, QFileDialog QToolButton:checked {
    background: rgba(25, 85, 180, 0.80);
}
QDialog QToolButton:disabled, QFileDialog QToolButton:disabled {
    background: rgba(255, 255, 255, 0.08);
    color: rgba(220, 235, 250, 0.45);
}
/* 弹窗内输入控件：全局规则已给深底，这里再压实一档并补选中/占位色。 */
QLineEdit { selection-color: #ffffff;
    placeholder-text-color: rgba(190, 220, 250, 0.55); }
QDialog QLineEdit, QFileDialog QLineEdit, QInputDialog QLineEdit {
    background: rgba(4, 16, 40, 0.78);
    border: 1px solid rgba(140, 200, 255, 0.45);
    border-radius: 8px;
    padding: 6px 8px;
    color: #eaf4ff;
    selection-background-color: rgba(64, 170, 255, 0.55);
    selection-color: #ffffff;
}
QDialog QComboBox, QFileDialog QComboBox {
    background: rgba(4, 16, 40, 0.78);
    border: 1px solid rgba(140, 200, 255, 0.45);
    border-radius: 8px;
    padding: 6px 8px;
    color: #eaf4ff;
    selection-background-color: rgba(64, 170, 255, 0.55);
    selection-color: #ffffff;
}
/* 下拉列表是独立弹出窗：底/字/选中/悬停都要齐，缺一就可能白底浅字。 */
QComboBox QAbstractItemView::item {
    min-height: 24px;
    padding: 2px 8px;
    color: #eaf4ff;
}
QComboBox QAbstractItemView::item:selected {
    background: rgba(64, 170, 255, 0.50);
    color: #ffffff;
}
QComboBox QAbstractItemView::item:hover {
    background: rgba(64, 170, 255, 0.25);
    color: #ffffff;
}
QDialog QCheckBox, QDialog QRadioButton {
    color: #eaf4ff;
    spacing: 6px;
    background: transparent;
}
QDialog QRadioButton::indicator {
    width: 16px; height: 16px;
    border: 1px solid rgba(150, 220, 255, 0.65);
    border-radius: 9px;
    background: rgba(6, 22, 52, 0.60);
}
QDialog QRadioButton::indicator:checked { background: #2fa8ff; }
QDialog QSpinBox, QDialog QDoubleSpinBox {
    background: rgba(4, 16, 40, 0.78);
    border: 1px solid rgba(140, 200, 255, 0.45);
    border-radius: 8px;
    padding: 4px 8px;
    color: #eaf4ff;
    selection-background-color: rgba(64, 170, 255, 0.55);
    selection-color: #ffffff;
}
QDialog QTabWidget::pane {
    background: rgba(6, 22, 52, 0.55);
    border: 1px solid rgba(140, 200, 255, 0.30);
    border-radius: 8px;
}
QDialog QTabBar::tab {
    background: rgba(20, 70, 140, 0.55);
    color: #bfe3ff;
    border: 1px solid rgba(140, 200, 255, 0.30);
    border-bottom: none;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    padding: 6px 14px;
}
QDialog QTabBar::tab:selected {
    background: rgba(40, 110, 220, 0.75);
    color: #ffffff;
}
QDialog QScrollArea { background: transparent; border: none; }
QProgressBar {
    background: rgba(4, 16, 40, 0.72);
    border: 1px solid rgba(140, 200, 255, 0.40);
    border-radius: 8px;
    color: #ffffff;
    text-align: center;
    min-height: 18px;
}
QProgressBar::chunk { background: #2fa8ff; border-radius: 7px; }
/* 右键菜单同样是弹出窗，默认白底会配上继承的浅字。 */
QMenu {
    background: #0b2a57;
    color: #eaf4ff;
    border: 1px solid rgba(150, 220, 255, 0.55);
    border-radius: 10px;
    padding: 6px;
}
QMenu::item { padding: 6px 24px 6px 12px; border-radius: 6px; }
QMenu::item:selected { background: rgba(64, 170, 255, 0.50); color: #ffffff; }
QMenu::item:disabled { color: rgba(220, 235, 250, 0.45); }
QMenu::separator {
    height: 1px;
    background: rgba(140, 200, 255, 0.30);
    margin: 5px 8px;
}
/* 菜单勾选项（清晰度/仅音频）的指示器：默认勾选标记在深底上看不清，
   选中给实心青块、未选给深底描边框。 */
QMenu::indicator {
    width: 14px; height: 14px;
    border: 1px solid rgba(150, 220, 255, 0.65);
    border-radius: 4px;
    background: rgba(6, 22, 52, 0.60);
}
QMenu::indicator:checked { background: #2fa8ff; }
QMenu::item:checked { color: #ffffff; font-weight: bold; }
/* 菜单栏：与 QMenu 同一套深蓝底浅字，选中/按下高亮，禁用变淡；
   不给样式会是系统浅底配继承的浅字，重蹈弹窗白底白字。 */
QMenuBar {
    background: rgba(4, 16, 40, 0.65);
    color: #eaf4ff;
    border-bottom: 1px solid rgba(140, 200, 255, 0.30);
    spacing: 4px;
    padding: 2px 6px;
}
QMenuBar::item {
    background: transparent;
    color: #eaf4ff;
    padding: 5px 12px;
    border-radius: 7px;
}
QMenuBar::item:selected {
    background: rgba(64, 170, 255, 0.50);
    color: #ffffff;
}
QMenuBar::item:pressed {
    background: rgba(30, 90, 190, 0.75);
    color: #ffffff;
}
QMenuBar::item:disabled { color: rgba(220, 235, 250, 0.45); }
)QSS");
    return sheet;
}

} // namespace wcd
