// 微信视频号下载器 —— Qt6 Widgets 界面（单文件）
//
// 架构：界面启动时用 QProcess 拉起随包 Go 核心（canonical 布局：
// <程序目录>/wcd[.exe] 与界面同目录，ffmpeg/ 在其旁；core/wcd 仅作开发兜底，
// 开发时可用 WCD_CORE_PATH 指定），核心监听随机回环端口并在 stdout 打印
// WCD_READY 行报端口；界面生成的每次运行 token 经核心 stdin 传入
// （-token-stdin），不进命令行/环境变量/日志。界面关闭时先调
// /api/shutdown 还原系统代理再退出核心；界面异常退出时核心靠 stdin EOF
// 自行还原网络。开发联调也可设 WCD_PORT+WCD_TOKEN 附着到已运行的核心。
//
// 核心 API（字段名与核心 detect/api 统一，勿自创别名）：
//   GET  /api/health          版本 / FFmpeg / 代理状态
//   GET  /api/detect          wechat_found/wechat_version、render_path、
//                             proxy_running/proxy_addr/system_proxy_set、
//                             ca_exists/cert_trusted（存在≠已信任）
//   GET  /api/captures        duration_sec/quality_label/size_bytes
//   POST /api/download        {capture_id, mode, save_dir, quality}
//   GET  /api/tasks           error/out_files/output_path/speed_bps
//   POST /api/proxy/start     装证书信任+设系统代理+起代理，返回 proxy_addr
//   POST /api/proxy/stop      还原系统代理后停代理，失败如实报错
//   POST /api/diag            核心写真实诊断报告文件并返回 report
//   POST /api/cert/uninstall  还原网络+移除信任+删 CA，失败如实报错
//   GET  /api/update/check    含 beta；失败返回 ok:false，绝不冒充已是最新
//   POST /api/shutdown        还原网络后核心退出
//
// 只用 Qt6 Widgets / Network 标准 API；网络全部异步回调，不阻塞界面。
// 样式为液态玻璃深蓝 QSS（半透明 rgba + 渐变 + 圆角边框模拟玻璃质感）。

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QComboBox>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSplitter>
#include <QStatusBar>
#include <QString>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QUrl>
#include <QUuid>
#include <QVBoxLayout>
#include <QWidget>

#include <functional>
#include <initializer_list>
#include <utility>

namespace {

// 列表接口既可能直接返回 JSON 数组，也可能返回 {captures:[...]} 这类包装对象，两种都认。
QJsonArray extractArray(const QJsonDocument &doc, std::initializer_list<const char *> keys)
{
    if (doc.isArray())
        return doc.array();
    if (doc.isObject()) {
        const QJsonObject obj = doc.object();
        for (const char *key : keys) {
            const QJsonValue v = obj.value(QLatin1String(key));
            if (v.isArray())
                return v.toArray();
        }
        // 兜底：对象里第一个数组字段。
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            if (it.value().isArray())
                return it.value().toArray();
        }
    }
    return QJsonArray();
}

QString formatBytes(qint64 bytes)
{
    if (bytes <= 0)
        return QStringLiteral("—");
    const double kb = bytes / 1024.0;
    if (kb < 1024.0)
        return QString::number(kb, 'f', 1) + QStringLiteral(" KB");
    const double mb = kb / 1024.0;
    if (mb < 1024.0)
        return QString::number(mb, 'f', 1) + QStringLiteral(" MB");
    return QString::number(mb / 1024.0, 'f', 2) + QStringLiteral(" GB");
}

// 速度：核心给 speed_bps（字节/秒，0=未知）；未知时退回 progress_per_sec。
QString formatSpeed(const QJsonObject &item)
{
    const double bps = item.value(QStringLiteral("speed_bps")).toDouble();
    if (bps > 0)
        return formatBytes(static_cast<qint64>(bps)) + QStringLiteral("/s");
    const double rate = item.value(QStringLiteral("progress_per_sec")).toDouble();
    if (rate > 0)
        return QString::number(rate * 100.0, 'f', 1) + QStringLiteral("%/s");
    return QStringLiteral("—");
}

// 时长：核心可能给秒数（数字）也可能给现成字符串，两种都显示得出来。
QString formatDuration(const QJsonValue &v)
{
    if (v.isString() && !v.toString().trimmed().isEmpty())
        return v.toString().trimmed();
    if (v.isDouble() && v.toDouble() > 0) {
        const int total = static_cast<int>(v.toDouble());
        const int h = total / 3600;
        const int m = (total % 3600) / 60;
        const int s = total % 60;
        if (h > 0)
            return QStringLiteral("%1:%2:%3")
                .arg(h)
                .arg(m, 2, 10, QLatin1Char('0'))
                .arg(s, 2, 10, QLatin1Char('0'));
        return QStringLiteral("%1:%2").arg(m).arg(s, 2, 10, QLatin1Char('0'));
    }
    return QStringLiteral("—");
}

// 进度：0~1 小数或 0~100 整数都认。
QString formatProgress(const QJsonValue &v)
{
    if (v.isString() && !v.toString().trimmed().isEmpty())
        return v.toString().trimmed();
    if (v.isDouble()) {
        double p = v.toDouble();
        if (p >= 0.0 && p <= 1.0)
            p *= 100.0;
        return QString::number(p, 'f', 1) + QLatin1Char('%');
    }
    return QStringLiteral("—");
}

QString orDash(const QString &s)
{
    return s.trimmed().isEmpty() ? QStringLiteral("—") : s.trimmed();
}

// 液态玻璃深蓝 QSS：深蓝渐变底 + 半透明卡片 + 青色强调。
const char *kStyleSheet = R"QSS(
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
)QSS";

} // namespace

// 状态灯：一个圆点 + 一行值文字。
struct StatusItem {
    QLabel *dot = nullptr;
    QLabel *value = nullptr;
};

enum class LightState { Unknown, Ok, Warn, Error };

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;

private:
    // 网络回调：ok 表示 HTTP 成功且响应可解析；raw 为原始响应体（导出诊断用）。
    using JsonCallback =
        std::function<void(bool ok, const QJsonDocument &doc, const QByteArray &raw,
                           const QString &error)>;

    void buildUi();
    StatusItem makeStatusItem(QHBoxLayout *row, const QString &name, const QString &tip);
    QTableWidget *makeTable(const QStringList &headers, const QString &tip);
    QPushButton *makeButton(const QString &text, const QString &tip, bool danger = false);
    void setLight(const StatusItem &item, LightState state, const QString &text);
    void log(const QString &message);
    void saveSettings();

    void sendRequest(const QString &method, const QString &path, const QJsonObject &body,
                     JsonCallback callback, int timeoutMs = 10000);
    void getJson(const QString &path, JsonCallback callback, int timeoutMs = 10000);
    void postJson(const QString &path, const QJsonObject &body, JsonCallback callback,
                  int timeoutMs = 10000);

    // 核心进程生命周期：随包拉起 / 附着外部核心 / 关窗还原后退出。
    void launchCore();
    void onCoreReady();
    void onCoreOutput();
    void shutdownCoreAndClose();
    QString findCoreExecutable() const;

    void checkHealth(bool quiet);
    void runDetect();
    void refreshCaptures(bool quiet);
    void refreshTasks(bool quiet);
    void toggleCapture();
    void setCapturingUi(bool capturing);
    void downloadSelected(bool audioOnly);
    void uninstallCertAndRestoreNetwork();
    void exportDiag();
    void checkUpdates();
    QString selectedCaptureId() const;

    QNetworkAccessManager *m_nam = nullptr;
    QProcess *m_coreProcess = nullptr; // 随包核心子进程（附着模式为 nullptr）
    QString m_baseUrl;                 // 核心 ready 后才有值
    QString m_token;                   // 每次运行生成，经 stdin 传给核心，不落日志
    QString m_proxyAddr;
    QString m_coreStdoutBuffer; // WCD_READY 行可能分片到达，按行缓冲
    bool m_coreReady = false;
    bool m_coreExternal = false; // WCD_PORT+WCD_TOKEN 附着已运行核心（开发联调）
    bool m_closing = false;      // 关窗流程进行中（还原网络→退核心→真关）
    bool m_capturing = false;
    bool m_coreOnline = false;
    bool m_coreStateKnown = false; // 避免轮询失败时刷屏，只在状态变化时记日志

    StatusItem m_wechatStatus;
    StatusItem m_renderStatus;
    StatusItem m_proxyStatus;
    StatusItem m_certStatus;

    QPushButton *m_detectButton = nullptr;
    QPushButton *m_captureButton = nullptr;
    QPushButton *m_downloadButton = nullptr;
    QPushButton *m_audioButton = nullptr;
    QPushButton *m_uninstallButton = nullptr;
    QPushButton *m_diagButton = nullptr;
    QPushButton *m_updateButton = nullptr;

    QTableWidget *m_capturesTable = nullptr;
    QTableWidget *m_tasksTable = nullptr;

    QLineEdit *m_saveDirEdit = nullptr;
    QCheckBox *m_audioOnlyCheck = nullptr;
    QComboBox *m_qualityCombo = nullptr;

    QPlainTextEdit *m_logEdit = nullptr;
    QTimer *m_pollTimer = nullptr;
};

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_nam(new QNetworkAccessManager(this))
{
    setWindowTitle(QStringLiteral("微信视频号下载器 %1").arg(QCoreApplication::applicationVersion()));
    resize(1120, 780);
    setMinimumSize(900, 620);
    setStyleSheet(QString::fromUtf8(kStyleSheet));

    buildUi();

    // 恢复上次设置（保存目录 / 仅音频 / 清晰度）。默认保存目录与核心一致：
    // ~/Videos/视频号。
    QSettings settings;
    m_saveDirEdit->setText(settings.value(QStringLiteral("saveDir"),
                                          QDir::homePath() + QStringLiteral("/Videos/视频号"))
                               .toString());
    m_audioOnlyCheck->setChecked(settings.value(QStringLiteral("audioOnly"), false).toBool());
    const QString quality = settings.value(QStringLiteral("quality"), QStringLiteral("best")).toString();
    const int qualityIndex = m_qualityCombo->findData(quality);
    if (qualityIndex >= 0)
        m_qualityCombo->setCurrentIndex(qualityIndex);

    connect(m_saveDirEdit, &QLineEdit::editingFinished, this, [this] { saveSettings(); });
    connect(m_audioOnlyCheck, &QCheckBox::toggled, this, [this](bool) { saveSettings(); });
    connect(m_qualityCombo, &QComboBox::currentIndexChanged, this,
            [this](int) { saveSettings(); });

    // 捕获/任务列表每 2 秒轮询一次（核心 ready 后）；失败不刷屏，见 refresh*。
    m_pollTimer = new QTimer(this);
    m_pollTimer->setInterval(2000);
    connect(m_pollTimer, &QTimer::timeout, this, [this] {
        if (!m_coreReady || m_closing)
            return;
        refreshCaptures(true);
        refreshTasks(true);
    });
    m_pollTimer->start();

    // 开发联调：WCD_PORT+WCD_TOKEN 同时设置时附着已运行的核心，不拉起随包核心。
    bool portOk = false;
    const int envPort = QString::fromUtf8(qgetenv("WCD_PORT")).trimmed().toInt(&portOk);
    const QString envToken = QString::fromUtf8(qgetenv("WCD_TOKEN")).trimmed();
    if (portOk && envPort > 0 && !envToken.isEmpty()) {
        m_coreExternal = true;
        m_token = envToken;
        m_baseUrl = QStringLiteral("http://127.0.0.1:%1").arg(envPort);
        log(QStringLiteral("附着外部核心 %1（WCD_PORT/WCD_TOKEN 开发模式，不拉起随包核心）").arg(m_baseUrl));
        onCoreReady();
    } else {
        statusBar()->showMessage(QStringLiteral("正在启动本地核心…"));
        launchCore();
    }
}

MainWindow::~MainWindow()
{
    // 正常关窗走 closeEvent 的还原流程；这里只兜底杀掉残留子进程，
    // 核心侧靠 stdin EOF 还原系统代理。
    if (m_coreProcess && m_coreProcess->state() != QProcess::NotRunning) {
        m_coreProcess->closeWriteChannel();
        if (!m_coreProcess->waitForFinished(2000)) {
            m_coreProcess->terminate();
            if (!m_coreProcess->waitForFinished(1000))
                m_coreProcess->kill();
        }
    }
}

QString MainWindow::findCoreExecutable() const
{
    const QString envPath = QString::fromUtf8(qgetenv("WCD_CORE_PATH")).trimmed();
    if (!envPath.isEmpty())
        return envPath;
    const QString exeName =
#ifdef Q_OS_WIN
        QStringLiteral("wcd.exe");
#else
        QStringLiteral("wcd");
#endif
    const QString appDir = QCoreApplication::applicationDirPath();
    // Canonical 随包布局：核心与界面同目录（packaging/NSIS/verify_staging
    // 全链路口径，Mac 为 Contents/MacOS/wcd）。core/ 与 ../core 仅作开发
    // 构建兜底，正式包不得只放 core/。
    const QStringList candidates = {
        appDir + QLatin1Char('/') + exeName,
        appDir + QStringLiteral("/core/") + exeName,
        appDir + QStringLiteral("/../core/") + exeName,
    };
    for (const QString &cand : candidates) {
        if (QFileInfo::exists(cand))
            return QFileInfo(cand).absoluteFilePath();
    }
    return QString();
}

void MainWindow::launchCore()
{
    const QString coreExe = findCoreExecutable();
    if (coreExe.isEmpty()) {
        log(QStringLiteral("未找到随包核心（wcd），无法捕获/下载。请确认安装包完整，"
                           "或用 WCD_CORE_PATH 指定核心路径后重启。"));
        statusBar()->showMessage(QStringLiteral("未找到随包核心"));
        QMessageBox::critical(this, QStringLiteral("核心未找到"),
                              QStringLiteral("未在程序目录下找到随包核心 wcd。\n"
                                             "请确认安装包完整后重试。"));
        return;
    }
    // 每次运行生成随机 token，经 stdin 传给核心；不进命令行/环境/日志。
    m_token = QUuid::createUuid().toString(QUuid::WithoutBraces).remove(QLatin1Char('-')) +
              QUuid::createUuid().toString(QUuid::WithoutBraces).remove(QLatin1Char('-'));

    m_coreProcess = new QProcess(this);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.remove(QStringLiteral("WCD_TOKEN")); // token 只走 stdin
    const QString appDir = QCoreApplication::applicationDirPath();
    // 数据目录：便携版（程序目录有 portable.txt 标记）用同目录 data/；
    // 安装版用核心默认 ~/.wcd（与 NSIS 卸载钩子 cleanup 查找位置一致）。
    if (QFileInfo::exists(appDir + QStringLiteral("/portable.txt")))
        env.insert(QStringLiteral("WCD_DATA_DIR"), appDir + QStringLiteral("/data"));
#ifdef Q_OS_WIN
    const QString ffmpegName = QStringLiteral("ffmpeg.exe");
#else
    const QString ffmpegName = QStringLiteral("ffmpeg");
#endif
    const QString ffmpegPath = appDir + QStringLiteral("/ffmpeg/") + ffmpegName;
    if (QFileInfo::exists(ffmpegPath))
        env.insert(QStringLiteral("WCD_FFMPEG_PATH"), QFileInfo(ffmpegPath).absoluteFilePath());
    m_coreProcess->setProcessEnvironment(env);
    m_coreProcess->setWorkingDirectory(QFileInfo(coreExe).absolutePath());

    connect(m_coreProcess, &QProcess::readyReadStandardOutput, this,
            [this] { onCoreOutput(); });
    connect(m_coreProcess, &QProcess::readyReadStandardError, this, [this] {
        const QString text = QString::fromUtf8(m_coreProcess->readAllStandardError());
        for (const QString &line : text.split(QLatin1Char('\n'), Qt::SkipEmptyParts))
            log(QStringLiteral("核心：%1").arg(line.trimmed()));
    });
    connect(m_coreProcess, &QProcess::finished, this,
            [this](int exitCode, QProcess::ExitStatus status) {
                const bool wasReady = m_coreReady;
                m_coreReady = false;
                m_coreOnline = false;
                setCapturingUi(false);
                if (!m_closing) {
                    log(QStringLiteral("本地核心已退出（退出码 %1%2）。点「一键检测」可重新拉起；"
                                       "若系统代理未还原，请手动检查系统代理设置。")
                            .arg(exitCode)
                            .arg(status == QProcess::CrashExit ? QStringLiteral("，异常退出")
                                                               : QString()));
                    statusBar()->showMessage(QStringLiteral("本地核心已退出"));
                    if (wasReady) {
                        // 状态灯置未知，不假装仍在捕获（核心已不在，detect 调不通）
                        setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("核心已退出"));
                        setLight(m_certStatus, LightState::Unknown, QStringLiteral("未知"));
                    }
                }
            });
    connect(m_coreProcess, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
        if (!m_closing)
            log(QStringLiteral("核心进程错误：%1").arg(m_coreProcess->errorString()));
    });

    log(QStringLiteral("正在启动随包核心…"));
    m_coreProcess->start(coreExe, {QStringLiteral("serve"), QStringLiteral("-port"),
                                   QStringLiteral("0"), QStringLiteral("-token-stdin"),
                                   QStringLiteral("-out"), m_saveDirEdit->text().trimmed()});
    if (!m_coreProcess->waitForStarted(5000)) {
        log(QStringLiteral("核心启动失败：%1").arg(m_coreProcess->errorString()));
        statusBar()->showMessage(QStringLiteral("核心启动失败"));
        return;
    }
    m_coreProcess->write(m_token.toUtf8() + '\n');
    // 不关闭 stdin：保持管道打开，界面异常退出时核心靠 EOF 还原网络。
    QTimer::singleShot(10000, this, [this] {
        if (!m_coreReady && !m_closing && m_coreProcess &&
            m_coreProcess->state() == QProcess::Running) {
            log(QStringLiteral("核心 10 秒内未就绪（未收到 WCD_READY），请看上方核心日志。"));
            statusBar()->showMessage(QStringLiteral("核心未就绪"));
        }
    });
}

void MainWindow::onCoreOutput()
{
    m_coreStdoutBuffer += QString::fromUtf8(m_coreProcess->readAllStandardOutput());
    QStringList lines;
    int nl = -1;
    while ((nl = m_coreStdoutBuffer.indexOf(QLatin1Char('\n'))) >= 0) {
        lines << m_coreStdoutBuffer.left(nl);
        m_coreStdoutBuffer.remove(0, nl + 1);
    }
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.startsWith(QStringLiteral("WCD_READY"))) {
            // WCD_READY api=http://127.0.0.1:PORT version=X out=DIR（无 token）
            for (const QString &part : line.split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
                if (part.startsWith(QStringLiteral("api=")))
                    m_baseUrl = part.mid(4);
            }
            if (!m_baseUrl.isEmpty() && !m_coreReady) {
                log(QStringLiteral("本地核心已就绪（%1）。").arg(m_baseUrl));
                onCoreReady();
            }
        } else if (!line.isEmpty()) {
            log(QStringLiteral("核心：%1").arg(line));
        }
    }
}

void MainWindow::onCoreReady()
{
    m_coreReady = true;
    statusBar()->showMessage(QStringLiteral("本地核心已连接（%1）").arg(m_baseUrl));
    checkHealth(false);
    runDetect();
    refreshCaptures(true);
    refreshTasks(true);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    saveSettings(); // 关窗兜底保存设置
    if (m_closing || m_coreExternal || !m_coreProcess ||
        m_coreProcess->state() == QProcess::NotRunning) {
        event->accept();
        return;
    }
    if (!m_coreReady) {
        // 核心还没就绪、捕获不可能已开始：直接结束子进程即可
        // （核心见 stdin EOF 会自行还原残留代理）。
        event->ignore();
        m_closing = true;
        shutdownCoreAndClose();
        return;
    }
    // 先还原系统代理再退核心，避免停服后系统代理指向死端口断网。
    event->ignore();
    m_closing = true;
    statusBar()->showMessage(QStringLiteral("正在还原系统代理并退出核心…"));
    log(QStringLiteral("关闭窗口：先还原系统代理，再退出核心…"));
    postJson(QStringLiteral("/api/shutdown"), QJsonObject(),
             [this](bool ok, const QJsonDocument &, const QByteArray &, const QString &error) {
                 if (ok) {
                     shutdownCoreAndClose();
                     return;
                 }
                 const auto answer = QMessageBox::warning(
                     this, QStringLiteral("还原网络失败"),
                     QStringLiteral("还原系统代理失败：%1\n\n"
                                    "强行退出可能让系统代理指向已停止的端口、导致断网，"
                                    "需手动在系统设置里关闭/改回代理。\n确定强行退出吗？")
                         .arg(error),
                     QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
                 if (answer == QMessageBox::Yes) {
                     shutdownCoreAndClose();
                 } else {
                     m_closing = false;
                     statusBar()->showMessage(QStringLiteral("已取消关闭，请先处理代理还原"));
                 }
             },
             30000);
    // 兜底：核心无响应时 8 秒后强制结束子进程并关窗。
    QTimer::singleShot(8000, this, [this] {
        if (m_closing)
            shutdownCoreAndClose();
    });
}

void MainWindow::shutdownCoreAndClose()
{
    if (m_coreProcess && m_coreProcess->state() != QProcess::NotRunning) {
        m_coreProcess->closeWriteChannel(); // 核心见 EOF 会自行还原（双保险）
        if (!m_coreProcess->waitForFinished(3000)) {
            m_coreProcess->terminate();
            if (!m_coreProcess->waitForFinished(1000))
                m_coreProcess->kill();
        }
    }
    m_coreReady = false;
    close(); // m_closing 仍为 true，closeEvent 直接放行
}

void MainWindow::buildUi()
{
    auto *central = new QWidget(this);
    central->setObjectName(QStringLiteral("central"));
    setCentralWidget(central);
    auto *root = new QVBoxLayout(central);
    root->setContentsMargins(14, 12, 14, 12);
    root->setSpacing(10);

    // ---- 状态灯区：微信版本 / 渲染路径 / 代理 / 证书 ----
    auto *statusBox = new QGroupBox(QStringLiteral("状态"), central);
    statusBox->setToolTip(QStringLiteral("❓ 四盏灯分别表示微信版本、渲染路径、代理与证书是否就绪；点「一键检测」刷新。"));
    auto *statusRow = new QHBoxLayout(statusBox);
    statusRow->setSpacing(18);
    m_wechatStatus = makeStatusItem(
        statusRow, QStringLiteral("微信版本"),
        QStringLiteral("❓ 本机微信的版本号；检测不到时请确认微信已安装并登录。"));
    m_renderStatus = makeStatusItem(
        statusRow, QStringLiteral("渲染路径"),
        QStringLiteral("❓ 视频号页面的渲染方式；若显示 LiteApp，可能捕获不到视频，需要按诊断建议处理。"));
    m_proxyStatus = makeStatusItem(
        statusRow, QStringLiteral("代理"),
        QStringLiteral("❓ 本地捕获代理是否在运行；开始捕获后变绿，停止或还原网络后熄灭。"));
    m_certStatus = makeStatusItem(
        statusRow, QStringLiteral("证书"),
        QStringLiteral("❓ 捕获用的本地证书是否已安装并受信任；不用时可用「卸载证书并还原网络」清掉。"));
    statusRow->addStretch(1);
    root->addWidget(statusBox);

    // ---- 操作按钮行 ----
    auto *buttonRow = new QHBoxLayout();
    buttonRow->setSpacing(8);
    m_detectButton = makeButton(
        QStringLiteral("一键检测"),
        QStringLiteral("❓ 检测核心、微信版本、渲染路径、代理与证书状态，并刷新上方四盏状态灯。"));
    m_captureButton = makeButton(
        QStringLiteral("开始捕获"),
        QStringLiteral("❓ 开始捕获会安装证书信任并把系统代理指向本地代理（地址见日志/状态灯），然后在微信里播放视频号；停止会还原系统代理。"));
    m_downloadButton = makeButton(
        QStringLiteral("下载选中"),
        QStringLiteral("❓ 下载左侧列表中选中的视频（按下方设置：保存目录、清晰度，以及是否仅音频）。也可双击某一行直接下载。"));
    m_audioButton = makeButton(
        QStringLiteral("仅音频"),
        QStringLiteral("❓ 只下载选中视频的音频（提取为音频文件），不保存画面。"));
    m_uninstallButton = makeButton(
        QStringLiteral("卸载证书并还原网络"),
        QStringLiteral("❓ 停止代理、还原系统网络设置并卸载捕获证书；不用本工具时建议执行，避免影响正常上网。"),
        true);
    m_diagButton = makeButton(
        QStringLiteral("导出诊断"),
        QStringLiteral("❓ 核心生成诊断报告文件（不含账号/Cookie/媒体地址），并让你另存一份；捕获不到、下载失败时发给维护者排查。"));
    m_updateButton = makeButton(
        QStringLiteral("检查更新（含FFmpeg更新）"),
        QStringLiteral("❓ 检查本工具与随包 FFmpeg 是否有新版本；有更新时会在弹窗与日志里说明。"));
    buttonRow->addWidget(m_detectButton);
    buttonRow->addWidget(m_captureButton);
    buttonRow->addWidget(m_downloadButton);
    buttonRow->addWidget(m_audioButton);
    buttonRow->addStretch(1);
    buttonRow->addWidget(m_diagButton);
    buttonRow->addWidget(m_updateButton);
    buttonRow->addWidget(m_uninstallButton);
    root->addLayout(buttonRow);

    connect(m_detectButton, &QPushButton::clicked, this, [this] {
        if (!m_coreReady && !m_coreExternal &&
            (!m_coreProcess || m_coreProcess->state() == QProcess::NotRunning)) {
            launchCore(); // 核心已退出时一键检测先重新拉起
            return;
        }
        checkHealth(false);
        runDetect();
        refreshCaptures(false);
        refreshTasks(false);
    });
    connect(m_captureButton, &QPushButton::clicked, this, [this] { toggleCapture(); });
    connect(m_downloadButton, &QPushButton::clicked, this,
            [this] { downloadSelected(m_audioOnlyCheck->isChecked()); });
    connect(m_audioButton, &QPushButton::clicked, this, [this] { downloadSelected(true); });
    connect(m_uninstallButton, &QPushButton::clicked, this,
            [this] { uninstallCertAndRestoreNetwork(); });
    connect(m_diagButton, &QPushButton::clicked, this, [this] { exportDiag(); });
    connect(m_updateButton, &QPushButton::clicked, this, [this] { checkUpdates(); });

    // ---- 捕获列表 + 下载任务列表 ----
    auto *splitter = new QSplitter(Qt::Horizontal, central);
    splitter->setToolTip(QStringLiteral("❓ 左边是捕获到的视频，右边是下载任务；中间分隔条可拖动调整宽度。"));

    auto *capturesBox = new QGroupBox(QStringLiteral("捕获到的视频"), splitter);
    auto *capturesLayout = new QVBoxLayout(capturesBox);
    m_capturesTable = makeTable(
        {QStringLiteral("ID"), QStringLiteral("标题"), QStringLiteral("作者"),
         QStringLiteral("时长"), QStringLiteral("清晰度"), QStringLiteral("大小"),
         QStringLiteral("捕获时间")},
        QStringLiteral("❓ 开始捕获后在微信里播放的视频号视频会出现在这里；选中一行后点「下载选中」或「仅音频」，双击直接下载。"));
    capturesLayout->addWidget(m_capturesTable);
    connect(m_capturesTable, &QTableWidget::cellDoubleClicked, this,
            [this](int, int) { downloadSelected(m_audioOnlyCheck->isChecked()); });

    auto *tasksBox = new QGroupBox(QStringLiteral("下载任务"), splitter);
    auto *tasksLayout = new QVBoxLayout(tasksBox);
    m_tasksTable = makeTable(
        {QStringLiteral("ID"), QStringLiteral("标题"), QStringLiteral("模式"),
         QStringLiteral("进度"), QStringLiteral("状态"), QStringLiteral("速度"),
         QStringLiteral("产物 / 失败原因")},
        QStringLiteral("❓ 每个下载任务的进度、速度与状态；完成后显示产物路径，失败显示原因（悬停看全文）。"));
    tasksLayout->addWidget(m_tasksTable);

    splitter->addWidget(capturesBox);
    splitter->addWidget(tasksBox);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    root->addWidget(splitter, 1);

    // ---- 设置：保存目录 / 仅音频 / 清晰度 ----
    auto *settingsBox = new QGroupBox(QStringLiteral("设置"), central);
    settingsBox->setToolTip(QStringLiteral("❓ 下载相关的设置，改动会自动保存，下次打开仍生效。"));
    auto *settingsRow = new QHBoxLayout(settingsBox);
    settingsRow->setSpacing(10);

    auto *saveDirLabel = new QLabel(QStringLiteral("保存目录"), settingsBox);
    saveDirLabel->setToolTip(QStringLiteral("❓ 下载好的视频/音频存放的文件夹。"));
    m_saveDirEdit = new QLineEdit(settingsBox);
    m_saveDirEdit->setToolTip(QStringLiteral("❓ 下载好的视频/音频存放的文件夹，可直接输入路径或点「浏览…」选择。"));
    m_saveDirEdit->setPlaceholderText(QStringLiteral("例如 D:/Videos 或 ~/Videos"));
    auto *browseButton = makeButton(QStringLiteral("浏览…"),
                                    QStringLiteral("❓ 打开文件夹选择框，挑一个保存目录。"));
    connect(browseButton, &QPushButton::clicked, this, [this] {
        const QString dir = QFileDialog::getExistingDirectory(
            this, QStringLiteral("选择保存目录"), m_saveDirEdit->text());
        if (!dir.isEmpty()) {
            m_saveDirEdit->setText(dir);
            saveSettings();
            log(QStringLiteral("保存目录已设为 %1").arg(dir));
        }
    });

    m_audioOnlyCheck = new QCheckBox(QStringLiteral("仅音频"), settingsBox);
    m_audioOnlyCheck->setToolTip(
        QStringLiteral("❓ 勾选后「下载选中」也只下音频；不勾选则下载完整视频。单独的「仅音频」按钮不受此项影响，永远只下音频。"));

    auto *qualityLabel = new QLabel(QStringLiteral("清晰度"), settingsBox);
    qualityLabel->setToolTip(QStringLiteral("❓ 优先下载的清晰度；源视频没有该档位时核心会自动选最接近的一档。"));
    m_qualityCombo = new QComboBox(settingsBox);
    m_qualityCombo->setToolTip(QStringLiteral("❓ 优先下载的清晰度；源视频没有该档位时核心会自动选最接近的一档。"));
    m_qualityCombo->addItem(QStringLiteral("最高可用"), QStringLiteral("best"));
    m_qualityCombo->addItem(QStringLiteral("1080p"), QStringLiteral("1080p"));
    m_qualityCombo->addItem(QStringLiteral("720p"), QStringLiteral("720p"));
    m_qualityCombo->addItem(QStringLiteral("480p"), QStringLiteral("480p"));
    m_qualityCombo->addItem(QStringLiteral("360p"), QStringLiteral("360p"));

    settingsRow->addWidget(saveDirLabel);
    settingsRow->addWidget(m_saveDirEdit, 1);
    settingsRow->addWidget(browseButton);
    settingsRow->addWidget(m_audioOnlyCheck);
    settingsRow->addWidget(qualityLabel);
    settingsRow->addWidget(m_qualityCombo);
    root->addWidget(settingsBox);

    // ---- 日志区 ----
    auto *logBox = new QGroupBox(QStringLiteral("日志"), central);
    auto *logLayout = new QVBoxLayout(logBox);
    m_logEdit = new QPlainTextEdit(logBox);
    m_logEdit->setReadOnly(true);
    m_logEdit->setMaximumBlockCount(2000); // 防止长时间运行把内存吃满
    m_logEdit->setToolTip(
        QStringLiteral("❓ 操作与核心返回的记录；出问题时先看这里最后几行，再配合「导出诊断」排查。"));
    logLayout->addWidget(m_logEdit);
    root->addWidget(logBox);
    root->setStretchFactor(logBox, 0);
    m_logEdit->setFixedHeight(130);
}

StatusItem MainWindow::makeStatusItem(QHBoxLayout *row, const QString &name, const QString &tip)
{
    auto *dot = new QLabel(QStringLiteral("●"), this);
    dot->setToolTip(tip);
    auto *nameLabel = new QLabel(name, this);
    nameLabel->setToolTip(tip);
    auto *value = new QLabel(QStringLiteral("未检测"), this);
    value->setObjectName(QStringLiteral("statusValue"));
    value->setToolTip(tip);
    row->addWidget(dot);
    row->addWidget(nameLabel);
    row->addWidget(value);
    StatusItem item;
    item.dot = dot;
    item.value = value;
    setLight(item, LightState::Unknown, QStringLiteral("未检测"));
    return item;
}

QTableWidget *MainWindow::makeTable(const QStringList &headers, const QString &tip)
{
    auto *table = new QTableWidget(0, headers.size(), this);
    table->setHorizontalHeaderLabels(headers);
    table->setToolTip(tip);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    table->verticalHeader()->setVisible(false);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    table->horizontalHeader()->setToolTip(tip);
    return table;
}

QPushButton *MainWindow::makeButton(const QString &text, const QString &tip, bool danger)
{
    auto *button = new QPushButton(text, this);
    button->setToolTip(tip);
    button->setCursor(Qt::PointingHandCursor);
    if (danger)
        button->setObjectName(QStringLiteral("dangerButton"));
    return button;
}

void MainWindow::setLight(const StatusItem &item, LightState state, const QString &text)
{
    QString color;
    switch (state) {
    case LightState::Ok:
        color = QStringLiteral("#35e08a");
        break;
    case LightState::Warn:
        color = QStringLiteral("#ffc857");
        break;
    case LightState::Error:
        color = QStringLiteral("#ff6b5e");
        break;
    case LightState::Unknown:
    default:
        color = QStringLiteral("#7d93ad");
        break;
    }
    if (item.dot)
        item.dot->setStyleSheet(
            QStringLiteral("color: %1; font-size: 16px; background: transparent;").arg(color));
    if (item.value)
        item.value->setText(text);
}

void MainWindow::log(const QString &message)
{
    const QString line = QStringLiteral("[%1] %2")
                             .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")),
                                  message);
    if (m_logEdit)
        m_logEdit->appendPlainText(line);
}

void MainWindow::saveSettings()
{
    QSettings settings;
    settings.setValue(QStringLiteral("saveDir"), m_saveDirEdit->text().trimmed());
    settings.setValue(QStringLiteral("audioOnly"), m_audioOnlyCheck->isChecked());
    settings.setValue(QStringLiteral("quality"), m_qualityCombo->currentData().toString());
}

// ---- 网络层：全部异步，回调在主线程执行，可直接改界面 ----

void MainWindow::sendRequest(const QString &method, const QString &path, const QJsonObject &body,
                             JsonCallback callback, int timeoutMs)
{
    if (!m_coreReady || m_baseUrl.isEmpty()) {
        QTimer::singleShot(0, this, [callback = std::move(callback)] {
            callback(false, QJsonDocument(), QByteArray(),
                     QStringLiteral("本地核心尚未就绪"));
        });
        return;
    }
    QNetworkRequest request(QUrl(m_baseUrl + path));
    request.setTransferTimeout(timeoutMs);
    if (!m_token.isEmpty())
        request.setRawHeader("X-Token", m_token.toUtf8());

    QNetworkReply *reply = nullptr;
    if (method == QStringLiteral("POST")) {
        request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        reply = m_nam->post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));
    } else {
        reply = m_nam->get(request);
    }

    connect(reply, &QNetworkReply::finished, this, [reply, callback = std::move(callback)] {
        const QByteArray raw = reply->readAll();
        const int httpStatus =
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QNetworkReply::NetworkError netError = reply->error();
        const QString netErrorText = reply->errorString();
        reply->deleteLater();

        if (netError != QNetworkReply::NoError) {
            // 核心错误响应是 JSON {ok:false,error:...}，把原因提取出来显示，
            // 不要只报 HTTP 状态码把真实失败原因吞掉。
            QString error;
            const QJsonDocument errDoc = QJsonDocument::fromJson(raw);
            if (errDoc.isObject())
                error = errDoc.object().value(QStringLiteral("error")).toString().trimmed();
            if (error.isEmpty()) {
                error = netErrorText;
                if (httpStatus > 0)
                    error = QStringLiteral("HTTP %1：%2").arg(httpStatus).arg(netErrorText);
            }
            callback(false, errDoc, raw, error);
            return;
        }
        if (raw.trimmed().isEmpty()) {
            callback(true, QJsonDocument(QJsonObject()), raw, QString());
            return;
        }
        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(raw, &parseError);
        if (parseError.error != QJsonParseError::NoError) {
            callback(false, QJsonDocument(), raw,
                     QStringLiteral("核心返回的不是合法 JSON（%1）").arg(parseError.errorString()));
            return;
        }
        callback(true, doc, raw, QString());
    });
}

void MainWindow::getJson(const QString &path, JsonCallback callback, int timeoutMs)
{
    sendRequest(QStringLiteral("GET"), path, QJsonObject(), std::move(callback), timeoutMs);
}

void MainWindow::postJson(const QString &path, const QJsonObject &body, JsonCallback callback,
                          int timeoutMs)
{
    sendRequest(QStringLiteral("POST"), path, body, std::move(callback), timeoutMs);
}

// ---- 核心状态 ----

void MainWindow::checkHealth(bool quiet)
{
    getJson(QStringLiteral("/api/health"),
            [this, quiet](bool ok, const QJsonDocument &doc, const QByteArray &,
                          const QString &error) {
                if (!ok) {
                    if (!quiet || !m_coreStateKnown || m_coreOnline)
                        log(QStringLiteral("连不上本地核心（%1）：%2。点「一键检测」可重新拉起核心。")
                                .arg(m_baseUrl, error));
                    m_coreOnline = false;
                    m_coreStateKnown = true;
                    statusBar()->showMessage(QStringLiteral("本地核心未连接（%1）").arg(m_baseUrl));
                    return;
                }
                const QJsonObject obj = doc.object();
                const QString version = obj.value(QStringLiteral("version")).toString();
                const QString ffmpeg =
                    obj.value(QStringLiteral("ffmpeg_version")).toString();
                if (!quiet || !m_coreStateKnown || !m_coreOnline)
                    log(QStringLiteral("本地核心已连接%1%2。")
                            .arg(version.isEmpty() ? QString()
                                                   : QStringLiteral("，版本 ") + version,
                                 ffmpeg.isEmpty() ? QString()
                                                  : QStringLiteral("，FFmpeg ") + ffmpeg));
                m_coreOnline = true;
                m_coreStateKnown = true;
                statusBar()->showMessage(
                    QStringLiteral("本地核心已连接（%1）").arg(m_baseUrl));
            });
}

void MainWindow::runDetect()
{
    if (!m_coreReady)
        return;
    m_detectButton->setEnabled(false);
    getJson(QStringLiteral("/api/detect"),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &, const QString &error) {
                m_detectButton->setEnabled(true);
                if (!ok) {
                    log(QStringLiteral("一键检测失败：%1").arg(error));
                    setLight(m_wechatStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    setLight(m_renderStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    setLight(m_certStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    return;
                }
                // 统一字段（与核心 detect.Report 一一对应，不猜别名）：
                // wechat_found/wechat_version、render_path/render_hint、
                // proxy_running/proxy_addr/system_proxy_set/capturing、
                // ca_exists/cert_trusted/cert_trust_known（存在≠已信任）。
                const QJsonObject obj = doc.object();

                const bool wechatFound = obj.value(QStringLiteral("wechat_found")).toBool();
                const QString wechatVersion =
                    obj.value(QStringLiteral("wechat_version")).toString().trimmed();
                if (!wechatFound)
                    setLight(m_wechatStatus, LightState::Error, QStringLiteral("未检测到微信"));
                else if (wechatVersion.isEmpty())
                    setLight(m_wechatStatus, LightState::Warn, QStringLiteral("已安装（版本未知）"));
                else
                    setLight(m_wechatStatus, LightState::Ok, wechatVersion);

                const QString renderPath =
                    obj.value(QStringLiteral("render_path")).toString().trimmed();
                const QString renderHint =
                    obj.value(QStringLiteral("render_hint")).toString().trimmed();
                if (renderPath == QStringLiteral("liteapp")) {
                    // LiteApp 灰度路径下注入点消失、只能嗅探到图片，是已知捕获不到的原因。
                    setLight(m_renderStatus, LightState::Warn,
                             QStringLiteral("LiteApp（可能捕获不到）"));
                } else if (renderPath == QStringLiteral("web")) {
                    setLight(m_renderStatus, LightState::Ok, QStringLiteral("网页路径"));
                } else {
                    setLight(m_renderStatus, LightState::Unknown, QStringLiteral("未知"));
                }
                if (!renderHint.isEmpty() && m_renderStatus.value)
                    m_renderStatus.value->setToolTip(renderHint);

                const bool proxyRunning = obj.value(QStringLiteral("proxy_running")).toBool();
                const bool systemProxySet = obj.value(QStringLiteral("system_proxy_set")).toBool();
                const bool capturing = obj.value(QStringLiteral("capturing")).toBool();
                m_proxyAddr = obj.value(QStringLiteral("proxy_addr")).toString().trimmed();
                setCapturingUi(capturing);
                if (capturing) {
                    setLight(m_proxyStatus, LightState::Ok,
                             QStringLiteral("捕获中 %1").arg(m_proxyAddr));
                } else if (proxyRunning) {
                    setLight(m_proxyStatus, LightState::Warn,
                             QStringLiteral("代理运行 %1（系统代理%2）")
                                 .arg(m_proxyAddr,
                                      systemProxySet ? QStringLiteral("已设置")
                                                     : QStringLiteral("未设置")));
                } else {
                    setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("未运行"));
                }

                const bool caExists = obj.value(QStringLiteral("ca_exists")).toBool();
                const bool caExpired = obj.value(QStringLiteral("ca_expired")).toBool();
                const bool trustKnown = obj.value(QStringLiteral("cert_trust_known")).toBool();
                const bool certTrusted = obj.value(QStringLiteral("cert_trusted")).toBool();
                if (!caExists) {
                    setLight(m_certStatus, LightState::Warn, QStringLiteral("未生成"));
                } else if (caExpired) {
                    setLight(m_certStatus, LightState::Error, QStringLiteral("证书已过期"));
                } else if (trustKnown && certTrusted) {
                    setLight(m_certStatus, LightState::Ok, QStringLiteral("已信任"));
                } else if (trustKnown && !certTrusted) {
                    setLight(m_certStatus, LightState::Warn, QStringLiteral("已生成，未信任"));
                } else {
                    setLight(m_certStatus, LightState::Warn, QStringLiteral("已生成，信任未确认"));
                }

                log(QStringLiteral("一键检测完成：微信 %1，渲染路径 %2，代理 %3，证书 %4。")
                        .arg(m_wechatStatus.value->text(), m_renderStatus.value->text(),
                             m_proxyStatus.value->text(), m_certStatus.value->text()));
            });
}

// ---- 列表刷新 ----

void MainWindow::refreshCaptures(bool quiet)
{
    getJson(QStringLiteral("/api/captures"),
            [this, quiet](bool ok, const QJsonDocument &doc, const QByteArray &,
                          const QString &error) {
                if (!ok) {
                    if (!quiet)
                        log(QStringLiteral("刷新捕获列表失败：%1").arg(error));
                    return;
                }
                const QJsonArray items = extractArray(doc, {"captures", "items", "list"});
                // 记住当前选中项，刷新后尽量恢复，避免轮询把选择冲掉。
                const QString keepId = selectedCaptureId();
                m_capturesTable->setRowCount(items.size());
                int restoreRow = -1;
                for (int row = 0; row < items.size(); ++row) {
                    const QJsonObject item = items.at(row).toObject();
                    const QString id = item.value(QStringLiteral("id")).toString();
                    if (!keepId.isEmpty() && id == keepId)
                        restoreRow = row;
                    QString duration = formatDuration(item.value(QStringLiteral("duration_sec")));
                    if (item.value(QStringLiteral("duration_estimated")).toBool() &&
                        duration != QStringLiteral("—"))
                        duration += QStringLiteral("（估）");
                    const QStringList cells = {
                        orDash(id),
                        orDash(item.value(QStringLiteral("title")).toString()),
                        orDash(item.value(QStringLiteral("author")).toString()),
                        duration,
                        orDash(item.value(QStringLiteral("quality_label")).toString()),
                        formatBytes(static_cast<qint64>(
                            item.value(QStringLiteral("size_bytes")).toDouble())),
                        orDash(item.value(QStringLiteral("captured_at")).toString()),
                    };
                    for (int col = 0; col < cells.size(); ++col) {
                        auto *cell = new QTableWidgetItem(cells.at(col));
                        cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
                        if (col == 0)
                            cell->setData(Qt::UserRole, id); // 下载时取这个 capture_id
                        m_capturesTable->setItem(row, col, cell);
                    }
                }
                if (restoreRow >= 0)
                    m_capturesTable->selectRow(restoreRow);
                if (!quiet)
                    log(QStringLiteral("捕获列表已刷新，共 %1 条。").arg(items.size()));
            });
}

void MainWindow::refreshTasks(bool quiet)
{
    getJson(QStringLiteral("/api/tasks"),
            [this, quiet](bool ok, const QJsonDocument &doc, const QByteArray &,
                          const QString &error) {
                if (!ok) {
                    if (!quiet)
                        log(QStringLiteral("刷新任务列表失败：%1").arg(error));
                    return;
                }
                const QJsonArray items = extractArray(doc, {"tasks", "items", "list"});
                m_tasksTable->setRowCount(items.size());
                for (int row = 0; row < items.size(); ++row) {
                    const QJsonObject item = items.at(row).toObject();
                    const QString mode = item.value(QStringLiteral("mode")).toString();
                    const QString status = item.value(QStringLiteral("status")).toString();
                    const QString error = item.value(QStringLiteral("error")).toString().trimmed();
                    const QString outputPath =
                        item.value(QStringLiteral("output_path")).toString().trimmed();
                    // 产物/失败原因：失败显示原因，成功显示产物路径，其余显示保存目录。
                    QString detail = outputPath;
                    if (status == QStringLiteral("failed") && !error.isEmpty())
                        detail = error;
                    else if (detail.isEmpty())
                        detail = item.value(QStringLiteral("save_dir")).toString();
                    const QStringList cells = {
                        orDash(item.value(QStringLiteral("id")).toString()),
                        orDash(item.value(QStringLiteral("title")).toString()),
                        mode == QStringLiteral("audio") ? QStringLiteral("仅音频")
                        : mode == QStringLiteral("video_audio") ? QStringLiteral("视频+音频")
                                                                : QStringLiteral("视频"),
                        formatProgress(item.value(QStringLiteral("progress"))),
                        orDash(status),
                        formatSpeed(item),
                        orDash(detail),
                    };
                    for (int col = 0; col < cells.size(); ++col) {
                        auto *cell = new QTableWidgetItem(cells.at(col));
                        cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
                        if (col == cells.size() - 1 && !detail.isEmpty())
                            cell->setToolTip(detail); // 长路径/长错误悬停看全文
                        m_tasksTable->setItem(row, col, cell);
                    }
                }
                if (!quiet)
                    log(QStringLiteral("任务列表已刷新，共 %1 条。").arg(items.size()));
            });
}

// ---- 操作 ----

void MainWindow::setCapturingUi(bool capturing)
{
    m_capturing = capturing;
    m_captureButton->setText(capturing ? QStringLiteral("停止捕获")
                                       : QStringLiteral("开始捕获"));
}

void MainWindow::toggleCapture()
{
    const bool start = !m_capturing;
    const QString path = start ? QStringLiteral("/api/proxy/start")
                               : QStringLiteral("/api/proxy/stop");
    m_captureButton->setEnabled(false);
    log(start ? QStringLiteral("正在开始捕获（安装证书信任、设置系统代理、启动代理）…")
              : QStringLiteral("正在停止捕获（还原系统代理、停止代理）…"));
    postJson(path, QJsonObject(),
             [this, start](bool ok, const QJsonDocument &doc, const QByteArray &,
                           const QString &error) {
                 m_captureButton->setEnabled(true);
                 const QJsonObject obj = doc.object();
                 if (!ok) {
                     // 失败如实报错并刷新状态灯看清部分状态，不假装成功。
                     log(QStringLiteral("%1失败：%2")
                             .arg(start ? QStringLiteral("开始捕获")
                                        : QStringLiteral("停止捕获"),
                                  error));
                     QMessageBox::warning(
                         this, QStringLiteral("捕获"),
                         QStringLiteral("%1失败：%2")
                             .arg(start ? QStringLiteral("开始捕获")
                                        : QStringLiteral("停止捕获"),
                                  error));
                     runDetect();
                     return;
                 }
                 const bool capturing = obj.value(QStringLiteral("capturing")).toBool();
                 m_proxyAddr = obj.value(QStringLiteral("proxy_addr")).toString().trimmed();
                 setCapturingUi(capturing);
                 if (start) {
                     setLight(m_proxyStatus, LightState::Ok,
                              QStringLiteral("捕获中 %1").arg(m_proxyAddr));
                     log(QStringLiteral("已开始捕获：系统代理指向 %1，证书已信任。"
                                        "请在微信里打开视频号播放要下载的视频。")
                             .arg(m_proxyAddr));
                     statusBar()->showMessage(
                         QStringLiteral("捕获中（代理 %1）").arg(m_proxyAddr));
                 } else {
                     setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("未运行"));
                     log(QStringLiteral("已停止捕获，系统代理已还原。"));
                     statusBar()->showMessage(QStringLiteral("已停止捕获，网络已还原"));
                 }
                 const QString message = obj.value(QStringLiteral("message")).toString().trimmed();
                 if (!message.isEmpty())
                     log(QStringLiteral("核心返回：%1").arg(message));
                 runDetect();
                 refreshCaptures(true);
             },
             60000); // 装信任/设代理可能弹系统确认，给足时间
}

QString MainWindow::selectedCaptureId() const
{
    const int row = m_capturesTable->currentRow();
    if (row < 0)
        return QString();
    const QTableWidgetItem *cell = m_capturesTable->item(row, 0);
    if (!cell)
        return QString();
    const QString id = cell->data(Qt::UserRole).toString();
    return id.isEmpty() ? cell->text() : id;
}

void MainWindow::downloadSelected(bool audioOnly)
{
    const QString captureId = selectedCaptureId();
    if (captureId.isEmpty() || captureId == QStringLiteral("—")) {
        QMessageBox::information(
            this, QStringLiteral("下载"),
            QStringLiteral("请先在左侧「捕获到的视频」列表里选中一条视频。\n"
                           "列表为空时，先点「开始捕获」，再到微信里播放视频号视频。"));
        return;
    }
    saveSettings();
    // capture_id/mode/save_dir/quality 核心都会真正使用：quality 选清晰度
    // 档位，save_dir 经 ~ 展开与可写校验后按目录分任务管理。
    QJsonObject body;
    body.insert(QStringLiteral("capture_id"), captureId);
    body.insert(QStringLiteral("mode"),
                audioOnly ? QStringLiteral("audio") : QStringLiteral("video"));
    body.insert(QStringLiteral("save_dir"), m_saveDirEdit->text().trimmed());
    body.insert(QStringLiteral("quality"), m_qualityCombo->currentData().toString());

    m_downloadButton->setEnabled(false);
    m_audioButton->setEnabled(false);
    log(QStringLiteral("提交下载：capture_id=%1，模式=%2，清晰度=%3，保存目录=%4")
            .arg(captureId, audioOnly ? QStringLiteral("仅音频") : QStringLiteral("视频"),
                 m_qualityCombo->currentText(), m_saveDirEdit->text().trimmed()));
    postJson(QStringLiteral("/api/download"), body,
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_downloadButton->setEnabled(true);
                 m_audioButton->setEnabled(true);
                 if (!ok) {
                     log(QStringLiteral("提交下载失败：%1").arg(error));
                     QMessageBox::warning(this, QStringLiteral("下载"),
                                          QStringLiteral("提交下载失败：%1").arg(error));
                     return;
                 }
                 const QJsonObject obj = doc.object();
                 const QString taskId = obj.value(QStringLiteral("task_id")).toString();
                 const QString applied =
                     obj.value(QStringLiteral("quality_applied")).toString().trimmed();
                 const QString saveDir = obj.value(QStringLiteral("save_dir")).toString().trimmed();
                 log(QStringLiteral("下载任务已提交（任务 %1，实际清晰度 %2，保存目录 %3），"
                                    "进度见右侧任务列表。")
                         .arg(orDash(taskId), orDash(applied), orDash(saveDir)));
                 refreshTasks(true);
             });
}

void MainWindow::uninstallCertAndRestoreNetwork()
{
    const auto answer = QMessageBox::question(
        this, QStringLiteral("卸载证书并还原网络"),
        QStringLiteral("将还原系统代理、停止捕获代理，并移除证书信任与本地 CA 文件。\n"
                       "之后若要再捕获，需要重新开始捕获并装回证书。\n\n确定执行吗？"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes)
        return;

    m_uninstallButton->setEnabled(false);
    log(QStringLiteral("正在卸载证书并还原网络（核心依次还原代理、停代理、移除信任、删 CA）…"));
    // 单个接口完成全链路；任一步失败核心返回 ok:false 与具体原因，
    // 这里如实显示，绝不先停代理就宣称网络已还原。
    postJson(QStringLiteral("/api/cert/uninstall"), QJsonObject(),
             [this](bool ok, const QJsonDocument &, const QByteArray &,
                    const QString &error) {
                 m_uninstallButton->setEnabled(true);
                 if (ok) {
                     setCapturingUi(false);
                     setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("未运行"));
                     setLight(m_certStatus, LightState::Warn, QStringLiteral("已卸载"));
                     log(QStringLiteral("证书已卸载，系统代理已还原。"));
                     QMessageBox::information(
                         this, QStringLiteral("卸载证书并还原网络"),
                         QStringLiteral("证书已卸载，系统代理已还原。"));
                 } else {
                     log(QStringLiteral("卸载证书并还原网络未完全成功：%1").arg(error));
                     QMessageBox::warning(
                         this, QStringLiteral("卸载证书并还原网络"),
                         QStringLiteral("未完全成功：%1\n请按提示处理后重试；"
                                        "状态灯已按核心实际状态刷新。")
                             .arg(error));
                 }
                 runDetect();
             },
             60000);
}

void MainWindow::exportDiag()
{
    m_diagButton->setEnabled(false);
    log(QStringLiteral("正在生成诊断报告…"));
    // 核心写真实报告文件并返回 report 内容；这里再让用户另存一份。
    postJson(QStringLiteral("/api/diag"), QJsonObject(),
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_diagButton->setEnabled(true);
                 if (!ok) {
                     log(QStringLiteral("导出诊断失败：%1").arg(error));
                     QMessageBox::warning(this, QStringLiteral("导出诊断"),
                                          QStringLiteral("生成诊断报告失败：%1").arg(error));
                     return;
                 }
                 const QJsonObject obj = doc.object();
                 const QString corePath = obj.value(QStringLiteral("path")).toString();
                 const QJsonObject report = obj.value(QStringLiteral("report")).toObject();
                 log(QStringLiteral("诊断报告已由核心生成：%1").arg(corePath));
                 const QString defaultName =
                     QStringLiteral("wechat-channels-diag-%1.json")
                         .arg(QDateTime::currentDateTime().toString(
                             QStringLiteral("yyyyMMdd-HHmmss")));
                 const QString path = QFileDialog::getSaveFileName(
                     this, QStringLiteral("导出诊断（另存一份）"), defaultName,
                     QStringLiteral("JSON 文件 (*.json)"));
                 if (path.isEmpty()) {
                     log(QStringLiteral("已取消另存；核心生成的报告仍在 %1").arg(corePath));
                     QMessageBox::information(
                         this, QStringLiteral("导出诊断"),
                         QStringLiteral("诊断报告已生成：\n%1").arg(corePath));
                     return;
                 }
                 QFile file(path);
                 if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                     log(QStringLiteral("另存诊断失败：无法写入 %1（%2）；核心报告在 %3")
                             .arg(path, file.errorString(), corePath));
                     QMessageBox::warning(
                         this, QStringLiteral("导出诊断"),
                         QStringLiteral("无法写入文件：%1\n%2\n核心生成的报告在：%3")
                             .arg(path, file.errorString(), corePath));
                     return;
                 }
                 file.write(QJsonDocument(report).toJson(QJsonDocument::Indented));
                 file.close();
                 log(QStringLiteral("诊断已另存到 %1（核心原件 %2）").arg(path, corePath));
                 QMessageBox::information(this, QStringLiteral("导出诊断"),
                                          QStringLiteral("诊断已导出到：\n%1").arg(path));
             },
             30000);
}

void MainWindow::checkUpdates()
{
    m_updateButton->setEnabled(false);
    log(QStringLiteral("正在检查更新（含 FFmpeg，含预览版）…"));
    getJson(QStringLiteral("/api/update/check"),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                   const QString &error) {
                m_updateButton->setEnabled(true);
                if (!ok) {
                    // 检查失败绝不冒充「已是最新」。
                    log(QStringLiteral("检查更新失败：%1").arg(error));
                    QMessageBox::warning(
                        this, QStringLiteral("检查更新"),
                        QStringLiteral("检查更新失败，无法判断是否有新版本：\n%1").arg(error));
                    return;
                }
                const QJsonObject obj = doc.object();
                const QString current = obj.value(QStringLiteral("current")).toString();
                const QString latest = obj.value(QStringLiteral("latest")).toString();
                const bool hasUpdate = obj.value(QStringLiteral("has_update")).toBool();
                const QString ffmpegCurrent =
                    obj.value(QStringLiteral("ffmpeg_current_version")).toString();
                const QString ffmpegLatest =
                    obj.value(QStringLiteral("ffmpeg_latest_version")).toString();
                const QJsonValue ffmpegHas = obj.value(QStringLiteral("ffmpeg_has_update"));
                const QString ffmpegError =
                    obj.value(QStringLiteral("ffmpeg_error")).toString().trimmed();
                QString ffmpegLine;
                if (ffmpegHas.isBool()) {
                    ffmpegLine = QStringLiteral("FFmpeg：当前 %1，最新 %2%3")
                                     .arg(orDash(ffmpegCurrent), orDash(ffmpegLatest),
                                          ffmpegHas.toBool() ? QStringLiteral("（有更新）")
                                                             : QStringLiteral("（已是最新）"));
                } else {
                    ffmpegLine = QStringLiteral("FFmpeg：当前 %1；%2")
                                     .arg(orDash(ffmpegCurrent),
                                          ffmpegError.isEmpty()
                                              ? QStringLiteral("更新状态未知")
                                              : ffmpegError);
                }
                const QString summary =
                    QStringLiteral("工具：当前 %1，最新 %2%3\n%4")
                        .arg(orDash(current), orDash(latest),
                             hasUpdate ? QStringLiteral("（有更新）")
                                       : QStringLiteral("（已是最新）"),
                             ffmpegLine);
                log(QStringLiteral("检查更新完成。%1").arg(summary));
                QMessageBox::information(this, QStringLiteral("检查更新"), summary);
            },
            30000);
}

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName(QStringLiteral("JKSPACE"));
    QApplication::setApplicationName(QStringLiteral("WeChatChannelsDownloader"));
    QApplication::setApplicationDisplayName(QStringLiteral("微信视频号下载器"));
    QApplication::setApplicationVersion(QStringLiteral("0.1.0")); // 与核心 api.Version / CMake 一致

    MainWindow window;
    window.show();
    return app.exec();
}

// Q_OBJECT 定义在 .cpp 里，AUTOMOC 生成的 moc 代码靠这一行并入本文件。
#include "main.moc"
