#include "ui/MainWindow.h"

#include "core/CoreProcessManager.h"
#include "net/LocalApiClient.h"
#include "state/AppStateStore.h"
#include "state/SettingsStore.h"
#include "ui/GlassStyle.h"

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QFileDialog>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStatusBar>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

namespace wcd {

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_api(new LocalApiClient(this)),
      m_core(new CoreProcessManager(m_api, this)), m_state(new AppStateStore(this))
{
    setWindowTitle(QStringLiteral("微信视频号下载助手 %1").arg(QCoreApplication::applicationVersion()));
    resize(1120, 780);
    setMinimumSize(900, 620);
    setStyleSheet(glassStyleSheet());

    buildUi();
    wireCoreSignals();

    // 恢复上次设置（保存目录 / 仅音频 / 清晰度）。
    const AppSettings settings = SettingsStore::load();
    m_videoDirEdit->setText(settings.videoDir);
    m_audioDirEdit->setText(settings.audioDir);
    m_imageDirEdit->setText(settings.imageDir);
    m_audioOnlyCheck->setChecked(settings.audioOnly);
    const int qualityIndex = m_qualityCombo->findData(settings.quality);
    if (qualityIndex >= 0)
        m_qualityCombo->setCurrentIndex(qualityIndex);

    // 首次启动合规提示（只弹一次，确认后落盘；拒绝则不启动核心直接退出）。
    if (!showComplianceNoticeIfNeeded()) {
        QTimer::singleShot(0, qApp, &QCoreApplication::quit);
        return;
    }

    for (QLineEdit *edit : {m_videoDirEdit, m_audioDirEdit, m_imageDirEdit})
        connect(edit, &QLineEdit::editingFinished, this, [this] { saveSettings(); });
    connect(m_audioOnlyCheck, &QCheckBox::toggled, this, [this](bool) { saveSettings(); });
    connect(m_qualityCombo, &QComboBox::currentIndexChanged, this,
            [this](int) { saveSettings(); });

    // 捕获/任务列表每 2 秒轮询一次（核心 ready 后）；失败不刷屏，见 refresh*。
    m_pollTimer = new QTimer(this);
    m_pollTimer->setInterval(2000);
    connect(m_pollTimer, &QTimer::timeout, this, [this] {
        if (!m_core->isReady() || m_state->closing())
            return;
        refreshCaptures(true);
        refreshTasks(true);
    });
    m_pollTimer->start();

    // 开发联调：WCD_PORT+WCD_TOKEN 同时设置时附着已运行的核心，不拉起随包核心。
    bool portOk = false;
    const QString envPortText = QString::fromUtf8(qgetenv("WCD_PORT")).trimmed();
    const int envPort = envPortText.toInt(&portOk);
    const QString envToken = QString::fromUtf8(qgetenv("WCD_TOKEN")).trimmed();
    if (!envPortText.isEmpty() && (!portOk || envPort < 1 || envPort > 65535))
        log(QStringLiteral("WCD_PORT=%1 不是合法端口（1-65535），忽略附着模式，改拉起随包核心。")
                .arg(envPortText));
    if (portOk && envPort >= 1 && envPort <= 65535 && !envToken.isEmpty()) {
        m_core->attachExternal(envPort, envToken);
    } else {
        statusBar()->showMessage(QStringLiteral("正在启动本地核心…"));
        m_core->launch(m_videoDirEdit->text());
    }
}

void MainWindow::wireCoreSignals()
{
    connect(m_core, &CoreProcessManager::logMessage, this, [this](const QString &m) { log(m); });
    connect(m_core, &CoreProcessManager::statusMessage, this,
            [this](const QString &m) { statusBar()->showMessage(m); });
    connect(m_core, &CoreProcessManager::launchFailed, this, [this](const QString &m) {
        QMessageBox::critical(this, QStringLiteral("核心未找到"), m);
    });
    connect(m_core, &CoreProcessManager::ready, this,
            [this](const QString &baseUrl, const QString &token) {
                m_api->setEndpoint(baseUrl, token);
                onCoreReady();
            });
    connect(m_core, &CoreProcessManager::exited, this,
            [this](int exitCode, bool crashExit, bool wasReady) {
                m_api->setReady(false);
                m_state->setCoreOnline(false);
                setCapturingUi(false);
                log(QStringLiteral("本地核心已退出（退出码 %1%2）。点「一键检测」可重新拉起；"
                                   "若系统代理未还原，请手动检查系统代理设置。")
                        .arg(exitCode)
                        .arg(crashExit ? QStringLiteral("，异常退出") : QString()));
                statusBar()->showMessage(QStringLiteral("本地核心已退出"));
                if (wasReady) {
                    // 状态灯置未知，不假装仍在捕获（核心已不在，detect 调不通）
                    setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("核心已退出"));
                    setLight(m_certStatus, LightState::Unknown, QStringLiteral("未知"));
                }
            });
    connect(m_core, &CoreProcessManager::healthResult, this,
            [this](bool ok, const QString &version, const QString &ffmpegVersion,
                   const QString &error, bool quiet) {
                handleHealthResult(ok, version, ffmpegVersion, error, quiet);
            });
    connect(m_core, &CoreProcessManager::shutdownConfirmed, this, [this](bool hasReceipt) {
        log(hasReceipt ? QStringLiteral("核心回执确认：系统代理已还原、代理已停止。")
                       : QStringLiteral("核心已确认 shutdown（响应无还原回执字段，"
                                        "以成功响应为准）。"));
    });
    connect(m_core, &CoreProcessManager::shutdownFailed, this, [this](const QString &failure) {
        const auto answer = QMessageBox::warning(
            this, QStringLiteral("还原网络失败"),
            QStringLiteral("还原系统代理失败：%1\n\n"
                           "强行退出可能让系统代理指向已停止的端口、导致断网，"
                           "需手动在系统设置里关闭/改回代理。\n确定强行退出吗？")
                .arg(failure),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer == QMessageBox::Yes) {
            m_core->forceClose();
        } else {
            m_core->cancelClose();
            m_state->setClosing(false);
            statusBar()->showMessage(QStringLiteral("已取消关闭，请先处理代理还原"));
        }
    });
    connect(m_core, &CoreProcessManager::shutdownWatchdogExpired, this, [this] {
        const auto answer = QMessageBox::warning(
            this, QStringLiteral("核心无响应"),
            QStringLiteral("核心 35 秒内未确认还原系统代理。\n\n"
                           "强行退出可能让系统代理指向已停止的端口、导致断网，"
                           "需手动在系统设置里关闭/改回代理。\n"
                           "选「是」强行退出，选「否」继续等待核心还原。"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (!m_state->closing() || m_core->shutdownAnswered())
            return; // 弹窗期间回执已到，交给 shutdown 回调处理
        if (answer == QMessageBox::Yes)
            m_core->forceClose();
        else
            m_core->resumeWaiting();
    });
    connect(m_core, &CoreProcessManager::readyToClose, this, [this] {
        m_api->setReady(false);
        close(); // m_state->closing() 仍为 true，closeEvent 直接放行
    });
}

void MainWindow::onCoreReady()
{
    statusBar()->showMessage(QStringLiteral("本地核心已连接（%1）").arg(m_api->baseUrl()));
    checkHealth(false);
    runDetect();
    refreshCaptures(true);
    refreshTasks(true);
}

bool MainWindow::showComplianceNoticeIfNeeded()
{
    if (SettingsStore::complianceNoticeShown())
        return true;
    QMessageBox box(this);
    box.setIcon(QMessageBox::Information);
    box.setWindowTitle(QStringLiteral("使用须知（首次启动）"));
    box.setText(QStringLiteral(
            "本工具是个人备份工具，只用于下载您自己账号在微信里能正常观看、"
            "且您有权保存的视频号内容。\n\n"
            "· 不得用于绕过付费、私密或权限限制，不得批量搬运或商用采集；\n"
            "· 下载内容受创作者版权保护，请勿未经授权传播；\n"
            "· 使用方式可能与微信/腾讯平台条款冲突，账号风险由使用者自负；\n"
            "· 捕获会安装本地证书并设置系统代理，停止/退出/卸载时自动还原。\n\n"
            "点「我已了解」继续（本提示只显示一次），点「退出」关闭程序。"));
    QPushButton *acceptButton =
        box.addButton(QStringLiteral("我已了解"), QMessageBox::AcceptRole);
    box.addButton(QStringLiteral("退出"), QMessageBox::RejectRole);
    box.setDefaultButton(acceptButton);
    box.exec();
    if (box.clickedButton() != acceptButton)
        return false;
    SettingsStore::markComplianceNoticeShown();
    return true;
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    saveSettings(); // 关窗兜底保存设置
    if (m_state->closing()) {
        event->accept();
        return;
    }
    // 分阶段退出在 CoreProcessManager：先还原系统代理并校验回执再退
    // 核心，还原确认前绝不强杀（30 秒请求 / 35 秒看门狗弹窗）。
    m_state->setClosing(true);
    if (m_core->beginClose() == CoreProcessManager::CloseDecision::AcceptNow) {
        event->accept();
    } else {
        event->ignore(); // 等 readyToClose 后真正关闭
    }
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
        this, statusRow, QStringLiteral("微信版本"),
        QStringLiteral("❓ 本机微信的版本号；检测不到时请确认微信已安装并登录。"));
    m_renderStatus = makeStatusItem(
        this, statusRow, QStringLiteral("渲染路径"),
        QStringLiteral("❓ 视频号页面的渲染方式；若显示 LiteApp，可能捕获不到视频，需要按诊断建议处理。"));
    m_proxyStatus = makeStatusItem(
        this, statusRow, QStringLiteral("代理"),
        QStringLiteral("❓ 本地捕获代理是否在运行；开始捕获后变绿，停止或还原网络后熄灭。"));
    m_certStatus = makeStatusItem(
        this, statusRow, QStringLiteral("证书"),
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
        if (!m_core->isReady() && !m_core->isExternal() && !m_core->isRunning()) {
            m_core->launch(m_videoDirEdit->text()); // 核心已退出时一键检测先重新拉起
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

    // ---- 设置：视频/音频/图片下载路径（各自独立）/ 仅音频 / 清晰度 ----
    auto *settingsBox = new QGroupBox(QStringLiteral("下载路径设置"), central);
    settingsBox->setToolTip(QStringLiteral("❓ 视频、音频、图片（封面）分别保存到哪个文件夹，可各自设置；改动自动保存，下次打开仍生效。"));
    auto *settingsGrid = new QGridLayout(settingsBox);
    settingsGrid->setSpacing(8);
    auto addDirRow = [this, settingsBox, settingsGrid](int row, const QString &label,
                                                       const QString &tip,
                                                       const QString &placeholder) {
        auto *lab = new QLabel(label, settingsBox);
        lab->setToolTip(tip);
        auto *edit = new QLineEdit(settingsBox);
        edit->setToolTip(tip);
        edit->setPlaceholderText(placeholder);
        auto *browse = makeButton(QStringLiteral("浏览…"),
                                  QStringLiteral("❓ 打开文件夹选择框，挑一个文件夹。"));
        connect(browse, &QPushButton::clicked, this, [this, edit, label] {
            const QString dir = QFileDialog::getExistingDirectory(
                this, QStringLiteral("选择%1").arg(label), edit->text());
            if (!dir.isEmpty()) {
                edit->setText(dir);
                saveSettings();
                log(QStringLiteral("%1已设为 %2").arg(label, dir));
            }
        });
        settingsGrid->addWidget(lab, row, 0);
        settingsGrid->addWidget(edit, row, 1);
        settingsGrid->addWidget(browse, row, 2);
        return edit;
    };
    m_videoDirEdit = addDirRow(0, QStringLiteral("视频下载路径"),
                               QStringLiteral("❓ 下载好的视频存放的文件夹，可直接输入路径或点「浏览…」选择。"),
                               QStringLiteral("例如 D:/Videos/视频号"));
    m_audioDirEdit = addDirRow(1, QStringLiteral("音频下载路径"),
                               QStringLiteral("❓ 提取出的音频存放的文件夹，可直接输入路径或点「浏览…」选择。"),
                               QStringLiteral("例如 D:/Music/视频号"));
    m_imageDirEdit = addDirRow(2, QStringLiteral("图片下载路径"),
                               QStringLiteral("❓ 封面图片存放的文件夹，可直接输入路径或点「浏览…」选择。"),
                               QStringLiteral("例如 D:/Pictures/视频号"));
    settingsGrid->setColumnStretch(1, 1);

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
    auto *optionsRow = new QHBoxLayout();
    optionsRow->addWidget(m_audioOnlyCheck);
    optionsRow->addSpacing(16);
    optionsRow->addWidget(qualityLabel);
    optionsRow->addWidget(m_qualityCombo);
    optionsRow->addStretch(1);
    settingsGrid->addLayout(optionsRow, 3, 0, 1, 3);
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
    AppSettings settings;
    settings.videoDir = m_videoDirEdit->text().trimmed();
    settings.audioDir = m_audioDirEdit->text().trimmed();
    settings.imageDir = m_imageDirEdit->text().trimmed();
    settings.saveDir = settings.videoDir;
    settings.audioOnly = m_audioOnlyCheck->isChecked();
    settings.quality = m_qualityCombo->currentData().toString();
    SettingsStore::save(settings);
}

} // namespace wcd
