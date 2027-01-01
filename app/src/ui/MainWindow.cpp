#include "ui/MainWindow.h"

#include "core/CoreProcessManager.h"
#include "net/LocalApiClient.h"
#include "state/AppStateStore.h"
#include "state/SettingsStore.h"
#include "ui/GlassStyle.h"

#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QPair>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStatusBar>
#include <QTableWidget>
#include <QTimer>
#include <QUrl>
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
    buildMenus(); // 依赖 buildUi 的路径框/清晰度/仅音频控件，须在其后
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
    syncMenuState(); // 菜单勾选（清晰度/仅音频）与恢复的设置对齐

    // 首次启动合规提示（只弹一次，确认后落盘；拒绝则不启动核心直接退出）。
    if (!showComplianceNoticeIfNeeded()) {
        QTimer::singleShot(0, qApp, &QCoreApplication::quit);
        return;
    }

    for (QLineEdit *edit : {m_videoDirEdit, m_audioDirEdit, m_imageDirEdit})
        connect(edit, &QLineEdit::editingFinished, this, [this] { saveSettings(); });
    connect(m_audioOnlyCheck, &QCheckBox::toggled, this, [this](bool) {
        saveSettings();
        syncMenuState();
    });
    connect(m_qualityCombo, &QComboBox::currentIndexChanged, this, [this](int) {
        saveSettings();
        syncMenuState();
    });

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
                syncMenuState(); // 核心不在了，菜单/按钮的依赖核心项一并禁用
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
    syncMenuState(); // 核心就绪，菜单/按钮的依赖核心项启用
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
        QStringLiteral("❓ 检查本工具与随包 FFmpeg 是否有新版本；本工具有更新时可直接下载并安装，FFmpeg 更新只提示。"));
    buttonRow->addWidget(m_detectButton);
    buttonRow->addWidget(m_captureButton);
    buttonRow->addWidget(m_downloadButton);
    buttonRow->addWidget(m_audioButton);
    buttonRow->addStretch(1);
    buttonRow->addWidget(m_diagButton);
    buttonRow->addWidget(m_updateButton);
    buttonRow->addWidget(m_uninstallButton);
    root->addLayout(buttonRow);

    connect(m_detectButton, &QPushButton::clicked, this, [this] { runOneClickDetect(); });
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
        connect(browse, &QPushButton::clicked, this,
                [this, edit, label] { browseDir(edit, label); });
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

// ---- 菜单栏 ----
// 每项都接现有按钮的同一槽函数（或同一控件），不复制逻辑、不另存状态；
// 启用/禁用、捕获文案、清晰度/仅音频勾选统一在 syncMenuState 同步。

void MainWindow::buildMenus()
{
    auto makeAction = [](QMenu *menu, const QString &text, const QString &tip,
                             const QKeySequence &shortcut = QKeySequence()) {
        QAction *action = menu->addAction(text);
        action->setToolTip(tip);
        action->setStatusTip(tip);
        if (!shortcut.isEmpty())
            action->setShortcut(shortcut);
        return action;
    };

    // 文件：打开三类下载文件夹 / 导出诊断 / 退出（退出走 closeEvent 分阶段还原）
    QMenu *fileMenu = menuBar()->addMenu(QStringLiteral("文件(&F)"));
    fileMenu->setToolTipsVisible(true);
    QAction *openVideoDir = makeAction(
        fileMenu, QStringLiteral("打开视频下载文件夹"),
        QStringLiteral("❓ 在文件管理器里打开当前设置的视频下载路径。"));
    connect(openVideoDir, &QAction::triggered, this, [this] {
        openDownloadFolder(m_videoDirEdit, QStringLiteral("视频下载路径"));
    });
    QAction *openAudioDir = makeAction(
        fileMenu, QStringLiteral("打开音频下载文件夹"),
        QStringLiteral("❓ 在文件管理器里打开当前设置的音频下载路径。"));
    connect(openAudioDir, &QAction::triggered, this, [this] {
        openDownloadFolder(m_audioDirEdit, QStringLiteral("音频下载路径"));
    });
    QAction *openImageDir = makeAction(
        fileMenu, QStringLiteral("打开图片下载文件夹"),
        QStringLiteral("❓ 在文件管理器里打开当前设置的图片（封面）下载路径。"));
    connect(openImageDir, &QAction::triggered, this, [this] {
        openDownloadFolder(m_imageDirEdit, QStringLiteral("图片下载路径"));
    });
    fileMenu->addSeparator();
    m_diagAction = makeAction(
        fileMenu, QStringLiteral("导出诊断…"),
        QStringLiteral("❓ 核心生成诊断报告文件（不含账号/Cookie/媒体地址），并让你另存一份；捕获不到、下载失败时发给维护者排查。"),
        QKeySequence(QStringLiteral("Ctrl+E")));
    connect(m_diagAction, &QAction::triggered, this, [this] { exportDiag(); });
    fileMenu->addSeparator();
    QAction *quitAction = makeAction(
        fileMenu, QStringLiteral("退出"),
        QStringLiteral("❓ 退出程序；退出前会先还原系统代理并停止核心，还原确认前不会强行关闭。"),
        QKeySequence::Quit);
    connect(quitAction, &QAction::triggered, this, [this] { close(); });

    // 捕获：开始/停止（文案随状态变）/ 一键检测 / 卸载证书并还原网络
    QMenu *captureMenu = menuBar()->addMenu(QStringLiteral("捕获(&C)"));
    captureMenu->setToolTipsVisible(true);
    m_captureAction = makeAction(
        captureMenu, QStringLiteral("开始捕获"),
        QStringLiteral("❓ 开始捕获会安装证书信任并把系统代理指向本地代理，然后在微信里播放视频号；停止会还原系统代理。"),
        QKeySequence(QStringLiteral("Ctrl+Shift+C")));
    connect(m_captureAction, &QAction::triggered, this, [this] { toggleCapture(); });
    m_detectAction = makeAction(
        captureMenu, QStringLiteral("一键检测"),
        QStringLiteral("❓ 检测核心、微信版本、渲染路径、代理与证书状态，并刷新上方四盏状态灯；核心已退出时先重新拉起。"),
        QKeySequence(Qt::Key_F5));
    connect(m_detectAction, &QAction::triggered, this, [this] { runOneClickDetect(); });
    captureMenu->addSeparator();
    m_uninstallAction = makeAction(
        captureMenu, QStringLiteral("卸载证书并还原网络…"),
        QStringLiteral("❓ 停止代理、还原系统网络设置并卸载捕获证书；不用本工具时建议执行，避免影响正常上网。"));
    connect(m_uninstallAction, &QAction::triggered, this,
            [this] { uninstallCertAndRestoreNetwork(); });

    // 下载：下载选中 / 仅音频 / 打开下载文件夹（视频路径）
    QMenu *downloadMenu = menuBar()->addMenu(QStringLiteral("下载(&D)"));
    downloadMenu->setToolTipsVisible(true);
    m_downloadAction = makeAction(
        downloadMenu, QStringLiteral("下载选中"),
        QStringLiteral("❓ 下载左侧列表中选中的视频（按下方设置：保存目录、清晰度，以及是否仅音频）。也可双击某一行直接下载。"),
        QKeySequence(QStringLiteral("Ctrl+D")));
    connect(m_downloadAction, &QAction::triggered, this,
            [this] { downloadSelected(m_audioOnlyCheck->isChecked()); });
    m_audioAction = makeAction(
        downloadMenu, QStringLiteral("仅音频"),
        QStringLiteral("❓ 只下载选中视频的音频（提取为音频文件），不保存画面。"),
        QKeySequence(QStringLiteral("Ctrl+Shift+A")));
    connect(m_audioAction, &QAction::triggered, this, [this] { downloadSelected(true); });
    downloadMenu->addSeparator();
    QAction *openDownloadDir = makeAction(
        downloadMenu, QStringLiteral("打开下载文件夹"),
        QStringLiteral("❓ 在文件管理器里打开视频下载路径（下载好的视频在这里）。"));
    connect(openDownloadDir, &QAction::triggered, this, [this] {
        openDownloadFolder(m_videoDirEdit, QStringLiteral("视频下载路径"));
    });

    // 设置：三类路径浏览 / 清晰度子菜单 / 仅音频开关 / 兼容模式 / 还原配置
    QMenu *settingsMenu = menuBar()->addMenu(QStringLiteral("设置(&S)"));
    settingsMenu->setToolTipsVisible(true);
    QAction *browseVideo = makeAction(
        settingsMenu, QStringLiteral("视频下载路径浏览…"),
        QStringLiteral("❓ 打开文件夹选择框，设置下载好的视频存放的文件夹。"));
    connect(browseVideo, &QAction::triggered, this, [this] {
        browseDir(m_videoDirEdit, QStringLiteral("视频下载路径"));
    });
    QAction *browseAudio = makeAction(
        settingsMenu, QStringLiteral("音频下载路径浏览…"),
        QStringLiteral("❓ 打开文件夹选择框，设置提取出的音频存放的文件夹。"));
    connect(browseAudio, &QAction::triggered, this, [this] {
        browseDir(m_audioDirEdit, QStringLiteral("音频下载路径"));
    });
    QAction *browseImage = makeAction(
        settingsMenu, QStringLiteral("图片下载路径浏览…"),
        QStringLiteral("❓ 打开文件夹选择框，设置封面图片存放的文件夹。"));
    connect(browseImage, &QAction::triggered, this, [this] {
        browseDir(m_imageDirEdit, QStringLiteral("图片下载路径"));
    });
    settingsMenu->addSeparator();
    QMenu *qualityMenu = settingsMenu->addMenu(QStringLiteral("清晰度"));
    qualityMenu->setToolTipsVisible(true);
    m_qualityGroup = new QActionGroup(this);
    m_qualityGroup->setExclusive(true);
    // 与界面清晰度下拉同一组档位/同一 data 值，选中即写回下拉框，
    // 保存与下载都只认下拉框这一份状态。
    const QList<QPair<QString, QString>> qualities = {
        {QStringLiteral("最高可用"), QStringLiteral("best")},
        {QStringLiteral("1080p"), QStringLiteral("1080p")},
        {QStringLiteral("720p"), QStringLiteral("720p")},
        {QStringLiteral("480p"), QStringLiteral("480p")},
        {QStringLiteral("360p"), QStringLiteral("360p")},
    };
    for (const auto &quality : qualities) {
        QAction *action = makeAction(
            qualityMenu, quality.first,
            QStringLiteral("❓ 优先下载的清晰度；源视频没有该档位时核心会自动选最接近的一档。"));
        action->setCheckable(true);
        action->setData(quality.second);
        m_qualityGroup->addAction(action);
    }
    connect(m_qualityGroup, &QActionGroup::triggered, this, [this](QAction *action) {
        const int index = m_qualityCombo->findData(action->data());
        if (index >= 0)
            m_qualityCombo->setCurrentIndex(index); // 触发保存+菜单同步
    });
    m_audioOnlyAction = makeAction(
        settingsMenu, QStringLiteral("仅音频"),
        QStringLiteral("❓ 勾选后「下载选中」也只下音频；不勾选则下载完整视频。单独的「仅音频」按钮/菜单不受此项影响，永远只下音频。"));
    m_audioOnlyAction->setCheckable(true);
    connect(m_audioOnlyAction, &QAction::toggled, this,
            [this](bool checked) { m_audioOnlyCheck->setChecked(checked); });
    settingsMenu->addSeparator();
    m_compatAction = makeAction(
        settingsMenu, QStringLiteral("切换兼容模式（网页路径）…"),
        QStringLiteral("❓ 渲染路径显示 LiteApp、捕获不到视频时用：把微信 engineConfig 的 handleFinder 改为 false 切到网页路径（自动备份原配置），之后完全退出并重新打开微信再一键检测。"));
    connect(m_compatAction, &QAction::triggered, this, [this] { switchCompatMode(); });
    m_restoreConfigAction = makeAction(
        settingsMenu, QStringLiteral("还原 engineConfig…"),
        QStringLiteral("❓ 把微信 engineConfig 还原为切换兼容模式前的备份；还原后完全退出并重新打开微信生效。"));
    connect(m_restoreConfigAction, &QAction::triggered, this,
            [this] { restoreEngineConfig(); });

    // 帮助：检查更新（含 FFmpeg，可下载安装）/ 使用说明 / 关于
    QMenu *helpMenu = menuBar()->addMenu(QStringLiteral("帮助(&H)"));
    helpMenu->setToolTipsVisible(true);
    m_updateAction = makeAction(
        helpMenu, QStringLiteral("检查更新（含FFmpeg）…"),
        QStringLiteral("❓ 检查本工具与随包 FFmpeg 是否有新版本；本工具有更新时可直接下载并安装，FFmpeg 更新只提示。"),
        QKeySequence(QStringLiteral("Ctrl+U")));
    connect(m_updateAction, &QAction::triggered, this, [this] { checkUpdates(); });
    QAction *usageAction = makeAction(
        helpMenu, QStringLiteral("使用说明"),
        QStringLiteral("❓ 打开使用说明：捕获、下载、状态灯与常见问题。"),
        QKeySequence(Qt::Key_F1));
    connect(usageAction, &QAction::triggered, this, [this] { showUsage(); });
    QAction *aboutAction = makeAction(
        helpMenu, QStringLiteral("关于"),
        QStringLiteral("❓ 显示软件名称、版本与用途说明。"));
    connect(aboutAction, &QAction::triggered, this, [this] { showAbout(); });

    syncMenuState();
}

void MainWindow::syncMenuState()
{
    // 唯一同步点：核心就绪/捕获/忙碌/勾选都从现有状态读，
    // 菜单与按钮同开同关，不会出现菜单能点、按钮禁用（或反之）。
    const bool ready = m_core && m_core->isReady();
    const bool capturing = m_state && m_state->capturing();
    if (m_captureAction) {
        m_captureAction->setText(capturing ? QStringLiteral("停止捕获")
                                           : QStringLiteral("开始捕获"));
        m_captureAction->setEnabled(ready && !m_captureBusy);
    }
    if (m_captureButton)
        m_captureButton->setEnabled(ready && !m_captureBusy);
    // 一键检测在核心退出后还要能点（重新拉起核心），只受自身忙碌限制。
    if (m_detectAction)
        m_detectAction->setEnabled(!m_detectBusy);
    if (m_detectButton)
        m_detectButton->setEnabled(!m_detectBusy);
    if (m_downloadAction)
        m_downloadAction->setEnabled(ready && !m_downloadBusy);
    if (m_audioAction)
        m_audioAction->setEnabled(ready && !m_downloadBusy);
    if (m_downloadButton)
        m_downloadButton->setEnabled(ready && !m_downloadBusy);
    if (m_audioButton)
        m_audioButton->setEnabled(ready && !m_downloadBusy);
    if (m_uninstallAction)
        m_uninstallAction->setEnabled(ready && !m_uninstallBusy);
    if (m_uninstallButton)
        m_uninstallButton->setEnabled(ready && !m_uninstallBusy);
    if (m_diagAction)
        m_diagAction->setEnabled(ready && !m_diagBusy);
    if (m_diagButton)
        m_diagButton->setEnabled(ready && !m_diagBusy);
    if (m_updateAction)
        m_updateAction->setEnabled(ready && !m_updateBusy);
    if (m_updateButton)
        m_updateButton->setEnabled(ready && !m_updateBusy);
    if (m_compatAction)
        m_compatAction->setEnabled(ready && !m_repairBusy);
    if (m_restoreConfigAction)
        m_restoreConfigAction->setEnabled(ready && !m_repairBusy);
    // 勾选状态以界面控件为准（setChecked 不触发 triggered，无回环）。
    if (m_audioOnlyAction && m_audioOnlyCheck &&
        m_audioOnlyAction->isChecked() != m_audioOnlyCheck->isChecked())
        m_audioOnlyAction->setChecked(m_audioOnlyCheck->isChecked());
    if (m_qualityGroup && m_qualityCombo) {
        const QString quality = m_qualityCombo->currentData().toString();
        for (QAction *action : m_qualityGroup->actions()) {
            if (action->data().toString() == quality && !action->isChecked())
                action->setChecked(true);
        }
    }
}

void MainWindow::runOneClickDetect()
{
    if (!m_core->isReady() && !m_core->isExternal() && !m_core->isRunning()) {
        m_core->launch(m_videoDirEdit->text()); // 核心已退出时一键检测先重新拉起
        return;
    }
    checkHealth(false);
    runDetect();
    refreshCaptures(false);
    refreshTasks(false);
}

void MainWindow::browseDir(QLineEdit *edit, const QString &label)
{
    const QString dir =
        QFileDialog::getExistingDirectory(this, QStringLiteral("选择%1").arg(label),
                                          edit->text());
    if (!dir.isEmpty()) {
        edit->setText(dir);
        saveSettings();
        log(QStringLiteral("%1已设为 %2").arg(label, dir));
    }
}

void MainWindow::openDownloadFolder(QLineEdit *edit, const QString &label)
{
    const QString path = SettingsStore::expandHome(edit->text());
    if (path.isEmpty()) {
        QMessageBox::information(
            this, QStringLiteral("打开文件夹"),
            QStringLiteral("%1尚未设置，请先在下方「下载路径设置」里填写或浏览选择。")
                .arg(label));
        return;
    }
    if (!QFileInfo::exists(path)) {
        const auto answer = QMessageBox::question(
            this, QStringLiteral("打开文件夹"),
            QStringLiteral("%1不存在：\n%2\n\n要创建这个文件夹并打开吗？").arg(label, path),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes);
        if (answer != QMessageBox::Yes)
            return;
        if (!QDir().mkpath(path)) {
            log(QStringLiteral("创建文件夹失败：%1").arg(path));
            QMessageBox::warning(this, QStringLiteral("打开文件夹"),
                                 QStringLiteral("创建文件夹失败：\n%1").arg(path));
            return;
        }
        log(QStringLiteral("已创建文件夹：%1").arg(path));
    } else if (!QFileInfo(path).isDir()) {
        QMessageBox::warning(this, QStringLiteral("打开文件夹"),
                             QStringLiteral("%1不是文件夹：\n%2").arg(label, path));
        return;
    }
    if (!QDesktopServices::openUrl(QUrl::fromLocalFile(path))) {
        log(QStringLiteral("打开文件夹失败：%1").arg(path));
        QMessageBox::warning(this, QStringLiteral("打开文件夹"),
                             QStringLiteral("无法打开文件夹：\n%1").arg(path));
        return;
    }
    log(QStringLiteral("已打开%1：%2").arg(label, path));
}

void MainWindow::showUsage()
{
    QMessageBox::information(
        this, QStringLiteral("使用说明"),
        QStringLiteral(
            "1. 点「开始捕获」（或菜单 捕获 → 开始捕获），按系统提示允许安装证书/设置代理；\n"
            "2. 在微信里打开视频号，播放要下载的视频，捕获到的视频会出现在左侧列表；\n"
            "3. 选中一行，点「下载选中」或「仅音频」（也可双击该行），进度看右侧任务列表；\n"
            "4. 视频/音频/图片分别保存到下方设置的三类路径，可在 文件 菜单里打开对应文件夹；\n"
            "5. 不用时点「停止捕获」还原网络；长期不用可用「卸载证书并还原网络」清掉证书。\n\n"
            "状态灯：微信版本 / 渲染路径 / 代理 / 证书，点「一键检测」（F5）刷新。\n"
            "渲染路径显示 LiteApp 且捕获不到时，用 设置 → 切换兼容模式（网页路径），"
            "然后完全退出并重新打开微信再检测；想恢复用 设置 → 还原 engineConfig。\n"
            "出问题先看日志最后几行，再用 文件 → 导出诊断 生成报告排查。\n\n"
            "本工具是个人备份工具，只用于下载您有权保存的内容，请勿批量搬运或商用采集。"));
}

void MainWindow::showAbout()
{
    QMessageBox::about(
        this, QStringLiteral("关于"),
        QStringLiteral("微信视频号下载助手（WeChat Channels Downloader）\n"
                       "版本 %1\n\n"
                       "个人备份工具：在本机捕获微信视频号播放的视频并下载保存，"
                       "支持视频/音频/封面分开存放、清晰度选择与仅音频提取。\n"
                       "捕获会安装本地证书并设置系统代理，停止/退出/卸载时自动还原。")
            .arg(QCoreApplication::applicationVersion()));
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
