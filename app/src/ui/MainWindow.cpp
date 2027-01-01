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
    m_nameTemplateEdit->setText(settings.nameTemplate);
    const int audioFormatIndex = m_audioFormatCombo->findData(settings.audioFormat);
    if (audioFormatIndex >= 0)
        m_audioFormatCombo->setCurrentIndex(audioFormatIndex);
    m_writeMetadataCheck->setChecked(settings.writeMetadata);
    const int connectionsIndex = m_connectionsCombo->findData(settings.connections);
    if (connectionsIndex >= 0)
        m_connectionsCombo->setCurrentIndex(connectionsIndex);
    m_notifyCheck->setChecked(settings.notifyOnComplete);
    setupTrayIcon(); // 完成通知托盘（不可用时日志+状态栏兜底）
    syncMenuState(); // 菜单勾选（清晰度/仅音频等）与恢复的设置对齐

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
    connect(m_nameTemplateEdit, &QLineEdit::editingFinished, this,
            [this] { saveSettings(); });
    connect(m_audioFormatCombo, &QComboBox::currentIndexChanged, this, [this](int) {
        saveSettings();
        syncMenuState();
    });
    connect(m_connectionsCombo, &QComboBox::currentIndexChanged, this, [this](int) {
        saveSettings();
        syncMenuState();
    });
    connect(m_writeMetadataCheck, &QCheckBox::toggled, this, [this](bool) {
        saveSettings();
        syncMenuState();
    });
    connect(m_notifyCheck, &QCheckBox::toggled, this, [this](bool) {
        saveSettings();
        updateTrayVisibility();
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
        QStringLiteral("❓ 下载左侧列表中选中的视频（可多选，Ctrl/Shift 点选后批量下载；按下方设置：保存目录、清晰度、文件名模板等，以及是否仅音频）。也可双击直接下载选中项。"));
    m_audioButton = makeButton(
        QStringLiteral("仅音频"),
        QStringLiteral("❓ 只下载选中视频的音频（可多选；按下方音频格式提取为音频文件），不保存画面。"));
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
    // 搜索（标题/作者过滤）+ 条数 + 删除选中捕获
    auto *captureToolsRow = new QHBoxLayout();
    m_captureSearchEdit = new QLineEdit(capturesBox);
    m_captureSearchEdit->setPlaceholderText(QStringLiteral("搜索标题或作者…"));
    m_captureSearchEdit->setClearButtonEnabled(true);
    m_captureSearchEdit->setToolTip(
        QStringLiteral("❓ 输入关键词按标题或作者过滤捕获列表（不区分大小写）；清空恢复全部。过滤只影响显示，不影响已捕获的数据。"));
    m_captureCountLabel = new QLabel(QStringLiteral("共 0 条"), capturesBox);
    m_captureCountLabel->setObjectName(QStringLiteral("captureCount"));
    m_captureCountLabel->setToolTip(
        QStringLiteral("❓ 捕获总数；搜索过滤时同时显示筛选后的条数。"));
    m_deleteCaptureButton = makeButton(
        QStringLiteral("删除选中"),
        QStringLiteral("❓ 删除选中的捕获记录（可多选，Ctrl/Shift 点选）；只删列表记录，不删除已下载的文件。"));
    captureToolsRow->addWidget(m_captureSearchEdit, 1);
    captureToolsRow->addWidget(m_captureCountLabel);
    captureToolsRow->addWidget(m_deleteCaptureButton);
    capturesLayout->addLayout(captureToolsRow);
    connect(m_captureSearchEdit, &QLineEdit::textChanged, this,
            [this](const QString &) { renderCapturesTable(); });
    connect(m_deleteCaptureButton, &QPushButton::clicked, this,
            [this] { deleteSelectedCaptures(); });

    m_capturesTable = makeTable(
        {QStringLiteral("封面"), QStringLiteral("ID"), QStringLiteral("标题"),
         QStringLiteral("作者"), QStringLiteral("时长"), QStringLiteral("清晰度"),
         QStringLiteral("大小"), QStringLiteral("捕获时间")},
        QStringLiteral("❓ 开始捕获后在微信里播放的视频号视频会出现在这里（封面异步加载，加载不到显示占位）；可多选（Ctrl/Shift 点选）后点「下载选中」批量下载，双击直接下载选中项，右键有更多操作。"));
    m_capturesTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_capturesTable->setIconSize(QSize(64, 36));
    m_capturesTable->verticalHeader()->setDefaultSectionSize(44);
    m_capturesTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Fixed);
    m_capturesTable->setColumnWidth(0, 76);
    m_capturesTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_capturesTable->setContextMenuPolicy(Qt::CustomContextMenu);
    capturesLayout->addWidget(m_capturesTable, 1);
    connect(m_capturesTable, &QTableWidget::cellDoubleClicked, this,
            [this](int, int) { downloadSelected(m_audioOnlyCheck->isChecked()); });
    connect(m_capturesTable, &QTableWidget::itemSelectionChanged, this, [this] {
        if (m_renderingCaptures)
            return;
        updateCaptureDetail();
        syncCaptureActionState();
    });
    connect(m_capturesTable, &QTableWidget::customContextMenuRequested, this,
            [this](const QPoint &pos) { showCapturesContextMenu(pos); });

    // 选中详情面板：封面大图 + 标题/作者/时长大小/清晰度档/捕获时间
    auto *detailRow = new QHBoxLayout();
    m_detailCoverLabel = new QLabel(capturesBox);
    m_detailCoverLabel->setObjectName(QStringLiteral("detailCover"));
    m_detailCoverLabel->setFixedSize(168, 95);
    m_detailCoverLabel->setAlignment(Qt::AlignCenter);
    m_detailCoverLabel->setToolTip(
        QStringLiteral("❓ 选中捕获的封面大图；封面异步加载，加载不到时显示占位，不影响下载。"));
    auto *detailTextLayout = new QVBoxLayout();
    m_detailTitleLabel = new QLabel(QStringLiteral("选中一条捕获查看详情"), capturesBox);
    m_detailTitleLabel->setObjectName(QStringLiteral("detailTitle"));
    m_detailTitleLabel->setWordWrap(true);
    m_detailTitleLabel->setToolTip(QStringLiteral("❓ 选中捕获的标题。"));
    m_detailMetaLabel = new QLabel(capturesBox);
    m_detailMetaLabel->setObjectName(QStringLiteral("detailMeta"));
    m_detailMetaLabel->setWordWrap(true);
    m_detailMetaLabel->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    m_detailMetaLabel->setToolTip(
        QStringLiteral("❓ 选中捕获的作者、时长、大小、清晰度档与捕获时间；时长为按大小/码率估算时标注（估）。"));
    detailTextLayout->addWidget(m_detailTitleLabel);
    detailTextLayout->addWidget(m_detailMetaLabel, 1);
    detailRow->addWidget(m_detailCoverLabel);
    detailRow->addLayout(detailTextLayout, 1);
    capturesLayout->addLayout(detailRow);

    auto *tasksBox = new QGroupBox(QStringLiteral("下载任务"), splitter);
    auto *tasksLayout = new QVBoxLayout(tasksBox);
    m_tasksTable = makeTable(
        {QStringLiteral("ID"), QStringLiteral("标题"), QStringLiteral("作者"),
         QStringLiteral("模式"), QStringLiteral("进度"), QStringLiteral("状态"),
         QStringLiteral("速度"), QStringLiteral("产物 / 失败原因")},
        QStringLiteral("❓ 每个下载任务的进度（已下载/总大小）、速度与状态；完成后显示产物路径，失败显示原因（悬停看全文）。选中一行后可用下方按钮或右键暂停/继续/取消/重试/删除记录/打开所在文件夹。"));
    m_tasksTable->setIconSize(QSize(48, 27));
    m_tasksTable->verticalHeader()->setDefaultSectionSize(36);
    m_tasksTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_tasksTable->setContextMenuPolicy(Qt::CustomContextMenu);
    tasksLayout->addWidget(m_tasksTable, 1);
    connect(m_tasksTable, &QTableWidget::itemSelectionChanged, this, [this] {
        if (!m_renderingTasks)
            syncTaskActionState();
    });
    connect(m_tasksTable, &QTableWidget::customContextMenuRequested, this,
            [this](const QPoint &pos) { showTasksContextMenu(pos); });
    // 任务行操作按钮行（与右键菜单/下载菜单同一槽函数、按状态启停）
    auto *taskToolsRow = new QHBoxLayout();
    taskToolsRow->setSpacing(6);
    m_taskPauseButton = makeButton(
        QStringLiteral("暂停"),
        QStringLiteral("❓ 暂停选中的下载任务（排队中/下载中可用）；已下载部分保留，点「继续」接着下。"));
    m_taskResumeButton = makeButton(
        QStringLiteral("继续"),
        QStringLiteral("❓ 继续选中的已暂停任务，从已下载处接着下载。"));
    m_taskCancelButton = makeButton(
        QStringLiteral("取消"),
        QStringLiteral("❓ 取消选中的任务（排队/下载/暂停中可用）；取消后可用「重试」重新下载。"));
    m_taskRetryButton = makeButton(
        QStringLiteral("重试"),
        QStringLiteral("❓ 重新下载选中的失败/已取消任务（沿用原保存路径与设置）。"));
    m_taskDeleteButton = makeButton(
        QStringLiteral("删除记录"),
        QStringLiteral("❓ 删除选中的任务记录（已完成/失败/已取消/已暂停可用）；只删记录，不删除已下载的文件。"));
    m_taskOpenFolderButton = makeButton(
        QStringLiteral("打开所在文件夹"),
        QStringLiteral("❓ 在文件管理器里打开选中任务产物所在的文件夹。"));
    for (QPushButton *button :
         {m_taskPauseButton, m_taskResumeButton, m_taskCancelButton, m_taskRetryButton,
          m_taskDeleteButton, m_taskOpenFolderButton})
        taskToolsRow->addWidget(button);
    taskToolsRow->addStretch(1);
    tasksLayout->addLayout(taskToolsRow);
    connect(m_taskPauseButton, &QPushButton::clicked, this,
            [this] { runTaskAction(QStringLiteral("pause")); });
    connect(m_taskResumeButton, &QPushButton::clicked, this,
            [this] { runTaskAction(QStringLiteral("resume")); });
    connect(m_taskCancelButton, &QPushButton::clicked, this,
            [this] { runTaskAction(QStringLiteral("cancel")); });
    connect(m_taskRetryButton, &QPushButton::clicked, this,
            [this] { runTaskAction(QStringLiteral("retry")); });
    connect(m_taskDeleteButton, &QPushButton::clicked, this,
            [this] { runTaskAction(QStringLiteral("delete")); });
    connect(m_taskOpenFolderButton, &QPushButton::clicked, this,
            [this] { openTaskFolder(); });

    splitter->addWidget(capturesBox);
    splitter->addWidget(tasksBox);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    root->addWidget(splitter, 1);

    // ---- 设置：三类路径 / 仅音频 / 清晰度 / 文件名模板 / 音频格式 /
    // 写入元数据 / 下载连接数 / 完成通知（改动自动保存、随下载请求发送）----
    auto *settingsBox = new QGroupBox(QStringLiteral("下载设置"), central);
    settingsBox->setToolTip(QStringLiteral("❓ 视频、音频、图片（封面）分别保存到哪个文件夹，以及文件名模板、音频格式、元数据、连接数与完成通知；改动自动保存，下次打开仍生效。"));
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

    // 文件名模板：占位符 {title}{author}{date}{quality} 由核心展开，
    // 扩展名由核心按下载类型添加；留空按 {title}。
    const QString nameTemplateTip = QStringLiteral(
        "❓ 下载文件名的模板，可用占位符：{title} 标题、{author} 作者、{date} 日期、"
        "{quality} 清晰度，例如 {author}-{title}-{quality}。扩展名由核心按类型自动添加；"
        "留空按 {title}。改动自动保存，随每次下载发送。");
    auto *nameTemplateLabel = new QLabel(QStringLiteral("文件名模板"), settingsBox);
    nameTemplateLabel->setToolTip(nameTemplateTip);
    m_nameTemplateEdit = new QLineEdit(settingsBox);
    m_nameTemplateEdit->setToolTip(nameTemplateTip);
    m_nameTemplateEdit->setPlaceholderText(
        QStringLiteral("{title}（可用 {title} {author} {date} {quality}）"));
    settingsGrid->addWidget(nameTemplateLabel, 4, 0);
    settingsGrid->addWidget(m_nameTemplateEdit, 4, 1, 1, 2);

    const QString audioFormatTip = QStringLiteral(
        "❓ 仅音频下载时提取的音频格式：M4A 体积小兼容好（默认），MP3 通用，"
        "WAV/FLAC 无损但体积大。改动自动保存，随每次下载发送。");
    auto *audioFormatLabel = new QLabel(QStringLiteral("音频格式"), settingsBox);
    audioFormatLabel->setToolTip(audioFormatTip);
    m_audioFormatCombo = new QComboBox(settingsBox);
    m_audioFormatCombo->setToolTip(audioFormatTip);
    m_audioFormatCombo->addItem(QStringLiteral("M4A"), QStringLiteral("m4a"));
    m_audioFormatCombo->addItem(QStringLiteral("MP3"), QStringLiteral("mp3"));
    m_audioFormatCombo->addItem(QStringLiteral("WAV"), QStringLiteral("wav"));
    m_audioFormatCombo->addItem(QStringLiteral("FLAC"), QStringLiteral("flac"));
    const QString connectionsTip = QStringLiteral(
        "❓ 单个任务的下载连接数：连接越多通常越快，网络不稳时选 1 最稳，"
        "一般选 4，带宽充足可选 8。改动自动保存，随每次下载发送。");
    auto *connectionsLabel = new QLabel(QStringLiteral("下载连接数"), settingsBox);
    connectionsLabel->setToolTip(connectionsTip);
    m_connectionsCombo = new QComboBox(settingsBox);
    m_connectionsCombo->setToolTip(connectionsTip);
    m_connectionsCombo->addItem(QStringLiteral("1（最稳）"), 1);
    m_connectionsCombo->addItem(QStringLiteral("4"), 4);
    m_connectionsCombo->addItem(QStringLiteral("8（最快）"), 8);
    m_writeMetadataCheck = new QCheckBox(QStringLiteral("写入元数据"), settingsBox);
    m_writeMetadataCheck->setToolTip(
        QStringLiteral("❓ 勾选后把标题、作者等信息写入下载文件的元数据（播放器里能看到标题/作者）；不勾选则不写入。改动自动保存，随每次下载发送。"));
    m_notifyCheck = new QCheckBox(QStringLiteral("下载完成通知"), settingsBox);
    m_notifyCheck->setToolTip(
        QStringLiteral("❓ 勾选后下载完成时弹系统通知（托盘图标同时显示，点通知打开产物所在文件夹）；系统托盘不可用时改为日志+状态栏提示。改动自动保存。"));
    auto *optionsRow2 = new QHBoxLayout();
    optionsRow2->addWidget(audioFormatLabel);
    optionsRow2->addWidget(m_audioFormatCombo);
    optionsRow2->addSpacing(16);
    optionsRow2->addWidget(connectionsLabel);
    optionsRow2->addWidget(m_connectionsCombo);
    optionsRow2->addSpacing(16);
    optionsRow2->addWidget(m_writeMetadataCheck);
    optionsRow2->addSpacing(16);
    optionsRow2->addWidget(m_notifyCheck);
    optionsRow2->addStretch(1);
    settingsGrid->addLayout(optionsRow2, 5, 0, 1, 3);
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
    m_refreshCapturesAction = makeAction(
        captureMenu, QStringLiteral("刷新捕获列表"),
        QStringLiteral("❓ 立即向核心刷新捕获列表（平时每 2 秒自动刷新）。"));
    connect(m_refreshCapturesAction, &QAction::triggered, this,
            [this] { refreshCaptures(false); });
    QAction *searchCaptureAction = makeAction(
        captureMenu, QStringLiteral("搜索捕获…"),
        QStringLiteral("❓ 跳到捕获列表上方的搜索框，按标题或作者过滤。"),
        QKeySequence(QStringLiteral("Ctrl+F")));
    connect(searchCaptureAction, &QAction::triggered, this, [this] {
        m_captureSearchEdit->setFocus();
        m_captureSearchEdit->selectAll();
    });
    // 不绑 Delete 快捷键：窗口级快捷键会抢搜索框/模板框里的删字按键。
    m_deleteCaptureAction = makeAction(
        captureMenu, QStringLiteral("删除选中捕获"),
        QStringLiteral("❓ 删除选中的捕获记录（可多选）；只删列表记录，不删除已下载的文件。"));
    connect(m_deleteCaptureAction, &QAction::triggered, this,
            [this] { deleteSelectedCaptures(); });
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
        QStringLiteral("❓ 下载左侧列表中选中的视频（可多选批量下载；按下方设置：保存目录、清晰度、文件名模板等，以及是否仅音频）。也可双击直接下载选中项。"),
        QKeySequence(QStringLiteral("Ctrl+D")));
    connect(m_downloadAction, &QAction::triggered, this,
            [this] { downloadSelected(m_audioOnlyCheck->isChecked()); });
    m_audioAction = makeAction(
        downloadMenu, QStringLiteral("仅音频"),
        QStringLiteral("❓ 只下载选中视频的音频（可多选；按下方音频格式提取），不保存画面。"),
        QKeySequence(QStringLiteral("Ctrl+Shift+A")));
    connect(m_audioAction, &QAction::triggered, this, [this] { downloadSelected(true); });
    downloadMenu->addSeparator();
    // 任务行操作：与任务表下方按钮/右键菜单同一槽函数，按选中任务状态启停
    m_taskPauseAction = makeAction(
        downloadMenu, QStringLiteral("暂停选中任务"),
        QStringLiteral("❓ 暂停右侧任务列表中选中的任务（排队中/下载中可用）；已下载部分保留，可继续。"));
    connect(m_taskPauseAction, &QAction::triggered, this,
            [this] { runTaskAction(QStringLiteral("pause")); });
    m_taskResumeAction = makeAction(
        downloadMenu, QStringLiteral("继续选中任务"),
        QStringLiteral("❓ 继续选中的已暂停任务，从已下载处接着下载。"));
    connect(m_taskResumeAction, &QAction::triggered, this,
            [this] { runTaskAction(QStringLiteral("resume")); });
    m_taskCancelAction = makeAction(
        downloadMenu, QStringLiteral("取消选中任务"),
        QStringLiteral("❓ 取消选中的任务（排队/下载/暂停中可用）；取消后可用「重试」重新下载。"));
    connect(m_taskCancelAction, &QAction::triggered, this,
            [this] { runTaskAction(QStringLiteral("cancel")); });
    m_taskRetryAction = makeAction(
        downloadMenu, QStringLiteral("重试选中任务"),
        QStringLiteral("❓ 重新下载选中的失败/已取消任务（沿用原保存路径与设置）。"));
    connect(m_taskRetryAction, &QAction::triggered, this,
            [this] { runTaskAction(QStringLiteral("retry")); });
    m_taskDeleteAction = makeAction(
        downloadMenu, QStringLiteral("删除选中任务记录"),
        QStringLiteral("❓ 删除选中的任务记录（已完成/失败/已取消/已暂停可用）；只删记录，不删除已下载的文件。"));
    connect(m_taskDeleteAction, &QAction::triggered, this,
            [this] { runTaskAction(QStringLiteral("delete")); });
    m_taskOpenFolderAction = makeAction(
        downloadMenu, QStringLiteral("打开选中任务所在文件夹"),
        QStringLiteral("❓ 在文件管理器里打开选中任务产物所在的文件夹。"));
    connect(m_taskOpenFolderAction, &QAction::triggered, this,
            [this] { openTaskFolder(); });
    m_refreshTasksAction = makeAction(
        downloadMenu, QStringLiteral("刷新任务列表"),
        QStringLiteral("❓ 立即向核心刷新下载任务列表（平时每 2 秒自动刷新）。"));
    connect(m_refreshTasksAction, &QAction::triggered, this,
            [this] { refreshTasks(false); });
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
    QAction *nameTemplateAction = makeAction(
        settingsMenu, QStringLiteral("文件名模板…"),
        QStringLiteral("❓ 跳到下方文件名模板输入框；可用占位符 {title} {author} {date} {quality}，例如 {author}-{title}。"));
    connect(nameTemplateAction, &QAction::triggered, this, [this] {
        m_nameTemplateEdit->setFocus();
        m_nameTemplateEdit->selectAll();
    });
    // 音频格式/连接数子菜单：与设置区下拉同一组值，选中即写回下拉框，
    // 保存与下载只认下拉框这一份状态（同清晰度子菜单口径）。
    QMenu *audioFormatMenu = settingsMenu->addMenu(QStringLiteral("音频格式"));
    audioFormatMenu->setToolTipsVisible(true);
    m_audioFormatGroup = new QActionGroup(this);
    m_audioFormatGroup->setExclusive(true);
    const QList<QPair<QString, QString>> audioFormats = {
        {QStringLiteral("M4A"), QStringLiteral("m4a")},
        {QStringLiteral("MP3"), QStringLiteral("mp3")},
        {QStringLiteral("WAV"), QStringLiteral("wav")},
        {QStringLiteral("FLAC"), QStringLiteral("flac")},
    };
    for (const auto &format : audioFormats) {
        QAction *action = makeAction(
            audioFormatMenu, format.first,
            QStringLiteral("❓ 仅音频下载时提取的音频格式：M4A 体积小兼容好，MP3 通用，WAV/FLAC 无损但体积大。"));
        action->setCheckable(true);
        action->setData(format.second);
        m_audioFormatGroup->addAction(action);
    }
    connect(m_audioFormatGroup, &QActionGroup::triggered, this, [this](QAction *action) {
        const int index = m_audioFormatCombo->findData(action->data());
        if (index >= 0)
            m_audioFormatCombo->setCurrentIndex(index); // 触发保存+菜单同步
    });
    QMenu *connectionsMenu = settingsMenu->addMenu(QStringLiteral("下载连接数"));
    connectionsMenu->setToolTipsVisible(true);
    m_connectionsGroup = new QActionGroup(this);
    m_connectionsGroup->setExclusive(true);
    const QList<QPair<QString, int>> connectionOptions = {
        {QStringLiteral("1（最稳）"), 1},
        {QStringLiteral("4"), 4},
        {QStringLiteral("8（最快）"), 8},
    };
    for (const auto &option : connectionOptions) {
        QAction *action = makeAction(
            connectionsMenu, option.first,
            QStringLiteral("❓ 单个任务的下载连接数：越多通常越快，网络不稳时选 1 最稳，一般选 4。"));
        action->setCheckable(true);
        action->setData(option.second);
        m_connectionsGroup->addAction(action);
    }
    connect(m_connectionsGroup, &QActionGroup::triggered, this, [this](QAction *action) {
        const int index = m_connectionsCombo->findData(action->data());
        if (index >= 0)
            m_connectionsCombo->setCurrentIndex(index); // 触发保存+菜单同步
    });
    m_writeMetadataAction = makeAction(
        settingsMenu, QStringLiteral("写入元数据"),
        QStringLiteral("❓ 勾选后把标题、作者等信息写入下载文件的元数据；不勾选则不写入。"));
    m_writeMetadataAction->setCheckable(true);
    connect(m_writeMetadataAction, &QAction::toggled, this,
            [this](bool checked) { m_writeMetadataCheck->setChecked(checked); });
    m_notifyAction = makeAction(
        settingsMenu, QStringLiteral("下载完成通知"),
        QStringLiteral("❓ 勾选后下载完成时弹系统通知（托盘图标同时显示）；托盘不可用时改为日志+状态栏提示。"));
    m_notifyAction->setCheckable(true);
    connect(m_notifyAction, &QAction::toggled, this,
            [this](bool checked) { m_notifyCheck->setChecked(checked); });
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
    if (m_audioFormatGroup && m_audioFormatCombo) {
        const QString format = m_audioFormatCombo->currentData().toString();
        for (QAction *action : m_audioFormatGroup->actions()) {
            if (action->data().toString() == format && !action->isChecked())
                action->setChecked(true);
        }
    }
    if (m_connectionsGroup && m_connectionsCombo) {
        const int connections = m_connectionsCombo->currentData().toInt();
        for (QAction *action : m_connectionsGroup->actions()) {
            if (action->data().toInt() == connections && !action->isChecked())
                action->setChecked(true);
        }
    }
    if (m_writeMetadataAction && m_writeMetadataCheck &&
        m_writeMetadataAction->isChecked() != m_writeMetadataCheck->isChecked())
        m_writeMetadataAction->setChecked(m_writeMetadataCheck->isChecked());
    if (m_notifyAction && m_notifyCheck &&
        m_notifyAction->isChecked() != m_notifyCheck->isChecked())
        m_notifyAction->setChecked(m_notifyCheck->isChecked());
    if (m_refreshCapturesAction)
        m_refreshCapturesAction->setEnabled(ready);
    if (m_refreshTasksAction)
        m_refreshTasksAction->setEnabled(ready);
    syncCaptureActionState(); // 删除捕获启停 + 下载按钮计数文案
    syncTaskActionState();    // 任务按钮/菜单按选中任务状态启停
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
            QStringLiteral("%1尚未设置，请先在下方「下载设置」里填写或浏览选择。")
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
            "2. 在微信里打开视频号，播放要下载的视频，捕获到的视频会出现在左侧列表（带封面，可按标题/作者搜索，选中看下方详情）；\n"
            "3. 选中一条或多条（Ctrl/Shift 多选），点「下载选中」或「仅音频」（也可双击），进度看右侧任务列表；\n"
            "4. 任务可暂停/继续/取消/重试/删除记录/打开所在文件夹（任务表下方按钮、右键或 下载 菜单）；\n"
            "5. 视频/音频/图片分别保存到下方设置的三类路径，可在 文件 菜单里打开对应文件夹；"
            "文件名模板（{title} {author} {date} {quality}）、音频格式、写入元数据、下载连接数与完成通知都在下方「下载设置」；\n"
            "6. 不用时点「停止捕获」还原网络；长期不用可用「卸载证书并还原网络」清掉证书。\n\n"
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
    settings.nameTemplate = m_nameTemplateEdit->text().trimmed();
    settings.audioFormat = m_audioFormatCombo->currentData().toString();
    settings.writeMetadata = m_writeMetadataCheck->isChecked();
    settings.connections = m_connectionsCombo->currentData().toInt();
    settings.notifyOnComplete = m_notifyCheck->isChecked();
    SettingsStore::save(settings);
}

} // namespace wcd
