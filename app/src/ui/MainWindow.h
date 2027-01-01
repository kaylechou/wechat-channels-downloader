#pragma once
// 主窗口：只负责界面组装与用户操作编排。核心进程归
// CoreProcessManager、网络归 LocalApiClient、运行状态归
// AppStateStore、偏好归 SettingsStore，窗口不直接碰 QProcess/QSettings。
//
// 核心 API（字段名与核心 detect/api 统一，勿自创别名）：
//   GET  /api/health          版本 / FFmpeg / 代理状态
//   GET  /api/detect          wechat_found/wechat_version、render_path、
//                             proxy_running/proxy_addr/system_proxy_set、
//                             ca_exists/cert_trusted（存在≠已信任）
//   GET  /api/captures        cover_url/title/author/duration_sec/
//                             quality_label/size_bytes(兼容 file_size)/specs/captured_at
//   DELETE /api/captures/{id} 删除一条捕获记录（不删已下载文件）
//   POST /api/download        {capture_id, mode, video_dir, audio_dir, image_dir,
//                             quality, name_template, audio_format,
//                             write_metadata, connections}
//   GET  /api/tasks           author/cover_url/error/out_files/output_path/
//                             speed_bps/downloaded_bytes/total_bytes，
//                             status 含 paused/cancelled
//   POST /api/tasks/{id}/pause|resume|cancel|retry  任务行操作
//   DELETE /api/tasks/{id}    删除一条任务记录（不删已下载文件）
//   POST /api/proxy/start     装证书信任+设系统代理+起代理，返回 proxy_addr
//   POST /api/proxy/stop      还原系统代理后停代理，失败如实报错
//   POST /api/diag            核心写真实诊断报告文件并返回 report
//   POST /api/cert/uninstall  还原网络+移除信任+删 CA，失败如实报错
//   GET  /api/update/check    含 beta；失败返回 ok:false，绝不冒充已是最新
//                             （含 notes/html_url/asset_name，asset_name 可能为空）
//   POST /api/update/download {} 多连接+续传+sha256 校验，长耗时（10 分钟超时）
//   POST /api/update/install  {path} 停捕获/还原网络后启动安装程序
//   POST /api/repair/compat   {} 切兼容模式（handleFinder=false，自动备份）
//   POST /api/repair/restore  {} 还原 engineConfig
//   POST /api/shutdown        还原网络后核心退出（CoreProcessManager 分阶段退出）
#include "ui/StatusLight.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QMainWindow>
#include <QPixmap>
#include <QPoint>
#include <QSet>
#include <QString>
#include <QStringList>

class QAction;
class QActionGroup;
class QCheckBox;
class QCloseEvent;
class QComboBox;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QPlainTextEdit;
class QPushButton;
class QSystemTrayIcon;
class QTableWidget;
class QTimer;

namespace wcd {

class AppStateStore;
class CoreProcessManager;
class LocalApiClient;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override = default; // 子进程兜底收尾在 CoreProcessManager 析构

protected:
    void closeEvent(QCloseEvent *event) override;

private:
    void buildUi();
    // 菜单栏：每项复用按钮的同一槽函数/同一状态，不另起第二套逻辑；
    // 启用/禁用与勾选状态统一由 syncMenuState 按核心就绪/捕获/忙碌同步。
    void buildMenus();
    void syncMenuState();
    void runOneClickDetect(); // 一键检测按钮与菜单/F5 共用
    void browseDir(QLineEdit *edit, const QString &label);
    void openDownloadFolder(QLineEdit *edit, const QString &label);
    void showUsage();
    void showAbout();
    QTableWidget *makeTable(const QStringList &headers, const QString &tip);
    QPushButton *makeButton(const QString &text, const QString &tip, bool danger = false);
    void log(const QString &message);
    void saveSettings();
    bool showComplianceNoticeIfNeeded();
    void onCoreReady();
    void wireCoreSignals();

    // 操作（MainWindowOperations.cpp）
    void checkHealth(bool quiet);
    void handleHealthResult(bool ok, const QString &version, const QString &ffmpegVersion,
                            const QString &error, bool quiet);
    void runDetect();
    void refreshCaptures(bool quiet);
    void refreshTasks(bool quiet);
    void toggleCapture();
    void setCapturingUi(bool capturing);
    void downloadSelected(bool audioOnly);
    void uninstallCertAndRestoreNetwork();
    void exportDiag();
    void checkUpdates();
    // 更新下载/安装（checkUpdates 确认后链式调用，m_updateBusy 全程持有）
    void downloadUpdateAndInstall(const QString &latest, const QString &assetName);
    void installDownloadedUpdate(const QString &path, const QString &version);
    // 兼容模式：LiteApp 渲染路径时切网页路径 / 还原 engineConfig
    void switchCompatMode();
    void restoreEngineConfig();
    QString selectedCaptureId() const; // 当前行（详情面板用）
    QStringList selectedCaptureIds() const; // 全部选中行（多选下载/删除）

    // 捕获/任务列表渲染与行操作（MainWindowLibrary.cpp）
    // 数据以 m_captures/m_tasks 全量数组为准，渲染时套搜索过滤；
    // 轮询只在指纹变化时重渲染，保留选中/当前行/滚动。
    void renderCapturesTable();
    void renderTasksTable();
    void updateCaptureDetail();
    void syncCaptureActionState(); // 删除捕获按钮/菜单 + 下载按钮计数文案
    void syncTaskActionState();    // 任务按钮/菜单按选中任务 status 启停
    void deleteSelectedCaptures();
    void runTaskAction(const QString &verb); // pause/resume/cancel/retry/delete
    void openTaskFolder();
    QJsonObject selectedTaskObject() const;
    void showCapturesContextMenu(const QPoint &pos);
    void showTasksContextMenu(const QPoint &pos);
    // 封面异步加载：https CDN 直连（不带核心 token），并发上限+缓存上限，
    // 失败占位且本会话不重试，不卡界面、不刷日志（URL 可能带签名，不记日志）。
    void requestCover(const QString &url);
    void pumpCoverQueue();
    QPixmap coverThumb(const QString &url, int width, int height) const;
    QPixmap coverPlaceholder(int width, int height, const QString &text) const;
    // 下载完成通知：QSystemTrayIcon 系统通知（托盘不可用时日志+状态栏+
    // 任务栏闪烁兜底）；开关在设置区/设置菜单，关掉同时隐藏托盘图标。
    void setupTrayIcon();
    void updateTrayVisibility();
    void notifyTaskCompleted(const QString &title, const QString &outputPath);

    LocalApiClient *m_api = nullptr;
    CoreProcessManager *m_core = nullptr;
    AppStateStore *m_state = nullptr;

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
    QLineEdit *m_captureSearchEdit = nullptr;
    QLabel *m_captureCountLabel = nullptr;
    QPushButton *m_deleteCaptureButton = nullptr;
    // 选中捕获详情面板
    QLabel *m_detailCoverLabel = nullptr;
    QLabel *m_detailTitleLabel = nullptr;
    QLabel *m_detailMetaLabel = nullptr;
    QString m_detailCaptureId;
    QString m_detailCoverUrl;
    // 任务行操作按钮（与右键菜单/下载菜单同一槽函数、同一启停状态）
    QPushButton *m_taskPauseButton = nullptr;
    QPushButton *m_taskResumeButton = nullptr;
    QPushButton *m_taskCancelButton = nullptr;
    QPushButton *m_taskRetryButton = nullptr;
    QPushButton *m_taskDeleteButton = nullptr;
    QPushButton *m_taskOpenFolderButton = nullptr;

    QLineEdit *m_videoDirEdit = nullptr;
    QLineEdit *m_audioDirEdit = nullptr;
    QLineEdit *m_imageDirEdit = nullptr;
    QCheckBox *m_audioOnlyCheck = nullptr;
    QComboBox *m_qualityCombo = nullptr;
    QLineEdit *m_nameTemplateEdit = nullptr;
    QComboBox *m_audioFormatCombo = nullptr;
    QCheckBox *m_writeMetadataCheck = nullptr;
    QComboBox *m_connectionsCombo = nullptr;
    QCheckBox *m_notifyCheck = nullptr;

    // 全量列表数据与封面缓存（渲染/详情/行操作都从这里取，不读单元格文本）
    QJsonArray m_captures;
    QJsonArray m_tasks;
    QNetworkAccessManager *m_coverNam = nullptr;
    QHash<QString, QPixmap> m_coverCache;
    QList<QString> m_coverCacheOrder; // FIFO 淘汰，缓存上限见 pumpCoverQueue
    QSet<QString> m_coverPending;
    QSet<QString> m_coverFailed;
    QList<QString> m_coverQueue;
    bool m_renderingCaptures = false; // 重渲染期间忽略选中变化信号
    bool m_renderingTasks = false;
    // 完成通知：上轮各任务状态（首轮只建基线不通知历史已完成）
    QHash<QString, QString> m_taskStatuses;
    bool m_taskBaselineDone = false;
    QSystemTrayIcon *m_trayIcon = nullptr;
    QString m_lastCompletedPath; // 点通知时打开所在文件夹

    QPlainTextEdit *m_logEdit = nullptr;
    QTimer *m_pollTimer = nullptr;

    // 菜单动作（与对应按钮同槽函数，状态由 syncMenuState 统一同步）
    QAction *m_detectAction = nullptr;
    QAction *m_captureAction = nullptr;
    QAction *m_downloadAction = nullptr;
    QAction *m_audioAction = nullptr;
    QAction *m_uninstallAction = nullptr;
    QAction *m_diagAction = nullptr;
    QAction *m_updateAction = nullptr;
    QAction *m_compatAction = nullptr;
    QAction *m_restoreConfigAction = nullptr;
    QAction *m_audioOnlyAction = nullptr;
    QActionGroup *m_qualityGroup = nullptr;
    QAction *m_deleteCaptureAction = nullptr;
    QAction *m_refreshCapturesAction = nullptr;
    QAction *m_refreshTasksAction = nullptr;
    QAction *m_taskPauseAction = nullptr;
    QAction *m_taskResumeAction = nullptr;
    QAction *m_taskCancelAction = nullptr;
    QAction *m_taskRetryAction = nullptr;
    QAction *m_taskDeleteAction = nullptr;
    QAction *m_taskOpenFolderAction = nullptr;
    QActionGroup *m_audioFormatGroup = nullptr;
    QActionGroup *m_connectionsGroup = nullptr;
    QAction *m_writeMetadataAction = nullptr;
    QAction *m_notifyAction = nullptr;

    // 操作忙碌标记：按钮与菜单共用同一份，syncMenuState 据此禁用，
    // 避免轮询/状态同步把进行中的操作重新启用造成重复提交。
    bool m_detectBusy = false;
    bool m_captureBusy = false;
    bool m_downloadBusy = false;
    bool m_uninstallBusy = false;
    bool m_diagBusy = false;
    bool m_updateBusy = false;
    bool m_repairBusy = false;
    bool m_deleteCaptureBusy = false;
    bool m_taskActionBusy = false;
};

} // namespace wcd
