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
//   GET  /api/captures        duration_sec/quality_label/size_bytes
//   POST /api/download        {capture_id, mode, video_dir, audio_dir, image_dir, quality}
//   GET  /api/tasks           error/out_files/output_path/speed_bps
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

#include <QMainWindow>
#include <QString>
#include <QStringList>

class QAction;
class QActionGroup;
class QCheckBox;
class QCloseEvent;
class QComboBox;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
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
    QString selectedCaptureId() const;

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

    QLineEdit *m_videoDirEdit = nullptr;
    QLineEdit *m_audioDirEdit = nullptr;
    QLineEdit *m_imageDirEdit = nullptr;
    QCheckBox *m_audioOnlyCheck = nullptr;
    QComboBox *m_qualityCombo = nullptr;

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

    // 操作忙碌标记：按钮与菜单共用同一份，syncMenuState 据此禁用，
    // 避免轮询/状态同步把进行中的操作重新启用造成重复提交。
    bool m_detectBusy = false;
    bool m_captureBusy = false;
    bool m_downloadBusy = false;
    bool m_uninstallBusy = false;
    bool m_diagBusy = false;
    bool m_updateBusy = false;
    bool m_repairBusy = false;
};

} // namespace wcd
