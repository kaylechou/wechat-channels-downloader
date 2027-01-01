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
//   POST /api/shutdown        还原网络后核心退出（CoreProcessManager 分阶段退出）
#include "ui/StatusLight.h"

#include <QMainWindow>
#include <QString>
#include <QStringList>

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
};

} // namespace wcd
