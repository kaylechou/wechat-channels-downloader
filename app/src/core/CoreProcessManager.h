#pragma once
// 核心进程生命周期管理：随包拉起 / 附着外部核心 / 健康探测 /
// 分阶段退出。界面不直接碰 QProcess。
//
// 拉起：canonical 布局 <程序目录>/wcd[.exe]（core/wcd 仅开发兜底，
// WCD_CORE_PATH 须过校验）；每次运行生成 token 经核心 stdin 传入
// （-token-stdin），不进命令行/环境变量/日志；核心监听随机回环
// 端口并在 stdout 打印 WCD_READY 行报端口。
//
// 分阶段退出（fail-closed）：先调 /api/shutdown（30 秒）并校验回执
// （system_proxy_set/proxy_running 均为 false），回执到达前绝不强杀
// （否则系统代理指向死端口断网）；35 秒看门狗只弹窗问用户、不自动
// 强杀；只有回执确认、核心无响应超时后用户明确强制、或核心尚未
// 就绪（捕获不可能已开始）才走关 stdin→等 10 秒→terminate→kill。
// 界面异常退出时核心靠 stdin EOF 自行还原网络。
#include <QObject>
#include <QString>

class QProcess;

namespace wcd {

class LocalApiClient;

class CoreProcessManager : public QObject {
    Q_OBJECT
public:
    // api 用于 shutdown/health 请求（由界面持有，注入进来避免环依赖）。
    explicit CoreProcessManager(LocalApiClient *api, QObject *parent = nullptr);
    ~CoreProcessManager() override;

    // 拉起随包核心；saveDir 作为核心 -out 初始目录。
    void launch(const QString &saveDir);
    // 开发联调附着已运行核心（WCD_PORT+WCD_TOKEN），不拉起随包核心。
    void attachExternal(int port, const QString &token);

    bool isReady() const { return m_ready; }
    bool isExternal() const { return m_external; }
    bool isRunning() const; // 子进程在跑（附着模式为 false）
    QString baseUrl() const { return m_baseUrl; }
    QString token() const { return m_token; }
    bool shutdownAnswered() const { return m_shutdownAnswered; }

    // 健康探测：GET /api/health，回调语义同 LocalApiClient。
    void probeHealth(bool quiet);

    // 关窗分阶段退出。返回值供界面决定是否放行 closeEvent：
    enum class CloseDecision {
        AcceptNow,     // 无子进程/附着模式：直接关
        ForceClosing,  // 核心未就绪：已开始强制收尾，等 readyToClose
        AwaitingReceipt // 已发 /api/shutdown，等回执/看门狗信号
    };
    CloseDecision beginClose();
    // 用户在失败/看门狗弹窗里明确选强行退出。
    void forceClose();
    // 用户选继续等待：重新武装 35 秒看门狗。
    void resumeWaiting();
    // 用户取消关闭：回到正常运行（shutdown 请求若后到回执将被忽略）。
    void cancelClose();

signals:
    void logMessage(const QString &message);
    void statusMessage(const QString &message);
    // 核心就绪（含附着模式）：界面据此给 LocalApiClient 设端点并刷新。
    void ready(const QString &baseUrl, const QString &token);
    // 启动失败需弹窗（核心未找到）；其余失败只走 log/status。
    void launchFailed(const QString &userMessage);
    // 子进程退出（非关窗流程时界面据此提示并置状态灯）。
    void exited(int exitCode, bool crashExit, bool wasReady);
    void healthResult(bool ok, const QString &version, const QString &ffmpegVersion,
                      const QString &error, bool quiet);
    // shutdown 回执确认已还原（或旧核心无回执字段以成功响应为准，
    // hasReceipt 区分日志文案）；随后自动收尾子进程并 emit readyToClose。
    void shutdownConfirmed(bool hasReceipt);
    // shutdown 失败/回执显示未还原：界面弹窗问是否强行退出。
    void shutdownFailed(const QString &failure);
    // 35 秒看门狗到期仍无回执：界面弹窗问强行退出还是继续等。
    void shutdownWatchdogExpired();
    // 子进程已收尾，界面可真正关闭窗口。
    void readyToClose();

private:
    QString findCoreExecutable();
    void onCoreOutput();
    void finishProcessAndClose(); // 关 stdin→等→terminate→kill→readyToClose
    void armShutdownWatchdog();

    LocalApiClient *m_api = nullptr;
    QProcess *m_process = nullptr; // 随包核心子进程（附着模式为 nullptr）
    QString m_baseUrl;             // 核心 ready 后才有值
    QString m_token;               // 每次运行生成，经 stdin 传给核心，不落日志
    QString m_stdoutBuffer;        // WCD_READY 行可能分片到达，按行缓冲
    bool m_ready = false;
    bool m_external = false;
    bool m_closing = false;          // 分阶段退出进行中
    bool m_shutdownAnswered = false; // /api/shutdown 已回执（看门狗据此判断）
};

} // namespace wcd
