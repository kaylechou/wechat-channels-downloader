#include "core/CoreProcessManager.h"

#include "net/LocalApiClient.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QProcessEnvironment>
#include <QStringList>
#include <QTimer>
#include <QUuid>

namespace wcd {

CoreProcessManager::CoreProcessManager(LocalApiClient *api, QObject *parent)
    : QObject(parent), m_api(api)
{
}

CoreProcessManager::~CoreProcessManager()
{
    // 正常关窗走 beginClose 的还原流程；这里只兜底杀掉残留子进程，
    // 核心侧靠 stdin EOF 还原系统代理。
    if (m_process && m_process->state() != QProcess::NotRunning) {
        m_process->closeWriteChannel();
        if (!m_process->waitForFinished(2000)) {
            m_process->terminate();
            if (!m_process->waitForFinished(1000))
                m_process->kill();
        }
    }
}

bool CoreProcessManager::isRunning() const
{
    return m_process && m_process->state() != QProcess::NotRunning;
}

void CoreProcessManager::attachExternal(int port, const QString &token)
{
    m_external = true;
    m_token = token;
    m_baseUrl = QStringLiteral("http://127.0.0.1:%1").arg(port);
    m_ready = true;
    emit logMessage(
        QStringLiteral("附着外部核心 %1（WCD_PORT/WCD_TOKEN 开发模式，不拉起随包核心）")
            .arg(m_baseUrl));
    emit ready(m_baseUrl, m_token);
}

QString CoreProcessManager::findCoreExecutable()
{
    const QString exeName =
#ifdef Q_OS_WIN
        QStringLiteral("wcd.exe");
#else
        QStringLiteral("wcd");
#endif
    const QString appDir = QCoreApplication::applicationDirPath();
    // Canonical 随包布局优先：核心与界面同目录（packaging/NSIS/
    // verify_staging 全链路口径，Mac 为 Contents/MacOS/wcd）。同目录有
    // 核心就用它，环境变量不得覆盖随包核心（防 PATH/环境注入换核）。
    const QString bundled = appDir + QLatin1Char('/') + exeName;
    if (QFileInfo::exists(bundled))
        return QFileInfo(bundled).absoluteFilePath();

    // WCD_CORE_PATH 仅开发兜底，且必须过校验：文件存在、文件名就是
    // wcd[.exe]、位于应用目录内；应用目录外只在显式开发模式
    // （WCD_DEV_MODE=1）下接受。校验不过一律忽略并记日志，不静默信任。
    const QString envPath = QString::fromUtf8(qgetenv("WCD_CORE_PATH")).trimmed();
    if (!envPath.isEmpty()) {
        const QFileInfo info(envPath);
        const bool devMode =
            QString::fromUtf8(qgetenv("WCD_DEV_MODE")).trimmed() == QStringLiteral("1");
        QString reason;
        if (!info.exists() || !info.isFile())
            reason = QStringLiteral("文件不存在");
        else if (info.fileName().compare(exeName, Qt::CaseInsensitive) != 0)
            reason = QStringLiteral("文件名不是 %1").arg(exeName);
        else if (!info.isExecutable())
            reason = QStringLiteral("不可执行");
        else if (!devMode) {
            const QString canon = info.canonicalFilePath();
            const QString appCanon = QDir(appDir).canonicalPath();
            QString canonCmp = canon;
            QString appCmp = appCanon;
#ifdef Q_OS_WIN
            canonCmp = canonCmp.toLower();
            appCmp = appCmp.toLower();
#endif
            if (appCanon.isEmpty() ||
                !(canonCmp == appCmp ||
                  canonCmp.startsWith(appCmp + QLatin1Char('/'))))
                reason = QStringLiteral("不在应用目录内（开发联调请同时设 WCD_DEV_MODE=1）");
        }
        if (reason.isEmpty())
            return info.absoluteFilePath();
        emit logMessage(QStringLiteral("忽略 WCD_CORE_PATH=%1：%2。").arg(envPath, reason));
    }

    // 开发构建兜底（正式包不得只放 core/）。
    const QStringList candidates = {
        appDir + QStringLiteral("/core/") + exeName,
        appDir + QStringLiteral("/../core/") + exeName,
    };
    for (const QString &cand : candidates) {
        if (QFileInfo::exists(cand))
            return QFileInfo(cand).absoluteFilePath();
    }
    return QString();
}

void CoreProcessManager::launch(const QString &saveDir)
{
    const QString coreExe = findCoreExecutable();
    if (coreExe.isEmpty()) {
        emit logMessage(QStringLiteral("未找到随包核心（wcd），无法捕获/下载。请确认安装包完整；"
                                       "开发联调可用 WCD_CORE_PATH+WCD_DEV_MODE=1 指定核心后重启。"));
        emit statusMessage(QStringLiteral("未找到随包核心"));
        emit launchFailed(QStringLiteral("未在程序目录下找到随包核心 wcd。\n"
                                         "请确认安装包完整后重试。"));
        return;
    }
    // 每次运行生成随机 token，经 stdin 传给核心；不进命令行/环境/日志。
    m_token = QUuid::createUuid().toString(QUuid::WithoutBraces).remove(QLatin1Char('-')) +
              QUuid::createUuid().toString(QUuid::WithoutBraces).remove(QLatin1Char('-'));
    m_ready = false;
    m_baseUrl.clear();
    m_stdoutBuffer.clear();
    m_external = false;
    if (m_process) {
        m_process->deleteLater();
        m_process = nullptr;
    }
    m_process = new QProcess(this);
    QProcess *process = m_process;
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
    process->setProcessEnvironment(env);
    process->setWorkingDirectory(QFileInfo(coreExe).absolutePath());

    connect(process, &QProcess::readyReadStandardOutput, this, [this, process] {
        if (process == m_process)
            onCoreOutput();
    });
    connect(process, &QProcess::readyReadStandardError, this, [this, process] {
        const QString text = QString::fromUtf8(process->readAllStandardError());
        for (const QString &line : text.split(QLatin1Char('\n'), Qt::SkipEmptyParts))
            emit logMessage(QStringLiteral("核心：%1").arg(line.trimmed()));
    });
    connect(process, &QProcess::finished, this,
            [this, process](int exitCode, QProcess::ExitStatus status) {
                if (process != m_process)
                    return; // 已被新一轮拉起取代的旧进程
                const bool wasReady = m_ready;
                m_ready = false;
                if (!m_closing)
                    emit exited(exitCode, status == QProcess::CrashExit, wasReady);
            });
    connect(process, &QProcess::errorOccurred, this,
            [this, process](QProcess::ProcessError) {
                if (process == m_process && !m_closing)
                    emit logMessage(QStringLiteral("核心进程错误：%1").arg(process->errorString()));
            });

    emit logMessage(QStringLiteral("正在启动随包核心…"));
    process->start(coreExe, {QStringLiteral("serve"), QStringLiteral("-port"),
                             QStringLiteral("0"), QStringLiteral("-token-stdin"),
                             QStringLiteral("-out"), saveDir.trimmed()});
    if (!process->waitForStarted(5000)) {
        emit logMessage(QStringLiteral("核心启动失败：%1").arg(process->errorString()));
        emit statusMessage(QStringLiteral("核心启动失败"));
        return;
    }
    process->write(m_token.toUtf8() + '\n');
    // 不关闭 stdin：保持管道打开，界面异常退出时核心靠 EOF 还原网络。
    QTimer::singleShot(10000, this, [this, process] {
        if (process == m_process && !m_ready && !m_closing &&
            process->state() == QProcess::Running) {
            emit logMessage(QStringLiteral("核心 10 秒内未就绪（未收到 WCD_READY），请看上方核心日志。"));
            emit statusMessage(QStringLiteral("核心未就绪"));
        }
    });
}

void CoreProcessManager::onCoreOutput()
{
    m_stdoutBuffer += QString::fromUtf8(m_process->readAllStandardOutput());
    QStringList lines;
    int nl = -1;
    while ((nl = m_stdoutBuffer.indexOf(QLatin1Char('\n'))) >= 0) {
        lines << m_stdoutBuffer.left(nl);
        m_stdoutBuffer.remove(0, nl + 1);
    }
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.startsWith(QStringLiteral("WCD_READY"))) {
            // WCD_READY api=http://127.0.0.1:PORT version=X out=DIR（无 token）
            for (const QString &part : line.split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
                if (part.startsWith(QStringLiteral("api=")))
                    m_baseUrl = part.mid(4);
            }
            if (!m_baseUrl.isEmpty() && !m_ready) {
                m_ready = true;
                emit logMessage(QStringLiteral("本地核心已就绪（%1）。").arg(m_baseUrl));
                emit ready(m_baseUrl, m_token);
            }
        } else if (!line.isEmpty()) {
            emit logMessage(QStringLiteral("核心：%1").arg(line));
        }
    }
}

void CoreProcessManager::probeHealth(bool quiet)
{
    m_api->getJson(QStringLiteral("/api/health"),
                   [this, quiet](bool ok, const QJsonDocument &doc, const QByteArray &,
                                 const QString &error) {
                       const QJsonObject obj = doc.object();
                       emit healthResult(ok,
                                         obj.value(QStringLiteral("version")).toString(),
                                         obj.value(QStringLiteral("ffmpeg_version")).toString(),
                                         error, quiet);
                   });
}

// ---- 分阶段退出 ----

CoreProcessManager::CloseDecision CoreProcessManager::beginClose()
{
    if (m_external || !isRunning())
        return CloseDecision::AcceptNow;
    m_closing = true;
    if (!m_ready) {
        // 核心还没就绪、捕获不可能已开始：直接结束子进程即可
        // （核心见 stdin EOF 会自行还原残留代理）。
        finishProcessAndClose();
        return CloseDecision::ForceClosing;
    }
    // 先还原系统代理再退核心，避免停服后系统代理指向死端口断网。
    // 强杀时机与 shutdown 超时协调——请求给足 30 秒，还原回执
    // 到达前绝不强杀；只有核心无响应超时（看门狗，>= 请求超时）或
    // 用户在弹窗里明确选强行退出，才走 finishProcessAndClose。
    m_shutdownAnswered = false;
    emit statusMessage(QStringLiteral("正在还原系统代理并退出核心…"));
    emit logMessage(QStringLiteral("关闭窗口：先还原系统代理，再退出核心…"));
    m_api->postJson(QStringLiteral("/api/shutdown"), QJsonObject(),
                    [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                           const QString &error) {
                        m_shutdownAnswered = true;
                        if (!m_closing)
                            return; // 用户已取消关闭或已选强行退出
                        // 校验还原回执：核心 shutdown 成功响应带状态快照，
                        // system_proxy_set 与 proxy_running 必须都为 false；
                        // 字段缺失时以 ok 响应为准并在日志注明（旧核心兼容）。
                        QString failure = error;
                        if (ok) {
                            const QJsonObject obj = doc.object();
                            const bool hasReceipt =
                                obj.contains(QStringLiteral("system_proxy_set")) &&
                                obj.contains(QStringLiteral("proxy_running"));
                            if (hasReceipt &&
                                (obj.value(QStringLiteral("system_proxy_set")).toBool() ||
                                 obj.value(QStringLiteral("proxy_running")).toBool())) {
                                failure = QStringLiteral(
                                              "核心回执显示系统代理/代理仍未还原（system_proxy_set=%1，"
                                              "proxy_running=%2）")
                                              .arg(obj.value(QStringLiteral("system_proxy_set"))
                                                           .toBool()
                                                       ? QStringLiteral("true")
                                                       : QStringLiteral("false"),
                                                   obj.value(QStringLiteral("proxy_running"))
                                                           .toBool()
                                                       ? QStringLiteral("true")
                                                       : QStringLiteral("false"));
                            } else {
                                emit shutdownConfirmed(hasReceipt);
                                finishProcessAndClose();
                                return;
                            }
                        }
                        emit shutdownFailed(failure);
                    },
                    30000);
    armShutdownWatchdog();
    return CloseDecision::AwaitingReceipt;
}

void CoreProcessManager::armShutdownWatchdog()
{
    // 看门狗只在 shutdown 请求超时（30 秒）之后才触发：核心仍无回执
    // 时弹窗让用户决定继续等还是强行退出，绝不自动强杀。继续等则
    // 重新武装看门狗；请求自身的 transferTimeout 到期也会走失败弹窗。
    QTimer::singleShot(35000, this, [this] {
        if (!m_closing || m_shutdownAnswered)
            return;
        emit shutdownWatchdogExpired();
    });
}

void CoreProcessManager::forceClose()
{
    m_closing = true;
    finishProcessAndClose();
}

void CoreProcessManager::resumeWaiting()
{
    armShutdownWatchdog();
}

void CoreProcessManager::cancelClose()
{
    m_closing = false;
}

void CoreProcessManager::finishProcessAndClose()
{
    if (isRunning()) {
        m_process->closeWriteChannel(); // 核心见 EOF 会自行还原（双保险）
        // 给足核心靠 EOF 还原代理的时间，再逐级 terminate/kill。
        if (!m_process->waitForFinished(10000)) {
            m_process->terminate();
            if (!m_process->waitForFinished(2000))
                m_process->kill();
        }
    }
    m_ready = false;
    // 延后一拍发信号：避免界面在 closeEvent 里同步 close() 重入。
    QTimer::singleShot(0, this, [this] { emit readyToClose(); });
}

} // namespace wcd
