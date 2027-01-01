#pragma once
// 界面运行状态存储：捕获中 / 核心在线 / 关窗流程 / 代理地址，
// 以及捕获与任务列表的增量比对（逐行指纹，只报变化行，
// 界面据此只改变化的单元格，保留选中与滚动、防轮询闪烁）。
#include <QJsonArray>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace wcd {

class AppStateStore : public QObject {
    Q_OBJECT
public:
    explicit AppStateStore(QObject *parent = nullptr) : QObject(parent) {}

    bool capturing() const { return m_capturing; }
    void setCapturing(bool capturing);

    bool coreOnline() const { return m_coreOnline; }
    bool coreStateKnown() const { return m_coreStateKnown; }
    void setCoreOnline(bool online); // 同时置 coreStateKnown

    bool closing() const { return m_closing; }
    void setClosing(bool closing) { m_closing = closing; }

    QString proxyAddr() const { return m_proxyAddr; }
    void setProxyAddr(const QString &addr) { m_proxyAddr = addr; }

    // 增量比对：传入最新列表，返回与上次相比变化的行号；
    // 行数变化时 *countChanged=true（界面需调整行数后全量填格，
    // 但仍复用已有单元格）。指纹为每行 JSON 紧凑序列化。
    QVector<int> applyCaptures(const QJsonArray &items, bool *countChanged);
    QVector<int> applyTasks(const QJsonArray &items, bool *countChanged);

signals:
    void capturingChanged(bool capturing);
    void coreOnlineChanged(bool online);

private:
    static QVector<int> applyList(const QJsonArray &items, QStringList *fingerprints,
                                  bool *countChanged);

    bool m_capturing = false;
    bool m_coreOnline = false;
    bool m_coreStateKnown = false; // 避免轮询失败时刷屏，只在状态变化时记日志
    bool m_closing = false;        // 关窗流程进行中（还原网络→退核心→真关）
    QString m_proxyAddr;
    QStringList m_captureFingerprints;
    QStringList m_taskFingerprints;
};

} // namespace wcd
