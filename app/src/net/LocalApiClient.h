#pragma once
// 本地核心 API 客户端：全部异步回调（主线程执行，可直接改界面），
// 统一带 token 头、transferTimeout 超时，并把核心 {ok:false,error}
// 与 HTTP 状态码/错误码提取成可读错误，绝不只报状态码吞掉真实原因。
//
// 鉴权契约：核心当前只校验 X-Token 头（core/internal/api 常量时间比对）；
// 同时带 Authorization: Bearer <token> 兼容契约文档的 Bearer 口径，
// 核心忽略未知头。token 只发往 127.0.0.1 回环核心，不进日志。
#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QString>

#include <functional>

class QNetworkAccessManager;

namespace wcd {

class LocalApiClient : public QObject {
    Q_OBJECT
public:
    // ok 表示 HTTP 成功、响应可解析且核心未返回 ok:false；
    // raw 为原始响应体（导出诊断等场景备用）。
    using JsonCallback =
        std::function<void(bool ok, const QJsonDocument &doc, const QByteArray &raw,
                           const QString &error)>;

    explicit LocalApiClient(QObject *parent = nullptr);

    // 核心 ready 后由 CoreProcessManager 的 ready 信号驱动设置端点；
    // 核心退出时 setReady(false)，后续请求立即以「尚未就绪」回调失败。
    void setEndpoint(const QString &baseUrl, const QString &token);
    void setReady(bool ready);
    bool isReady() const { return m_ready && !m_baseUrl.isEmpty(); }
    QString baseUrl() const { return m_baseUrl; }

    void sendRequest(const QString &method, const QString &path, const QJsonObject &body,
                     JsonCallback callback, int timeoutMs = 10000);
    void getJson(const QString &path, JsonCallback callback, int timeoutMs = 10000);
    void postJson(const QString &path, const QJsonObject &body, JsonCallback callback,
                  int timeoutMs = 10000);
    // DELETE 无请求体（删任务记录 / 删捕获记录）；同样带 token 头，
    // 不发 Origin，核心的浏览器防护口径与 POST 一致。
    void deleteJson(const QString &path, JsonCallback callback, int timeoutMs = 10000);

private:
    QNetworkAccessManager *m_nam = nullptr;
    QString m_baseUrl;
    QString m_token; // 每次运行生成，经核心 stdin 传入，不落日志
    bool m_ready = false;
};

} // namespace wcd
