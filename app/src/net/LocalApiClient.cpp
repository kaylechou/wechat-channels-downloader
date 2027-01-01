#include "net/LocalApiClient.h"

#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>

#include <utility>

namespace wcd {

LocalApiClient::LocalApiClient(QObject *parent)
    : QObject(parent), m_nam(new QNetworkAccessManager(this))
{
}

void LocalApiClient::setEndpoint(const QString &baseUrl, const QString &token)
{
    m_baseUrl = baseUrl;
    m_token = token;
    m_ready = true;
}

void LocalApiClient::setReady(bool ready)
{
    m_ready = ready;
}

void LocalApiClient::sendRequest(const QString &method, const QString &path,
                                 const QJsonObject &body, JsonCallback callback,
                                 int timeoutMs)
{
    if (!isReady()) {
        QTimer::singleShot(0, this, [callback = std::move(callback)] {
            callback(false, QJsonDocument(), QByteArray(),
                     QStringLiteral("本地核心尚未就绪"));
        });
        return;
    }
    QNetworkRequest request(QUrl(m_baseUrl + path));
    request.setTransferTimeout(timeoutMs);
    if (!m_token.isEmpty()) {
        request.setRawHeader("X-Token", m_token.toUtf8());
        request.setRawHeader("Authorization", QByteArrayLiteral("Bearer ") + m_token.toUtf8());
    }

    QNetworkReply *reply = nullptr;
    if (method == QStringLiteral("POST")) {
        request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        reply = m_nam->post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));
    } else if (method == QStringLiteral("DELETE")) {
        reply = m_nam->deleteResource(request); // 无请求体，不设 Content-Type
    } else {
        reply = m_nam->get(request);
    }

    connect(reply, &QNetworkReply::finished, this, [reply, callback = std::move(callback)] {
        const QByteArray raw = reply->readAll();
        const int httpStatus =
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QNetworkReply::NetworkError netError = reply->error();
        const QString netErrorText = reply->errorString();
        reply->deleteLater();

        const QJsonDocument doc = QJsonDocument::fromJson(raw);
        // 核心错误响应是 JSON {ok:false,error:...}（可能带 code），
        // 把原因与 HTTP 状态码/错误码一并提取出来显示，
        // 不要只报 HTTP 状态码把真实失败原因吞掉。
        auto coreError = [&]() {
            QString error;
            if (doc.isObject()) {
                error = doc.object().value(QStringLiteral("error")).toString().trimmed();
                const QString code =
                    doc.object().value(QStringLiteral("code")).toString().trimmed();
                if (!error.isEmpty() && !code.isEmpty())
                    error += QStringLiteral("（错误码 %1）").arg(code);
            }
            if (!error.isEmpty() && httpStatus >= 400)
                error += QStringLiteral("（HTTP %1）").arg(httpStatus);
            return error;
        };

        if (netError != QNetworkReply::NoError) {
            QString error = coreError();
            if (error.isEmpty()) {
                error = netErrorText;
                if (httpStatus > 0)
                    error = QStringLiteral("HTTP %1：%2").arg(httpStatus).arg(netErrorText);
            }
            callback(false, doc, raw, error);
            return;
        }
        if (raw.trimmed().isEmpty()) {
            callback(true, QJsonDocument(QJsonObject()), raw, QString());
            return;
        }
        QJsonParseError parseError;
        const QJsonDocument parsed = QJsonDocument::fromJson(raw, &parseError);
        if (parseError.error != QJsonParseError::NoError) {
            callback(false, QJsonDocument(), raw,
                     QStringLiteral("核心返回的不是合法 JSON（%1）").arg(parseError.errorString()));
            return;
        }
        // HTTP 200 但核心明确 ok:false（如部分状态失败）同样算失败，
        // 绝不冒充成功（检查更新失败不冒充已是最新同理）。
        if (parsed.isObject() &&
            parsed.object().value(QStringLiteral("ok")).isBool() &&
            !parsed.object().value(QStringLiteral("ok")).toBool()) {
            QString error = coreError();
            if (error.isEmpty())
                error = QStringLiteral("核心返回 ok:false（无具体原因）");
            callback(false, parsed, raw, error);
            return;
        }
        callback(true, parsed, raw, QString());
    });
}

void LocalApiClient::getJson(const QString &path, JsonCallback callback, int timeoutMs)
{
    sendRequest(QStringLiteral("GET"), path, QJsonObject(), std::move(callback), timeoutMs);
}

void LocalApiClient::postJson(const QString &path, const QJsonObject &body,
                              JsonCallback callback, int timeoutMs)
{
    sendRequest(QStringLiteral("POST"), path, body, std::move(callback), timeoutMs);
}

void LocalApiClient::deleteJson(const QString &path, JsonCallback callback, int timeoutMs)
{
    sendRequest(QStringLiteral("DELETE"), path, QJsonObject(), std::move(callback), timeoutMs);
}

} // namespace wcd
