#pragma once
// 列表展示格式化与核心列表响应解包（纯函数，无界面状态）。
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>

#include <initializer_list>

namespace wcd::format {

// 列表接口既可能直接返回 JSON 数组，也可能返回 {captures:[...]} 这类包装对象，两种都认。
QJsonArray extractArray(const QJsonDocument &doc, std::initializer_list<const char *> keys);
QString formatBytes(qint64 bytes);
QString formatSpeed(const QJsonObject &item);
QString formatDuration(const QJsonValue &v);
QString formatProgress(const QJsonValue &v);
QString orDash(const QString &s);

} // namespace wcd::format
