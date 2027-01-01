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
// 任务状态中文名（queued/downloading/decrypting/extracting/paused/
// done/failed/cancelled）；未知状态原样返回，不猜。
QString taskStatusLabel(const QString &status);
// RFC3339 时间（如 captured_at）转本地可读格式；解析不了原样返回。
QString formatDateTime(const QString &raw);
// 已下载/总大小（如 12.3 MB / 27.0 MB）；total 未知只给已下载，
// 两者都未知给空串（调用方决定是否显示）。
QString formatDownloaded(qint64 downloadedBytes, qint64 totalBytes);
// 捕获大小：size_bytes 为主，兼容 file_size；都未知返回 0。
qint64 captureSizeBytes(const QJsonObject &item);
// 清晰度档列表（如 1080p (1080x1920) · 24.0 MB、720p …）；
// 无 specs 时退回 quality_label，都没有给 —。
QString specSummary(const QJsonObject &item);

} // namespace wcd::format
