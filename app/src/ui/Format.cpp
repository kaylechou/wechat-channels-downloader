#include "ui/Format.h"

#include <QDateTime>
#include <QStringList>

namespace wcd::format {

// 列表接口既可能直接返回 JSON 数组，也可能返回 {captures:[...]} 这类包装对象，两种都认。
QJsonArray extractArray(const QJsonDocument &doc, std::initializer_list<const char *> keys)
{
    if (doc.isArray())
        return doc.array();
    if (doc.isObject()) {
        const QJsonObject obj = doc.object();
        for (const char *key : keys) {
            const QJsonValue v = obj.value(QLatin1String(key));
            if (v.isArray())
                return v.toArray();
        }
        // 兜底：对象里第一个数组字段。
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            if (it.value().isArray())
                return it.value().toArray();
        }
    }
    return QJsonArray();
}

QString formatBytes(qint64 bytes)
{
    if (bytes <= 0)
        return QStringLiteral("—");
    const double kb = bytes / 1024.0;
    if (kb < 1024.0)
        return QString::number(kb, 'f', 1) + QStringLiteral(" KB");
    const double mb = kb / 1024.0;
    if (mb < 1024.0)
        return QString::number(mb, 'f', 1) + QStringLiteral(" MB");
    return QString::number(mb / 1024.0, 'f', 2) + QStringLiteral(" GB");
}

// 速度：核心给 speed_bps（字节/秒，0=未知）；未知时退回 progress_per_sec。
QString formatSpeed(const QJsonObject &item)
{
    const double bps = item.value(QStringLiteral("speed_bps")).toDouble();
    if (bps > 0)
        return formatBytes(static_cast<qint64>(bps)) + QStringLiteral("/s");
    const double rate = item.value(QStringLiteral("progress_per_sec")).toDouble();
    if (rate > 0)
        return QString::number(rate * 100.0, 'f', 1) + QStringLiteral("%/s");
    return QStringLiteral("—");
}

// 时长：核心可能给秒数（数字）也可能给现成字符串，两种都显示得出来。
QString formatDuration(const QJsonValue &v)
{
    if (v.isString() && !v.toString().trimmed().isEmpty())
        return v.toString().trimmed();
    if (v.isDouble() && v.toDouble() > 0) {
        const int total = static_cast<int>(v.toDouble());
        const int h = total / 3600;
        const int m = (total % 3600) / 60;
        const int s = total % 60;
        if (h > 0)
            return QStringLiteral("%1:%2:%3")
                .arg(h)
                .arg(m, 2, 10, QLatin1Char('0'))
                .arg(s, 2, 10, QLatin1Char('0'));
        return QStringLiteral("%1:%2").arg(m).arg(s, 2, 10, QLatin1Char('0'));
    }
    return QStringLiteral("—");
}

// 进度：0~1 小数或 0~100 整数都认。
QString formatProgress(const QJsonValue &v)
{
    if (v.isString() && !v.toString().trimmed().isEmpty())
        return v.toString().trimmed();
    if (v.isDouble()) {
        double p = v.toDouble();
        if (p >= 0.0 && p <= 1.0)
            p *= 100.0;
        return QString::number(p, 'f', 1) + QLatin1Char('%');
    }
    return QStringLiteral("—");
}

QString orDash(const QString &s)
{
    return s.trimmed().isEmpty() ? QStringLiteral("—") : s.trimmed();
}

QString taskStatusLabel(const QString &status)
{
    const QString s = status.trimmed();
    if (s == QStringLiteral("queued"))
        return QStringLiteral("排队中");
    if (s == QStringLiteral("downloading"))
        return QStringLiteral("下载中");
    if (s == QStringLiteral("decrypting"))
        return QStringLiteral("解密中");
    if (s == QStringLiteral("extracting"))
        return QStringLiteral("提取音频中");
    if (s == QStringLiteral("paused"))
        return QStringLiteral("已暂停");
    if (s == QStringLiteral("done"))
        return QStringLiteral("已完成");
    if (s == QStringLiteral("failed"))
        return QStringLiteral("失败");
    if (s == QStringLiteral("cancelled") || s == QStringLiteral("canceled"))
        return QStringLiteral("已取消");
    return orDash(s);
}

QString formatDateTime(const QString &raw)
{
    const QString s = raw.trimmed();
    if (s.isEmpty())
        return QStringLiteral("—");
    QDateTime dt = QDateTime::fromString(s, Qt::ISODateWithMs);
    if (!dt.isValid())
        dt = QDateTime::fromString(s, Qt::ISODate);
    if (!dt.isValid())
        return s;
    return dt.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
}

QString formatDownloaded(qint64 downloadedBytes, qint64 totalBytes)
{
    if (downloadedBytes <= 0 && totalBytes <= 0)
        return QString();
    if (totalBytes > 0)
        return QStringLiteral("%1 / %2")
            .arg(formatBytes(downloadedBytes), formatBytes(totalBytes));
    return formatBytes(downloadedBytes);
}

qint64 captureSizeBytes(const QJsonObject &item)
{
    qint64 size = static_cast<qint64>(item.value(QStringLiteral("size_bytes")).toDouble());
    if (size <= 0)
        size = static_cast<qint64>(item.value(QStringLiteral("file_size")).toDouble());
    return size;
}

QString specSummary(const QJsonObject &item)
{
    QStringList parts;
    const QJsonArray specs = item.value(QStringLiteral("specs")).toArray();
    for (const QJsonValue &value : specs) {
        const QJsonObject spec = value.toObject();
        QString label = spec.value(QStringLiteral("label")).toString().trimmed();
        if (label.isEmpty()) {
            const int width = spec.value(QStringLiteral("width")).toInt();
            const int height = spec.value(QStringLiteral("height")).toInt();
            if (width > 0 && height > 0)
                label = QStringLiteral("%1x%2").arg(width).arg(height);
            else
                label = spec.value(QStringLiteral("spec_id")).toString().trimmed();
        }
        if (label.isEmpty())
            continue;
        const qint64 fileSize =
            static_cast<qint64>(spec.value(QStringLiteral("file_size")).toDouble());
        if (fileSize > 0)
            label += QStringLiteral(" · ") + formatBytes(fileSize);
        parts << label;
    }
    if (!parts.isEmpty())
        return parts.join(QStringLiteral("、"));
    return orDash(item.value(QStringLiteral("quality_label")).toString());
}

} // namespace wcd::format
