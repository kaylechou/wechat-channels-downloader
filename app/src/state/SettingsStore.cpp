#include "state/SettingsStore.h"

#include <QDir>
#include <QFileInfo>
#include <QSettings>

namespace wcd {

AppSettings SettingsStore::load()
{
    QSettings settings;
    AppSettings out;
    // 三类下载路径各自独立：视频/音频/图片。老版本只有 saveDir 时
    // 三类先继承它（不搬动已有文件）；全新安装用系统媒体目录下的
    // 「视频号」子文件夹。
    const QString legacy = settings.value(QStringLiteral("saveDir")).toString().trimmed();
    auto pick = [&](const char *key, const QString &fallback) {
        const QString v = settings.value(QString::fromLatin1(key)).toString().trimmed();
        if (!v.isEmpty())
            return v;
        return legacy.isEmpty() ? fallback : legacy;
    };
    out.videoDir = pick("videoDir", QDir::homePath() + QStringLiteral("/Videos/视频号"));
    out.audioDir = pick("audioDir", QDir::homePath() + QStringLiteral("/Music/视频号"));
    out.imageDir = pick("imageDir", QDir::homePath() + QStringLiteral("/Pictures/视频号"));
    out.saveDir = out.videoDir;
    out.audioOnly = settings.value(QStringLiteral("audioOnly"), false).toBool();
    out.quality = settings.value(QStringLiteral("quality"), QStringLiteral("best")).toString();
    out.nameTemplate =
        settings.value(QStringLiteral("nameTemplate"), QStringLiteral("{title}-{author}-{date}"))
            .toString()
            .trimmed();
    if (out.nameTemplate.isEmpty())
        out.nameTemplate = QStringLiteral("{title}-{author}-{date}");
    // 枚举型设置读回时校验：旧值/手改坏值一律回退默认，不把非法值发给核心。
    out.audioFormat =
        settings.value(QStringLiteral("audioFormat"), QStringLiteral("m4a")).toString();
    if (out.audioFormat != QStringLiteral("m4a") &&
        out.audioFormat != QStringLiteral("mp3") &&
        out.audioFormat != QStringLiteral("wav") &&
        out.audioFormat != QStringLiteral("flac"))
        out.audioFormat = QStringLiteral("m4a");
    out.writeMetadata = settings.value(QStringLiteral("writeMetadata"), true).toBool();
    out.connections = settings.value(QStringLiteral("connections"), 4).toInt();
    if (out.connections != 1 && out.connections != 4 && out.connections != 8)
        out.connections = 4;
    out.notifyOnComplete = settings.value(QStringLiteral("notifyOnComplete"), true).toBool();
    return out;
}

void SettingsStore::save(const AppSettings &settings)
{
    QSettings store;
    store.setValue(QStringLiteral("videoDir"), settings.videoDir.trimmed());
    store.setValue(QStringLiteral("audioDir"), settings.audioDir.trimmed());
    store.setValue(QStringLiteral("imageDir"), settings.imageDir.trimmed());
    store.setValue(QStringLiteral("saveDir"), settings.videoDir.trimmed());
    store.setValue(QStringLiteral("audioOnly"), settings.audioOnly);
    store.setValue(QStringLiteral("quality"), settings.quality);
    store.setValue(QStringLiteral("nameTemplate"),
                   settings.nameTemplate.trimmed().isEmpty()
                       ? QStringLiteral("{title}-{author}-{date}")
                       : settings.nameTemplate.trimmed());
    store.setValue(QStringLiteral("audioFormat"), settings.audioFormat);
    store.setValue(QStringLiteral("writeMetadata"), settings.writeMetadata);
    store.setValue(QStringLiteral("connections"), settings.connections);
    store.setValue(QStringLiteral("notifyOnComplete"), settings.notifyOnComplete);
}

bool SettingsStore::complianceNoticeShown()
{
    QSettings settings;
    return settings.value(QStringLiteral("complianceNoticeShownV1"), false).toBool();
}

void SettingsStore::markComplianceNoticeShown()
{
    QSettings settings;
    settings.setValue(QStringLiteral("complianceNoticeShownV1"), true);
}

QString SettingsStore::expandHome(const QString &dir)
{
    const QString trimmed = dir.trimmed();
    if (trimmed == QStringLiteral("~"))
        return QDir::homePath();
    if (trimmed.startsWith(QStringLiteral("~/")) ||
        trimmed.startsWith(QStringLiteral("~\\")))
        return QDir::homePath() + trimmed.mid(1);
    return trimmed;
}

bool SettingsStore::validateSaveDir(const QString &dir, QString *error)
{
    auto fail = [error](const QString &message) {
        if (error)
            *error = message;
        return false;
    };
    const QString trimmed = dir.trimmed();
    if (trimmed.isEmpty())
        return fail(QStringLiteral("保存目录为空，请填写或点「浏览…」选择一个文件夹。"));
    if (trimmed.contains(QChar('\0')))
        return fail(QStringLiteral("保存目录含非法字符。"));
    const QString expanded = expandHome(trimmed);
    QFileInfo info(expanded);
    if (info.exists() && !info.isDir())
        return fail(QStringLiteral("保存目录已存在但不是文件夹：%1").arg(expanded));
    // 目录尚不存在时向上找已存在的祖先：祖先是文件则核心也建不出目录。
    QString ancestor = expanded;
    while (!ancestor.isEmpty() && !QFileInfo::exists(ancestor)) {
        const QString parent = QFileInfo(ancestor).absolutePath();
        if (parent == ancestor)
            break;
        ancestor = parent;
    }
    if (!ancestor.isEmpty() && QFileInfo::exists(ancestor) &&
        !QFileInfo(ancestor).isDir())
        return fail(QStringLiteral("保存目录的上一级不是文件夹：%1").arg(ancestor));
    if (error)
        error->clear();
    return true;
}

} // namespace wcd
