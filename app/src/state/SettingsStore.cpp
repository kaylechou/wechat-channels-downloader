#include "state/SettingsStore.h"

#include <QDir>
#include <QFileInfo>
#include <QSettings>

namespace wcd {

AppSettings SettingsStore::load()
{
    QSettings settings;
    AppSettings out;
    // 默认保存目录与核心一致：~/Videos/视频号。
    out.saveDir = settings.value(QStringLiteral("saveDir"),
                                 QDir::homePath() + QStringLiteral("/Videos/视频号"))
                      .toString();
    out.audioOnly = settings.value(QStringLiteral("audioOnly"), false).toBool();
    out.quality = settings.value(QStringLiteral("quality"), QStringLiteral("best")).toString();
    return out;
}

void SettingsStore::save(const AppSettings &settings)
{
    QSettings store;
    store.setValue(QStringLiteral("saveDir"), settings.saveDir.trimmed());
    store.setValue(QStringLiteral("audioOnly"), settings.audioOnly);
    store.setValue(QStringLiteral("quality"), settings.quality);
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
