#include "state/AppStateStore.h"

#include <QJsonDocument>
#include <QJsonObject>

namespace wcd {

void AppStateStore::setCapturing(bool capturing)
{
    if (m_capturing == capturing)
        return;
    m_capturing = capturing;
    emit capturingChanged(capturing);
}

void AppStateStore::setCoreOnline(bool online)
{
    const bool changed = !m_coreStateKnown || m_coreOnline != online;
    m_coreOnline = online;
    m_coreStateKnown = true;
    if (changed)
        emit coreOnlineChanged(online);
}

QVector<int> AppStateStore::applyList(const QJsonArray &items, QStringList *fingerprints,
                                      bool *countChanged)
{
    QStringList next;
    next.reserve(items.size());
    for (const QJsonValue &value : items)
        next << QString::fromUtf8(
            QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
    QVector<int> changed;
    if (countChanged)
        *countChanged = next.size() != fingerprints->size();
    for (int row = 0; row < next.size(); ++row) {
        if (row >= fingerprints->size() || fingerprints->at(row) != next.at(row))
            changed << row;
    }
    *fingerprints = next;
    return changed;
}

QVector<int> AppStateStore::applyCaptures(const QJsonArray &items, bool *countChanged)
{
    return applyList(items, &m_captureFingerprints, countChanged);
}

QVector<int> AppStateStore::applyTasks(const QJsonArray &items, bool *countChanged)
{
    return applyList(items, &m_taskFingerprints, countChanged);
}

} // namespace wcd
