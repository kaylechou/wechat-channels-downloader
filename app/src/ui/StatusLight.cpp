#include "ui/StatusLight.h"

#include <QHBoxLayout>
#include <QLabel>

namespace wcd {

StatusItem makeStatusItem(QWidget *parent, QHBoxLayout *row, const QString &name,
                          const QString &tip)
{
    auto *dot = new QLabel(QStringLiteral("●"), parent);
    dot->setToolTip(tip);
    auto *nameLabel = new QLabel(name, parent);
    nameLabel->setToolTip(tip);
    auto *value = new QLabel(QStringLiteral("未检测"), parent);
    value->setObjectName(QStringLiteral("statusValue"));
    value->setToolTip(tip);
    row->addWidget(dot);
    row->addWidget(nameLabel);
    row->addWidget(value);
    StatusItem item;
    item.dot = dot;
    item.value = value;
    setLight(item, LightState::Unknown, QStringLiteral("未检测"));
    return item;
}

void setLight(const StatusItem &item, LightState state, const QString &text)
{
    QString color;
    switch (state) {
    case LightState::Ok:
        color = QStringLiteral("#35e08a");
        break;
    case LightState::Warn:
        color = QStringLiteral("#ffc857");
        break;
    case LightState::Error:
        color = QStringLiteral("#ff6b5e");
        break;
    case LightState::Unknown:
    default:
        color = QStringLiteral("#7d93ad");
        break;
    }
    if (item.dot)
        item.dot->setStyleSheet(
            QStringLiteral("color: %1; font-size: 16px; background: transparent;").arg(color));
    if (item.value)
        item.value->setText(text);
}

} // namespace wcd
