#pragma once
// 状态灯子组件：一个圆点 + 名称 + 一行值文字（微信版本/渲染路径/
// 代理/证书四盏灯共用），❓ 悬浮提示挂在三处控件上。
#include <QString>

class QHBoxLayout;
class QLabel;
class QWidget;

namespace wcd {

enum class LightState { Unknown, Ok, Warn, Error };

struct StatusItem {
    QLabel *dot = nullptr;
    QLabel *value = nullptr;
};

StatusItem makeStatusItem(QWidget *parent, QHBoxLayout *row, const QString &name,
                          const QString &tip);
void setLight(const StatusItem &item, LightState state, const QString &text);

} // namespace wcd
