// 微信视频号下载助手 —— Qt6 Widgets 界面入口（只做应用初始化）。
//
// 架构拆分（原单文件 main.cpp 按职责拆分，功能与文案不变）：
//   core/CoreProcessManager  核心进程/端口/token/健康/分阶段退出
//   net/LocalApiClient       异步请求/token 头/超时/错误码提取
//   state/AppStateStore      运行状态/列表增量比对
//   state/SettingsStore      偏好读写/保存目录校验/合规提示标记
//   ui/MainWindow            界面组装与操作编排（+MainWindowOperations）
//   ui/GlassStyle            液态玻璃深蓝 QSS
//   ui/StatusLight           状态灯子组件（❓ 提示）
//   ui/Format                列表格式化纯函数
#include "ui/MainWindow.h"

#include <QApplication>
#include <QIcon>
#include <QString>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName(QStringLiteral("JKSPACE"));
    QApplication::setApplicationName(QStringLiteral("WeChatChannelsDownloader"));
    QApplication::setApplicationDisplayName(QStringLiteral("微信视频号下载助手"));
    QApplication::setApplicationVersion(QStringLiteral("0.1.0")); // 与核心 api.Version / CMake 一致

    QApplication::setWindowIcon(QIcon(QStringLiteral(":/icon.png")));
    wcd::MainWindow window;
    window.show();
    return app.exec();
}
