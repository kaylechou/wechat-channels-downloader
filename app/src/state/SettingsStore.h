#pragma once
// 偏好设置存储：保存目录 / 仅音频 / 清晰度 / 文件名模板 / 音频格式 /
// 写入元数据 / 下载连接数 / 完成通知 / 首次合规提示标记。
// 只负责读写 QSettings 与保存目录校验，不碰界面控件。
#include <QString>

namespace wcd {

struct AppSettings {
    QString saveDir;   // legacy single dir (= videoDir, kept for compat)
    QString videoDir;  // 视频下载路径
    QString audioDir;  // 音频下载路径
    QString imageDir;  // 图片（封面）下载路径
    bool audioOnly = false;
    QString quality = QStringLiteral("best");
    // 文件名模板：占位符 {title}{author}{date}{quality} 由核心展开；
    // 留空时界面按 {title} 发送（见 downloadSelected）。
    QString nameTemplate = QStringLiteral("{title}-{author}-{date}");
    QString audioFormat = QStringLiteral("m4a"); // m4a/mp3/wav/flac
    bool writeMetadata = true;                   // 写入标题/作者等元数据
    int connections = 4;                         // 下载连接数 1/4/8
    bool notifyOnComplete = true;                // 下载完成系统通知
};

class SettingsStore {
public:
    static AppSettings load();
    static void save(const AppSettings &settings);

    static bool complianceNoticeShown();
    static void markComplianceNoticeShown();

    // 保存目录校验（fail-closed）：空、含 NUL、已存在但不是目录、
    // 已存在祖先不是目录，一律不通过并给出原因。目录尚不存在不算
    // 不合法（核心会创建）；相对路径与 ~ 展开口径与核心一致，
    // 校验只看展开后的形态，不改写用户输入的原文。
    static bool validateSaveDir(const QString &dir, QString *error = nullptr);
    static QString expandHome(const QString &dir);
};

} // namespace wcd
