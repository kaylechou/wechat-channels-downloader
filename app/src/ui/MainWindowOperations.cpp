#include "ui/MainWindow.h"

#include "core/CoreProcessManager.h"
#include "net/LocalApiClient.h"
#include "state/AppStateStore.h"
#include "state/SettingsStore.h"
#include "ui/Format.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QProgressDialog>
#include <QPushButton>
#include <QScrollBar>
#include <QStatusBar>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QUrl>
#include <QVector>

namespace wcd {

// ---- 核心状态 ----

void MainWindow::checkHealth(bool quiet)
{
    m_core->probeHealth(quiet);
}

void MainWindow::handleHealthResult(bool ok, const QString &version,
                                    const QString &ffmpegVersion, const QString &error,
                                    bool quiet)
{
    if (!ok) {
        if (!quiet || !m_state->coreStateKnown() || m_state->coreOnline())
            log(QStringLiteral("连不上本地核心（%1）：%2。点「一键检测」可重新拉起核心。")
                    .arg(m_api->baseUrl(), error));
        m_state->setCoreOnline(false);
        statusBar()->showMessage(QStringLiteral("本地核心未连接（%1）").arg(m_api->baseUrl()));
        return;
    }
    if (!quiet || !m_state->coreStateKnown() || !m_state->coreOnline())
        log(QStringLiteral("本地核心已连接%1%2。")
                .arg(version.isEmpty() ? QString()
                                       : QStringLiteral("，版本 ") + version,
                     ffmpegVersion.isEmpty()
                         ? QString()
                         : QStringLiteral("，FFmpeg ") + ffmpegVersion));
    m_state->setCoreOnline(true);
    statusBar()->showMessage(QStringLiteral("本地核心已连接（%1）").arg(m_api->baseUrl()));
}

void MainWindow::runDetect()
{
    if (!m_core->isReady())
        return;
    m_detectBusy = true;
    syncMenuState();
    m_api->getJson(QStringLiteral("/api/detect"),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &, const QString &error) {
                m_detectBusy = false;
                syncMenuState();
                if (!ok) {
                    log(QStringLiteral("一键检测失败：%1").arg(error));
                    setLight(m_wechatStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    setLight(m_renderStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    setLight(m_certStatus, LightState::Unknown, QStringLiteral("检测失败"));
                    return;
                }
                // 统一字段（与核心 detect.Report 一一对应，不猜别名）：
                // wechat_found/wechat_version、render_path/render_hint、
                // proxy_running/proxy_addr/system_proxy_set/capturing、
                // ca_exists/cert_trusted/cert_trust_known（存在≠已信任）。
                const QJsonObject obj = doc.object();

                const bool wechatFound = obj.value(QStringLiteral("wechat_found")).toBool();
                const QString wechatVersion =
                    obj.value(QStringLiteral("wechat_version")).toString().trimmed();
                if (!wechatFound)
                    setLight(m_wechatStatus, LightState::Error, QStringLiteral("未检测到微信"));
                else if (wechatVersion.isEmpty())
                    setLight(m_wechatStatus, LightState::Warn, QStringLiteral("已安装（版本未知）"));
                else
                    setLight(m_wechatStatus, LightState::Ok, wechatVersion);

                const QString renderPath =
                    obj.value(QStringLiteral("render_path")).toString().trimmed();
                const QString renderHint =
                    obj.value(QStringLiteral("render_hint")).toString().trimmed();
                if (renderPath == QStringLiteral("liteapp")) {
                    // LiteApp 灰度路径下注入点消失、只能嗅探到图片，是已知捕获不到的原因。
                    setLight(m_renderStatus, LightState::Warn,
                             QStringLiteral("LiteApp（可能捕获不到）"));
                } else if (renderPath == QStringLiteral("web")) {
                    setLight(m_renderStatus, LightState::Ok, QStringLiteral("网页路径"));
                } else {
                    setLight(m_renderStatus, LightState::Unknown, QStringLiteral("未知"));
                }
                if (!renderHint.isEmpty() && m_renderStatus.value)
                    m_renderStatus.value->setToolTip(renderHint);

                const bool proxyRunning = obj.value(QStringLiteral("proxy_running")).toBool();
                const bool systemProxySet = obj.value(QStringLiteral("system_proxy_set")).toBool();
                const bool capturing = obj.value(QStringLiteral("capturing")).toBool();
                m_state->setProxyAddr(obj.value(QStringLiteral("proxy_addr")).toString().trimmed());
                setCapturingUi(capturing);
                if (capturing) {
                    setLight(m_proxyStatus, LightState::Ok,
                             QStringLiteral("捕获中 %1").arg(m_state->proxyAddr()));
                } else if (proxyRunning) {
                    setLight(m_proxyStatus, LightState::Warn,
                             QStringLiteral("代理运行 %1（系统代理%2）")
                                 .arg(m_state->proxyAddr(),
                                      systemProxySet ? QStringLiteral("已设置")
                                                     : QStringLiteral("未设置")));
                } else {
                    setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("未运行"));
                }

                const bool caExists = obj.value(QStringLiteral("ca_exists")).toBool();
                const bool caExpired = obj.value(QStringLiteral("ca_expired")).toBool();
                const bool trustKnown = obj.value(QStringLiteral("cert_trust_known")).toBool();
                const bool certTrusted = obj.value(QStringLiteral("cert_trusted")).toBool();
                if (!caExists) {
                    setLight(m_certStatus, LightState::Warn, QStringLiteral("未生成"));
                } else if (caExpired) {
                    setLight(m_certStatus, LightState::Error, QStringLiteral("证书已过期"));
                } else if (trustKnown && certTrusted &&
                           !obj.value(QStringLiteral("ca_warning")).toString().trimmed().isEmpty()) {
                    // 已信任但 CA 不完整/旧版无约束：黄灯+原因悬停，不假绿。
                    setLight(m_certStatus, LightState::Warn, QStringLiteral("已信任（有警告）"));
                    if (m_certStatus.value)
                        m_certStatus.value->setToolTip(
                            obj.value(QStringLiteral("ca_warning")).toString().trimmed());
                } else if (trustKnown && certTrusted) {
                    setLight(m_certStatus, LightState::Ok, QStringLiteral("已信任"));
                } else if (trustKnown && !certTrusted) {
                    setLight(m_certStatus, LightState::Warn, QStringLiteral("已生成，未信任"));
                } else {
                    setLight(m_certStatus, LightState::Warn, QStringLiteral("已生成，信任未确认"));
                }

                log(QStringLiteral("一键检测完成：微信 %1，渲染路径 %2，代理 %3，证书 %4。")
                        .arg(m_wechatStatus.value->text(), m_renderStatus.value->text(),
                             m_proxyStatus.value->text(), m_certStatus.value->text()));
            });
}

// ---- 列表刷新 ----

void MainWindow::refreshCaptures(bool quiet)
{
    m_api->getJson(QStringLiteral("/api/captures"),
            [this, quiet](bool ok, const QJsonDocument &doc, const QByteArray &,
                          const QString &error) {
                if (!ok) {
                    if (!quiet)
                        log(QStringLiteral("刷新捕获列表失败：%1").arg(error));
                    return;
                }
                const QJsonArray items = format::extractArray(doc, {"captures", "items", "list"});
                // 增量更新：AppStateStore 逐行指纹比对，只填变化行；
                // 复用已有单元格、只改变化的文本，保留选中与滚动位置，
                // 关重绘防轮询闪烁（I-01/I-02）。
                bool countChanged = false;
                const QVector<int> changedRows =
                    m_state->applyCaptures(items, &countChanged);
                const QString keepId = selectedCaptureId();
                const int scrollPos = m_capturesTable->verticalScrollBar()->value();
                m_capturesTable->setUpdatesEnabled(false);
                if (m_capturesTable->rowCount() != items.size())
                    m_capturesTable->setRowCount(items.size());
                int restoreRow = -1;
                for (int row = 0; row < items.size(); ++row) {
                    if (!countChanged && !changedRows.contains(row)) {
                        // 未变化行只确认选中行位置，不重填单元格。
                        if (!keepId.isEmpty() &&
                            items.at(row).toObject().value(QStringLiteral("id")).toString() ==
                                keepId)
                            restoreRow = row;
                        continue;
                    }
                    const QJsonObject item = items.at(row).toObject();
                    const QString id = item.value(QStringLiteral("id")).toString();
                    if (!keepId.isEmpty() && id == keepId)
                        restoreRow = row;
                    QString duration = format::formatDuration(item.value(QStringLiteral("duration_sec")));
                    if (item.value(QStringLiteral("duration_estimated")).toBool() &&
                        duration != QStringLiteral("—"))
                        duration += QStringLiteral("（估）");
                    const QStringList cells = {
                        format::orDash(id),
                        format::orDash(item.value(QStringLiteral("title")).toString()),
                        format::orDash(item.value(QStringLiteral("author")).toString()),
                        duration,
                        format::orDash(item.value(QStringLiteral("quality_label")).toString()),
                        format::formatBytes(static_cast<qint64>(
                            item.value(QStringLiteral("size_bytes")).toDouble())),
                        format::orDash(item.value(QStringLiteral("captured_at")).toString()),
                    };
                    for (int col = 0; col < cells.size(); ++col) {
                        QTableWidgetItem *cell = m_capturesTable->item(row, col);
                        if (!cell) {
                            cell = new QTableWidgetItem();
                            cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
                            m_capturesTable->setItem(row, col, cell);
                        }
                        if (cell->text() != cells.at(col))
                            cell->setText(cells.at(col));
                        if (col == 0 &&
                            cell->data(Qt::UserRole).toString() != id)
                            cell->setData(Qt::UserRole, id); // 下载时取 capture_id
                    }
                }
                if (restoreRow >= 0)
                    m_capturesTable->selectRow(restoreRow);
                m_capturesTable->verticalScrollBar()->setValue(scrollPos);
                m_capturesTable->setUpdatesEnabled(true);
                if (!quiet)
                    log(QStringLiteral("捕获列表已刷新，共 %1 条。").arg(items.size()));
            });
}

void MainWindow::refreshTasks(bool quiet)
{
    m_api->getJson(QStringLiteral("/api/tasks"),
            [this, quiet](bool ok, const QJsonDocument &doc, const QByteArray &,
                          const QString &error) {
                if (!ok) {
                    if (!quiet)
                        log(QStringLiteral("刷新任务列表失败：%1").arg(error));
                    return;
                }
                const QJsonArray items = format::extractArray(doc, {"tasks", "items", "list"});
                // 同捕获列表：增量更新（只填变化行）+ 保留选中/滚动 + 关重绘防闪烁。
                bool countChanged = false;
                const QVector<int> changedRows = m_state->applyTasks(items, &countChanged);
                QString keepId;
                const int curRow = m_tasksTable->currentRow();
                if (curRow >= 0 && m_tasksTable->item(curRow, 0))
                    keepId = m_tasksTable->item(curRow, 0)->text();
                const int scrollPos = m_tasksTable->verticalScrollBar()->value();
                m_tasksTable->setUpdatesEnabled(false);
                if (m_tasksTable->rowCount() != items.size())
                    m_tasksTable->setRowCount(items.size());
                int restoreRow = -1;
                for (int row = 0; row < items.size(); ++row) {
                    if (!countChanged && !changedRows.contains(row)) {
                        if (!keepId.isEmpty() &&
                            format::orDash(items.at(row)
                                               .toObject()
                                               .value(QStringLiteral("id"))
                                               .toString()) == keepId)
                            restoreRow = row;
                        continue;
                    }
                    const QJsonObject item = items.at(row).toObject();
                    const QString id = item.value(QStringLiteral("id")).toString();
                    if (!keepId.isEmpty() && format::orDash(id) == keepId)
                        restoreRow = row;
                    const QString mode = item.value(QStringLiteral("mode")).toString();
                    const QString status = item.value(QStringLiteral("status")).toString();
                    const QString error = item.value(QStringLiteral("error")).toString().trimmed();
                    const QString outputPath =
                        item.value(QStringLiteral("output_path")).toString().trimmed();
                    // 产物/失败原因：失败显示原因，成功显示产物路径，其余显示保存目录。
                    QString detail = outputPath;
                    if (status == QStringLiteral("failed") && !error.isEmpty())
                        detail = error;
                    else if (detail.isEmpty())
                        detail = item.value(QStringLiteral("save_dir")).toString();
                    const QStringList cells = {
                        format::orDash(id),
                        format::orDash(item.value(QStringLiteral("title")).toString()),
                        mode == QStringLiteral("audio") ? QStringLiteral("仅音频")
                        : mode == QStringLiteral("video_audio") ? QStringLiteral("视频+音频")
                                                                : QStringLiteral("视频"),
                        format::formatProgress(item.value(QStringLiteral("progress"))),
                        format::orDash(status),
                        format::formatSpeed(item),
                        format::orDash(detail),
                    };
                    for (int col = 0; col < cells.size(); ++col) {
                        QTableWidgetItem *cell = m_tasksTable->item(row, col);
                        if (!cell) {
                            cell = new QTableWidgetItem();
                            cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
                            m_tasksTable->setItem(row, col, cell);
                        }
                        if (cell->text() != cells.at(col))
                            cell->setText(cells.at(col));
                        if (col == cells.size() - 1) {
                            const QString tip = detail.isEmpty() ? QString() : detail;
                            if (cell->toolTip() != tip)
                                cell->setToolTip(tip); // 长路径/长错误悬停看全文
                        }
                    }
                }
                if (restoreRow >= 0)
                    m_tasksTable->selectRow(restoreRow);
                m_tasksTable->verticalScrollBar()->setValue(scrollPos);
                m_tasksTable->setUpdatesEnabled(true);
                if (!quiet)
                    log(QStringLiteral("任务列表已刷新，共 %1 条。").arg(items.size()));
            });
}

// ---- 操作 ----

void MainWindow::setCapturingUi(bool capturing)
{
    m_state->setCapturing(capturing);
    m_captureButton->setText(capturing ? QStringLiteral("停止捕获")
                                       : QStringLiteral("开始捕获"));
    syncMenuState(); // 菜单「开始/停止捕获」文案随状态同步
}

void MainWindow::toggleCapture()
{
    const bool start = !m_state->capturing();
    const QString path = start ? QStringLiteral("/api/proxy/start")
                               : QStringLiteral("/api/proxy/stop");
    m_captureBusy = true;
    syncMenuState();
    log(start ? QStringLiteral("正在开始捕获（安装证书信任、设置系统代理、启动代理）…")
              : QStringLiteral("正在停止捕获（还原系统代理、停止代理）…"));
    m_api->postJson(path, QJsonObject(),
             [this, start](bool ok, const QJsonDocument &doc, const QByteArray &,
                           const QString &error) {
                 m_captureBusy = false;
                 syncMenuState();
                 const QJsonObject obj = doc.object();
                 if (!ok) {
                     // 失败如实报错并刷新状态灯看清部分状态，不假装成功。
                     log(QStringLiteral("%1失败：%2")
                             .arg(start ? QStringLiteral("开始捕获")
                                        : QStringLiteral("停止捕获"),
                                  error));
                     QMessageBox::warning(
                         this, QStringLiteral("捕获"),
                         QStringLiteral("%1失败：%2")
                             .arg(start ? QStringLiteral("开始捕获")
                                        : QStringLiteral("停止捕获"),
                                  error));
                     runDetect();
                     return;
                 }
                 const bool capturing = obj.value(QStringLiteral("capturing")).toBool();
                 m_state->setProxyAddr(obj.value(QStringLiteral("proxy_addr")).toString().trimmed());
                 setCapturingUi(capturing);
                 if (start) {
                     setLight(m_proxyStatus, LightState::Ok,
                              QStringLiteral("捕获中 %1").arg(m_state->proxyAddr()));
                     log(QStringLiteral("已开始捕获：系统代理指向 %1，证书已信任。"
                                        "请在微信里打开视频号播放要下载的视频。")
                             .arg(m_state->proxyAddr()));
                     statusBar()->showMessage(
                         QStringLiteral("捕获中（代理 %1）").arg(m_state->proxyAddr()));
                 } else {
                     setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("未运行"));
                     log(QStringLiteral("已停止捕获，系统代理已还原。"));
                     statusBar()->showMessage(QStringLiteral("已停止捕获，网络已还原"));
                 }
                 const QString message = obj.value(QStringLiteral("message")).toString().trimmed();
                 if (!message.isEmpty())
                     log(QStringLiteral("核心返回：%1").arg(message));
                 runDetect();
                 refreshCaptures(true);
             },
             60000); // 装信任/设代理可能弹系统确认，给足时间
}

QString MainWindow::selectedCaptureId() const
{
    const int row = m_capturesTable->currentRow();
    if (row < 0)
        return QString();
    const QTableWidgetItem *cell = m_capturesTable->item(row, 0);
    if (!cell)
        return QString();
    const QString id = cell->data(Qt::UserRole).toString();
    return id.isEmpty() ? cell->text() : id;
}

void MainWindow::downloadSelected(bool audioOnly)
{
    const QString captureId = selectedCaptureId();
    if (captureId.isEmpty() || captureId == QStringLiteral("—")) {
        QMessageBox::information(
            this, QStringLiteral("下载"),
            QStringLiteral("请先在左侧「捕获到的视频」列表里选中一条视频。\n"
                           "列表为空时，先点「开始捕获」，再到微信里播放视频号视频。"));
        return;
    }
    for (const auto &field : {qMakePair(QStringLiteral("视频下载路径"), m_videoDirEdit),
                              qMakePair(QStringLiteral("音频下载路径"), m_audioDirEdit),
                              qMakePair(QStringLiteral("图片下载路径"), m_imageDirEdit)}) {
        QString dirError;
        if (!SettingsStore::validateSaveDir(field.second->text(), &dirError)) {
            QMessageBox::warning(this, QStringLiteral("下载"),
                                 QStringLiteral("%1：%2").arg(field.first, dirError));
            return;
        }
    }
    saveSettings();
    // capture_id/mode/save_dir/quality 核心都会真正使用：quality 选清晰度
    // 档位，save_dir 经 ~ 展开与可写校验后按目录分任务管理。
    QJsonObject body;
    body.insert(QStringLiteral("capture_id"), captureId);
    body.insert(QStringLiteral("mode"),
                audioOnly ? QStringLiteral("audio") : QStringLiteral("video"));
    body.insert(QStringLiteral("save_dir"), m_videoDirEdit->text().trimmed());
    body.insert(QStringLiteral("video_dir"), m_videoDirEdit->text().trimmed());
    body.insert(QStringLiteral("audio_dir"), m_audioDirEdit->text().trimmed());
    body.insert(QStringLiteral("image_dir"), m_imageDirEdit->text().trimmed());
    body.insert(QStringLiteral("quality"), m_qualityCombo->currentData().toString());

    m_downloadBusy = true;
    syncMenuState();
    log(QStringLiteral("提交下载：capture_id=%1，模式=%2，清晰度=%3，视频路径=%4，音频路径=%5，图片路径=%6")
            .arg(captureId, audioOnly ? QStringLiteral("仅音频") : QStringLiteral("视频"),
                 m_qualityCombo->currentText(), m_videoDirEdit->text().trimmed(),
                 m_audioDirEdit->text().trimmed(), m_imageDirEdit->text().trimmed()));
    m_api->postJson(QStringLiteral("/api/download"), body,
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_downloadBusy = false;
                 syncMenuState();
                 if (!ok) {
                     log(QStringLiteral("提交下载失败：%1").arg(error));
                     QMessageBox::warning(this, QStringLiteral("下载"),
                                          QStringLiteral("提交下载失败：%1").arg(error));
                     return;
                 }
                 const QJsonObject obj = doc.object();
                 const QString taskId = obj.value(QStringLiteral("task_id")).toString();
                 const QString applied =
                     obj.value(QStringLiteral("quality_applied")).toString().trimmed();
                 const QString saveDir = obj.value(QStringLiteral("save_dir")).toString().trimmed();
                 log(QStringLiteral("下载任务已提交（任务 %1，实际清晰度 %2，保存目录 %3），"
                                    "进度见右侧任务列表。")
                         .arg(format::orDash(taskId), format::orDash(applied), format::orDash(saveDir)));
                 refreshTasks(true);
             });
}

void MainWindow::uninstallCertAndRestoreNetwork()
{
    const auto answer = QMessageBox::question(
        this, QStringLiteral("卸载证书并还原网络"),
        QStringLiteral("将还原系统代理、停止捕获代理，并移除证书信任与本地 CA 文件。\n"
                       "之后若要再捕获，需要重新开始捕获并装回证书。\n\n确定执行吗？"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes)
        return;

    m_uninstallBusy = true;
    syncMenuState();
    log(QStringLiteral("正在卸载证书并还原网络（核心依次还原代理、停代理、移除信任、删 CA）…"));
    // 单个接口完成全链路；任一步失败核心返回 ok:false 与具体原因，
    // 这里如实显示，绝不先停代理就宣称网络已还原。
    m_api->postJson(QStringLiteral("/api/cert/uninstall"), QJsonObject(),
             [this](bool ok, const QJsonDocument &, const QByteArray &,
                    const QString &error) {
                 m_uninstallBusy = false;
                 syncMenuState();
                 if (ok) {
                     setCapturingUi(false);
                     setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("未运行"));
                     setLight(m_certStatus, LightState::Warn, QStringLiteral("已卸载"));
                     log(QStringLiteral("证书已卸载，系统代理已还原。"));
                     QMessageBox::information(
                         this, QStringLiteral("卸载证书并还原网络"),
                         QStringLiteral("证书已卸载，系统代理已还原。"));
                 } else {
                     log(QStringLiteral("卸载证书并还原网络未完全成功：%1").arg(error));
                     QMessageBox::warning(
                         this, QStringLiteral("卸载证书并还原网络"),
                         QStringLiteral("未完全成功：%1\n请按提示处理后重试；"
                                        "状态灯已按核心实际状态刷新。")
                             .arg(error));
                 }
                 runDetect();
             },
             60000);
}

void MainWindow::exportDiag()
{
    m_diagBusy = true;
    syncMenuState();
    log(QStringLiteral("正在生成诊断报告…"));
    // 核心写真实报告文件并返回 report 内容；这里再让用户另存一份。
    m_api->postJson(QStringLiteral("/api/diag"), QJsonObject(),
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_diagBusy = false;
                 syncMenuState();
                 if (!ok) {
                     log(QStringLiteral("导出诊断失败：%1").arg(error));
                     QMessageBox::warning(this, QStringLiteral("导出诊断"),
                                          QStringLiteral("生成诊断报告失败：%1").arg(error));
                     return;
                 }
                 const QJsonObject obj = doc.object();
                 const QString corePath = obj.value(QStringLiteral("path")).toString();
                 const QJsonObject report = obj.value(QStringLiteral("report")).toObject();
                 log(QStringLiteral("诊断报告已由核心生成：%1").arg(corePath));
                 const QString defaultName =
                     QStringLiteral("wechat-channels-diag-%1.json")
                         .arg(QDateTime::currentDateTime().toString(
                             QStringLiteral("yyyyMMdd-HHmmss")));
                 const QString path = QFileDialog::getSaveFileName(
                     this, QStringLiteral("导出诊断（另存一份）"), defaultName,
                     QStringLiteral("JSON 文件 (*.json)"));
                 if (path.isEmpty()) {
                     log(QStringLiteral("已取消另存；核心生成的报告仍在 %1").arg(corePath));
                     QMessageBox::information(
                         this, QStringLiteral("导出诊断"),
                         QStringLiteral("诊断报告已生成：\n%1").arg(corePath));
                     return;
                 }
                 QFile file(path);
                 if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                     log(QStringLiteral("另存诊断失败：无法写入 %1（%2）；核心报告在 %3")
                             .arg(path, file.errorString(), corePath));
                     QMessageBox::warning(
                         this, QStringLiteral("导出诊断"),
                         QStringLiteral("无法写入文件：%1\n%2\n核心生成的报告在：%3")
                             .arg(path, file.errorString(), corePath));
                     return;
                 }
                 file.write(QJsonDocument(report).toJson(QJsonDocument::Indented));
                 file.close();
                 log(QStringLiteral("诊断已另存到 %1（核心原件 %2）").arg(path, corePath));
                 QMessageBox::information(this, QStringLiteral("导出诊断"),
                                          QStringLiteral("诊断已导出到：\n%1").arg(path));
             },
             30000);
}

void MainWindow::checkUpdates()
{
    if (m_updateBusy)
        return; // 检查/下载/安装全程共用一个忙碌标记，防重复进入
    m_updateBusy = true;
    syncMenuState();
    log(QStringLiteral("正在检查更新（含 FFmpeg，含预览版）…"));
    m_api->getJson(QStringLiteral("/api/update/check"),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                   const QString &error) {
                if (!ok) {
                    m_updateBusy = false;
                    syncMenuState();
                    // 检查失败绝不冒充「已是最新」。
                    log(QStringLiteral("检查更新失败：%1").arg(error));
                    QMessageBox::warning(
                        this, QStringLiteral("检查更新"),
                        QStringLiteral("检查更新失败，无法判断是否有新版本：\n%1").arg(error));
                    return;
                }
                const QJsonObject obj = doc.object();
                const QString current = obj.value(QStringLiteral("current")).toString();
                const QString latest = obj.value(QStringLiteral("latest")).toString();
                const bool hasUpdate = obj.value(QStringLiteral("has_update")).toBool();
                const QString notes =
                    obj.value(QStringLiteral("notes")).toString().trimmed();
                const QString htmlUrl =
                    obj.value(QStringLiteral("html_url")).toString().trimmed();
                const QString assetName =
                    obj.value(QStringLiteral("asset_name")).toString().trimmed();
                const QString ffmpegCurrent =
                    obj.value(QStringLiteral("ffmpeg_current_version")).toString();
                const QString ffmpegLatest =
                    obj.value(QStringLiteral("ffmpeg_latest_version")).toString();
                const QJsonValue ffmpegHas = obj.value(QStringLiteral("ffmpeg_has_update"));
                const QString ffmpegError =
                    obj.value(QStringLiteral("ffmpeg_error")).toString().trimmed();
                QString ffmpegLine;
                if (ffmpegHas.isBool()) {
                    ffmpegLine = QStringLiteral("FFmpeg：当前 %1，最新 %2%3")
                                     .arg(format::orDash(ffmpegCurrent), format::orDash(ffmpegLatest),
                                          ffmpegHas.toBool() ? QStringLiteral("（有更新）")
                                                             : QStringLiteral("（已是最新）"));
                    if (ffmpegHas.toBool())
                        ffmpegLine += QStringLiteral(
                            "\nFFmpeg 组件更新需通过签名校验后安装，本次只提示、不直接安装。");
                } else {
                    ffmpegLine = QStringLiteral("FFmpeg：当前 %1；%2")
                                     .arg(format::orDash(ffmpegCurrent),
                                          ffmpegError.isEmpty()
                                              ? QStringLiteral("更新状态未知")
                                              : ffmpegError);
                }
                const QString summary =
                    QStringLiteral("工具：当前 %1，最新 %2%3\n%4")
                        .arg(format::orDash(current), format::orDash(latest),
                             hasUpdate ? QStringLiteral("（有更新）")
                                       : QStringLiteral("（已是最新）"),
                             ffmpegLine);
                log(QStringLiteral("检查更新完成。%1").arg(summary));
                if (!hasUpdate) {
                    m_updateBusy = false;
                    syncMenuState();
                    QMessageBox::information(this, QStringLiteral("检查更新"), summary);
                    return;
                }
                // 有更新：弹窗给当前/最新/发布说明摘要，用户决定下载或稍后。
                QString notesSummary = notes;
                if (notesSummary.size() > 600)
                    notesSummary = notesSummary.left(600) + QStringLiteral("…");
                if (notesSummary.isEmpty())
                    notesSummary = QStringLiteral("（发布说明为空）");
                if (!htmlUrl.isEmpty())
                    log(QStringLiteral("新版发布页：%1").arg(htmlUrl));
                QMessageBox box(this);
                box.setIcon(QMessageBox::Information);
                box.setWindowTitle(QStringLiteral("检查更新"));
                if (assetName.isEmpty()) {
                    // 本机没有可直接下载的安装包：如实说明，给打开发布页的路。
                    box.setText(QStringLiteral(
                                    "发现新版本：当前 %1，最新 %2。\n"
                                    "本机没有可直接下载安装的安装包，无法在软件内自动更新，"
                                    "可打开发布页手动下载。\n\n发布说明：\n%3\n\n%4")
                                    .arg(format::orDash(current), format::orDash(latest),
                                         notesSummary, ffmpegLine));
                    QPushButton *openButton = nullptr;
                    if (!htmlUrl.isEmpty())
                        openButton = box.addButton(QStringLiteral("打开发布页"),
                                                   QMessageBox::AcceptRole);
                    QPushButton *laterButton =
                        box.addButton(QStringLiteral("稍后"), QMessageBox::RejectRole);
                    box.setDefaultButton(openButton ? openButton : laterButton);
                    box.exec();
                    m_updateBusy = false;
                    syncMenuState();
                    if (openButton && box.clickedButton() == openButton) {
                        if (!QDesktopServices::openUrl(QUrl(htmlUrl)))
                            QMessageBox::warning(
                                this, QStringLiteral("检查更新"),
                                QStringLiteral("无法打开浏览器，请手动访问：\n%1").arg(htmlUrl));
                    } else {
                        log(QStringLiteral("已选择稍后更新（最新 %1）。").arg(latest));
                    }
                    return;
                }
                box.setText(QStringLiteral(
                                "发现新版本：当前 %1，最新 %2。\n"
                                "将下载安装包：%3（多连接加速、支持断点续传，"
                                "下载后自动校验完整性）\n\n发布说明：\n%4\n\n%5")
                                .arg(format::orDash(current), format::orDash(latest),
                                     assetName, notesSummary, ffmpegLine));
                QPushButton *downloadButton =
                    box.addButton(QStringLiteral("下载并安装"), QMessageBox::AcceptRole);
                box.addButton(QStringLiteral("稍后"), QMessageBox::RejectRole);
                box.setDefaultButton(downloadButton);
                box.exec();
                if (box.clickedButton() != downloadButton) {
                    m_updateBusy = false;
                    syncMenuState();
                    log(QStringLiteral("已选择稍后更新（最新 %1）。").arg(latest));
                    return;
                }
                downloadUpdateAndInstall(latest, assetName); // m_updateBusy 继续持有
            },
            30000);
}

void MainWindow::downloadUpdateAndInstall(const QString &latest, const QString &assetName)
{
    // 核心同步执行下载+校验、无中间进度：不确定进度条 + 已用时 + 阶段说明，
    // 不编造百分比。无取消按钮（核心接口不支持取消），完成/失败自动关闭。
    auto *progress = new QProgressDialog(this);
    progress->setWindowTitle(QStringLiteral("下载更新"));
    progress->setRange(0, 0); // 不确定进度
    progress->setCancelButton(nullptr);
    progress->setAutoClose(false);
    progress->setAutoReset(false);
    progress->setMinimumDuration(0);
    progress->setWindowModality(Qt::WindowModal);
    progress->setWindowFlags(Qt::Dialog | Qt::CustomizeWindowHint | Qt::WindowTitleHint);
    const QString stageText =
        QStringLiteral("正在下载并校验新版 %1（%2）…\n"
                       "阶段：多连接下载加速 + 断点续传 + SHA-256 完整性校验"
                       "（核心同步执行、无中间进度，完成后自动提示）\n"
                       "已用时 %3")
            .arg(latest, assetName, QStringLiteral("00:00"));
    progress->setLabelText(stageText);
    progress->show();

    auto *elapsed = new QElapsedTimer();
    elapsed->start();
    auto *ticker = new QTimer(progress);
    QPointer<QProgressDialog> progressGuard(progress);
    connect(ticker, &QTimer::timeout, this, [progressGuard, elapsed, latest, assetName] {
        if (!progressGuard)
            return;
        const qint64 secs = elapsed->elapsed() / 1000;
        progressGuard->setLabelText(
            QStringLiteral("正在下载并校验新版 %1（%2）…\n"
                           "阶段：多连接下载加速 + 断点续传 + SHA-256 完整性校验"
                           "（核心同步执行、无中间进度，完成后自动提示）\n"
                           "已用时 %3:%4")
                .arg(latest, assetName)
                .arg(secs / 60, 2, 10, QLatin1Char('0'))
                .arg(secs % 60, 2, 10, QLatin1Char('0')));
    });
    ticker->start(500);
    log(QStringLiteral("开始下载新版 %1（%2），多连接加速+续传+校验中…")
            .arg(latest, assetName));
    statusBar()->showMessage(QStringLiteral("正在下载更新 %1…").arg(latest));

    m_api->postJson(QStringLiteral("/api/update/download"), QJsonObject(),
             [this, progressGuard, ticker, elapsed, latest](
                 bool ok, const QJsonDocument &doc, const QByteArray &,
                 const QString &error) {
                 ticker->stop();
                 const qint64 secs = elapsed->elapsed() / 1000;
                 delete elapsed;
                 if (progressGuard) {
                     progressGuard->close();
                     progressGuard->deleteLater();
                 }
                 if (!ok) {
                     m_updateBusy = false;
                     syncMenuState();
                     statusBar()->showMessage(QStringLiteral("下载更新失败"));
                     log(QStringLiteral("下载更新失败（已用时 %1 秒）：%2")
                             .arg(secs)
                             .arg(error));
                     QMessageBox::warning(
                         this, QStringLiteral("下载更新"),
                         QStringLiteral("下载更新失败：%1\n\n"
                                        "已下载的部分支持断点续传，稍后再次检查更新重试即可续传。")
                             .arg(error));
                     return;
                 }
                 const QJsonObject obj = doc.object();
                 const QString path = obj.value(QStringLiteral("path")).toString().trimmed();
                 const QString version =
                     obj.value(QStringLiteral("version")).toString().trimmed();
                 const QString downloadedAsset =
                     obj.value(QStringLiteral("asset_name")).toString().trimmed();
                 const qint64 size =
                     static_cast<qint64>(obj.value(QStringLiteral("size")).toDouble());
                 if (path.isEmpty()) {
                     m_updateBusy = false;
                     syncMenuState();
                     log(QStringLiteral("下载更新返回成功但没有安装包路径，无法安装。"));
                     QMessageBox::warning(
                         this, QStringLiteral("下载更新"),
                         QStringLiteral("核心返回下载成功但没有给出安装包路径，无法继续安装。"
                                        "请导出诊断后反馈。"));
                     return;
                 }
                 log(QStringLiteral("新版下载并校验通过：%1（%2，%3），已用时 %4 秒。")
                         .arg(format::orDash(downloadedAsset), path,
                              format::formatBytes(size))
                         .arg(secs));
                 statusBar()->showMessage(QStringLiteral("新版已下载，等待确认安装"));
                 QMessageBox box(this);
                 box.setIcon(QMessageBox::Information);
                 box.setWindowTitle(QStringLiteral("安装更新"));
                 box.setText(QStringLiteral(
                                 "新版 %1 已下载并校验通过（%2）。\n安装包：%3\n\n"
                                 "立即安装将先停止捕获并还原网络，再启动安装程序；"
                                 "安装过程中请按向导完成，完成后可关闭本程序再打开新版。")
                                 .arg(format::orDash(version.isEmpty() ? latest : version),
                                      format::formatBytes(size), path));
                 QPushButton *installButton = box.addButton(
                     QStringLiteral("立即安装（将停止捕获并还原网络）"),
                     QMessageBox::AcceptRole);
                 box.addButton(QStringLiteral("稍后安装"), QMessageBox::RejectRole);
                 box.setDefaultButton(installButton);
                 box.exec();
                 if (box.clickedButton() != installButton) {
                     m_updateBusy = false;
                     syncMenuState();
                     log(QStringLiteral("已选择稍后安装，安装包在 %1；"
                                        "再次检查更新可重新进入下载（支持续传）后安装。")
                             .arg(path));
                     QMessageBox::information(
                         this, QStringLiteral("安装更新"),
                         QStringLiteral("安装包已保存在：\n%1\n\n"
                                        "稍后再次点「检查更新」即可重新进入下载（支持续传）并安装。")
                             .arg(path));
                     return;
                 }
                 installDownloadedUpdate(path, version.isEmpty() ? latest : version);
             },
             600000); // 下载+校验长耗时，超时给 10 分钟
}

void MainWindow::installDownloadedUpdate(const QString &path, const QString &version)
{
    log(QStringLiteral("正在启动新版 %1 安装程序（核心先停止捕获并还原网络）…").arg(version));
    statusBar()->showMessage(QStringLiteral("正在启动安装程序…"));
    QJsonObject body;
    body.insert(QStringLiteral("path"), path);
    m_api->postJson(QStringLiteral("/api/update/install"), body,
             [this, version](bool ok, const QJsonDocument &doc, const QByteArray &,
                             const QString &error) {
                 m_updateBusy = false;
                 syncMenuState();
                 if (!ok) {
                     statusBar()->showMessage(QStringLiteral("启动安装程序失败"));
                     log(QStringLiteral("启动安装程序失败：%1").arg(error));
                     QMessageBox::warning(
                         this, QStringLiteral("安装更新"),
                         QStringLiteral("启动安装程序失败：%1\n"
                                        "安装包仍在本地，稍后再次检查更新可重试。")
                             .arg(error));
                     runDetect(); // 失败后按核心实际状态刷新状态灯
                     return;
                 }
                 const QString message =
                     doc.object().value(QStringLiteral("message")).toString().trimmed();
                 // 核心已停捕获/还原网络，界面状态同步，不假装还在捕获。
                 setCapturingUi(false);
                 setLight(m_proxyStatus, LightState::Unknown, QStringLiteral("未运行"));
                 statusBar()->showMessage(QStringLiteral("安装程序已启动"));
                 log(QStringLiteral("安装程序已启动（新版 %1）。%2")
                         .arg(version,
                              message.isEmpty() ? QString()
                                                : QStringLiteral("核心返回：") + message));
                 QMessageBox::information(
                     this, QStringLiteral("安装更新"),
                     QStringLiteral("安装程序已启动，请按安装向导完成新版 %1 的安装。\n"
                                    "捕获已停止、网络已还原；安装完成后可关闭本程序，"
                                    "再打开新版使用。%2")
                         .arg(version,
                              message.isEmpty()
                                  ? QString()
                                  : QStringLiteral("\n\n核心返回：") + message));
             },
             120000); // 停捕获/还原网络+启动安装程序，给足时间
}

// ---- 兼容模式（engineConfig）----

void MainWindow::switchCompatMode()
{
    if (m_repairBusy)
        return;
    const auto answer = QMessageBox::question(
        this, QStringLiteral("切换兼容模式（网页路径）"),
        QStringLiteral("将把微信 engineConfig 的 handleFinder 改为 false，"
                       "让视频号切回网页渲染路径（核心会自动备份原配置，可随时还原）。\n\n"
                       "适用于渲染路径显示 LiteApp、捕获不到视频时。\n"
                       "切换后请完全退出并重新打开微信，再点「一键检测」确认渲染路径。\n\n"
                       "确定切换吗？"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes)
        return;
    m_repairBusy = true;
    syncMenuState();
    log(QStringLiteral("正在切换兼容模式（handleFinder=false，自动备份 engineConfig）…"));
    m_api->postJson(QStringLiteral("/api/repair/compat"), QJsonObject(),
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_repairBusy = false;
                 syncMenuState();
                 if (!ok) {
                     log(QStringLiteral("切换兼容模式失败：%1").arg(error));
                     QMessageBox::warning(this, QStringLiteral("切换兼容模式"),
                                          QStringLiteral("切换失败：%1").arg(error));
                     return;
                 }
                 const QJsonObject obj = doc.object();
                 const QString message =
                     obj.value(QStringLiteral("message")).toString().trimmed();
                 const QString backupPath =
                     obj.value(QStringLiteral("backup_path")).toString().trimmed();
                 log(QStringLiteral("兼容模式已切换。%1%2")
                         .arg(message.isEmpty() ? QString()
                                                : QStringLiteral("核心返回：") + message,
                              backupPath.isEmpty()
                                  ? QString()
                                  : QStringLiteral(" 备份：") + backupPath));
                 QMessageBox::information(
                     this, QStringLiteral("切换兼容模式"),
                     QStringLiteral("已切换到兼容模式（网页路径）。%1%2\n\n"
                                    "请完全退出并重新打开微信，再点「一键检测」"
                                    "确认渲染路径变为网页路径。")
                         .arg(message.isEmpty() ? QString()
                                                : QStringLiteral("\n核心返回：") + message,
                              backupPath.isEmpty()
                                  ? QString()
                                  : QStringLiteral("\n原配置备份：") + backupPath));
                 runDetect();
             },
             60000);
}

void MainWindow::restoreEngineConfig()
{
    if (m_repairBusy)
        return;
    const auto answer = QMessageBox::question(
        this, QStringLiteral("还原 engineConfig"),
        QStringLiteral("将把微信 engineConfig 还原为切换兼容模式前的备份。\n"
                       "还原后请完全退出并重新打开微信生效。\n\n确定还原吗？"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes)
        return;
    m_repairBusy = true;
    syncMenuState();
    log(QStringLiteral("正在还原 engineConfig…"));
    m_api->postJson(QStringLiteral("/api/repair/restore"), QJsonObject(),
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_repairBusy = false;
                 syncMenuState();
                 if (!ok) {
                     log(QStringLiteral("还原 engineConfig 失败：%1").arg(error));
                     QMessageBox::warning(this, QStringLiteral("还原 engineConfig"),
                                          QStringLiteral("还原失败：%1").arg(error));
                     return;
                 }
                 const QString message =
                     doc.object().value(QStringLiteral("message")).toString().trimmed();
                 log(QStringLiteral("engineConfig 已还原。%1")
                         .arg(message.isEmpty()
                                  ? QString()
                                  : QStringLiteral("核心返回：") + message));
                 QMessageBox::information(
                     this, QStringLiteral("还原 engineConfig"),
                     QStringLiteral("engineConfig 已还原。%1\n\n"
                                    "请完全退出并重新打开微信，再点「一键检测」确认状态。")
                         .arg(message.isEmpty()
                                  ? QString()
                                  : QStringLiteral("\n核心返回：") + message));
                 runDetect();
             },
             60000);
}

} // namespace wcd
