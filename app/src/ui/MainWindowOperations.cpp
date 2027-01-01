#include "ui/MainWindow.h"

#include "core/CoreProcessManager.h"
#include "net/LocalApiClient.h"
#include "state/AppStateStore.h"
#include "state/SettingsStore.h"
#include "ui/Format.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollBar>
#include <QStatusBar>
#include <QTableWidget>
#include <QTableWidgetItem>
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
    m_detectButton->setEnabled(false);
    m_api->getJson(QStringLiteral("/api/detect"),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &, const QString &error) {
                m_detectButton->setEnabled(true);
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
}

void MainWindow::toggleCapture()
{
    const bool start = !m_state->capturing();
    const QString path = start ? QStringLiteral("/api/proxy/start")
                               : QStringLiteral("/api/proxy/stop");
    m_captureButton->setEnabled(false);
    log(start ? QStringLiteral("正在开始捕获（安装证书信任、设置系统代理、启动代理）…")
              : QStringLiteral("正在停止捕获（还原系统代理、停止代理）…"));
    m_api->postJson(path, QJsonObject(),
             [this, start](bool ok, const QJsonDocument &doc, const QByteArray &,
                           const QString &error) {
                 m_captureButton->setEnabled(true);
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

    m_downloadButton->setEnabled(false);
    m_audioButton->setEnabled(false);
    log(QStringLiteral("提交下载：capture_id=%1，模式=%2，清晰度=%3，视频路径=%4，音频路径=%5，图片路径=%6")
            .arg(captureId, audioOnly ? QStringLiteral("仅音频") : QStringLiteral("视频"),
                 m_qualityCombo->currentText(), m_videoDirEdit->text().trimmed(),
                 m_audioDirEdit->text().trimmed(), m_imageDirEdit->text().trimmed()));
    m_api->postJson(QStringLiteral("/api/download"), body,
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_downloadButton->setEnabled(true);
                 m_audioButton->setEnabled(true);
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

    m_uninstallButton->setEnabled(false);
    log(QStringLiteral("正在卸载证书并还原网络（核心依次还原代理、停代理、移除信任、删 CA）…"));
    // 单个接口完成全链路；任一步失败核心返回 ok:false 与具体原因，
    // 这里如实显示，绝不先停代理就宣称网络已还原。
    m_api->postJson(QStringLiteral("/api/cert/uninstall"), QJsonObject(),
             [this](bool ok, const QJsonDocument &, const QByteArray &,
                    const QString &error) {
                 m_uninstallButton->setEnabled(true);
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
    m_diagButton->setEnabled(false);
    log(QStringLiteral("正在生成诊断报告…"));
    // 核心写真实报告文件并返回 report 内容；这里再让用户另存一份。
    m_api->postJson(QStringLiteral("/api/diag"), QJsonObject(),
             [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                    const QString &error) {
                 m_diagButton->setEnabled(true);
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
    m_updateButton->setEnabled(false);
    log(QStringLiteral("正在检查更新（含 FFmpeg，含预览版）…"));
    m_api->getJson(QStringLiteral("/api/update/check"),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &,
                   const QString &error) {
                m_updateButton->setEnabled(true);
                if (!ok) {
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
                QMessageBox::information(this, QStringLiteral("检查更新"), summary);
            },
            30000);
}

} // namespace wcd
