#include "ui/MainWindow.h"

#include "core/CoreProcessManager.h"
#include "net/LocalApiClient.h"
#include "ui/Format.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QFont>
#include <QIcon>
#include <QItemSelectionModel>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPainter>
#include <QPushButton>
#include <QScrollBar>
#include <QSet>
#include <QStatusBar>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QUrl>

#include <memory>

// 捕获/任务列表渲染、封面异步加载、详情面板、搜索过滤、
// 捕获删除、任务行操作、右键菜单与下载完成通知。
// 数据以 m_captures/m_tasks 全量数组为准，单元格只做展示
// （id/cover_url 存 UserRole），不从单元格文本反推状态。

namespace wcd {

namespace {
// 封面缓存/并发上限：封面图下采样后缓存，条数封顶防长时间运行吃内存；
// 并发封顶防一屏封面同时打 CDN。失败本会话不重试（占位），不刷日志。
constexpr int kCoverCacheMax = 120;
constexpr int kCoverConcurrentMax = 6;
constexpr int kCoverCacheWidth = 480; // 缓存图最大宽（详情大图够用）

QPixmap croppedThumb(const QPixmap &source, int width, int height)
{
    if (source.isNull())
        return source;
    const QPixmap scaled = source.scaled(width, height, Qt::KeepAspectRatioByExpanding,
                                         Qt::SmoothTransformation);
    const int x = qMax(0, (scaled.width() - width) / 2);
    const int y = qMax(0, (scaled.height() - height) / 2);
    return scaled.copy(x, y, qMin(width, scaled.width()), qMin(height, scaled.height()));
}

QString taskOutputPath(const QJsonObject &item)
{
    QString path = item.value(QStringLiteral("output_path")).toString().trimmed();
    if (path.isEmpty()) {
        const QJsonArray outFiles = item.value(QStringLiteral("out_files")).toArray();
        if (!outFiles.isEmpty())
            path = outFiles.first().toString().trimmed();
    }
    return path;
}
} // namespace

// ---- 捕获列表渲染（封面列 + 搜索过滤 + 多选保留）----

void MainWindow::renderCapturesTable()
{
    const QString filter = m_captureSearchEdit->text().trimmed().toLower();
    const QStringList selectedIds = selectedCaptureIds();
    const QSet<QString> keepSelected(selectedIds.cbegin(), selectedIds.cend());
    const QString keepCurrent = selectedCaptureId();
    const int scrollPos = m_capturesTable->verticalScrollBar()->value();

    QList<QJsonObject> visible;
    for (const QJsonValue &value : m_captures) {
        const QJsonObject item = value.toObject();
        if (!filter.isEmpty()) {
            const QString title = item.value(QStringLiteral("title")).toString().toLower();
            const QString author = item.value(QStringLiteral("author")).toString().toLower();
            if (!title.contains(filter) && !author.contains(filter))
                continue;
        }
        visible << item;
    }

    m_renderingCaptures = true;
    m_capturesTable->setUpdatesEnabled(false);
    m_capturesTable->setRowCount(visible.size());
    int restoreCurrentRow = -1;
    QList<int> restoreSelectedRows;
    for (int row = 0; row < visible.size(); ++row) {
        const QJsonObject item = visible.at(row);
        const QString id = item.value(QStringLiteral("id")).toString();
        const QString coverUrl = item.value(QStringLiteral("cover_url")).toString().trimmed();
        if (!keepCurrent.isEmpty() && id == keepCurrent)
            restoreCurrentRow = row;
        if (keepSelected.contains(id))
            restoreSelectedRows << row;
        QString duration = format::formatDuration(item.value(QStringLiteral("duration_sec")));
        if (item.value(QStringLiteral("duration_estimated")).toBool() &&
            duration != QStringLiteral("—"))
            duration += QStringLiteral("（估）");
        const QString title = item.value(QStringLiteral("title")).toString();
        const QStringList cells = {
            QString(), // 封面列只放图标
            format::orDash(id),
            format::orDash(title),
            format::orDash(item.value(QStringLiteral("author")).toString()),
            duration,
            format::orDash(item.value(QStringLiteral("quality_label")).toString()),
            format::formatBytes(format::captureSizeBytes(item)),
            format::formatDateTime(item.value(QStringLiteral("captured_at")).toString()),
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
        }
        if (!coverUrl.isEmpty())
            requestCover(coverUrl); // 先请求（坏地址同步标失败），占位文案才准
        QTableWidgetItem *coverCell = m_capturesTable->item(row, 0);
        coverCell->setData(Qt::UserRole, id);
        coverCell->setData(Qt::UserRole + 1, coverUrl);
        coverCell->setIcon(QIcon(coverThumb(coverUrl, 64, 36)));
        coverCell->setToolTip(coverUrl.isEmpty()
                                  ? QStringLiteral("❓ 这条捕获没有封面地址。")
                                  : QStringLiteral("❓ 封面图（异步加载）；加载不到时显示占位，不影响下载。"));
        if (!title.trimmed().isEmpty())
            m_capturesTable->item(row, 2)->setToolTip(title.trimmed());
    }
    m_capturesTable->clearSelection();
    for (int row : restoreSelectedRows)
        m_capturesTable->selectRow(row);
    if (restoreCurrentRow >= 0)
        m_capturesTable->setCurrentCell(restoreCurrentRow, 0,
                                        QItemSelectionModel::NoUpdate);
    m_capturesTable->verticalScrollBar()->setValue(scrollPos);
    m_capturesTable->setUpdatesEnabled(true);
    m_renderingCaptures = false;

    m_captureCountLabel->setText(
        filter.isEmpty()
            ? QStringLiteral("共 %1 条").arg(m_captures.size())
            : QStringLiteral("共 %1 条 · 筛选后 %2 条")
                  .arg(m_captures.size())
                  .arg(visible.size()));
    updateCaptureDetail();
    syncCaptureActionState();
}

void MainWindow::updateCaptureDetail()
{
    const QString id = selectedCaptureId();
    QJsonObject item;
    for (const QJsonValue &value : m_captures) {
        if (value.toObject().value(QStringLiteral("id")).toString() == id) {
            item = value.toObject();
            break;
        }
    }
    if (id.isEmpty() || item.isEmpty()) {
        m_detailCaptureId.clear();
        m_detailCoverUrl.clear();
        m_detailTitleLabel->setText(QStringLiteral("选中一条捕获查看详情"));
        m_detailMetaLabel->setText(
            QStringLiteral("在上方列表选中一行，这里显示封面、作者、时长、大小、清晰度档与捕获时间。"));
        m_detailCoverLabel->setPixmap(coverPlaceholder(168, 95, QStringLiteral("暂无封面")));
        return;
    }
    m_detailCaptureId = id;
    m_detailCoverUrl = item.value(QStringLiteral("cover_url")).toString().trimmed();
    const QString title = item.value(QStringLiteral("title")).toString().trimmed();
    m_detailTitleLabel->setText(format::orDash(title));
    m_detailTitleLabel->setToolTip(title);
    QString duration = format::formatDuration(item.value(QStringLiteral("duration_sec")));
    if (item.value(QStringLiteral("duration_estimated")).toBool() &&
        duration != QStringLiteral("—"))
        duration += QStringLiteral("（估）");
    m_detailMetaLabel->setText(
        QStringLiteral("作者：%1\n时长：%2 · 大小：%3\n清晰度：%4\n捕获时间：%5 · ID：%6")
            .arg(format::orDash(item.value(QStringLiteral("author")).toString()), duration,
                 format::formatBytes(format::captureSizeBytes(item)),
                 format::specSummary(item),
                 format::formatDateTime(item.value(QStringLiteral("captured_at")).toString()),
                 format::orDash(id)));
    if (m_detailCoverUrl.isEmpty()) {
        m_detailCoverLabel->setPixmap(coverPlaceholder(168, 95, QStringLiteral("暂无封面")));
    } else if (m_coverCache.contains(m_detailCoverUrl)) {
        m_detailCoverLabel->setPixmap(m_coverCache.value(m_detailCoverUrl)
                                          .scaled(168, 95, Qt::KeepAspectRatio,
                                                  Qt::SmoothTransformation));
    } else {
        requestCover(m_detailCoverUrl); // 坏地址同步标失败，占位文案才准
        m_detailCoverLabel->setPixmap(coverPlaceholder(
            168, 95,
            m_coverFailed.contains(m_detailCoverUrl) ? QStringLiteral("封面加载失败")
                                                     : QStringLiteral("封面加载中…")));
    }
}

void MainWindow::syncCaptureActionState()
{
    const bool ready = m_core && m_core->isReady();
    const int selected = m_capturesTable ? selectedCaptureIds().size() : 0;
    const bool canDelete = ready && selected > 0 && !m_deleteCaptureBusy;
    if (m_deleteCaptureButton)
        m_deleteCaptureButton->setEnabled(canDelete);
    if (m_deleteCaptureAction)
        m_deleteCaptureAction->setEnabled(canDelete);
    if (m_downloadButton)
        m_downloadButton->setText(selected > 1
                                      ? QStringLiteral("下载选中（%1）").arg(selected)
                                      : QStringLiteral("下载选中"));
}

void MainWindow::deleteSelectedCaptures()
{
    const QStringList ids = selectedCaptureIds();
    if (ids.isEmpty() || m_deleteCaptureBusy)
        return;
    const auto answer = QMessageBox::question(
        this, QStringLiteral("删除选中捕获"),
        QStringLiteral("确定删除选中的 %1 条捕获记录吗？\n"
                       "只删除列表中的捕获记录，不会删除已下载的文件；"
                       "删除后想再下载需要重新捕获。")
            .arg(ids.size()),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes)
        return;
    m_deleteCaptureBusy = true;
    syncCaptureActionState();
    log(QStringLiteral("正在删除 %1 条捕获记录…").arg(ids.size()));
    auto remaining = std::make_shared<int>(ids.size());
    auto failed = std::make_shared<int>(0);
    for (const QString &id : ids) {
        const QString path = QStringLiteral("/api/captures/%1")
                                 .arg(QString::fromLatin1(QUrl::toPercentEncoding(id)));
        m_api->deleteJson(path,
                  [this, id, remaining, failed](bool ok, const QJsonDocument &,
                                                const QByteArray &, const QString &error) {
                      if (!ok) {
                          ++(*failed);
                          log(QStringLiteral("删除捕获记录失败（id=%1）：%2").arg(id, error));
                      }
                      if (--(*remaining) == 0) {
                          m_deleteCaptureBusy = false;
                          syncCaptureActionState();
                          refreshCaptures(true);
                          if (*failed > 0)
                              QMessageBox::warning(
                                  this, QStringLiteral("删除选中捕获"),
                                  QStringLiteral("%1 条删除失败，原因见日志最后几行。")
                                      .arg(*failed));
                          else
                              log(QStringLiteral("捕获记录已删除。"));
                      }
                  });
    }
}

// ---- 任务列表渲染与行操作 ----

void MainWindow::renderTasksTable()
{
    QString keepId;
    const int curRow = m_tasksTable->currentRow();
    if (curRow >= 0 && m_tasksTable->item(curRow, 0))
        keepId = m_tasksTable->item(curRow, 0)->data(Qt::UserRole).toString();
    const int scrollPos = m_tasksTable->verticalScrollBar()->value();

    m_renderingTasks = true;
    m_tasksTable->setUpdatesEnabled(false);
    m_tasksTable->setRowCount(m_tasks.size());
    int restoreRow = -1;
    for (int row = 0; row < m_tasks.size(); ++row) {
        const QJsonObject item = m_tasks.at(row).toObject();
        const QString id = item.value(QStringLiteral("id")).toString();
        if (!keepId.isEmpty() && id == keepId)
            restoreRow = row;
        const QString mode = item.value(QStringLiteral("mode")).toString();
        const QString status = item.value(QStringLiteral("status")).toString();
        const QString error = item.value(QStringLiteral("error")).toString().trimmed();
        const QString outputPath = taskOutputPath(item);
        QString detail = outputPath;
        if ((status == QStringLiteral("failed") ||
             status == QStringLiteral("cancelled") ||
             status == QStringLiteral("canceled")) &&
            !error.isEmpty())
            detail = error;
        else if (detail.isEmpty())
            detail = item.value(QStringLiteral("save_dir")).toString();
        const QString warning = item.value(QStringLiteral("warning")).toString().trimmed();
        if (!warning.isEmpty())
            detail = detail.isEmpty() ? warning
                                      : detail + QStringLiteral("（") + warning + QStringLiteral("）");
        QString progress = format::formatProgress(item.value(QStringLiteral("progress")));
        const QString downloaded = format::formatDownloaded(
            static_cast<qint64>(item.value(QStringLiteral("downloaded_bytes")).toDouble()),
            static_cast<qint64>(item.value(QStringLiteral("total_bytes")).toDouble()));
        if (!downloaded.isEmpty())
            progress += QStringLiteral("（%1）").arg(downloaded);
        const QString title = item.value(QStringLiteral("title")).toString();
        const QString coverUrl = item.value(QStringLiteral("cover_url")).toString().trimmed();
        const QStringList cells = {
            format::orDash(id),
            format::orDash(title),
            format::orDash(item.value(QStringLiteral("author")).toString()),
            mode == QStringLiteral("audio") ? QStringLiteral("仅音频")
            : mode == QStringLiteral("video_audio") ? QStringLiteral("视频+音频")
                                                    : QStringLiteral("视频"),
            progress,
            format::taskStatusLabel(status),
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
        }
        if (!coverUrl.isEmpty())
            requestCover(coverUrl);
        m_tasksTable->item(row, 0)->setData(Qt::UserRole, id);
        QTableWidgetItem *titleCell = m_tasksTable->item(row, 1);
        titleCell->setData(Qt::UserRole + 1, coverUrl);
        titleCell->setIcon(coverUrl.isEmpty() ? QIcon()
                                              : QIcon(coverThumb(coverUrl, 48, 27)));
        if (!title.trimmed().isEmpty())
            titleCell->setToolTip(title.trimmed());
        m_tasksTable->item(row, 5)->setToolTip(
            QStringLiteral("❓ 任务状态：%1").arg(format::orDash(status)));
        m_tasksTable->item(row, 7)->setToolTip(detail);
    }
    m_tasksTable->clearSelection();
    if (restoreRow >= 0) {
        m_tasksTable->selectRow(restoreRow);
        m_tasksTable->setCurrentCell(restoreRow, 0, QItemSelectionModel::NoUpdate);
    }
    m_tasksTable->verticalScrollBar()->setValue(scrollPos);
    m_tasksTable->setUpdatesEnabled(true);
    m_renderingTasks = false;
    syncTaskActionState();
}

QJsonObject MainWindow::selectedTaskObject() const
{
    const int row = m_tasksTable->currentRow();
    if (row < 0 || !m_tasksTable->item(row, 0))
        return QJsonObject();
    const QString id = m_tasksTable->item(row, 0)->data(Qt::UserRole).toString();
    for (const QJsonValue &value : m_tasks) {
        if (value.toObject().value(QStringLiteral("id")).toString() == id)
            return value.toObject();
    }
    return QJsonObject();
}

void MainWindow::syncTaskActionState()
{
    const bool ready = m_core && m_core->isReady();
    const QJsonObject item = m_tasksTable ? selectedTaskObject() : QJsonObject();
    const QString status = item.value(QStringLiteral("status")).toString();
    const bool hasTask = !item.isEmpty();
    const bool active = status == QStringLiteral("queued") ||
                        status == QStringLiteral("downloading");
    const bool processing = status == QStringLiteral("decrypting") ||
                            status == QStringLiteral("extracting");
    const bool paused = status == QStringLiteral("paused");
    const bool failedOrCancelled = status == QStringLiteral("failed") ||
                                   status == QStringLiteral("cancelled") ||
                                   status == QStringLiteral("canceled");
    const bool terminal = failedOrCancelled || status == QStringLiteral("done");
    const bool canAct = ready && hasTask && !m_taskActionBusy;
    const bool hasFolder =
        hasTask && (!taskOutputPath(item).isEmpty() ||
                    !item.value(QStringLiteral("save_dir")).toString().trimmed().isEmpty() ||
                    !item.value(QStringLiteral("video_dir")).toString().trimmed().isEmpty() ||
                    !item.value(QStringLiteral("audio_dir")).toString().trimmed().isEmpty() ||
                    !item.value(QStringLiteral("image_dir")).toString().trimmed().isEmpty());
    auto apply = [](QPushButton *button, QAction *action, bool enabled) {
        if (button)
            button->setEnabled(enabled);
        if (action)
            action->setEnabled(enabled);
    };
    apply(m_taskPauseButton, m_taskPauseAction, canAct && active);
    apply(m_taskResumeButton, m_taskResumeAction, canAct && paused);
    apply(m_taskCancelButton, m_taskCancelAction, canAct && (active || paused || processing));
    apply(m_taskRetryButton, m_taskRetryAction, canAct && failedOrCancelled);
    apply(m_taskDeleteButton, m_taskDeleteAction, canAct && (terminal || paused));
    // 打开文件夹是本地操作，核心不在线也能用。
    apply(m_taskOpenFolderButton, m_taskOpenFolderAction, hasFolder && !m_taskActionBusy);
}

void MainWindow::runTaskAction(const QString &verb)
{
    const QJsonObject item = selectedTaskObject();
    const QString id = item.value(QStringLiteral("id")).toString();
    if (id.isEmpty() || m_taskActionBusy)
        return;
    const QString title = format::orDash(item.value(QStringLiteral("title")).toString());
    QString verbLabel;
    if (verb == QStringLiteral("pause"))
        verbLabel = QStringLiteral("暂停");
    else if (verb == QStringLiteral("resume"))
        verbLabel = QStringLiteral("继续");
    else if (verb == QStringLiteral("cancel"))
        verbLabel = QStringLiteral("取消");
    else if (verb == QStringLiteral("retry"))
        verbLabel = QStringLiteral("重试");
    else
        verbLabel = QStringLiteral("删除记录");
    if (verb == QStringLiteral("cancel") || verb == QStringLiteral("delete")) {
        const auto answer = QMessageBox::question(
            this, QStringLiteral("%1任务").arg(verbLabel),
            verb == QStringLiteral("cancel")
                ? QStringLiteral("确定取消任务「%1」吗？\n取消后可用「重试」重新下载。")
                      .arg(title)
                : QStringLiteral("确定删除任务「%1」的记录吗？\n"
                                 "只删除任务记录，不会删除已下载的文件。")
                      .arg(title),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes)
            return;
    }
    m_taskActionBusy = true;
    syncTaskActionState();
    log(QStringLiteral("正在%1任务 %2（%3）…").arg(verbLabel, id, title));
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(id));
    auto done = [this, verbLabel, id, title](bool ok, const QJsonDocument &,
                                             const QByteArray &, const QString &error) {
        m_taskActionBusy = false;
        syncTaskActionState();
        if (!ok) {
            log(QStringLiteral("%1任务失败（%2，%3）：%4").arg(verbLabel, id, title, error));
            QMessageBox::warning(this, QStringLiteral("%1任务").arg(verbLabel),
                                 QStringLiteral("%1失败：%2").arg(verbLabel, error));
        } else {
            log(QStringLiteral("已%1任务 %2（%3）。").arg(verbLabel, id, title));
        }
        refreshTasks(true); // 以核心实际状态为准刷新，不本地猜状态
    };
    if (verb == QStringLiteral("delete"))
        m_api->deleteJson(QStringLiteral("/api/tasks/%1").arg(encodedId), done);
    else
        m_api->postJson(QStringLiteral("/api/tasks/%1/%2").arg(encodedId, verb),
                        QJsonObject(), done);
}

void MainWindow::openTaskFolder()
{
    const QJsonObject item = selectedTaskObject();
    if (item.isEmpty())
        return;
    QString folder;
    const QString outputPath = taskOutputPath(item);
    if (!outputPath.isEmpty())
        folder = QFileInfo(outputPath).absolutePath();
    if (folder.isEmpty() || !QFileInfo::exists(folder)) {
        for (const char *key : {"save_dir", "video_dir", "audio_dir", "image_dir"}) {
            const QString dir = item.value(QLatin1String(key)).toString().trimmed();
            if (!dir.isEmpty() && QFileInfo::exists(dir)) {
                folder = dir;
                break;
            }
        }
    }
    if (folder.isEmpty()) {
        QMessageBox::information(
            this, QStringLiteral("打开所在文件夹"),
            QStringLiteral("这个任务还没有产物路径（可能尚未开始或已失败），"
                           "可先在「文件」菜单打开下载文件夹查看。"));
        return;
    }
    if (!QDesktopServices::openUrl(QUrl::fromLocalFile(folder))) {
        log(QStringLiteral("打开任务所在文件夹失败：%1").arg(folder));
        QMessageBox::warning(this, QStringLiteral("打开所在文件夹"),
                             QStringLiteral("无法打开文件夹：\n%1").arg(folder));
        return;
    }
    log(QStringLiteral("已打开任务所在文件夹：%1").arg(folder));
}

// ---- 右键菜单（与菜单栏同一 QAction，启停状态同一份）----

void MainWindow::showCapturesContextMenu(const QPoint &pos)
{
    const QModelIndex index = m_capturesTable->indexAt(pos);
    if (index.isValid() && !m_capturesTable->selectionModel()->isRowSelected(index.row()))
        m_capturesTable->selectRow(index.row()); // 右键未选中行先选中它（保留多选则不动）
    QMenu menu(this);
    menu.setToolTipsVisible(true);
    menu.addAction(m_downloadAction);
    menu.addAction(m_audioAction);
    menu.addSeparator();
    menu.addAction(m_deleteCaptureAction);
    menu.addAction(m_refreshCapturesAction);
    menu.exec(m_capturesTable->viewport()->mapToGlobal(pos));
}

void MainWindow::showTasksContextMenu(const QPoint &pos)
{
    const QModelIndex index = m_tasksTable->indexAt(pos);
    if (index.isValid())
        m_tasksTable->selectRow(index.row());
    QMenu menu(this);
    menu.setToolTipsVisible(true);
    menu.addAction(m_taskPauseAction);
    menu.addAction(m_taskResumeAction);
    menu.addAction(m_taskCancelAction);
    menu.addAction(m_taskRetryAction);
    menu.addSeparator();
    menu.addAction(m_taskOpenFolderAction);
    menu.addAction(m_taskDeleteAction);
    menu.addAction(m_refreshTasksAction);
    menu.exec(m_tasksTable->viewport()->mapToGlobal(pos));
}

// ---- 封面异步加载 ----

QPixmap MainWindow::coverPlaceholder(int width, int height, const QString &text) const
{
    QPixmap pixmap(width, height);
    pixmap.fill(QColor(6, 22, 52));
    QPainter painter(&pixmap);
    painter.setPen(QColor(140, 200, 255, 110));
    painter.drawRect(pixmap.rect().adjusted(0, 0, -1, -1));
    painter.setPen(QColor(143, 184, 221));
    QFont font = painter.font();
    font.setPixelSize(height >= 60 ? 13 : 10);
    painter.setFont(font);
    painter.drawText(pixmap.rect(), Qt::AlignCenter, text);
    return pixmap;
}

QPixmap MainWindow::coverThumb(const QString &url, int width, int height) const
{
    if (!url.isEmpty() && m_coverCache.contains(url))
        return croppedThumb(m_coverCache.value(url), width, height);
    if (!url.isEmpty() && m_coverFailed.contains(url))
        return coverPlaceholder(width, height, QStringLiteral("无封面"));
    if (url.isEmpty())
        return coverPlaceholder(width, height, QStringLiteral("无封面"));
    return coverPlaceholder(width, height, QStringLiteral("加载中"));
}

void MainWindow::requestCover(const QString &url)
{
    if (url.isEmpty() || m_coverCache.contains(url) || m_coverPending.contains(url) ||
        m_coverFailed.contains(url) || m_coverQueue.contains(url))
        return;
    const QUrl parsed(url);
    if (!parsed.isValid() || parsed.host().isEmpty() ||
        (parsed.scheme() != QStringLiteral("https") &&
         parsed.scheme() != QStringLiteral("http"))) {
        m_coverFailed.insert(url); // 非 http(s) 封面地址不加载，占位即可
        return;
    }
    m_coverQueue << url;
    pumpCoverQueue();
}

void MainWindow::pumpCoverQueue()
{
    if (!m_coverNam)
        m_coverNam = new QNetworkAccessManager(this);
    while (m_coverPending.size() < kCoverConcurrentMax && !m_coverQueue.isEmpty()) {
        const QString url = m_coverQueue.takeFirst();
        if (m_coverCache.contains(url) || m_coverFailed.contains(url))
            continue;
        m_coverPending.insert(url);
        QNetworkRequest request{QUrl(url)}; // braces: () is a function decl
        request.setTransferTimeout(8000);
        // 封面是微信 CDN 直连：不带核心 token（token 只发回环核心），
        // 带应用 UA 即可；失败占位，不重试不刷日志（URL 可能带签名）。
        request.setRawHeader("User-Agent", "WeChatChannelsDownloader");
        request.setRawHeader("Accept", "image/*");
        QNetworkReply *reply = m_coverNam->get(request);
        connect(reply, &QNetworkReply::finished, this, [this, reply, url] {
            const QByteArray data = reply->readAll();
            const bool netOk = reply->error() == QNetworkReply::NoError;
            reply->deleteLater();
            m_coverPending.remove(url);
            QPixmap pixmap;
            if (netOk && pixmap.loadFromData(data) && !pixmap.isNull()) {
                if (pixmap.width() > kCoverCacheWidth)
                    pixmap = pixmap.scaledToWidth(kCoverCacheWidth,
                                                  Qt::SmoothTransformation);
                if (!m_coverCache.contains(url)) {
                    m_coverCache.insert(url, pixmap);
                    m_coverCacheOrder << url;
                    while (m_coverCacheOrder.size() > kCoverCacheMax)
                        m_coverCache.remove(m_coverCacheOrder.takeFirst());
                }
            } else {
                m_coverFailed.insert(url);
            }
            // 只更新用到这张封面的单元格，不整表重渲染。
            for (int row = 0; row < m_capturesTable->rowCount(); ++row) {
                QTableWidgetItem *cell = m_capturesTable->item(row, 0);
                if (cell && cell->data(Qt::UserRole + 1).toString() == url)
                    cell->setIcon(QIcon(coverThumb(url, 64, 36)));
            }
            for (int row = 0; row < m_tasksTable->rowCount(); ++row) {
                QTableWidgetItem *cell = m_tasksTable->item(row, 1);
                if (cell && cell->data(Qt::UserRole + 1).toString() == url)
                    cell->setIcon(QIcon(coverThumb(url, 48, 27)));
            }
            if (m_detailCoverUrl == url)
                updateCaptureDetail();
            pumpCoverQueue();
        });
    }
}

// ---- 下载完成通知（系统托盘，稳妥兜底）----

void MainWindow::setupTrayIcon()
{
    if (!QSystemTrayIcon::isSystemTrayAvailable() ||
        !QSystemTrayIcon::supportsMessages()) {
        log(QStringLiteral("系统托盘通知不可用：下载完成将只记日志并在状态栏提示。"));
        return;
    }
    m_trayIcon = new QSystemTrayIcon(QIcon(QStringLiteral(":/icon.png")), this);
    m_trayIcon->setToolTip(QStringLiteral("微信视频号下载助手"));
    auto *trayMenu = new QMenu(this);
    trayMenu->setToolTipsVisible(true);
    QAction *showAction = trayMenu->addAction(QStringLiteral("显示主窗口"));
    showAction->setToolTip(QStringLiteral("❓ 把主窗口带到前面。"));
    connect(showAction, &QAction::triggered, this, [this] {
        showNormal();
        raise();
        activateWindow();
    });
    QAction *quitAction = trayMenu->addAction(QStringLiteral("退出"));
    quitAction->setToolTip(
        QStringLiteral("❓ 退出程序；退出前会先还原系统代理并停止核心。"));
    connect(quitAction, &QAction::triggered, this, [this] { close(); });
    m_trayIcon->setContextMenu(trayMenu);
    connect(m_trayIcon, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger ||
                    reason == QSystemTrayIcon::DoubleClick) {
                    showNormal();
                    raise();
                    activateWindow();
                }
            });
    connect(m_trayIcon, &QSystemTrayIcon::messageClicked, this, [this] {
        showNormal();
        raise();
        activateWindow();
        if (!m_lastCompletedPath.isEmpty()) {
            const QString folder = QFileInfo(m_lastCompletedPath).absolutePath();
            if (QFileInfo::exists(folder))
                QDesktopServices::openUrl(QUrl::fromLocalFile(folder));
        }
    });
    updateTrayVisibility();
}

void MainWindow::updateTrayVisibility()
{
    if (m_trayIcon)
        m_trayIcon->setVisible(m_notifyCheck && m_notifyCheck->isChecked());
}

void MainWindow::notifyTaskCompleted(const QString &title, const QString &outputPath)
{
    const QString shownTitle = title.trimmed().isEmpty()
                                   ? QStringLiteral("视频下载完成")
                                   : title.trimmed();
    statusBar()->showMessage(QStringLiteral("下载完成：%1").arg(shownTitle), 8000);
    if (!m_notifyCheck || !m_notifyCheck->isChecked())
        return; // 通知关：日志+状态栏已提示（日志在 refreshTasks 里记）
    if (m_trayIcon) {
        m_lastCompletedPath = outputPath;
        m_trayIcon->showMessage(
            QStringLiteral("下载完成"),
            outputPath.isEmpty() ? shownTitle
                                 : QStringLiteral("%1\n%2").arg(shownTitle, outputPath),
            QSystemTrayIcon::Information, 8000);
    } else {
        QApplication::alert(this); // 托盘不可用：任务栏/Dock 闪烁兜底
    }
}

} // namespace wcd
