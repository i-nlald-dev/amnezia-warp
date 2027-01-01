#include "core/controllers/warpGeneratorController.h"

#include "core/controllers/selfhosted/importController.h"
#include "warp/warpConfigGenerator.h"

#include <QMetaObject>
#include <QRandomGenerator>
#include <QThread>

WarpGeneratorController::WarpGeneratorController(ImportController *importController,
                                                 QObject *parent)
    : QObject(parent)
    , m_importController(importController)
{
}

void WarpGeneratorController::setBusy(bool on)
{
    if (m_busy == on)
        return;
    m_busy = on;
    emit busyChanged();
}

void WarpGeneratorController::generateProfile(int variant, bool useKnownGoodEndpoint,
                                              bool cloudflareCreds)
{
    if (m_busy)
        return;
    setBusy(true);

    warp::Options opts;
    int v = variant;
    if (v < 1 || v > 3)
        v = 1 + QRandomGenerator::global()->bounded(3);
    opts.variant = static_cast<warp::Variant>(v);
    opts.useKnownGood = useKnownGoodEndpoint;

    QThread *thread = QThread::create([this, opts, cloudflareCreds]() {
        warp::Credentials creds;
        QString err;
        warp::CredentialsFetcher fetcher;
        if (!fetcher.fetch(cloudflareCreds ? warp::CredentialsFetcher::Mode::CloudflareRegister
                                           : warp::CredentialsFetcher::Mode::Api,
                           &creds, &err)) {
            QMetaObject::invokeMethod(this, [this, err]() {
                setBusy(false);
                emit profileError(err);
            }, Qt::QueuedConnection);
            return;
        }

        const QString endpoint = warp::pickEndpoint(opts);
        if (endpoint.isEmpty()) {
            QMetaObject::invokeMethod(this, [this]() {
                setBusy(false);
                emit profileError(QStringLiteral("endpoint selection failed"));
            }, Qt::QueuedConnection);
            return;
        }

        const QString text = warp::renderConfig(creds, endpoint, opts);
        QMetaObject::invokeMethod(this, [this, text]() {
            setBusy(false);
            emit profileReady(text);
        }, Qt::QueuedConnection);
    });

    connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    thread->start();
}