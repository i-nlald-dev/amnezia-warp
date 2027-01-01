#ifndef WARPGENERATORCONTROLLER_H
#define WARPGENERATORCONTROLLER_H

#include <QObject>
#include <QString>

class ImportController;

// Exposes the local WARP (Cloudflare) config generator to QML.
// Generation runs on a worker thread; on success emits profileReady with the
// .conf text, which the UI feeds into ImportController::extractConfigFromData.
class WarpGeneratorController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)

public:
    explicit WarpGeneratorController(ImportController *importController,
                                     QObject *parent = nullptr);

    bool busy() const { return m_busy; }

    // variant: 1/2/3, or 0 = random. useKnownGoodEndpoint: pick a verified
    // endpoint instead of random Cloudflare ranges. cloudflareCreds: register
    // a new account via the Cloudflare API instead of borrowing from the
    // public WARP API.
    Q_INVOKABLE void generateProfile(int variant, bool useKnownGoodEndpoint,
                                     bool cloudflareCreds);

signals:
    void busyChanged();
    // Emitted after the generated config was parsed and stored inside the
    // ImportController; the UI just navigates to the config view page.
    void profileReady();
    void profileError(const QString &message);

private:
    void setBusy(bool on);

    ImportController *m_importController;
    bool m_busy = false;
};

#endif // WARPGENERATORCONTROLLER_H