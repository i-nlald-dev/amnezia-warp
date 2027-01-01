#ifndef WARPCONFIGGENERATOR_H
#define WARPCONFIGGENERATOR_H

#include <QObject>
#include <QString>

// Local WARP (Cloudflare) config generator for AmneziaWG profiles.
// C++ port of the standalone `warpgen` tool (see workspace tools/warp-generator):
// renders .conf files with the same masking variants (1 fixed / 2 QUIC / 3 SIP),
// registers accounts via the Cloudflare API or borrows credentials from a public
// API, and picks WARP endpoints (pinned, known-good, or random Cloudflare ranges).
namespace warp {

enum class Variant { V1 = 1, V2 = 2, V3 = 3 };

struct Options {
    Variant variant = Variant::V1;
    QString sni;                 // V2 only; empty -> random from the built-in list
    QString endpointPin;         // "host:port"; overrides endpoint selection
    bool useKnownGood = false;  // false -> random Cloudflare direct ranges
    QString dns = QStringLiteral("1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001");
    bool ipv6 = false;
    int mtu = 1280;
    int keepalive = 25;
    QString allowedIps = QStringLiteral("0.0.0.0/0");
    bool awg3 = false;           // random AWG 3.0 parameter ranges
    bool awg31 = false;          // RandomTrailers / DisableCookies
};

struct Credentials {
    QString privateKey;      // base64 (32 bytes, WireGuard format)
    QString peerPublicKey;   // base64
    QString ipv4;
    QString ipv6;
    QString source;          // "api" / "cloudflare" / "file:<name>"
    QString accountId;
};

// --- pure crypto / rendering (no network) ---

// X25519 WireGuard-format keypair; public key returned, private written to *privOut.
QString generateKeyPair(QString *privOut);

// QUIC Initial packet mask (variant 2), port of quicmask.py / site quic.js.
QString buildQuicMask(const QString &sni);

// Picks "host:port". Returns empty string on error; server key written to *serverKeyOut.
QString pickEndpoint(const Options &opts, QString *serverKeyOut = nullptr);

// Renders the full .conf text.
QString renderConfig(const Credentials &creds, const QString &endpoint, const Options &opts);

// Parses PrivateKey/Address/PublicKey from an existing .conf.
bool parseConfFile(const QString &path, Credentials *out, QString *errOut);

// --- credentials over the network ---
// Synchronous (blocks on a local event loop). Call from a worker thread,
// never from the UI thread.
class CredentialsFetcher {
public:
    enum class Mode { Api, CloudflareRegister };

    // mode=Api: fetches a fresh account from the public WARP API.
    // mode=CloudflareRegister: registers a new account via api.cloudflareclient.com.
    bool fetch(Mode mode, Credentials *out, QString *errOut);
};

} // namespace warp

#endif // WARPCONFIGGENERATOR_H