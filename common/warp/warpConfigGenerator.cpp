#include "warpConfigGenerator.h"
#include "warpData.h"

#include <QDateTime>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRandomGenerator>
#include <QTextStream>
#include <QUrl>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace warp {
namespace {

// ------------------------------------------------------------------ crypto

QByteArray hmac256(const QByteArray &key, const QByteArray &data)
{
    unsigned int len = 0;
    QByteArray out(32, Qt::Uninitialized);
    HMAC(EVP_sha256(), key.constData(), key.size(),
         reinterpret_cast<const unsigned char *>(data.constData()),
         static_cast<size_t>(data.size()),
         reinterpret_cast<unsigned char *>(out.data()), &len);
    out.resize(static_cast<int>(len));
    return out;
}

// HKDF-Expand-Label as in the site's quic.js (incl. the extra str8 length byte
// before "tls13 "), byte-for-byte compatible with warpgen/quicmask.py.
QByteArray deriveSecret(const QByteArray &key, int length, const QByteArray &label,
                        const QByteArray &context = QByteArray())
{
    const QByteArray labelBytes = QByteArray("tls13 ") + label;
    QByteArray str8Label;
    str8Label.append(static_cast<char>(labelBytes.size()));
    str8Label.append(labelBytes);
    QByteArray str8Ctx;
    str8Ctx.append(static_cast<char>(context.size()));
    str8Ctx.append(context);

    QByteArray data;
    data.append(static_cast<char>((length >> 8) & 0xFF));
    data.append(static_cast<char>(length & 0xFF));
    data.append(str8Label);
    data.append(str8Ctx);
    data.append(1, '\x01');
    return hmac256(key, data).left(length);
}

QByteArray aes128GcmEncrypt(const QByteArray &key, const QByteArray &iv,
                            const QByteArray &aad, const QByteArray &plain,
                            QByteArray *tagOut)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    QByteArray ct;
    ct.resize(plain.size());
    int outLen = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1 ||
        EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                           reinterpret_cast<const unsigned char *>(key.constData()),
                           reinterpret_cast<const unsigned char *>(iv.constData())) != 1 ||
        EVP_EncryptUpdate(ctx, nullptr, &outLen,
                          reinterpret_cast<const unsigned char *>(aad.constData()),
                          static_cast<int>(aad.size())) != 1 ||
        EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(ct.data()), &outLen,
                          reinterpret_cast<const unsigned char *>(plain.constData()),
                          static_cast<int>(plain.size())) != 1 ||
        EVP_EncryptFinal_ex(ctx, nullptr, &outLen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }
    QByteArray tag(16, '\0');
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.data());
    EVP_CIPHER_CTX_free(ctx);
    if (tagOut)
        *tagOut = tag;
    return ct;
}

QByteArray aes128EcbBlock(const QByteArray &key, const QByteArray &block)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    QByteArray out(16, '\0');
    int outLen = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                           reinterpret_cast<const unsigned char *>(key.constData()),
                           nullptr) == 1 &&
        EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(out.data()), &outLen,
                          reinterpret_cast<const unsigned char *>(block.constData()), 16) == 1) {
        EVP_CIPHER_CTX_free(ctx);
        return out;
    }
    EVP_CIPHER_CTX_free(ctx);
    return {};
}

// ------------------------------------------------------------- QUIC mask

QByteArray varint(quint64 x)
{
    if (x < 0x40)
        return QByteArray(1, static_cast<char>(x));
    if (x < 0x4000) {
        quint16 v = static_cast<quint16>(0x4000 | x);
        return QByteArray(reinterpret_cast<const char *>(&v), 2);
    }
    if (x < 0x40000000) {
        quint32 v = static_cast<quint32>(0x80000000u | x);
        QByteArray b(4, '\0');
        for (int i = 0; i < 4; ++i)
            b[i] = static_cast<char>((v >> (24 - 8 * i)) & 0xFF);
        return b;
    }
    QByteArray b(8, '\0');
    for (int i = 0; i < 8; ++i)
        b[i] = static_cast<char>((static_cast<quint64>(0xC000000000000000ull) | x) >> (56 - 8 * i)) & 0xFF;
    return b;
}

int varintLength(quint64 x)
{
    if (x < 0x40)
        return 1;
    if (x < 0x4000)
        return 2;
    if (x < 0x40000000)
        return 4;
    return 8;
}

QByteArray str8(const QByteArray &d)
{
    QByteArray r;
    r.append(static_cast<char>(d.size()));
    r.append(d);
    return r;
}

QByteArray str16(const QByteArray &d)
{
    QByteArray r;
    r.append(static_cast<char>((d.size() >> 8) & 0xFF));
    r.append(static_cast<char>(d.size() & 0xFF));
    r.append(d);
    return r;
}

QByteArray tlsClientHelloSniOnly(const QString &sni, const QByteArray &random32)
{
    const QByteArray sniB = sni.toUtf8();
    const QByteArray sniBuffer = str16(sniB);
    QByteArray extBuffer;
    const int extLen = sniBuffer.size() + 1;
    extBuffer.append(static_cast<char>((extLen >> 8) & 0xFF));
    extBuffer.append(static_cast<char>(extLen & 0xFF));
    extBuffer.append(1, '\x00');
    extBuffer.append(sniBuffer);
    QByteArray sniExt;
    sniExt.append(2, '\x00'); // type 0 = server_name
    sniExt.append(static_cast<char>((extBuffer.size() >> 8) & 0xFF));
    sniExt.append(static_cast<char>(extBuffer.size() & 0xFF));
    sniExt.append(extBuffer);

    QByteArray body;
    body.append(1, '\x03');
    body.append(1, '\x03');
    body.append(random32);
    body.append(4, '\x00'); // cipher suites length 0
    body.append(str16(sniExt));

    const quint32 head = static_cast<quint32>(0x01000000u | static_cast<quint32>(body.size()));
    QByteArray r(4, '\0');
    for (int i = 0; i < 4; ++i)
        r[i] = static_cast<char>((head >> (24 - 8 * i)) & 0xFF);
    r.append(body);
    return r;
}

QByteArray cryptoFrame(const QByteArray &data, quint64 offset)
{
    QByteArray r(1, '\x06');
    r.append(varint(offset));
    r.append(varint(static_cast<quint64>(data.size())));
    r.append(data);
    return r;
}

struct Lengths {
    int total = 0;
    int header = 0;
    int padding = 0;
};

Lengths measureLengths(int dcidLen, int scidLen, int tokenLen, int pknLen,
                       int payloadLen, int padto)
{
    const int baseHeader = 8 + dcidLen + scidLen + tokenLen + pknLen;
    const int tagLength = 16;
    int padding = 0;
    Lengths l;
    auto overall = [&]() {
        return baseHeader + varintLength(static_cast<quint64>(pknLen + payloadLen + padding + tagLength))
               + payloadLen + padding + tagLength;
    };
    l.total = overall();
    if (l.total < padto) {
        padding = padto - l.total;
        while (padding && overall() > padto)
            --padding;
        if (overall() < padto)
            ++padding;
        l.total = overall();
    }
    if (pknLen + payloadLen + padding + tagLength < 20) {
        padding = 20 - pknLen - payloadLen - tagLength;
        l.total = overall();
    }
    l.header = baseHeader + varintLength(static_cast<quint64>(pknLen + payloadLen + padding + tagLength));
    l.padding = padding;
    return l;
}

} // namespace

// ------------------------------------------------------------------ public

QString generateKeyPair(QString *privOut)
{
    unsigned char priv[32];
    if (RAND_bytes(priv, 32) != 1)
        return {};

    EVP_PKEY *privKey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv, 32);
    if (!privKey)
        return {};

    // base point = 9 || 0*31
    unsigned char base[32] = {0};
    base[0] = 9;
    EVP_PKEY *pubKey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, base, 32);
    EVP_PKEY_CTX *ctx = nullptr;
    QString result;
    if (pubKey) {
        ctx = EVP_PKEY_CTX_new(privKey, nullptr);
        size_t outLen = 32;
        unsigned char out[32];
        if (ctx && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, pubKey) == 1 &&
            EVP_PKEY_derive(ctx, out, &outLen) == 1 && outLen == 32) {
            result = QString::fromLatin1(
                QByteArray(reinterpret_cast<const char *>(out), 32).toBase64());
            if (privOut)
                *privOut = QString::fromLatin1(
                    QByteArray(reinterpret_cast<const char *>(priv), 32).toBase64());
        }
    }
    if (ctx)
        EVP_PKEY_CTX_free(ctx);
    if (pubKey)
        EVP_PKEY_free(pubKey);
    EVP_PKEY_free(privKey);
    return result;
}

QString buildQuicMask(const QString &sni)
{
    static const unsigned char kSalt[] = {
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
        0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
        0xcc, 0xbb, 0x7f, 0x0a};
    const QByteArray salt(reinterpret_cast<const char *>(kSalt), 20);

    QByteArray dcid(1, '\0');
    RAND_bytes(reinterpret_cast<unsigned char *>(dcid.data()), 1);
    QByteArray random32(32, '\0');
    RAND_bytes(reinterpret_cast<unsigned char *>(random32.data()), 32);

    const QByteArray clientHello = tlsClientHelloSniOnly(sni, random32);

    // level 3 cut preset: frame1 = ch[0..1), frame2 = ch[38..)
    QByteArray payload = cryptoFrame(clientHello.left(1), 0) + cryptoFrame(clientHello.mid(38), 38);

    const Lengths L = measureLengths(1, 0, 0, 1, static_cast<int>(payload.size()), 0);
    const QByteArray pkn(1, '\x00');

    QByteArray header;
    header.append(static_cast<char>(0xC0 | 0)); // pkn len 1 -> 0xC0
    header.append(QByteArray("\x00\x00\x00\x01", 4)); // long header, version 1
    header.append(str8(dcid));
    header.append(str8(QByteArray())); // scid
    header.append(str8(QByteArray())); // token
    header.append(varint(static_cast<quint64>(pkn.size() + payload.size() + L.padding + 16)));
    header.append(pkn);

    const QByteArray initSecret = hmac256(salt, dcid);
    const QByteArray clientSecret = deriveSecret(initSecret, 32, "client in");
    const QByteArray quicKey = deriveSecret(clientSecret, 16, "quic key");
    QByteArray quicIv = deriveSecret(clientSecret, 12, "quic iv");
    const QByteArray quicHp = deriveSecret(clientSecret, 16, "quic hp");

    // xor pkn into the last bytes of the IV (len(pkn)=1 -> index 12-1+0)
    for (int i = 0; i < pkn.size(); ++i) {
        const int idx = 12 - pkn.size() + i;
        quicIv[idx] = static_cast<char>(static_cast<quint8>(quicIv[idx]) ^
                                        static_cast<quint8>(pkn[i]));
    }

    QByteArray padded = payload + QByteArray(L.padding, '\x00');
    QByteArray tag;
    const QByteArray ct = aes128GcmEncrypt(quicKey, quicIv, header, padded, &tag);
    if (ct.isEmpty())
        return {};
    QByteArray encrypted = ct + tag;

    // header protection
    const QByteArray sample = encrypted.mid(4 - pkn.size(), 16);
    QByteArray mask = aes128EcbBlock(quicHp, sample);
    if (mask.isEmpty())
        return {};
    mask[0] = static_cast<char>(static_cast<quint8>(mask[0]) & 0x0F);
    QByteArray headerB = header;
    headerB[0] = static_cast<char>(static_cast<quint8>(headerB[0]) ^ static_cast<quint8>(mask[0]));
    for (int i = 0; i < pkn.size(); ++i) {
        const int idx = headerB.size() - pkn.size() + i;
        headerB[idx] = static_cast<char>(static_cast<quint8>(headerB[idx]) ^
                                         static_cast<quint8>(mask[1 + i]));
    }

    const QByteArray packet = headerB + encrypted;
    QString hex = QString::fromLatin1(packet.toHex());
    return QStringLiteral("I1 = <b 0x") + hex + '>';
}

QString pickEndpoint(const Options &opts, QString *serverKeyOut)
{
    if (!opts.endpointPin.isEmpty()) {
        if (!opts.endpointPin.contains(':'))
            return {};
        if (serverKeyOut)
            *serverKeyOut = QStringLiteral("pin");
        return opts.endpointPin;
    }
    auto *rng = QRandomGenerator::global();
    if (opts.useKnownGood) {
        const int n = int(sizeof(data::kKnownGoodEndpoints) / sizeof(data::kKnownGoodEndpoints[0]));
        const QString ep = QString::fromLatin1(data::kKnownGoodEndpoints[rng->bounded(n)]);
        if (serverKeyOut)
            *serverKeyOut = QStringLiteral("good");
        return ep;
    }
    const int port = data::kPorts[rng->bounded(data::kPortCount)];
    const int np = int(sizeof(data::kDefPrefixes) / sizeof(data::kDefPrefixes[0]));
    const QString prefix = QString::fromLatin1(data::kDefPrefixes[rng->bounded(np)]);
    if (serverKeyOut)
        *serverKeyOut = QStringLiteral("def");
    if (prefix == QLatin1String("engage.cloudflareclient.com"))
        return prefix + QStringLiteral(":%1").arg(port);
    return prefix + QString::number(1 + rng->bounded(10)) + QStringLiteral(":%1").arg(port);
}

QString renderConfig(const Credentials &creds, const QString &endpoint, const Options &opts)
{
    QString address = creds.ipv4 + QStringLiteral("/32");
    QString dnsOut = opts.dns;
    const bool useV6 = opts.ipv6 && !creds.ipv6.isEmpty();
    if (useV6) {
        address += QStringLiteral(", ") + creds.ipv6 + QStringLiteral("/128");
    } else {
        // drop IPv6 entries from the DNS list
        QStringList kept;
        const auto parts = opts.dns.split(QLatin1Char(','));
        for (const QString &p : parts) {
            const QString t = p.trimmed();
            if (!t.isEmpty() && !t.contains(':'))
                kept << t;
        }
        dnsOut = kept.join(QStringLiteral(", "));
    }

    QString i1Block;
    switch (opts.variant) {
    case Variant::V1:
        i1Block = QString::fromLatin1(data::kVariant1I1).trimmed();
        break;
    case Variant::V2: {
        QString sni = opts.sni;
        if (sni.isEmpty()) {
            const int n = int(sizeof(data::kSniDomains) / sizeof(data::kSniDomains[0]));
            sni = QString::fromLatin1(data::kSniDomains[QRandomGenerator::global()->bounded(n)]);
        }
        i1Block = buildQuicMask(sni);
        break;
    }
    case Variant::V3:
        i1Block = QString::fromLatin1(data::kVariant3I1).trimmed() + QLatin1Char('\n') +
                  QString::fromLatin1(data::kVariant3I2).trimmed();
        break;
    }

    QStringList lines;
    lines << QStringLiteral("[Interface]")
          << QStringLiteral("PrivateKey = ") + creds.privateKey
          << QStringLiteral("Address = ") + address
          << QStringLiteral("DNS = ") + dnsOut
          << QStringLiteral("MTU = %1").arg(opts.mtu)
          << QStringLiteral("S1 = 0")
          << QStringLiteral("S2 = 0")
          << QStringLiteral("S3 = 0")
          << QStringLiteral("S4 = 0")
          << QStringLiteral("Jc = 6")
          << QStringLiteral("Jmin = 10")
          << QStringLiteral("Jmax = 50")
          << QStringLiteral("H1 = 1")
          << QStringLiteral("H2 = 2")
          << QStringLiteral("H3 = 3")
          << QStringLiteral("H4 = 4")
          << i1Block;

    if (opts.awg3 || opts.awg31) {
        auto *rng = QRandomGenerator::global();
        static const char *names[] = {"ContentPaddingAddition", "RekeyAfterTime",
                                      "RekeyTimeout", "RejectAfterTime",
                                      "KeepaliveTimeout", "MaxHandshakeAttempts"};
        for (int i = 0; i < 6; ++i) {
            if (!opts.awg3)
                break;
            const auto &r = data::kAwg3Ranges[i];
            lines << QStringLiteral("%1 = %2-%3")
                         .arg(QString::fromLatin1(names[i]))
                         .arg(r.lo + rng->bounded(r.hi - r.lo + 1))
                         .arg(r.mlo + rng->bounded(r.mhi - r.mlo + 1));
        }
        if (opts.awg31) {
            lines << QStringLiteral("RandomTrailers = on")
                  << QStringLiteral("DisableCookies = on");
        }
    }

    lines << QString()
          << QStringLiteral("[Peer]")
          << QStringLiteral("PublicKey = ") + creds.peerPublicKey
          << QStringLiteral("AllowedIPs = ") + opts.allowedIps
          << QStringLiteral("Endpoint = ") + endpoint;
    if (opts.keepalive > 0)
        lines << QStringLiteral("PersistentKeepalive = %1").arg(opts.keepalive);

    return lines.join(QLatin1Char('\n')) + QLatin1Char('\n');
}

bool parseConfFile(const QString &path, Credentials *out, QString *errOut)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errOut)
            *errOut = QStringLiteral("cannot open %1").arg(path);
        return false;
    }
    QTextStream ts(&f);
    QString priv, addr, peer;
    while (!ts.atEnd()) {
        QString line = ts.readLine().trimmed();
        if (line.isEmpty() || line.startsWith('#') || line.startsWith(';') || line.startsWith('['))
            continue;
        const int eq = line.indexOf('=');
        if (eq < 0)
            continue;
        const QString key = line.left(eq).trimmed().toLower();
        const QString val = line.mid(eq + 1).trimmed();
        if (key == QLatin1String("privatekey"))
            priv = val;
        else if (key == QLatin1String("address") && addr.isEmpty())
            addr = val;
        else if (key == QLatin1String("publickey"))
            peer = val;
    }
    if (priv.isEmpty()) {
        if (errOut)
            *errOut = QStringLiteral("no PrivateKey in %1").arg(path);
        return false;
    }
    Credentials c;
    c.privateKey = priv;
    c.peerPublicKey = peer.isEmpty() ? QString::fromLatin1(data::kCfWarpPeerPub) : peer;
    if (!addr.isEmpty()) {
        const auto parts = addr.split(QLatin1Char(','));
        c.ipv4 = parts.value(0).trimmed().split('/').value(0);
        if (parts.size() > 1)
            c.ipv6 = parts.value(1).trimmed().split('/').value(0);
    }
    if (c.ipv4.isEmpty())
        c.ipv4 = QStringLiteral("172.16.0.2");
    c.source = QStringLiteral("file:") + QFileInfo(path).fileName();
    *out = c;
    return true;
}

// ------------------------------------------------------- credentials fetch

namespace {

QByteArray httpSync(QNetworkAccessManager &nam, const QString &method, const QUrl &url,
                    const QMap<QByteArray, QByteArray> &headers, const QByteArray &body,
                    QString *errOut)
{
    QNetworkRequest req(url);
    for (auto it = headers.constBegin(); it != headers.constEnd(); ++it)
        req.setRawHeader(it.key(), it.value());
    QNetworkReply *reply = nullptr;
    if (method == QLatin1String("GET"))
        reply = nam.get(req);
    else if (method == QLatin1String("POST"))
        reply = nam.post(req, body);
    else
        reply = nam.sendCustomRequest(req, method.toLatin1(), body);

    QEventLoop loop;
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();
    const QByteArray data = reply->readAll();
    const int code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool ok = reply->error() == QNetworkReply::NoError && (code == 0 || (code >= 200 && code < 300));
    if (!ok && errOut)
        *errOut = QStringLiteral("%1 %2 -> %3").arg(method, url.toString()).arg(code);
    reply->deleteLater();
    return ok ? data : QByteArray();
}

} // namespace

bool CredentialsFetcher::fetch(Mode mode, Credentials *out, QString *errOut)
{
    QNetworkAccessManager nam;

    if (mode == Mode::Api) {
        const int n = int(sizeof(data::kApiEndpoints) / sizeof(data::kApiEndpoints[0]));
        for (int i = 0; i < n; ++i) {
            QString err;
            QMap<QByteArray, QByteArray> headers;
            headers["X-Client"] = "WARP";
            const QByteArray body = httpSync(nam, QLatin1String("GET"),
                                             QUrl(QString::fromLatin1(data::kApiEndpoints[i])),
                                             headers, {}, &err);
            if (body.isEmpty())
                continue;
            const QJsonDocument doc = QJsonDocument::fromJson(body);
            const QJsonObject o = doc.object();
            if (o.value("success").toBool() && !o.value("privKey").toString().isEmpty()) {
                Credentials c;
                c.privateKey = o.value("privKey").toString();
                c.peerPublicKey = o.value("peer_pub").toString().isEmpty()
                                      ? QString::fromLatin1(data::kCfWarpPeerPub)
                                      : o.value("peer_pub").toString();
                c.ipv4 = o.value("client_ipv4").toString().split('/').value(0);
                c.ipv6 = o.value("client_ipv6").toString().split('/').value(0);
                if (c.ipv4.isEmpty())
                    c.ipv4 = QStringLiteral("172.16.0.2");
                c.source = QStringLiteral("api");
                *out = c;
                return true;
            }
        }
        if (errOut)
            *errOut = QStringLiteral("WARP API unavailable");
        return false;
    }

    // CloudflareRegister
    QString privB64, pubB64;
    pubB64 = generateKeyPair(&privB64);
    if (pubB64.isEmpty()) {
        if (errOut)
            *errOut = QStringLiteral("keygen failed");
        return false;
    }
    auto *rng = QRandomGenerator::global();
    QString rand3;
    for (int i = 0; i < 3; ++i)
        rand3 += QChar(static_cast<ushort>(static_cast<quint16>('0') + static_cast<quint16>(rng->bounded(10))));
    QString installId;
    for (int i = 0; i < 22; ++i)
        installId += QChar(static_cast<ushort>(static_cast<quint16>('a') + static_cast<quint16>(rng->bounded(26))));
    QString fcm = installId + QStringLiteral(":APA91b");
    for (int i = 0; i < 134; ++i)
        fcm += QChar(static_cast<ushort>(static_cast<quint16>('a') + static_cast<quint16>(rng->bounded(26))));

    const QString base = QStringLiteral("https://api.cloudflareclient.com/v0a%1").arg(rand3);
    QMap<QByteArray, QByteArray> headers;
    headers["User-Agent"] = "okhttp/3.12.1";
    headers["CF-Client-Version"] = QByteArray("a-6.33-") + rand3.toLatin1();
    headers["Content-Type"] = "application/json";

    const QJsonObject regBody{
        {"key", pubB64},
        {"install_id", installId},
        {"fcm_token", fcm},
        {"tos", QDateTime::currentDateTimeUtc().toString(Qt::ISODate) + QStringLiteral(".000Z")},
        {"model", QStringLiteral("PC")},
        {"serial_number", installId},
        {"locale", QStringLiteral("en_US")},
    };
    QString err;
    const QByteArray regResp = httpSync(nam, QLatin1String("POST"),
                                        QUrl(base + QStringLiteral("/reg")), headers,
                                        QJsonDocument(regBody).toJson(QJsonDocument::Compact), &err);
    if (regResp.isEmpty()) {
        if (errOut)
            *errOut = err;
        return false;
    }
    QJsonObject data = QJsonDocument::fromJson(regResp).object();
    const QString accountId = data.value("id").toString();
    const QString token = data.value("token").toString();

    QJsonObject cfg = data.value("config").toObject();
    if (cfg.isEmpty() && !accountId.isEmpty() && !token.isEmpty()) {
        QMap<QByteArray, QByteArray> gh = headers;
        gh["Authorization"] = QByteArray("Bearer ") + token.toLatin1();
        gh["Accept"] = "application/json";
        const QByteArray getResp = httpSync(nam, QLatin1String("GET"),
                                            QUrl(base + QStringLiteral("/reg/") + accountId), gh, {}, nullptr);
        if (!getResp.isEmpty()) {
            const QJsonObject g = QJsonDocument::fromJson(getResp).object();
            cfg = g.value("config").toObject();
        }
        // activate the account (best effort)
        QMap<QByteArray, QByteArray> ph = headers;
        ph["Authorization"] = QByteArray("Bearer ") + token.toLatin1();
        httpSync(nam, QLatin1String("PATCH"),
                 QUrl(base + QStringLiteral("/reg/") + accountId + QStringLiteral("/account")),
                 ph, QJsonDocument(QJsonObject{{"active", true}}).toJson(QJsonDocument::Compact), nullptr);
    }

    const QJsonArray peers = cfg.value("peers").toArray();
    const QJsonObject peer0 = peers.isEmpty() ? QJsonObject() : peers.first().toObject();
    const QJsonObject iface = cfg.value("interface").toObject();
    const QJsonObject addrs = iface.value("addresses").toObject();

    Credentials c;
    c.privateKey = privB64;
    c.peerPublicKey = peer0.value("public_key").toString().isEmpty()
                          ? QString::fromLatin1(data::kCfWarpPeerPub)
                          : peer0.value("public_key").toString();
    QString v4 = addrs.value("v4").toString();
    if (v4.isEmpty())
        v4 = peer0.value("v4").toString();
    if (v4.isEmpty())
        v4 = QStringLiteral("172.16.0.2");
    c.ipv4 = v4.split('/').value(0);
    QString v6 = addrs.value("v6").toString();
    if (v6.isEmpty())
        v6 = peer0.value("v6").toString();
    c.ipv6 = v6.split('/').value(0);
    c.source = QStringLiteral("cloudflare");
    c.accountId = accountId;
    *out = c;
    return true;
}

} // namespace warp