#include "cashu_wallet_ui_backend.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonValue>
#include <QMetaObject>
#include <QPointer>
#include <QTimer>
#include <cmath>

// LogosModules (behind modules()), generated from metadata.json#dependencies: its LogosAPI
// carries this backend's own credentials, which a call needs.
#include "logos_sdk.h"

namespace {
const QString kCore = QStringLiteral("cashu_wallet_module");
constexpr int kTimeoutMs = 20000;

// A method name the view may ask for: letters, digits and '_' only.
bool plainName(const QString& m)
{
    if (m.isEmpty() || m.size() > 64) return false;
    for (QChar c : m)
        if (!(c.isLetterOrNumber() || c == QLatin1Char('_'))) return false;
    return true;
}

// The view's JSON arguments, with whole numbers as integers (amounts are integers).
QVariantList toArgs(const QJsonArray& a)
{
    QVariantList out;
    for (const QJsonValue& v : a) {
        if (v.isDouble() && std::floor(v.toDouble()) == v.toDouble() && std::fabs(v.toDouble()) < 9e15)
            out << QVariant::fromValue(qlonglong(v.toDouble()));
        else
            out << v.toVariant();
    }
    return out;
}

// The core answers JSON text; hand the view that text as it is.
QString asText(const QVariant& v)
{
    if (!v.isValid() || v.isNull()) return QString();
    if (v.typeId() == QMetaType::QString) return v.toString();
    return QString::fromUtf8(QJsonDocument::fromVariant(v).toJson(QJsonDocument::Compact));
}
}

void CashuWalletUiBackend::onContextReady()
{
    // The runtime refuses calls made from inside onContextReady ("auth token not recognized"):
    // subscribe, and let calls through, a moment later.
    m_openAt = QDateTime::currentMSecsSinceEpoch() + 1000;
    QPointer<CashuWalletUiSimpleSource> self(this);
    QTimer::singleShot(1000, [this, self] {
        if (!self) return;
        for (const QString& name : { QStringLiteral("changed") }) {
            modules().cashu_wallet_module.on(name, [self, name](const QVariantList& args) {
                const QString text = QString::fromUtf8(QJsonDocument(QJsonArray::fromVariantList(args)).toJson(QJsonDocument::Compact));
                QMetaObject::invokeMethod(self, [self, name, text] {
                    if (self) emit self->moduleEvent(name, text);
                }, Qt::QueuedConnection);
            });
        }
    });
}

void CashuWalletUiBackend::call(QString id, QString method, QString argsJson)
{
    QPointer<CashuWalletUiSimpleSource> self(this);
    auto answer = [self, id](const QString& result) {
        QMetaObject::invokeMethod(self, [self, id, result] {
            if (self) emit self->reply(id, result);
        }, Qt::QueuedConnection);
    };
    const QJsonDocument doc = QJsonDocument::fromJson(argsJson.toUtf8());
    if (!plainName(method) || !doc.isArray()) {
        answer(QStringLiteral("{\"ok\":false,\"error\":\"bad call\"}"));
        return;
    }
    const QVariantList args = toArgs(doc.array());
    auto send = [this, self, method, args, answer] {
        if (!self) return;
        LogosAPIClient* client = modules().api ? modules().api->getClient(kCore) : nullptr;
        if (!client) { answer(QString()); return; }
        client->invokeRemoteMethodAsync(kCore, method, args,
            [answer](QVariant v) { answer(asText(v)); }, Timeout(kTimeoutMs));
    };
    const qint64 wait = m_openAt - QDateTime::currentMSecsSinceEpoch();
    if (wait > 0) QTimer::singleShot(int(wait), send);
    else send();
}
