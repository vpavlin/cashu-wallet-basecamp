#include "cashu_wallet_ui_backend.h"

#include <QMetaObject>
#include <QPointer>

namespace {
const char* kCore = "cashu_wallet_module";
constexpr int kTimeoutMs = 20000;

// A method name the view may ask for: letters, digits and '_' only.
bool plainName(const QString& m)
{
    if (m.isEmpty() || m.size() > 64) return false;
    for (QChar c : m)
        if (!(c.isLetterOrNumber() || c == QLatin1Char('_'))) return false;
    return true;
}

// The wallet answers JSON text; hand the view that text as it is.
QString asText(const nlohmann::json& v)
{
    if (v.is_null()) return QString();
    if (v.is_string()) return QString::fromStdString(v.get<std::string>());
    return QString::fromStdString(v.dump());
}
}

logos::LpClient& CashuWalletUiBackend::core()
{
    if (!m_core) m_core = std::make_unique<logos::LpClient>(kCore, moduleName());
    return *m_core;
}

void CashuWalletUiBackend::onContextReady()
{
    QPointer<CashuWalletUiSimpleSource> self(this);
    m_changed = core().subscribe("changed", [self](nlohmann::json data) {
        const QString text = QString::fromStdString(data.dump());
        QMetaObject::invokeMethod(self, [self, text] {
            if (self) emit self->moduleEvent(QStringLiteral("changed"), text);
        }, Qt::QueuedConnection);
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
    auto args = nlohmann::json::parse(argsJson.toStdString(), nullptr, false);
    if (!plainName(method) || !args.is_array()) {
        answer(QStringLiteral("{\"ok\":false,\"error\":\"bad call\"}"));
        return;
    }
    core().invokeAsync(method.toStdString(), args,
                       [answer](nlohmann::json v) { answer(asText(v)); }, kTimeoutMs);
}
