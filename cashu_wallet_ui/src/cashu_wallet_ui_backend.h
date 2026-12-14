#pragma once

#include <memory>

#include "rep_cashu_wallet_ui_source.h"
#include "logos_module_context.h"
#include "logos_lp_client.h"

// Runs as the core module cashu_wallet_ui_backend ("backend": "module"); Basecamp lets only the
// Cashu Wallet view call it. It forwards the view's calls to cashu_wallet_module without waiting
// on any of them, and relays the wallet's `changed` event, so the view needs no core access.
class CashuWalletUiBackend : public CashuWalletUiSimpleSource,
                             public LogosModuleContext
{
public:
    void call(QString id, QString method, QString argsJson) override;

protected:
    void onContextReady() override;

private:
    logos::LpClient& core();
    std::unique_ptr<logos::LpClient> m_core;
    logos::LpSubscription m_changed;
};
