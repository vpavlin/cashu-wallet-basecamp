{
  description = "cashu_wallet_ui: the Cashu Wallet app, a QML view over cashu_wallet_module.";

  inputs = {
    # logos-module-builder 0.4.0 (Basecamp 0.4)
    logos-module-builder.url = "github:logos-co/logos-module-builder/c1572d8fab858151e2547c752a856dc96215c290";
    cashu_wallet_module.url = "github:vpavlin/cashu-wallet-basecamp/0a2964e31bd2df95ed386b1fcf394d5354f465aa?dir=cashu_wallet_module";
  };

  outputs = inputs@{ logos-module-builder, ... }:
    logos-module-builder.lib.mkLogosQmlModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
    };
}
