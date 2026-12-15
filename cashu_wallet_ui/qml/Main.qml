import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Logos.Theme
import Logos.Controls

// Cashu Wallet - a view over cashu_wallet_module, reached through this app's backend module. Every call is async;
// anything that talks to a mint is a job the view polls.
Item {
    id: root
    anchors.fill: parent

    readonly property color cBg: Theme.palette.background
    readonly property color cSurface: Theme.palette.backgroundSecondary
    readonly property color cBorder: Theme.palette.border
    readonly property color cText: Theme.palette.text
    readonly property color cSec: Theme.palette.textSecondary
    readonly property color cTert: Theme.palette.textTertiary
    readonly property color cAccent: Theme.palette.primary
    readonly property color cGood: Theme.palette.success
    readonly property color cWarn: Theme.palette.warning
    readonly property color cBad: Theme.palette.error

    property string page: "wallet"
    property var st: ({ mints: [], grants: [], operations: [], history: [] })
    property bool loaded: false
    property string loadError: ""
    property string toastMsg: ""
    property var jobs: ({})            // job id -> what to do with the result
    property string sentToken: ""
    property string invoice: ""
    property string invoiceOp: ""
    property string topStep: ""         // "invoice" or "check" while the mint is being asked
    property string topNote: ""         // the top-up card's own status line (errors, "not paid yet")
    property bool topNoteBad: false

    // ── core calls ──
    function parse(raw) {
        var s = String(raw === undefined || raw === null ? "" : raw).trim()
        for (var i = 0; i < 3 && s.charAt(0) === "\""; i++) { try { s = String(JSON.parse(s)).trim() } catch (e) { return null } }
        if (s.charAt(0) !== "{" && s.charAt(0) !== "[") return null
        try { return JSON.parse(s) } catch (e) { return null }
    }
    // Every call goes through this app's backend (cashu_wallet_ui_backend), which forwards it to
    // cashu_wallet_module: the view itself has no access to Logos core.
    readonly property var backend: (typeof logos !== "undefined" && logos && typeof logos.module === "function") ? logos.module("cashu_wallet_ui") : null
    property int callSeq: 0
    property var waiting: ({})          // call id -> callback taking the raw answer
    function call(m, a, cb) {
        var done = function (r) { if (cb) { try { cb(parse(r)) } catch (e) { console.warn("cashu", m, e) } } }
        if (!backend) { Qt.callLater(function () { done("") }); return }
        var id = String(++callSeq)
        waiting[id] = { done: done, at: Date.now() }
        try { backend.call(id, m, JSON.stringify(a || [])) } catch (e) { delete waiting[id]; Qt.callLater(function () { done("") }) }
    }
    function answered(id, result) {
        var w = waiting[id]
        if (!w) return
        delete waiting[id]
        w.done(result)
    }
    // A call the backend never answered (it was restarting, say) fails after 25 s.
    function expireCalls() {
        var now = Date.now()
        for (var id in waiting) if (now - waiting[id].at > 25000) answered(id, "")
    }
    function toast(t) { toastMsg = t; toastTimer.restart() }
    function refresh() {
        call("status", [], function (v) {
            if (v && v.ok) { st = v; loaded = true; loadError = "" }
            else if (!loaded) loadError = v && v.error ? v.error : "The wallet module did not answer."
        })
    }
    // Starts a job and runs `then(result)` / shows its error when it ends.
    function track(v, what, then, fail) {
        if (!v || !v.ok) { var e = (v && v.error) ? v.error : what + ": no answer"; if (fail) fail(e); else toast(e); return }
        if (!v.job) { if (then) then(v); refresh(); return }
        var j = Object.assign({}, jobs); j[v.job] = { what: what, then: then, fail: fail }; jobs = j
    }
    function pollJobs() {
        for (var id in jobs) (function (id) {
            call("job", [id], function (v) {
                if (!v || !v.ok || v.state === "running" || !jobs[id]) return
                var t = jobs[id], j = Object.assign({}, jobs); delete j[id]; jobs = j
                if (v.state === "done") { if (t.then) t.then(v.result || {}) }
                else if (t.fail) t.fail(v.error || "failed")
                else toast(t.what + ": " + (v.error || "failed"))
                refresh()
            })
        })(id)
    }
    function busy() { for (var k in jobs) return true; return false }
    function fmt(n) { n = Number(n || 0); return n.toLocaleString(Qt.locale(), "f", 0) }
    function ago(ms) {
        var s = Math.max(0, (Date.now() - Number(ms || 0)) / 1000)
        return s < 60 ? "just now" : s < 3600 ? Math.round(s / 60) + " min ago" : s < 86400 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " d ago"
    }
    // A grant can offer several mints: the user picks one (kept here, the list redraws every refresh).
    property var picks: ({})
    function grantChoices(g) { return (g.choices && g.choices.length) ? g.choices : [g.mint] }
    function balanceAt(url, unit) {
        var ms = st.mints || []
        for (var i = 0; i < ms.length; i++) if (ms[i].url === url) return Number((ms[i].balances || {})[unit] || 0)
        return -1   // not added yet
    }
    function pickOf(g) {
        var cs = grantChoices(g)
        if (picks[g.id] && cs.indexOf(picks[g.id]) >= 0) return picks[g.id]
        var best = cs[0], most = -1
        cs.forEach(function (c) { var b = balanceAt(c, g.unit); if (b > most) { most = b; best = c } })
        return best
    }
    function setPick(id, url) { var p = Object.assign({}, picks); p[id] = url; picks = p }
    function choiceLabel(url, unit) {
        var b = balanceAt(url, unit)
        return shortUrl(url) + (b > 0 ? "  ·  " + fmt(b) + " " + unit : b === 0 ? "  ·  no coins" : "  ·  not added yet")
    }
    function pendingGrants() { return (st.grants || []).filter(function (g) { return g.state === "pending" }) }
    function otherGrants() { return (st.grants || []).filter(function (g) { return g.state !== "pending" }) }
    // every (mint, unit) with its balance, for pickers and the totals
    function accounts() {
        var o = []
        var ms = st.mints || []
        ms.forEach(function (m) { for (var u in (m.balances || {})) o.push({ mint: m.url, name: m.name || m.url, unit: u, amount: m.balances[u] }) })
        return o
    }
    function shortUrl(url) { return String(url || "").replace(/^https?:\/\//, "").replace(/\/$/, "") }
    function periodText(p) { return ({ day: "a day", week: "a week", month: "a month", total: "in total" })[p] || p }

    Timer { interval: 3000; repeat: true; running: true; triggeredOnStart: true; onTriggered: root.refresh() }
    Timer { interval: 500; repeat: true; running: root.busy(); onTriggered: root.pollJobs() }
    Timer { id: toastTimer; interval: 5000; onTriggered: root.toastMsg = "" }
    Timer { interval: 5000; repeat: true; running: true; onTriggered: root.expireCalls() }
    Connections {
        target: root.backend
        ignoreUnknownSignals: true
        function onReply(id, result) { root.answered(id, result) }
        function onModuleEvent(name, data) { root.refresh() }
    }

    Rectangle { anchors.fill: parent; color: root.cBg }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 20
        spacing: 14

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Text { textFormat: Text.PlainText; text: "Cashu Wallet"; color: root.cText; font.pixelSize: 22; font.bold: true }
            Item { Layout.fillWidth: true }
            Repeater {
                model: [["wallet", "Wallet"], ["apps", "Apps"], ["mints", "Mints"], ["activity", "Activity"]]
                delegate: Btn {
                    text: modelData[1] + (modelData[0] === "apps" && root.pendingGrants().length ? "  (" + root.pendingGrants().length + ")" : "")
                    primary: root.page === modelData[0]
                    onClicked: root.page = modelData[0]
                }
            }
        }

        LogosNotice {
            visible: root.pendingGrants().length > 0 && root.page !== "apps"
            Layout.fillWidth: true; severity: LogosNotice.Warning
            title: "An app asks to spend from your wallet"
            message: "Open Apps to approve or deny it."
        }
        LogosNotice {
            visible: !root.loaded && root.loadError !== ""
            Layout.fillWidth: true; severity: LogosNotice.Error
            title: "The wallet isn't available"; message: root.loadError
        }

        // ── Wallet ──
        ScrollView {
            visible: root.page === "wallet"
            Layout.fillWidth: true; Layout.fillHeight: true; clip: true
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width; spacing: 14

                Card {
                    ColumnLayout {
                        width: parent.width; spacing: 8
                        H { text: "Balance" }
                        Text { textFormat: Text.PlainText; visible: root.accounts().length === 0; color: root.cSec; wrapMode: Text.Wrap; Layout.fillWidth: true
                               text: "No coins yet. Add a mint under Mints, then receive a token or top up." }
                        Repeater {
                            model: root.accounts()
                            delegate: RowLayout {
                                Layout.fillWidth: true
                                Text { textFormat: Text.PlainText; text: root.fmt(modelData.amount) + " " + modelData.unit; color: root.cText; font.pixelSize: 20; font.bold: true }
                                Text { textFormat: Text.PlainText; text: "at " + modelData.name; color: root.cSec; Layout.fillWidth: true; elide: Text.ElideRight }
                            }
                        }
                    }
                }

                Card {
                    ColumnLayout {
                        width: parent.width; spacing: 8
                        H { text: "Receive" }
                        Text { textFormat: Text.PlainText; text: "Paste a Cashu token. The wallet swaps it at the mint for fresh coins, so whoever sent it can't spend it again."; color: root.cSec; wrapMode: Text.Wrap; Layout.fillWidth: true }
                        LogosTextArea { id: recvBox; Layout.fillWidth: true; Layout.preferredHeight: 70; wrapMode: TextArea.WrapAnywhere; placeholderText: "cashuB…" }
                        Btn {
                            text: "Receive"; primary: true; enabled: recvBox.text.trim().length > 10
                            onClicked: root.call("receive", [recvBox.text.trim()], function (v) {
                                root.track(v, "Receive", function (r) { root.toast("Received " + root.fmt(r.amount)); recvBox.text = "" })
                            })
                        }
                    }
                }

                Card {
                    ColumnLayout {
                        width: parent.width; spacing: 8
                        H { text: "Send" }
                        Text { textFormat: Text.PlainText; text: "Makes a token worth exactly the amount. Whoever gets the token text gets the coins."; color: root.cSec; wrapMode: Text.Wrap; Layout.fillWidth: true }
                        RowLayout {
                            ComboBox { id: sendAcct; model: root.accounts().map(function (a) { return a.unit + " at " + root.shortUrl(a.mint) }); Layout.preferredWidth: 280 }
                            Field { id: sendAmt; placeholderText: "Amount"; Layout.preferredWidth: 140 }
                            Btn {
                                text: "Make token"; primary: true
                                enabled: sendAcct.currentIndex >= 0 && Number(sendAmt.text) > 0
                                onClicked: {
                                    var a = root.accounts()[sendAcct.currentIndex]
                                    root.call("send", [a.mint, a.unit, Math.floor(Number(sendAmt.text))], function (v) {
                                        root.track(v, "Send", function (r) { root.sentToken = r.token || "" })
                                    })
                                }
                            }
                        }
                        ColumnLayout {
                            visible: root.sentToken !== ""; Layout.fillWidth: true
                            LogosTextArea { id: sentBox; text: root.sentToken; readOnly: true; Layout.fillWidth: true; Layout.preferredHeight: 80; wrapMode: TextArea.WrapAnywhere }
                            RowLayout {
                                Btn { text: "Copy"; onClicked: { sentBox.selectAll(); sentBox.copy(); root.toast("Copied") } }
                                Btn { text: "Done"; onClicked: root.sentToken = "" }
                            }
                        }
                    }
                }

                Card {
                    ColumnLayout {
                        width: parent.width; spacing: 8
                        H { text: "Top up" }
                        Text { textFormat: Text.PlainText; text: "Mint new coins by paying the mint: bolt11 is a Lightning invoice at a sat mint."; color: root.cSec; wrapMode: Text.Wrap; Layout.fillWidth: true }
                        RowLayout {
                            ComboBox { id: topMint; model: (root.st.mints || []).map(function (m) { return root.shortUrl(m.url) }); Layout.preferredWidth: 220 }
                            Field { id: topUnit; text: "sat"; Layout.preferredWidth: 80 }
                            Field { id: topMethod; text: "bolt11"; Layout.preferredWidth: 100 }
                            Field { id: topAmt; placeholderText: "Amount"; Layout.preferredWidth: 110 }
                            Btn {
                                text: root.topStep === "invoice" ? "Getting invoice…" : "Get invoice"
                                enabled: root.topStep === "" && topMint.currentIndex >= 0 && Number(topAmt.text) > 0
                                onClicked: {
                                    var m = root.st.mints[topMint.currentIndex].url
                                    root.invoice = ""; root.invoiceOp = ""
                                    root.topStep = "invoice"; root.topNote = ""; root.topNoteBad = false
                                    root.call("prepare_mint", [m, topMethod.text.trim(), topUnit.text.trim(), Math.floor(Number(topAmt.text))], function (v) {
                                        root.track(v, "Top up", function (r) {
                                            root.invoiceOp = r.operation
                                            root.call("start_mint", [r.operation, ""], function (s) { root.track(s, "Top up", root.mintResult, root.topFailed) })
                                        }, root.topFailed)
                                    })
                                }
                            }
                        }
                        RowLayout {
                            visible: root.topStep !== "" || root.topNote !== ""
                            Layout.fillWidth: true; spacing: 8
                            BusyIndicator { visible: root.topStep !== ""; running: visible; Layout.preferredWidth: 22; Layout.preferredHeight: 22 }
                            Text {
                                textFormat: Text.PlainText; wrapMode: Text.Wrap; Layout.fillWidth: true
                                color: root.topStep !== "" ? root.cSec : (root.topNoteBad ? root.cBad : (root.topNote.indexOf("Done") === 0 ? root.cGood : root.cWarn))
                                text: root.topStep === "invoice" ? "Asking the mint for a Lightning invoice… Through Tor this can take up to a minute."
                                    : root.topStep === "check" ? "Asking the mint whether the invoice is paid…"
                                    : root.topNote
                            }
                        }
                        ColumnLayout {
                            visible: root.invoice !== ""; Layout.fillWidth: true
                            Text { textFormat: Text.PlainText; text: "Pay this, then press Check:"; color: root.cSec }
                            LogosTextArea { id: invBox; text: root.invoice; readOnly: true; Layout.fillWidth: true; Layout.preferredHeight: 70; wrapMode: TextArea.WrapAnywhere }
                            RowLayout {
                                Btn { text: "Copy"; onClicked: { invBox.selectAll(); invBox.copy(); root.toast("Copied") } }
                                Btn {
                                    text: root.topStep === "check" ? "Checking…" : "Check"; primary: true; enabled: root.topStep === ""
                                    onClicked: {
                                        root.topStep = "check"; root.topNote = ""; root.topNoteBad = false
                                        root.call("start_mint", [root.invoiceOp, ""], function (s) { root.track(s, "Top up", root.mintResult, root.topFailed) })
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // ── Apps (grants) ──
        ScrollView {
            visible: root.page === "apps"
            Layout.fillWidth: true; Layout.fillHeight: true; clip: true
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width; spacing: 12
                Text { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec
                       text: "Apps never see your balance. An app can spend only what you allow it here, from one mint, up to a limit per period. You can revoke it any time." }
                Repeater {
                    model: root.pendingGrants()
                    delegate: Card {
                        border.color: root.cWarn
                        ColumnLayout {
                            width: parent.width; spacing: 6
                            H { text: modelData.app + " asks to spend up to " + root.fmt(modelData.limit) + " " + modelData.unit + " " + root.periodText(modelData.period) }
                            Text { textFormat: Text.PlainText; visible: root.grantChoices(modelData).length < 2; text: "From " + root.shortUrl(modelData.mint); color: root.cSec }
                            ColumnLayout {
                                visible: root.grantChoices(modelData).length > 1; Layout.fillWidth: true; spacing: 4
                                Text { textFormat: Text.PlainText; text: "It can be paid from any of these mints. Pick one where you have coins: it will only ever spend from that one."; color: root.cSec; wrapMode: Text.Wrap; Layout.fillWidth: true }
                                ComboBox {
                                    readonly property var cs: root.grantChoices(modelData)
                                    model: cs.map(function (c) { return root.choiceLabel(c, modelData.unit) })
                                    currentIndex: Math.max(0, cs.indexOf(root.pickOf(modelData)))
                                    onActivated: function (i) { root.setPick(modelData.id, cs[i]) }
                                    Layout.preferredWidth: 420
                                }
                            }
                            Text { visible: !!modelData.reason; text: "The app says: “" + modelData.reason + "”"; color: root.cText; wrapMode: Text.Wrap; Layout.fillWidth: true; textFormat: Text.PlainText }
                            RowLayout {
                                Btn {
                                    text: "Allow"; primary: true
                                    onClicked: {
                                        var multi = root.grantChoices(modelData).length > 1
                                        root.call(multi ? "approve_grant" : "decide_grant", multi ? [modelData.id, root.pickOf(modelData)] : [modelData.id, "approve"], function (v) { if (!v || !v.ok) root.toast(v && v.error || "failed"); root.refresh() })
                                    }
                                }
                                Btn { text: "Deny"; onClicked: root.call("decide_grant", [modelData.id, "deny"], function () { root.refresh() }) }
                            }
                        }
                    }
                }
                Text { textFormat: Text.PlainText; visible: (root.st.grants || []).length === 0; text: "No app has asked yet."; color: root.cTert }
                Repeater {
                    model: root.otherGrants()
                    delegate: Card {
                        opacity: modelData.state === "active" ? 1 : 0.6
                        RowLayout {
                            width: parent.width
                            ColumnLayout {
                                Layout.fillWidth: true; spacing: 2
                                Text { textFormat: Text.PlainText; text: modelData.app; color: root.cText; font.bold: true }
                                Text { textFormat: Text.PlainText; color: root.cSec; Layout.fillWidth: true; wrapMode: Text.Wrap
                                       text: modelData.state === "active"
                                             ? root.fmt(modelData.spent) + " of " + root.fmt(modelData.limit) + " " + modelData.unit + " spent " + (modelData.period === "total" ? "in total" : "this " + modelData.period) + " · " + root.shortUrl(modelData.mint)
                                             : (modelData.state === "denied" ? "Denied" : "Revoked") + " · " + root.fmt(modelData.limit) + " " + modelData.unit + " " + root.periodText(modelData.period) }
                            }
                            Btn { visible: modelData.state === "active"; text: "Revoke"; onClicked: root.call("decide_grant", [modelData.id, "revoke"], function () { root.refresh() }) }
                        }
                    }
                }
            }
        }

        // ── Mints ──
        ScrollView {
            visible: root.page === "mints"
            Layout.fillWidth: true; Layout.fillHeight: true; clip: true
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width; spacing: 12
                Card {
                    ColumnLayout {
                        width: parent.width; spacing: 8
                        H { text: "Add a mint" }
                        Text { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec
                               text: "A mint holds the value behind your coins: only add mints you trust. The wallet reaches mints through Tor, so they don't see your IP address (https, or an .onion address). A direct connection is only for a mint on this computer or your local network." }
                        RowLayout {
                            Field { id: mintUrl; placeholderText: "https://mint.example  or  http://….onion"; Layout.fillWidth: true }
                            ComboBox { id: mintRoute; model: ["Through Tor", "Direct (local network)"]; Layout.preferredWidth: 200 }
                            Btn {
                                text: "Add"; primary: true; enabled: mintUrl.text.trim().length > 8
                                onClicked: root.call("add_mint", [mintUrl.text.trim(), mintRoute.currentIndex === 0 ? "tor" : "direct"], function (v) {
                                    root.track(v, "Add mint", function (r) { root.toast("Added " + (r.name || r.mint)); mintUrl.text = "" })
                                })
                            }
                        }
                        Text { textFormat: Text.PlainText; visible: root.busy(); text: "Working… (the first request through Tor can take a minute)"; color: root.cTert }
                    }
                }
                Repeater {
                    model: root.st.mints || []
                    delegate: Card {
                        ColumnLayout {
                            width: parent.width; spacing: 4
                            RowLayout {
                                Layout.fillWidth: true
                                Text { textFormat: Text.PlainText; text: modelData.name || root.shortUrl(modelData.url); color: root.cText; font.bold: true; Layout.fillWidth: true; elide: Text.ElideRight }
                                LogosBadge { text: modelData.route === "tor" ? "Tor" : "Direct"; color: modelData.route === "tor" ? root.cGood : root.cWarn }
                                Btn { text: "Remove"; onClicked: root.call("remove_mint", [modelData.url, false], function (v) { if (!v || !v.ok) root.toast(v && v.error || "failed"); root.refresh() }) }
                            }
                            Text { textFormat: Text.PlainText; text: modelData.url; color: root.cSec; font.pixelSize: 12 }
                            Text { textFormat: Text.PlainText; text: "Units: " + (modelData.units || []).join(", ") + " · " + modelData.coins + " coins"; color: root.cSec; font.pixelSize: 12 }
                            Repeater {
                                model: modelData.pending || []
                                delegate: Text { textFormat: Text.PlainText; color: root.cTert; font.pixelSize: 12; text: "Out: " + root.fmt(modelData.amount) + " " + modelData.unit + " with " + modelData.app + ", " + root.ago(modelData.at) }
                            }
                        }
                    }
                }
            }
        }

        // ── Activity ──
        ScrollView {
            visible: root.page === "activity"
            Layout.fillWidth: true; Layout.fillHeight: true; clip: true
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width; spacing: 6
                Repeater {
                    model: root.st.operations || []
                    delegate: Card {
                        border.color: root.cWarn
                        ColumnLayout {
                            width: parent.width
                            Text { textFormat: Text.PlainText; text: "Waiting: " + modelData.kind + " " + root.fmt(modelData.amount) + " " + modelData.unit + " at " + root.shortUrl(modelData.mint); color: root.cText }
                            Text { visible: !!modelData.error; text: modelData.error || ""; color: root.cWarn; wrapMode: Text.Wrap; Layout.fillWidth: true; textFormat: Text.PlainText }
                            Text { textFormat: Text.PlainText; text: "The wallet retries this when it starts; nothing is lost while it waits."; color: root.cTert; font.pixelSize: 12 }
                        }
                    }
                }
                Text { textFormat: Text.PlainText; visible: (root.st.history || []).length === 0; text: "Nothing yet."; color: root.cTert }
                Repeater {
                    model: root.st.history || []
                    delegate: RowLayout {
                        Layout.fillWidth: true
                        Text { textFormat: Text.PlainText; text: root.ago(modelData.at); color: root.cTert; Layout.preferredWidth: 90 }
                        Text { textFormat: Text.PlainText; text: modelData.kind; color: root.cSec; Layout.preferredWidth: 80 }
                        Text { textFormat: Text.PlainText; text: ((modelData.kind === "spent" || modelData.kind === "sent" || modelData.kind === "lost") ? "−" : "+") + root.fmt(modelData.amount) + " " + modelData.unit; color: root.cText; Layout.preferredWidth: 120 }
                        Text { textFormat: Text.PlainText; text: (modelData.app !== "user" ? modelData.app + " · " : "") + root.shortUrl(modelData.mint); color: root.cTert; Layout.fillWidth: true; elide: Text.ElideRight }
                    }
                }
            }
        }

        Text { visible: root.toastMsg !== ""; text: root.toastMsg; color: root.cAccent; Layout.fillWidth: true; wrapMode: Text.Wrap; textFormat: Text.PlainText }
    }

    function mintResult(r) {
        var checked = topStep === "check"
        topStep = ""; topNoteBad = false
        if (r.state === "unpaid") {
            invoice = r.request || ""
            topNote = checked ? "Not paid yet (checked " + Qt.formatTime(new Date(), "HH:mm:ss") + "). Pay the invoice, then press Check again." : ""
        } else {
            invoice = ""; invoiceOp = ""
            topNote = "Done: " + fmt(r.amount) + " added to your balance."
            toast("Minted " + fmt(r.amount))
        }
    }
    function topFailed(e) {
        var checking = topStep === "check"
        topStep = ""; topNoteBad = true
        topNote = (checking ? "Couldn't check the payment: " : "The mint didn't give an invoice: ") + e
    }

    component Btn: LogosButton {
        property bool primary: false
        variant: primary ? LogosButton.Variant.Primary : LogosButton.Variant.Secondary
        compact: true
    }
    component Field: LogosTextField {}
    component H: Text { color: root.cText; font.pixelSize: 15; font.bold: true; wrapMode: Text.Wrap; Layout.fillWidth: true; textFormat: Text.PlainText }
    component Card: Rectangle {
        default property alias content: inner.data
        Layout.fillWidth: true
        implicitHeight: inner.childrenRect.height + 28
        radius: 10; color: root.cSurface; border.color: root.cBorder
        Item { id: inner; anchors.fill: parent; anchors.margins: 14 }
    }
}
