import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Logos.Theme
import Logos.Controls
import "qrcodegen.js" as QrGen

// Cashu Wallet - a view over cashu_wallet_module, reached through this app's backend module. Every call is async;
// anything that talks to a mint is a job the view polls. Layout follows the Logos wallets: a header, tabs, and
// one centred column per tab.
Item {
    id: root
    anchors.fill: parent

    readonly property int columnWidth: 560
    readonly property color cText: Theme.palette.text
    readonly property color cSec: Theme.palette.textSecondary
    readonly property color cTert: Theme.palette.textTertiary
    readonly property color cGood: Theme.palette.success
    readonly property color cWarn: Theme.palette.warning
    readonly property color cBad: Theme.palette.error

    property var st: ({ mints: [], grants: [], operations: [], history: [] })
    property bool loaded: false
    property string loadError: ""
    property var jobs: ({})            // job id -> what to do with the result

    // receive
    property string recvMode: "lightning"   // or "token"
    property string finishAsk: ""         // the proven payment whose "finish as paid" waits for a second click
    property string invoice: ""
    property string invoiceOp: ""
    property string invoiceAmount: ""
    property string topStep: ""             // "invoice" or "check" while the mint is being asked
    property string topNote: ""
    property bool topNoteBad: false
    property bool receiving: false
    // send
    property string sentToken: ""
    property string sentWhat: ""
    property bool sending: false
    // pay out (Lightning) and move between mints
    property var moveQuote: null         // { operation, amount, feeReserve, inputFee, maxCost, mint, to } once checked
    property var payQuote: null          // { amount, feeReserve, mint, invoice } once checked
    property string payStep: ""          // "quote", "pay" while busy
    property string payNote: ""
    property bool payNoteBad: false
    property bool moving: false
    property string moveNote: ""
    property bool moveNoteBad: false
    // what the user picked in each list, by key: the lists are rebuilt on every refresh (balances
    // change), and a rebuilt list would otherwise jump back to its first entry
    // ── backup (recovery phrase) ──
    property string phraseWords: ""     // shown only after the user asked to see them
    property var checkAt: [2, 9]          // the two words asked back (0-based)
    property string backupNote: ""
    property bool backupNoteBad: false
    property bool restoring: false
    property string restoreNote: ""
    property bool restoreNoteBad: false
    property string restoreWarn: ""          // mints not reached: a warning beside what did work
    property bool restoreMintsEdited: false  // the user's own list is never refilled under them
    property bool upgrading: false
    function backup() { return st.backup || ({ needed: false, legacyCoins: 0, legacyAmount: {} }) }
    function words(t) { return String(t || "").trim().toLowerCase().split(/\s+/).filter(function (w) { return w.length > 0 }) }
    function showPhrase() {
        call("backup_phrase", [], function (v) {
            if (!v || !v.ok) { backupNote = (v && v.error) || "The wallet didn't answer."; backupNoteBad = true; return }
            phraseWords = v.words || ""
            var n = words(phraseWords).length, a = Math.floor(Math.random() * n), b = Math.floor(Math.random() * (n - 1))
            if (b >= a) b++
            checkAt = a < b ? [a, b] : [b, a]
            backupNote = ""
        })
    }
    function hidePhrase() { phraseWords = ""; check1.text = ""; check2.text = "" }
    // The phrase in the clipboard: taken out again after a minute, if it's still there (S6).
    function copyPhrase() {
        clip.text = phraseWords; clip.selectAll(); clip.copy(); clip.text = ""
        clipClear.phrase = phraseWords; clipClear.restart()
        notify("Phrase copied", "Paste it only where you keep it safe. The clipboard is cleared in a minute.", "wait")
    }
    function clearClipboard(phrase) {
        clip.text = ""; clip.paste()
        if (phrase !== "" && words(clip.text).join(" ") === words(phrase).join(" ")) { clip.text = " "; clip.selectAll(); clip.copy() }
        clip.text = ""
    }
    function prefillRestoreMints() {
        if (!restoreMintsEdited && !restoreMints.activeFocus) {
            var t = knownMints().join("\n")
            if (restoreMints.text !== t) restoreMints.text = t
        }
    }
    function checked() {
        var w = words(phraseWords)
        return w.length > 0 && words(check1.text)[0] === w[checkAt[0]] && words(check2.text)[0] === w[checkAt[1]]
    }
    function confirmPhrase() {
        call("phrase_confirmed", [true], function (v) {
            if (!v || !v.ok) { backupNote = (v && v.error) || "The wallet didn't answer."; backupNoteBad = true; return }
            hidePhrase(); backupNoteBad = false
            backupNote = "Backed up. Keep the paper somewhere safe: anyone who reads it can take your coins."
            refresh()
        })
    }
    function knownMints() {
        var out = (st.mints || []).map(function (m) { return m.url })
        ;["https://mint.minibits.cash/Bitcoin", "https://mint.cubabitcoin.org", "https://cashu.cz"].forEach(function (u) { if (out.indexOf(u) < 0) out.push(u) })
        return out
    }
    function hasCoins() { return accounts().some(function (a) { return a.amount > 0 }) || pendingOut().length > 0 }
    function restore() {
        var ms = String(restoreMints.text).split(/[\s,]+/).filter(function (u) { return u.length > 0 })
        var phrase = words(restoreWords.text).join(" ")
        // The words don't stay on screen, whatever the answer (S6).
        restoreWords.text = ""
        restoring = true; restoreNote = ""; restoreNoteBad = false; restoreWarn = ""
        call("restore_from_phrase", [phrase, JSON.stringify(ms), hasCoins()], function (v) {
            track(v, "Restore", function (r) {
                restoring = false
                var found = 0, held = 0, bad = []
                ;(r.mints || []).forEach(function (m) {
                    if (!m.ok) bad.push(shortUrl(m.mint) + ": " + m.error)
                    else {
                        for (var u in (m.restored || {})) if (u === "sat") found += Number(m.restored[u])
                        held += Number(m.held || 0)
                    }
                })
                restoreNoteBad = false
                restoreNote = (found > 0 ? "Restored " + amountText(found, "sat") + "." : (bad.length ? "Nothing restored yet." : "No unspent coins of this phrase at these mints."))
                            + (held > 0 ? " " + held + (held === 1 ? " coin is" : " coins are") + " held in a payment under way at a mint; restore again later to get them if it fails." : "")
                restoreWarn = bad.length ? "Not reached: " + bad.join("; ") + ". Restore again later to look there; the phrase is already this wallet's." : ""
                restoreMintsEdited = false; prefillRestoreMints()
            }, function (e) { restoring = false; restoreNote = e; restoreNoteBad = true; restoreWords.text = phrase })
        })
    }
    function makeRestorable() {
        upgrading = true
        call("make_restorable", [], function (v) {
            track(v, "Make restorable", function (r) {
                upgrading = false
                var bad = (r.mints || []).filter(function (m) { return !m.ok })
                backupNoteBad = bad.length > 0
                backupNote = bad.length ? "Some coins weren't swapped: " + bad.map(function (m) { return shortUrl(m.mint) + ": " + m.error }).join("; ")
                                        : "Done: every coin can now be restored from your phrase."
            }, function (e) { upgrading = false; backupNote = e; backupNoteBad = true })
        })
    }

    property string pickTop: ""
    property string pickSend: ""
    property string pickPay: ""
    property string pickFrom: ""
    property string pickTo: ""
    function keepPick(box, keys, want, fallback) {
        Qt.callLater(function () {
            var i = want ? keys.indexOf(want) : -1
            if (i < 0 && fallback !== undefined) i = fallback
            if (i >= 0 && i < keys.length && box.currentIndex !== i) box.currentIndex = i
        })
    }
    function accKey(a) { return a.mint + "|" + a.unit }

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
    // Text from apps, mints and tokens shown as plain text: no markup reaches a rich-text view.
    function safe(t) { return String(t === undefined || t === null ? "" : t).replace(/</g, "\u2039").replace(/>/g, "\u203a") }
    // `bad`: true = failed, "wait" = still under way (not a failure), else done.
    function notify(title, message, bad) {
        toast.severity = bad === "wait" ? LogosNotice.Warning : bad ? LogosNotice.Error : LogosNotice.Success
        toast.show(safe(title), safe(message || ""))
    }
    // An answer that means "not done yet, the wallet keeps at it", not a failure.
    function later(e) { e = String(e || ""); return e.indexOf("looked at again later") >= 0 || e.indexOf("under way") >= 0 }
    function refresh() {
        call("status", [], function (v) {
            if (v && v.ok) { st = v; loaded = true; loadError = ""; prefillRestoreMints() }
            else if (!loaded) loadError = v && v.error ? v.error : "The wallet module did not answer."
        })
    }
    // Starts a job and runs `then(result)` / `fail(error)` when it ends.
    function track(v, what, then, fail) {
        if (!v || !v.ok) { var e = (v && v.error) ? v.error : what + ": no answer"; if (fail) fail(e); else notify(what, e, true); return }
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
                else notify(t.what, v.error || "failed", true)
                refresh()
            })
        })(id)
    }
    function busy() { for (var k in jobs) return true; return false }

    // ── formatting ──
    function fmt(n) { n = Number(n || 0); return n.toLocaleString(Qt.locale(), "f", 0) }
    function unitName(u, n) { return u === "sat" ? (Number(n) === 1 ? "sat" : "sats") : u }
    function amountText(n, u) { return fmt(n) + " " + unitName(u, n) }
    function ago(ms) {
        var s = Math.max(0, (Date.now() - Number(ms || 0)) / 1000)
        return s < 60 ? "just now" : s < 3600 ? Math.round(s / 60) + " min ago" : s < 86400 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " d ago"
    }
    function shortUrl(url) { return String(url || "").replace(/^https?:\/\//, "").replace(/\/$/, "") }
    function mintName(url) {
        var ms = st.mints || []
        for (var i = 0; i < ms.length; i++) if (ms[i].url === url) return ms[i].name || shortUrl(url)
        return shortUrl(url)
    }
    function periodText(p) { return ({ day: "a day", week: "a week", month: "a month", total: "in total" })[p] || p }
    function periodNow(p) { return ({ day: "today", week: "this week", month: "this month", total: "in total" })[p] || p }
    // when a grant's period starts over (UTC days, 7-day weeks, 30-day months, as the wallet counts them)
    function resetText(p) {
        var len = ({ day: 86400000, week: 7 * 86400000, month: 30 * 86400000 })[p]
        if (!len) return ""
        var next = (Math.floor(Date.now() / len) + 1) * len
        return "starts over " + Qt.formatDate(new Date(next), Qt.locale().dateFormat(Locale.ShortFormat))
    }

    // ── what the wallet holds ──
    // every (mint, unit) with its balance
    function accounts() {
        var o = []
        ;(st.mints || []).forEach(function (m) { for (var u in (m.balances || {})) o.push({ mint: m.url, name: m.name || shortUrl(m.url), unit: u, amount: Number(m.balances[u] || 0) }) })
        return o
    }
    // totals per unit, sats first
    function totals() {
        var t = {}
        accounts().forEach(function (a) { t[a.unit] = (t[a.unit] || 0) + a.amount })
        var units = Object.keys(t).sort(function (a, b) { return a === "sat" ? -1 : b === "sat" ? 1 : a < b ? -1 : 1 })
        return units.map(function (u) { return { unit: u, amount: t[u], mints: accounts().filter(function (a) { return a.unit === u && a.amount > 0 }).length } })
    }
    function spendable() { return accounts().filter(function (a) { return a.amount > 0 }) }
    function satMints() { return (st.mints || []).filter(function (m) { return (m.units || []).indexOf("sat") >= 0 }) }
    function pendingOut() {
        var o = []
        ;(st.mints || []).forEach(function (m) { (m.pending || []).forEach(function (p) { o.push({ mint: m.url, amount: p.amount, unit: p.unit, app: p.app, at: p.at }) }) })
        return o
    }

    // ── grants (apps) ──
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
        return shortUrl(url) + (b > 0 ? "  ·  " + amountText(b, unit) : b === 0 ? "  ·  no coins" : "  ·  not added yet")
    }
    function pendingGrants() { return (st.grants || []).filter(function (g) { return g.state === "pending" }) }
    function activeGrants() { return (st.grants || []).filter(function (g) { return g.state === "active" }) }
    function pastGrants() { return (st.grants || []).filter(function (g) { return g.state === "denied" || g.state === "revoked" }) }

    // ── activity ──
    function isOut(k) { return k === "spent" || k === "sent" || k === "lost" || k === "paid" }
    function satAccounts() { return spendable().filter(function (a) { return a.unit === "sat" }) }
    function payFailed(e) { payStep = ""; payNote = e; payNoteBad = !later(e) }
    function maxCost(q) { return q.maxCost !== undefined ? q.maxCost : q.amount + q.feeReserve }
    function payDone(r) {
        payStep = ""; payQuote = null; payNoteBad = false
        payNote = r.state === "pending" ? "The payment is under way. Lightning can take a while; the wallet keeps checking, and the coins come back if it fails."
                : "Done: paid " + amountText(r.paid, "sat") + (r.fee ? " + " + amountText(r.fee, "sat") + " routing fee" : "") + "."
        if (r.state !== "pending") payBox.text = ""
    }
    function moveDone(r) {
        moving = false; moveNoteBad = false; moveQuote = null
        if (r.state === "pending") { moveNote = "Paid, the Lightning payment is still under way. The coins appear at the other mint once it lands (the wallet keeps checking)."; return }
        var got = r.minted && r.minted.state === "done"
        moveNote = got ? "Done: moved " + amountText(r.paid, "sat") + (r.fee ? " for a " + amountText(r.fee, "sat") + " routing fee" : "") + "."
                       : "Paid " + amountText(r.paid, "sat") + "; the other mint hasn't issued the coins yet (" + (r.mintError || "waiting") + "). See Activity: it is retried."
        moveAmt.text = ""
    }
    function kindText(h) {
        var app = h.app && h.app !== "user" ? h.app : ""
        switch (h.kind) {
        case "minted": return app ? "Allowance claimed by " + app : "Topped up"
        case "received": return app ? "Received by " + app : "Received"
        case "change": return "Change back" + (app ? " from " + app : "")
        case "returned": return "Returned unused" + (app ? " by " + app : "")
        case "spent": return app ? "Paid by " + app : "Paid"
        case "sent": return "Sent as a token"
        case "lost": return "Lost" + (app ? " (" + app + ")" : "")
        case "paid": return "Paid a Lightning invoice (with its fee)"
        case "restored": return "Restored from the recovery phrase"
        case "made restorable": return "Swapped to restorable coins (with the mint's fee)"
        }
        return h.kind
    }

    Timer { interval: 3000; repeat: true; running: true; triggeredOnStart: true; onTriggered: root.refresh() }
    // A hidden editor that copies to and reads from the clipboard (Qt Quick has no clipboard API).
    TextEdit { id: clip; visible: false; width: 0; height: 0 }
    Timer { id: clipClear; interval: 60000; property string phrase: ""; onTriggered: { root.clearClipboard(phrase); phrase = "" } }
    Timer { interval: 500; repeat: true; running: root.busy(); onTriggered: root.pollJobs() }
    Timer { interval: 5000; repeat: true; running: true; onTriggered: root.expireCalls() }
    Connections {
        target: root.backend
        ignoreUnknownSignals: true
        function onReply(id, result) { root.answered(id, result) }
        function onModuleEvent(name, data) { root.refresh() }
    }

    Rectangle { anchors.fill: parent; color: Theme.palette.background }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pageMargin(root.width)
        spacing: Theme.spacing.medium

        // ── header ──
        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacing.small
            ColumnLayout {
                Layout.fillWidth: true; spacing: Theme.spacing.tiny
                RowLayout {
                    spacing: Theme.spacing.small
                    LogosText { textFormat: Text.PlainText; text: "Cashu Wallet"; font.pixelSize: Theme.typography.titleText; font.weight: Theme.typography.weightBold }
                    LogosInfoButton {
                        title: "Cashu e-cash"
                        text: "Coins issued by mints you choose. A mint can't see who holds or spends its coins, and other Logos apps can pay with them only within limits you allow here. Your coins are only as safe as the mint that issued them: keep small amounts, at mints you trust."
                    }
                }
                LogosText { textFormat: Text.PlainText; text: "Private e-cash for Logos apps: coins from mints you trust, reached over Tor."; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
            }
            LogosBadge { visible: root.busy(); text: "Working…"; color: Theme.palette.info }
        }

        LogosNotice {
            visible: !root.loaded && root.loadError !== ""
            Layout.fillWidth: true; severity: LogosNotice.Error
            title: "The wallet isn't available"; message: root.safe(root.loadError)
        }
        LogosNotice {
            visible: root.pendingGrants().length > 0 && tabs.currentIndex !== 4
            Layout.fillWidth: true; severity: LogosNotice.Warning
            title: root.pendingGrants().length === 1 ? root.safe(root.pendingGrants()[0].app) + " asks to spend from your wallet" : root.pendingGrants().length + " apps ask to spend from your wallet"
            message: "Nothing is spent until you allow it, and only up to the limit you see."
            actions: [ LogosButton { text: "Review"; compact: true; variant: LogosButton.Variant.Primary; onClicked: tabs.currentIndex = 4 } ]
        }

        LogosNotice {
            visible: root.loaded && root.backup().needed && tabs.currentIndex !== 6
            Layout.fillWidth: true; severity: LogosNotice.Warning
            title: "Back up your wallet"
            message: "Write down your 12-word recovery phrase. Without it, a lost or broken computer means lost coins."
            actions: [ LogosButton { text: "Back up"; compact: true; variant: LogosButton.Variant.Primary; onClicked: tabs.currentIndex = 6 } ]
        }

        LogosTabBar {
            id: tabs
            Layout.fillWidth: true
            // The phrase is kept only while the Backup tab is open (S6).
            onCurrentIndexChanged: if (currentIndex !== 6) root.hidePhrase()
            LogosTabButton { text: "Wallet" }
            LogosTabButton { text: "Receive" }
            LogosTabButton { text: "Send" }
            LogosTabButton { text: "Activity" }
            LogosTabButton { text: root.pendingGrants().length ? "Apps (" + root.pendingGrants().length + ")" : "Apps" }
            LogosTabButton { text: "Mints" }
            LogosTabButton { text: root.backup().needed ? "Backup (!)" : "Backup" }
        }

        StackLayout {
            Layout.fillWidth: true; Layout.fillHeight: true
            currentIndex: tabs.currentIndex

            // ── Wallet ──
            Page {
                // nothing yet: how to start
                LogosFrame {
                    visible: root.loaded && (root.st.mints || []).length === 0
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "No coins yet"; font.pixelSize: Theme.typography.subtitleText; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec
                                    text: "Coins come from a mint. Add one you trust, then top it up with a Lightning payment or receive a token someone sends you. An app that asks to spend can also add its mint for you when you allow it." }
                        RowLayout {
                            LogosButton { text: "Add a mint"; variant: LogosButton.Variant.Primary; onClicked: tabs.currentIndex = 5 }
                            LogosButton { text: "Receive a token"; onClicked: { root.recvMode = "token"; tabs.currentIndex = 1 } }
                        }
                    }
                }

                Repeater {
                    model: root.totals()
                    delegate: LogosStatCard {
                        Layout.fillWidth: true
                        label: modelData.unit === "sat" ? "Balance" : "Balance in " + modelData.unit
                        value: root.amountText(modelData.amount, modelData.unit)
                        valueFontSizeMode: Text.HorizontalFit
                        caption: modelData.mints === 0 ? "No coins at your " + modelData.unit + " mints yet."
                                 : "At " + modelData.mints + (modelData.mints === 1 ? " mint" : " mints") + (modelData.unit === "sat" ? " · 1 sat = 0.00000001 BTC" : "")
                    }
                }

                RowLayout {
                    visible: (root.st.mints || []).length > 0
                    Layout.fillWidth: true; spacing: Theme.spacing.small
                    LogosButton { Layout.fillWidth: true; Layout.preferredWidth: 1; text: "Receive"; variant: LogosButton.Variant.Primary; onClicked: tabs.currentIndex = 1 }
                    LogosButton { Layout.fillWidth: true; Layout.preferredWidth: 1; text: "Send"; enabled: root.spendable().length > 0; onClicked: tabs.currentIndex = 2 }
                }

                // where the coins are
                LogosFrame {
                    visible: root.accounts().length > 0
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Where your coins are"; font.weight: Theme.typography.weightBold }
                        Repeater {
                            model: root.accounts()
                            delegate: RowLayout {
                                Layout.fillWidth: true; spacing: Theme.spacing.small
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    LogosText { textFormat: Text.PlainText; text: modelData.name; font.weight: Theme.typography.weightMedium; elide: Text.ElideRight; Layout.fillWidth: true }
                                    LogosText { textFormat: Text.PlainText; text: root.shortUrl(modelData.mint); color: root.cTert; font.pixelSize: Theme.typography.secondaryText; font.family: Theme.typography.mono; elide: Text.ElideMiddle; Layout.fillWidth: true }
                                }
                                LogosText { textFormat: Text.PlainText; text: root.amountText(modelData.amount, modelData.unit); color: modelData.amount > 0 ? root.cText : root.cTert }
                            }
                        }
                        LogosText {
                            textFormat: Text.PlainText
                            visible: root.pendingOut().length > 0; Layout.fillWidth: true; wrapMode: Text.Wrap
                            color: root.cTert; font.pixelSize: Theme.typography.secondaryText
                            text: "Out with apps right now: " + root.pendingOut().map(function (p) { return root.amountText(p.amount, p.unit) + " (" + p.app + ")" }).join(", ") + ". Change comes back once each answer is paid."
                        }
                    }
                }

                // apps that may spend
                LogosFrame {
                    visible: root.activeGrants().length > 0
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        RowLayout {
                            Layout.fillWidth: true
                            LogosText { textFormat: Text.PlainText; text: "Apps that can spend"; font.weight: Theme.typography.weightBold; Layout.fillWidth: true }
                            LogosButton { text: "Manage"; compact: true; onClicked: tabs.currentIndex = 4 }
                        }
                        Repeater {
                            model: root.activeGrants()
                            delegate: GrantMeter { grant: modelData }
                        }
                    }
                }

                // latest activity
                LogosFrame {
                    visible: (root.st.history || []).length > 0
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        RowLayout {
                            Layout.fillWidth: true
                            LogosText { textFormat: Text.PlainText; text: "Latest"; font.weight: Theme.typography.weightBold; Layout.fillWidth: true }
                            LogosButton { text: "All activity"; compact: true; onClicked: tabs.currentIndex = 3 }
                        }
                        Repeater {
                            model: (root.st.history || []).slice(0, 4)
                            delegate: ActivityLine { item: modelData }
                        }
                    }
                }
            }

            // ── Receive ──
            Page {
                RowLayout {
                    Layout.fillWidth: true; spacing: Theme.spacing.small
                    LogosButton { Layout.fillWidth: true; Layout.preferredWidth: 1; text: "Lightning invoice"; variant: root.recvMode === "lightning" ? LogosButton.Variant.Primary : LogosButton.Variant.Secondary; onClicked: root.recvMode = "lightning" }
                    LogosButton { Layout.fillWidth: true; Layout.preferredWidth: 1; text: "E-cash token"; variant: root.recvMode === "token" ? LogosButton.Variant.Primary : LogosButton.Variant.Secondary; onClicked: root.recvMode = "token" }
                }

                // Lightning: the mint gives an invoice; paying it mints coins here
                LogosFrame {
                    visible: root.recvMode === "lightning"
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Top up with Lightning"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "Pay the mint's Lightning invoice from any Lightning wallet; the mint then gives you coins for the same amount." }
                        LogosText { textFormat: Text.PlainText; visible: root.satMints().length === 0; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cWarn
                                    text: "None of your mints takes Lightning (sats). Add one under Mints, or allow an app that names one." }
                        LogosText { textFormat: Text.PlainText; visible: root.satMints().length > 0; text: "Mint"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosComboBox {
                            id: topMint
                            visible: root.satMints().length > 0
                            Layout.fillWidth: true
                            model: root.satMints().map(function (m) { return (m.name || root.shortUrl(m.url)) + "  ·  " + root.amountText((m.balances || {}).sat || 0, "sat") })
                            onActivated: function (i) { root.pickTop = root.satMints()[i] ? root.satMints()[i].url : "" }
                            onModelChanged: root.keepPick(topMint, root.satMints().map(function (m) { return m.url }), root.pickTop)
                        }
                        LogosText { textFormat: Text.PlainText; visible: root.satMints().length > 0; text: "Amount (sats)"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        RowLayout {
                            visible: root.satMints().length > 0
                            Layout.fillWidth: true; spacing: Theme.spacing.small
                            LogosTextField { id: topAmt; Layout.fillWidth: true; placeholderText: "e.g. 1000"; validator: IntValidator { bottom: 1; top: 100000000 } }
                            LogosButton {
                                text: root.topStep === "invoice" ? "Asking…" : "Get invoice"; variant: LogosButton.Variant.Primary
                                enabled: root.topStep === "" && topMint.currentIndex >= 0 && Number(topAmt.text) > 0
                                onClicked: {
                                    var m = root.satMints()[topMint.currentIndex].url
                                    root.invoice = ""; root.invoiceOp = ""; root.invoiceAmount = topAmt.text
                                    root.topStep = "invoice"; root.topNote = ""; root.topNoteBad = false
                                    root.call("prepare_mint", [m, "bolt11", "sat", Math.floor(Number(topAmt.text))], function (v) {
                                        root.track(v, "Top up", function (r) {
                                            root.invoiceOp = r.operation
                                            root.call("start_mint", [r.operation, ""], function (s) { root.track(s, "Top up", root.mintResult, root.topFailed) })
                                        }, root.topFailed)
                                    })
                                }
                            }
                        }
                        StatusLine {
                            busy: root.topStep !== ""
                            text: root.topStep === "invoice" ? "Asking the mint for an invoice… Through Tor this can take up to a minute."
                                  : root.topStep === "check" ? "Asking the mint whether it was paid…" : root.topNote
                            color: root.topStep !== "" ? root.cSec : (root.topNoteBad ? root.cBad : (root.topNote.indexOf("Done") === 0 ? root.cGood : root.cWarn))
                        }
                        // the invoice
                        ColumnLayout {
                            visible: root.invoice !== ""
                            Layout.fillWidth: true; spacing: Theme.spacing.small
                            QrMatrix { Layout.alignment: Qt.AlignHCenter; text: root.invoice.toUpperCase() }
                            LogosText { textFormat: Text.PlainText; Layout.alignment: Qt.AlignHCenter; text: "Pay " + root.amountText(root.invoiceAmount, "sat") + " with any Lightning wallet"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                            RowLayout {
                                Layout.fillWidth: true; spacing: Theme.spacing.small
                                LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; text: root.invoice; font.family: Theme.typography.mono; font.pixelSize: Theme.typography.secondaryText; elide: Text.ElideMiddle }
                                LogosCopyButton { value: root.invoice; onCopied: root.notify("Invoice copied", "") }
                            }
                            LogosButton {
                                Layout.fillWidth: true; variant: LogosButton.Variant.Primary
                                text: root.topStep === "check" ? "Checking…" : "I paid it: check"
                                enabled: root.topStep === ""
                                onClicked: {
                                    root.topStep = "check"; root.topNote = ""; root.topNoteBad = false
                                    root.call("start_mint", [root.invoiceOp, ""], function (s) { root.track(s, "Top up", root.mintResult, root.topFailed) })
                                }
                            }
                        }
                    }
                }

                // E-cash: someone sends a token; the wallet swaps it for coins only it knows
                LogosFrame {
                    visible: root.recvMode === "token"
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Receive an e-cash token"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "Paste a Cashu token (cashuA… or cashuB…). The wallet swaps it at its mint for fresh coins, so whoever sent it can't spend it again. A token from a mint you don't use yet adds that mint." }
                        LogosTextArea { id: recvBox; Layout.fillWidth: true; Layout.preferredHeight: 96; wrapMode: TextArea.WrapAnywhere; placeholderText: "cashuB…" }
                        LogosButton {
                            Layout.fillWidth: true; variant: LogosButton.Variant.Primary
                            text: root.receiving ? "Receiving…" : "Receive"
                            enabled: !root.receiving && recvBox.text.trim().length > 10
                            onClicked: {
                                root.receiving = true
                                root.call("receive", [recvBox.text.trim()], function (v) {
                                    root.track(v, "Receive", function (r) { root.receiving = false; root.notify("Received " + root.fmt(r.amount), ""); recvBox.text = "" },
                                                              function (e) { root.receiving = false; root.notify("Couldn't receive it", e, true) })
                                })
                            }
                        }
                        StatusLine { busy: root.receiving; text: root.receiving ? "Swapping the token at its mint…" : ""; color: root.cSec }
                    }
                }
            }

            // ── Send ──
            Page {
                LogosFrame {
                    visible: root.sentToken === ""
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Send an e-cash token"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "Makes a token worth exactly the amount. Anyone who gets the token text can claim the coins, like handing over cash." }
                        LogosText { textFormat: Text.PlainText; visible: root.spendable().length === 0; color: root.cWarn; text: "No coins to send yet." }
                        LogosText { textFormat: Text.PlainText; visible: root.spendable().length > 0; text: "From"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosComboBox {
                            id: sendAcct; visible: root.spendable().length > 0; Layout.fillWidth: true
                            model: root.spendable().map(function (a) { return a.name + "  ·  " + root.amountText(a.amount, a.unit) })
                            onActivated: function (i) { root.pickSend = root.spendable()[i] ? root.accKey(root.spendable()[i]) : "" }
                            onModelChanged: root.keepPick(sendAcct, root.spendable().map(root.accKey), root.pickSend)
                        }
                        LogosText { textFormat: Text.PlainText; visible: root.spendable().length > 0; text: "Amount"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosTextField { id: sendAmt; visible: root.spendable().length > 0; Layout.fillWidth: true; placeholderText: "e.g. 100"; validator: IntValidator { bottom: 1; top: 100000000 } }
                        LogosButton {
                            visible: root.spendable().length > 0
                            Layout.fillWidth: true; variant: LogosButton.Variant.Primary
                            text: root.sending ? "Making the token…" : "Create token"
                            enabled: !root.sending && sendAcct.currentIndex >= 0 && Number(sendAmt.text) > 0
                            onClicked: {
                                var a = root.spendable()[sendAcct.currentIndex]
                                root.sending = true
                                root.call("send", [a.mint, a.unit, Math.floor(Number(sendAmt.text))], function (v) {
                                    root.track(v, "Send", function (r) { root.sending = false; root.sentToken = r.token || ""; root.sentWhat = root.amountText(r.amount || sendAmt.text, a.unit) + " from " + a.name; sendAmt.text = "" },
                                                           function (e) { root.sending = false; root.notify("Couldn't make the token", e, true) })
                                })
                            }
                        }
                    }
                }
                // Lightning: pay an invoice with coins from one mint
                LogosFrame {
                    visible: root.sentToken === "" && root.satAccounts().length > 0
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Pay a Lightning invoice"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "The mint pays the invoice for you with your coins. It keeps a little for routing; what it doesn't use comes back." }
                        LogosText { textFormat: Text.PlainText; text: "From"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosComboBox {
                            id: payAcct; Layout.fillWidth: true
                            model: root.satAccounts().map(function (a) { return a.name + "  ·  " + root.amountText(a.amount, a.unit) })
                            onActivated: function (i) { root.payQuote = null; root.pickPay = root.satAccounts()[i] ? root.satAccounts()[i].mint : "" }
                            onModelChanged: root.keepPick(payAcct, root.satAccounts().map(function (a) { return a.mint }), root.pickPay)
                        }
                        LogosTextArea { id: payBox; Layout.fillWidth: true; Layout.preferredHeight: 72; wrapMode: TextArea.WrapAnywhere; placeholderText: "lnbc…"
                                        onTextChanged: root.payQuote = null }
                        LogosText {
                            textFormat: Text.PlainText
                            visible: root.payQuote !== null; Layout.fillWidth: true; wrapMode: Text.Wrap
                            text: root.payQuote ? "Pays " + root.amountText(root.payQuote.amount, "sat") + " from " + root.mintName(root.payQuote.mint) + ", plus up to " + root.amountText(root.payQuote.feeReserve, "sat") + " for routing" + (root.payQuote.inputFee ? " and " + root.amountText(root.payQuote.inputFee, "sat") + " mint fee" : "") + "." : ""
                        }
                        LogosButton {
                            Layout.fillWidth: true; variant: LogosButton.Variant.Primary
                            enabled: root.payStep === "" && payAcct.currentIndex >= 0 && payBox.text.trim().length > 20 && !root.busy()
                            text: root.payStep === "quote" ? "Asking the mint…" : root.payStep === "pay" ? "Paying…" : root.payQuote ? "Pay " + root.amountText(root.maxCost(root.payQuote), "sat") + " at most" : "Check the cost"
                            onClicked: {
                                var a = root.satAccounts()[payAcct.currentIndex]
                                root.payNote = ""; root.payNoteBad = false
                                if (!root.payQuote) {
                                    root.payStep = "quote"
                                    root.call("quote_invoice", [a.mint, "sat", payBox.text.trim()], function (v) {
                                        root.track(v, "Pay", function (r) { root.payStep = ""; root.payQuote = r }, root.payFailed)
                                    })
                                    return
                                }
                                // Paid from the mint that was quoted, at most what was shown.
                                var q = root.payQuote
                                root.payStep = "pay"
                                root.call("pay_invoice", [q.mint, "sat", payBox.text.trim(), root.maxCost(q)], function (v) { root.track(v, "Pay", root.payDone, root.payFailed) })
                            }
                        }
                        StatusLine {
                            busy: root.payStep !== ""
                            text: root.payStep === "quote" ? "Asking the mint what this costs…" : root.payStep === "pay" ? "The mint is paying the invoice. A Lightning payment can take up to a minute or two." : root.payNote
                            color: root.payStep !== "" ? root.cSec : (root.payNoteBad ? root.cBad : (root.payNote.indexOf("Done") === 0 ? root.cGood : root.cWarn))
                        }
                    }
                }

                // Move sats between two of your mints (over Lightning)
                LogosFrame {
                    visible: root.sentToken === "" && root.satAccounts().length > 0 && root.satMints().length > 1
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Move to another mint"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "For an app that takes only some mints: the other mint makes an invoice, and this one pays it. The routing fee (usually a sat or two) comes on top, from the mint you move from." }
                        LogosText { textFormat: Text.PlainText; text: "From"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosComboBox { id: moveFrom; Layout.fillWidth: true
                                        model: root.satAccounts().map(function (a) { return a.name + "  ·  " + root.amountText(a.amount, a.unit) })
                                        onActivated: function (i) {
                                            root.moveQuote = null
                                            root.pickFrom = root.satAccounts()[i] ? root.satAccounts()[i].mint : ""
                                            // "To" still on the mint now picked as "From": move it to another one
                                            var t = root.satMints()[moveTo.currentIndex]
                                            if (t && t.url === root.pickFrom) { for (var k = 0; k < root.satMints().length; k++) if (root.satMints()[k].url !== root.pickFrom) { moveTo.currentIndex = k; root.pickTo = root.satMints()[k].url; break } }
                                        }
                                        onModelChanged: root.keepPick(moveFrom, root.satAccounts().map(function (a) { return a.mint }), root.pickFrom) }
                        LogosText { textFormat: Text.PlainText; text: "To"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosComboBox { id: moveTo; Layout.fillWidth: true
                                        model: root.satMints().map(function (m) { return (m.name || root.shortUrl(m.url)) + "  ·  " + root.amountText((m.balances || {}).sat || 0, "sat") })
                                        onActivated: function (i) { root.moveQuote = null; root.pickTo = root.satMints()[i] ? root.satMints()[i].url : "" }
                                        // nothing picked yet: the first mint that isn't the one moved from
                                        onModelChanged: {
                                            var urls = root.satMints().map(function (m) { return m.url })
                                            var fa = root.satAccounts()[Math.max(0, moveFrom.currentIndex)]
                                            var from = root.pickFrom || (fa ? fa.mint : "")
                                            var other = -1; for (var k = 0; k < urls.length; k++) if (urls[k] !== from) { other = k; break }
                                            root.keepPick(moveTo, urls, root.pickTo, other)
                                        } }
                        LogosText { textFormat: Text.PlainText; text: "Amount to arrive (sats)"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosTextField { id: moveAmt; Layout.fillWidth: true; placeholderText: "e.g. 500"; validator: IntValidator { bottom: 1; top: 100000000 }
                                          onTextChanged: root.moveQuote = null }
                        LogosText {
                            textFormat: Text.PlainText
                            visible: root.moveQuote !== null; Layout.fillWidth: true; wrapMode: Text.Wrap
                            text: root.moveQuote ? root.amountText(root.moveQuote.amount, "sat") + " arrive at " + root.mintName(root.moveQuote.to) + ". From " + root.mintName(root.moveQuote.mint) + " it costs at most " + root.amountText(root.maxCost(root.moveQuote), "sat") + " (routing " + root.amountText(root.moveQuote.feeReserve, "sat") + (root.moveQuote.inputFee ? ", mint fee " + root.amountText(root.moveQuote.inputFee, "sat") : "") + "); what routing doesn't use comes back." : ""
                        }
                        LogosButton {
                            Layout.fillWidth: true; variant: LogosButton.Variant.Primary
                            readonly property string fromUrl: moveFrom.currentIndex >= 0 && root.satAccounts()[moveFrom.currentIndex] ? root.satAccounts()[moveFrom.currentIndex].mint : ""
                            readonly property string toUrl: moveTo.currentIndex >= 0 && root.satMints()[moveTo.currentIndex] ? root.satMints()[moveTo.currentIndex].url : ""
                            enabled: !root.moving && !root.busy() && fromUrl !== "" && toUrl !== "" && fromUrl !== toUrl && Number(moveAmt.text) > 0
                            text: root.moving ? (root.moveQuote ? "Moving…" : "Asking both mints…") : fromUrl !== "" && fromUrl === toUrl ? "Pick two different mints"
                                  : root.moveQuote ? "Move, " + root.amountText(root.maxCost(root.moveQuote), "sat") + " at most" : "Check the cost"
                            onClicked: {
                                var failed = function (e) { root.moving = false; root.moveNote = e; root.moveNoteBad = !root.later(e) }
                                root.moving = true; root.moveNote = ""; root.moveNoteBad = false
                                var q = root.moveQuote
                                if (!q) {
                                    // Step one: the other mint's invoice and what paying it costs, shown before anything is paid.
                                    root.call("quote_move", [fromUrl, toUrl, "sat", Math.floor(Number(moveAmt.text))], function (v) {
                                        root.track(v, "Move", function (r) { root.moving = false; root.moveQuote = r }, failed)
                                    })
                                    return
                                }
                                // Step two: from the mint quoted, at most what was shown.
                                root.call("confirm_move", [q.operation, q.mint, root.maxCost(q)], function (v) { root.track(v, "Move", root.moveDone, failed) })
                            }
                        }
                        StatusLine {
                            busy: root.moving
                            text: root.moving ? (root.moveQuote ? "Paying the other mint's invoice from this one. Through Tor and Lightning this can take a minute or two." : "Getting an invoice from the other mint and the cost from this one…") : root.moveNote
                            color: root.moving ? root.cSec : (root.moveNoteBad ? root.cBad : (root.moveNote.indexOf("Done") === 0 ? root.cGood : root.cWarn))
                        }
                    }
                }

                LogosFrame {
                    visible: root.sentToken !== ""
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Your token: " + root.sentWhat; font.weight: Theme.typography.weightBold; wrapMode: Text.Wrap; Layout.fillWidth: true }
                        QrMatrix { Layout.alignment: Qt.AlignHCenter; text: root.sentToken }
                        RowLayout {
                            Layout.fillWidth: true; spacing: Theme.spacing.small
                            LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; text: root.sentToken; font.family: Theme.typography.mono; font.pixelSize: Theme.typography.secondaryText; elide: Text.ElideMiddle }
                            LogosCopyButton { value: root.sentToken; onCopied: root.notify("Token copied", "Send it to whoever should get the coins.") }
                        }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "Anyone with this token can claim the coins. Keep it until you've passed it on; once it's gone, it can't be taken back here." }
                        LogosButton { Layout.fillWidth: true; text: "Done"; onClicked: { root.sentToken = ""; root.sentWhat = "" } }
                    }
                }
            }

            // ── Activity ──
            Page {
                Repeater {
                    model: root.st.operations || []
                    delegate: LogosNotice {
                        Layout.fillWidth: true; severity: LogosNotice.Warning
                        title: root.safe("Waiting: " + modelData.kind + " " + root.amountText(modelData.amount, modelData.unit) + " at " + root.mintName(modelData.mint))
                        message: (modelData.error ? root.safe(modelData.error) + " · " : "") + (modelData.byHand ? "Finished as paid by you. The wallet still collects the change if the mint ever gives it. " : modelData.proven ? "The mint shows proof this invoice was paid but doesn't call the payment done. Its coins stay out of your balance while the wallet keeps checking" + (modelData.canFinish ? "; it has waited a while, so you can finish it as paid without the change. " : ". ") : "") + (modelData.kind === "pay" ? "A Lightning payment under way: its coins are held until the mint says paid (change comes back) or failed (they all come back). Checked every two minutes." : "The wallet retries this by itself; nothing is lost while it waits.")
                        actions: [ LogosButton { text: "Check now"; compact: true; enabled: !root.busy()
                                                 onClicked: root.call("retry", [modelData.id], function (v) { root.track(v, "Check", function (r) { r.state === "pending" ? root.notify("Still under way", "The wallet keeps checking.", "wait") : root.notify("Done", "") }, function (e) { root.notify("Still waiting", e, root.later(e) ? "wait" : true) }) }) },
                                   // A payment the mint proved paid but never calls done: the user's
                                   // way out, paid without its change.
                                   // Offered only once it has waited (canFinish), and asked twice.
                                   LogosButton { text: "Finish as paid (give up change)"; compact: true; visible: !!modelData.canFinish && root.finishAsk !== modelData.id; enabled: !root.busy()
                                                 onClicked: root.finishAsk = modelData.id },
                                   LogosButton { text: "Yes, finish as paid without the change"; compact: true; variant: LogosButton.Variant.Primary; visible: !!modelData.canFinish && root.finishAsk === modelData.id; enabled: !root.busy()
                                                 onClicked: { root.finishAsk = ""; root.call("finish_proven", [modelData.id], function (v) { root.track(v, "Finish as paid", function (r) { root.notify("Finished as paid", "The invoice counts as paid. If the mint ever gives the change, the wallet still takes it in.") }, function (e) { root.notify("Couldn't finish it", e, true) }) }) } },
                                   LogosButton { text: "Cancel"; compact: true; visible: root.finishAsk === modelData.id; onClicked: root.finishAsk = "" } ]
                    }
                }
                LogosText {
                    textFormat: Text.PlainText
                    visible: root.loaded && (root.st.history || []).length === 0
                    Layout.alignment: Qt.AlignHCenter; Layout.topMargin: Theme.spacing.xxlarge
                    color: root.cSec; text: "Nothing yet"
                }
                Repeater {
                    model: root.st.history || []
                    delegate: LogosFrame {
                        Layout.fillWidth: true
                        contentItem: ActivityLine { item: modelData }
                    }
                }
            }

            // ── Apps (grants) ──
            Page {
                LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec
                            text: "Apps never see your balance. An app can spend only what you allow here: from one mint, up to a limit per period. Revoke it any time." }
                Repeater {
                    model: root.pendingGrants()
                    delegate: LogosFrame {
                        Layout.fillWidth: true
                        borderColor: root.cWarn
                        contentItem: ColumnLayout {
                            spacing: Theme.spacing.small
                            LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; font.pixelSize: Theme.typography.subtitleText; font.weight: Theme.typography.weightBold
                                        text: modelData.app + " asks to spend up to " + root.amountText(modelData.limit, modelData.unit) + " " + root.periodText(modelData.period) }
                            LogosText { textFormat: Text.PlainText; visible: !!modelData.reason; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; text: "In its words: “" + modelData.reason + "”" }
                            LogosText { textFormat: Text.PlainText; visible: root.grantChoices(modelData).length < 2; color: root.cSec; text: "From " + root.mintName(modelData.mint) }
                            ColumnLayout {
                                visible: root.grantChoices(modelData).length > 1
                                Layout.fillWidth: true; spacing: Theme.spacing.tiny
                                LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                            text: "It can be paid from any of these mints. Pick one where you have coins: it will only ever spend from that one." }
                                LogosComboBox {
                                    readonly property var cs: root.grantChoices(modelData)
                                    Layout.fillWidth: true
                                    model: cs.map(function (c) { return root.choiceLabel(c, modelData.unit) })
                                    currentIndex: Math.max(0, cs.indexOf(root.pickOf(modelData)))
                                    onActivated: function (i) { root.setPick(modelData.id, cs[i]) }
                                }
                            }
                            RowLayout {
                                spacing: Theme.spacing.small
                                LogosButton {
                                    text: "Allow"; variant: LogosButton.Variant.Primary
                                    onClicked: {
                                        var multi = root.grantChoices(modelData).length > 1
                                        root.call(multi ? "approve_grant" : "decide_grant", multi ? [modelData.id, root.pickOf(modelData)] : [modelData.id, "approve"], function (v) {
                                            if (!v || !v.ok) root.notify("Couldn't allow it", v && v.error || "failed", true); else root.notify(modelData.app + " can now spend", "Up to " + root.amountText(modelData.limit, modelData.unit) + " " + root.periodText(modelData.period) + ".")
                                            root.refresh()
                                        })
                                    }
                                }
                                LogosButton { text: "Deny"; onClicked: root.call("decide_grant", [modelData.id, "deny"], function () { root.refresh() }) }
                            }
                        }
                    }
                }
                Repeater {
                    model: root.activeGrants()
                    delegate: LogosFrame {
                        Layout.fillWidth: true
                        contentItem: ColumnLayout {
                            spacing: Theme.spacing.small
                            RowLayout {
                                Layout.fillWidth: true
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    LogosText { textFormat: Text.PlainText; text: modelData.app; font.weight: Theme.typography.weightBold }
                                    LogosText { textFormat: Text.PlainText; text: "Pays from " + root.mintName(modelData.mint); color: root.cSec; font.pixelSize: Theme.typography.secondaryText; elide: Text.ElideRight; Layout.fillWidth: true }
                                }
                                LogosButton { text: "Revoke"; compact: true; onClicked: root.call("decide_grant", [modelData.id, "revoke"], function () { root.notify(modelData.app + " can no longer spend", ""); root.refresh() }) }
                            }
                            GrantMeter { grant: modelData; showName: false }
                            LogosText { textFormat: Text.PlainText; visible: !!modelData.reason; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cTert; font.pixelSize: Theme.typography.secondaryText; text: "“" + modelData.reason + "”" }
                        }
                    }
                }
                LogosText {
                    textFormat: Text.PlainText
                    visible: root.loaded && (root.st.grants || []).length === 0
                    Layout.alignment: Qt.AlignHCenter; Layout.topMargin: Theme.spacing.xxlarge
                    color: root.cSec; text: "No app has asked yet"
                }
                LogosText { textFormat: Text.PlainText; visible: root.pastGrants().length > 0; text: "Ended"; color: root.cSec; font.weight: Theme.typography.weightBold; Layout.topMargin: Theme.spacing.small }
                Repeater {
                    model: root.pastGrants()
                    delegate: LogosText {
                        textFormat: Text.PlainText
                        Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cTert; font.pixelSize: Theme.typography.secondaryText
                        text: modelData.app + " · " + (modelData.state === "denied" ? "denied" : "revoked") + " · " + root.amountText(modelData.limit, modelData.unit) + " " + root.periodText(modelData.period) + " · " + root.mintName(modelData.mint)
                    }
                }
            }

            // ── Mints ──
            Page {
                LogosFrame {
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Add a mint"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "A mint holds the value behind your coins and can stop at any time: only add mints you trust, and keep small amounts. The wallet reaches mints over Tor, so they don't see your IP address (https, or an .onion address). A direct connection is only for a mint on this computer or your local network." }
                        LogosTextField { id: mintUrl; Layout.fillWidth: true; placeholderText: "https://mint.example  or  http://….onion" }
                        RowLayout {
                            Layout.fillWidth: true; spacing: Theme.spacing.small
                            LogosComboBox { id: mintRoute; Layout.fillWidth: true; model: ["Through Tor", "Direct (local network)"] }
                            LogosButton {
                                text: "Add"; variant: LogosButton.Variant.Primary; enabled: mintUrl.text.trim().length > 8
                                onClicked: root.call("add_mint", [mintUrl.text.trim(), mintRoute.currentIndex === 0 ? "tor" : "direct"], function (v) {
                                    root.track(v, "Add mint", function (r) { root.notify("Added " + (r.name || r.mint), ""); mintUrl.text = "" },
                                               function (e) { root.notify("Mint not added", e, true) })
                                })
                            }
                        }
                        StatusLine { busy: root.busy(); text: root.busy() ? "Reaching the mint… (the first request over Tor can take a minute)" : ""; color: root.cSec }
                    }
                }
                Repeater {
                    model: root.st.mints || []
                    delegate: LogosFrame {
                        Layout.fillWidth: true
                        contentItem: ColumnLayout {
                            spacing: Theme.spacing.tiny
                            RowLayout {
                                Layout.fillWidth: true; spacing: Theme.spacing.small
                                LogosText { textFormat: Text.PlainText; text: modelData.name || root.shortUrl(modelData.url); font.weight: Theme.typography.weightBold; Layout.fillWidth: true; elide: Text.ElideRight }
                                LogosBadge { visible: !!modelData.elsewhere; text: "Phrase used elsewhere"; color: root.cWarn }
                                LogosBadge { text: modelData.route === "tor" ? "Tor" : "Direct"; color: modelData.route === "tor" ? root.cGood : root.cWarn }
                                LogosButton { text: "Remove"; compact: true; onClicked: root.call("remove_mint", [modelData.url, false], function (v) { root.track(v, "Couldn't remove it", function (r) { if (r && r.warning) root.notify("Mint removed", r.warning, true) }, function (e) { root.notify("Couldn't remove it", e, true) }) }) }
                            }
                            LogosText { textFormat: Text.PlainText; text: modelData.url; color: root.cTert; font.family: Theme.typography.mono; font.pixelSize: Theme.typography.secondaryText; elide: Text.ElideMiddle; Layout.fillWidth: true }
                            LogosText {
                                textFormat: Text.PlainText
                                color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                text: (modelData.units || []).map(function (u) { return root.amountText((modelData.balances || {})[u] || 0, u) }).join("  ·  ") + "  ·  " + modelData.coins + (modelData.coins === 1 ? " coin" : " coins")
                            }
                            // Something to know about this mint (a phrase lookup that couldn't finish,
                            // no restore support): plain text, from the wallet itself.
                            LogosText {
                                visible: !!modelData.notice
                                textFormat: Text.PlainText; wrapMode: Text.Wrap; Layout.fillWidth: true
                                color: root.cWarn; font.pixelSize: Theme.typography.secondaryText
                                text: modelData.notice || ""
                            }
                            // Restored coins the mint still holds as pending: counted once it says
                            // they're unspent (INVARIANTS decision 11).
                            LogosText {
                                visible: (modelData.held || 0) > 0
                                textFormat: Text.PlainText; wrapMode: Text.Wrap; Layout.fillWidth: true
                                color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                text: "Restored, waiting for the mint: " + root.amountText(modelData.held || 0, (modelData.units || ["sat"])[0]) + ". The mint holds these coins as pending; they are added to the balance once it says they are free."
                            }
                            // Lightning payments the mint hasn't settled: they wait as long as it takes
                            // (decision 7), never given up by the wallet.
                            LogosText {
                                readonly property var pays: (root.st.operations || []).filter(function (o) { return o.kind === "pay" && o.mint === modelData.url })
                                visible: pays.length > 0
                                textFormat: Text.PlainText; wrapMode: Text.Wrap; Layout.fillWidth: true
                                color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                text: "Payment under way: " + pays.map(function (o) { return root.amountText(o.amount, o.unit) }).join(", ") + ". The wallet waits for the mint to settle it, however long that takes; the coins come back if it fails."
                            }
                            // The mint's keys for some coins here stop on a set date (NUT-02 final_expiry):
                            // a warning only (decision 10).
                            LogosText {
                                readonly property real msLeft: modelData.finalExpiry ? modelData.finalExpiry * 1000 - Date.now() : Infinity
                                visible: msLeft < 60 * 86400000
                                textFormat: Text.PlainText; wrapMode: Text.Wrap; Layout.fillWidth: true
                                color: root.cWarn; font.pixelSize: Theme.typography.secondaryText
                                text: "This mint stops accepting some of your coins here on " + (modelData.finalExpiry ? new Date(modelData.finalExpiry * 1000).toLocaleDateString() : "") + ". Spend them or move them to another mint before then."
                            }
                            // The way out of a mint whose phrase lookup keeps failing: move past what
                            // the phrase used there. Coins it finds are not taken in (a restore does).
                            RowLayout {
                                visible: !!modelData.canSkip
                                spacing: Theme.spacing.small
                                LogosButton {
                                    text: "Skip ahead"; compact: true; enabled: !root.busy()
                                    onClicked: root.call("skip_ahead", [modelData.url], function (v) {
                                        root.track(v, "Skip ahead", function (r) {
                                            root.notify("Skipped ahead", "New coins at this mint start past the ones the phrase made before.")
                                        }, function (e) { root.notify("Couldn't skip ahead", e, true) })
                                    })
                                }
                                LogosText { textFormat: Text.PlainText; wrapMode: Text.Wrap; Layout.fillWidth: true; color: root.cTert; font.pixelSize: Theme.typography.secondaryText
                                            text: modelData.elsewhere ? "This recovery phrase is in use on another device at this mint. One device per phrase is supported. Skip ahead to go on using it here, or restore the phrase to take in the other device's coins." : "New operations here start past what the recovery phrase used. Restore the phrase later to take in coins from another device." }
                            }
                            Repeater {
                                model: modelData.pending || []
                                delegate: LogosText { textFormat: Text.PlainText; color: root.cTert; font.pixelSize: Theme.typography.secondaryText
                                                      text: "Out: " + root.amountText(modelData.amount, modelData.unit) + " with " + modelData.app + ", " + root.ago(modelData.at) }
                            }
                        }
                    }
                }
            }

            // ── Backup ──
            Page {
                LogosFrame {
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        RowLayout {
                            Layout.fillWidth: true
                            LogosText { textFormat: Text.PlainText; text: "Recovery phrase"; font.weight: Theme.typography.weightBold; Layout.fillWidth: true }
                            LogosBadge { text: root.backup().needed ? "Not backed up" : "Backed up"; color: root.backup().needed ? root.cWarn : root.cGood }
                        }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "Your coins live in this wallet, on this computer. The 12 words bring them back on another one: every coin the wallet makes is derived from them, and the mints can give them again. Write the words on paper, in order. Anyone who reads them can take your coins: no screenshots, no chats, no cloud notes." }
                        RowLayout {
                            visible: root.phraseWords === ""
                            LogosButton { text: root.backup().needed ? "Show my recovery phrase" : "Show the phrase again"; variant: root.backup().needed ? LogosButton.Variant.Primary : LogosButton.Variant.Secondary; onClicked: root.showPhrase() }
                        }
                        PhraseView { visible: root.phraseWords !== ""; words: root.words(root.phraseWords) }
                        RowLayout {
                            visible: root.phraseWords !== ""
                            spacing: Theme.spacing.small
                            LogosButton { text: "Copy"; compact: true; onClicked: root.copyPhrase() }
                            LogosButton { text: "Hide"; compact: true; onClicked: root.hidePhrase() }
                        }
                        ColumnLayout {
                            visible: root.phraseWords !== "" && root.backup().needed
                            Layout.fillWidth: true; spacing: Theme.spacing.small
                            LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; font.weight: Theme.typography.weightMedium
                                        text: "Written down? Type word " + (root.checkAt[0] + 1) + " and word " + (root.checkAt[1] + 1) + " from your paper." }
                            RowLayout {
                                Layout.fillWidth: true; spacing: Theme.spacing.small
                                LogosTextField { id: check1; Layout.fillWidth: true; placeholderText: "Word " + (root.checkAt[0] + 1) }
                                LogosTextField { id: check2; Layout.fillWidth: true; placeholderText: "Word " + (root.checkAt[1] + 1) }
                            }
                            LogosButton { text: "I wrote it down"; variant: LogosButton.Variant.Primary; enabled: root.checked(); onClicked: root.confirmPhrase() }
                        }
                        StatusLine { text: root.backupNote; color: root.backupNoteBad ? root.cBad : root.cSec }
                    }
                }

                LogosFrame {
                    visible: Number(root.backup().legacyCoins || 0) > 0
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Coins from before the phrase"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: root.amountText((root.backup().legacyAmount || {}).sat || 0, "sat") + " in " + root.backup().legacyCoins + (root.backup().legacyCoins === 1 ? " coin" : " coins")
                                          + " came in before this wallet had a recovery phrase, so the phrase can't bring them back. Swap them for new coins made from the phrase: each mint keeps its usual fee for the swap." }
                        LogosButton { text: "Make them restorable"; enabled: !root.upgrading; onClicked: root.makeRestorable() }
                        StatusLine { busy: root.upgrading; text: root.upgrading ? "Swapping at the mints…" : ""; color: root.cSec }
                    }
                }

                LogosFrame {
                    Layout.fillWidth: true
                    contentItem: ColumnLayout {
                        spacing: Theme.spacing.small
                        LogosText { textFormat: Text.PlainText; text: "Restore from a phrase"; font.weight: Theme.typography.weightBold }
                        LogosText { textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap; color: root.cSec; font.pixelSize: Theme.typography.secondaryText
                                    text: "Type or paste the 12 words. The phrase doesn't say which mints it was used with, so list them below (one per line): the wallet asks each one for the coins it issued to this phrase and keeps those not spent yet. The restored phrase becomes this wallet's." }
                        LogosTextArea { id: restoreWords; Layout.fillWidth: true; Layout.preferredHeight: 72; wrapMode: TextArea.Wrap; placeholderText: "word1 word2 word3 …" }
                        PhraseView { visible: root.words(restoreWords.text).length > 0; words: root.words(restoreWords.text) }
                        LogosText { textFormat: Text.PlainText; text: "Mints"; color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
                        LogosTextArea { id: restoreMints; Layout.fillWidth: true; Layout.preferredHeight: 96; wrapMode: TextArea.WrapAnywhere
                                        // Filled once from the wallet's mints; the user's edits are never overwritten (GUI a).
                                        Component.onCompleted: root.prefillRestoreMints()
                                        onActiveFocusChanged: if (activeFocus) root.restoreMintsEdited = true }
                        LogosNotice {
                            visible: root.hasCoins()
                            Layout.fillWidth: true; severity: LogosNotice.Warning
                            title: "This wallet already has coins"
                            message: "They stay, but a new phrase replaces this wallet's: back up the new phrase, and the old coins can be made restorable afterwards."
                        }
                        LogosButton {
                            text: "Restore"; variant: LogosButton.Variant.Primary
                            enabled: !root.restoring && [12, 15, 18, 21, 24].indexOf(root.words(restoreWords.text).length) >= 0 && restoreMints.text.trim().length > 8
                            onClicked: root.restore()
                        }
                        StatusLine { busy: root.restoring; text: root.restoring ? "Asking the mints… (over Tor this can take a few minutes)" : root.restoreNote; color: root.restoreNoteBad ? root.cBad : (root.restoreNote.indexOf("Restored") === 0 ? root.cGood : root.cSec) }
                        StatusLine { visible: !root.restoring && root.restoreWarn !== ""; text: root.restoreWarn; color: root.cWarn }
                    }
                }
            }
        }
    }

    LogosToast {
        id: toast
        z: 10
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: Theme.spacing.large
        width: Math.min(parent.width - 2 * Theme.pageMargin(parent.width), root.columnWidth)
        severity: LogosNotice.Success
    }

    function mintResult(r) {
        var checked = topStep === "check"
        topStep = ""; topNoteBad = false
        if (r.state === "unpaid") {
            invoice = r.request || ""
            topNote = checked ? "Not paid yet (checked " + Qt.formatTime(new Date(), "HH:mm:ss") + "). Pay the invoice, then check again." : ""
        } else {
            invoice = ""; invoiceOp = ""
            topNote = "Done: " + amountText(r.amount, "sat") + " added to your balance."
            notify("Topped up " + amountText(r.amount, "sat"), "")
        }
    }
    function topFailed(e) {
        var checking = topStep === "check"
        topStep = ""; topNoteBad = true
        topNote = (checking ? "Couldn't check the payment: " : "The mint didn't give an invoice: ") + e
    }

    // A tab: a scrolling column, centred, no wider than the Logos wallets' column.
    component Page: ScrollView {
        id: pg
        default property alias content: col.data
        clip: true
        contentWidth: availableWidth
        ColumnLayout {
            id: col
            readonly property real room: pg.availableWidth - pg.effectiveScrollBarWidth
            width: Math.min(root.columnWidth, room)
            x: (room - width) / 2
            spacing: Theme.spacing.medium
        }
    }

    // A recovery phrase, numbered as it is typed back. Plain text: the words are the user's.
    component PhraseView: GridLayout {
        property var words: []
        Layout.fillWidth: true
        columns: width < 380 ? 2 : 3
        columnSpacing: Theme.spacing.small
        rowSpacing: Theme.spacing.small
        Repeater {
            model: parent.words
            delegate: Rectangle {
                required property int index
                required property var modelData
                Layout.fillWidth: true
                implicitHeight: 34
                radius: 6
                color: Theme.palette.backgroundSecondary
                border.color: Theme.palette.borderSecondary
                border.width: 1
                RowLayout {
                    anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                    spacing: Theme.spacing.small
                    LogosText { textFormat: Text.PlainText; text: index + 1; color: root.cTert; Layout.preferredWidth: 18 }
                    LogosText { textFormat: Text.PlainText; text: modelData; font.family: Theme.typography.mono; Layout.fillWidth: true; elide: Text.ElideRight }
                }
            }
        }
    }

    // A status line with a spinner while something is in flight.
    component StatusLine: RowLayout {
        property bool busy: false
        property alias text: line.text
        property alias color: line.color
        visible: busy || line.text !== ""
        Layout.fillWidth: true
        spacing: Theme.spacing.small
        LogosSpinner { visible: parent.busy; running: visible; Layout.preferredWidth: Theme.size.iconSmall; Layout.preferredHeight: Theme.size.iconSmall }
        LogosText { textFormat: Text.PlainText; id: line; Layout.fillWidth: true; wrapMode: Text.Wrap; font.pixelSize: Theme.typography.secondaryText }
    }

    // One activity entry: what happened, where, when, and the amount (green when it came in).
    component ActivityLine: RowLayout {
        property var item: ({})
        Layout.fillWidth: true
        spacing: Theme.spacing.small
        ColumnLayout {
            Layout.fillWidth: true; spacing: 0
            LogosText { textFormat: Text.PlainText; text: root.kindText(item); font.weight: Theme.typography.weightMedium; elide: Text.ElideRight; Layout.fillWidth: true }
            LogosText { textFormat: Text.PlainText; text: root.mintName(item.mint) + "  ·  " + root.ago(item.at); color: root.cTert; font.pixelSize: Theme.typography.secondaryText; elide: Text.ElideRight; Layout.fillWidth: true }
        }
        LogosText {
            textFormat: Text.PlainText
            text: (root.isOut(item.kind) ? "−" : "+") + root.amountText(item.amount, item.unit)
            color: root.isOut(item.kind) ? root.cText : root.cGood
            font.weight: Theme.typography.weightMedium
        }
    }

    // How much of an app's allowance is used this period.
    component GrantMeter: ColumnLayout {
        property var grant: ({})
        property bool showName: true
        readonly property real used: Math.min(1, Number(grant.spent || 0) / Math.max(1, Number(grant.limit || 1)))
        Layout.fillWidth: true
        spacing: Theme.spacing.tiny
        RowLayout {
            Layout.fillWidth: true
            LogosText { textFormat: Text.PlainText; visible: showName; text: grant.app || ""; font.weight: Theme.typography.weightMedium; Layout.fillWidth: true; elide: Text.ElideRight }
            LogosText { textFormat: Text.PlainText; Layout.fillWidth: !showName; text: root.amountText(grant.spent, grant.unit) + " of " + root.amountText(grant.limit, grant.unit) + " " + root.periodNow(grant.period); color: root.cSec; font.pixelSize: Theme.typography.secondaryText }
        }
        LogosProgressBar { Layout.fillWidth: true; value: used; fillColor: used > 0.9 ? root.cWarn : Theme.palette.primary }
        LogosText { textFormat: Text.PlainText; visible: root.resetText(grant.period) !== ""; text: "Limit " + root.resetText(grant.period); color: root.cTert; font.pixelSize: Theme.typography.secondaryText }
    }

    // A QR code for an invoice or a token: dark runs drawn as rectangles (no Canvas or images in a view).
    component QrMatrix: Rectangle {
        id: qr
        property string text: ""
        readonly property var m: { if (!text) return null; try { return QrGen.modules(text, 0) } catch (e) { return null } }
        readonly property int quiet: 3
        readonly property int side: 240
        readonly property int cell: m ? Math.max(1, Math.floor(side / (m.size + 2 * quiet))) : 0
        function runs() {
            var out = []
            if (!m) return out
            for (var y = 0; y < m.size; y++) {
                var x = 0
                while (x < m.size) {
                    if (m.bits.charAt(y * m.size + x) !== "1") { x++; continue }
                    var s = x
                    while (x < m.size && m.bits.charAt(y * m.size + x) === "1") x++
                    out.push([s, y, x - s])
                }
            }
            return out
        }
        visible: !!m
        color: "#ffffff"
        radius: 6
        Layout.preferredWidth: m ? cell * (m.size + 2 * quiet) : 0
        Layout.preferredHeight: Layout.preferredWidth
        Repeater {
            model: qr.runs()
            Rectangle {
                required property var modelData
                x: (modelData[0] + qr.quiet) * qr.cell; y: (modelData[1] + qr.quiet) * qr.cell
                width: modelData[2] * qr.cell; height: qr.cell
                color: "#000000"
            }
        }
    }
}
