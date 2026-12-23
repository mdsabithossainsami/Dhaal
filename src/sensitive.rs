//! Sites whose traffic Dhaal never opens: money, passwords, identity, health and government.
//! Their connections are passed through sealed; only the site's name is seen.
//!
//! Four checks, one behind the other:
//!   1. the names listed here, and those the user added
//!   2. names that say what they are: "bank", "pay.", "wallet.", every country's gov
//!   3. the real server's certificate: if it was given to a bank, Dhaal hangs up before it asks for anything (`owner`)
//!   4. Dhaal's own certificate, which is not valid for the names in `MONEY`, whoever holds its key (see `ca.rs`)

use std::{collections::HashSet, sync::LazyLock};

/// Money and government. These also go into the local certificate as names it can never vouch for,
/// so a name may be added here at any time, and only be taken out together with a new certificate.
pub const MONEY: &[&str] = &[
    // Bangladesh: mobile money, payment gateways
    "bkash.com", "bka.sh", "nagad.com.bd", "rocket.com.bd", "upay.com.bd", "upaybd.com", "surecash.net", "tap.com.bd", "trustaxiatapay.com", "cellfin.com", "okwallet.com.bd", "tallypay.com",
    "pathaopay.com", "pathaopay.com.bd", "sslcommerz.com", "sslwireless.com", "aamarpay.com", "shurjopay.com.bd", "shurjopayment.com", "portwallet.com", "walletmix.com", "easypayway.com", "fosterpayments.com",
    "eps.com.bd", "paystation.com.bd", "uddoktapay.com", "zinipay.com",
    // Bangladesh: banks and finance
    "dbbl.com.bd", "dutchbanglabank.com", "bracbank.com", "thecitybank.com", "citytouch.com.bd", "islamibankbd.com", "ebl.com.bd", "ebl-bd.com", "easy.com.bd", "pubalibangla.com", "ucb.com.bd", "ucbl.com", "mutualtrustbank.com",
    "al-arafahbank.com", "sibl-bd.com", "siblbd.com", "fsiblbd.com", "exim.com.bd", "eximbankbd.com", "ific.com.bd", "ificbank.com.bd", "nblbd.com", "southeastbank.com.bd", "sonalibank.com.bd", "janatabank-bd.com", "jb.com.bd",
    "agranibank.org", "rupalibank.com.bd", "rupalibank.org", "basicbanklimited.com", "bdbl.com.bd", "krishibank.org.bd", "rakub.org.bd", "abbl.com", "bankasia-bd.com", "bcblbd.com", "dhakabankltd.com", "globalislamibankbd.com",
    "icbislamic-bd.com", "jamunabankbd.com", "meghnabank.com.bd", "mblbd.com", "midlandbankbd.net", "modhumotibank.net", "modhumotibankplc.com", "nccbank.com.bd", "nrbbankbd.com", "nrbcommercialbank.com", "onebank.com.bd",
    "onebankbd.com", "padmabankbd.com", "premierbankltd.com", "primebank.com.bd", "sjiblbd.com", "shimantobank.com", "standardbankbd.com", "sbacbank.com", "unionbank.com.bd", "uttarabank-bd.com", "communitybankbd.com",
    "citizensbankbd.com", "trustbank.com.bd", "tblbd.com", "idlc.com", "ipdcbd.com", "lankabangla.com", "dbhfinance.com", "cdbl.com.bd", "dsebd.org", "bb.org.bd", "gov.bd", "mil.bd",
    // Payment, world-wide
    "paypal.com", "paypalobjects.com", "paypal.me", "stripe.com", "stripe.network", "wise.com", "payoneer.com", "skrill.com", "neteller.com", "westernunion.com", "moneygram.com", "remitly.com", "worldremit.com", "xoom.com", "riamoneytransfer.com",
    "taptapsend.com", "visa.com", "mastercard.com", "americanexpress.com", "unionpay.com", "unionpayintl.com", "jcb.co.jp", "discover.com", "adyen.com", "braintreegateway.com", "braintree-api.com", "checkout.com", "worldpay.com", "authorize.net", "cybersource.com",
    "cardinalcommerce.com", "2checkout.com", "paddle.com", "mollie.com", "trustly.com", "klarna.com", "klarna.net", "afterpay.com", "affirm.com", "paysafecard.com", "paysafe.com", "squareup.com", "cash.app", "venmo.com", "zellepay.com", "plaid.com", "alipay.com",
    "alipayobjects.com", "pay.weixin.qq.com", "paypay.ne.jp", "gcash.com", "pay.google.com", "payments.google.com", "wallet.google.com",
    // South Asia
    "sbi.co.in", "onlinesbi.sbi", "bank.sbi", "hdfc.com", "icicidirect.com", "kotak.com", "indusind.com", "pnbindia.in", "netpnb.com", "razorpay.com", "paytm.com", "phonepe.com", "mobikwik.com", "cred.club", "npci.org.in", "bhimupi.org.in", "billdesk.com",
    "ccavenue.com", "cashfree.com", "payu.in", "payu.com", "zerodha.com", "groww.in", "upstox.com", "easypaisa.com.pk", "jazzcash.com.pk", "hbl.com", "ubldigital.com", "mcb.com.pk", "esewa.com.np", "khalti.com",
    // Banks, world-wide. Those with "bank" in their name need no line here.
    "sc.com", "standardchartered.com", "hsbc.com", "hsbc.co.uk", "hsbc.com.bd", "hsbcnet.com", "revolut.com", "monzo.com", "n26.com", "bunq.com", "chase.com", "jpmorgan.com", "citi.com", "bofa.com", "ml.com", "wellsfargo.com", "capitalone.com", "pnc.com", "truist.com", "ally.com",
    "53.com", "key.com", "mtb.com", "huntington.com", "regions.com", "synchrony.com", "marcus.com", "goldmansachs.com", "morganstanley.com", "navyfederal.org", "usaa.com", "sofi.com", "chime.com", "barclays.co.uk", "barclays.com", "barclaycard.co.uk", "natwest.com",
    "rbs.co.uk", "halifax.co.uk", "tsb.co.uk", "santander.co.uk", "santander.com", "nationwide.co.uk", "firstdirect.com", "virginmoney.com", "aib.ie", "dkb.de", "ing.com", "ing.de", "ing.nl", "comdirect.de", "abnamro.nl", "abnamro.com", "bnpparibas.com",
    "credit-agricole.fr", "societegenerale.fr", "societegenerale.com", "lcl.fr", "boursorama.com", "bbva.com", "bbva.es", "bankinter.com", "intesasanpaolo.com", "unicredit.it", "poste.it", "nordea.com", "nordea.fi", "nordea.se", "nordea.dk", "seb.se", "handelsbanken.se",
    "dnb.no", "op.fi", "ubs.com", "postfinance.ch", "rbc.com", "rbcroyalbank.com", "td.com", "cibc.com", "bmo.com", "desjardins.com", "tangerine.ca", "interac.ca", "wealthsimple.com", "nab.com.au", "westpac.com.au", "anz.com", "asb.co.nz",
    "emiratesnbd.com", "adcb.com", "mashreq.com", "stcpay.com.sa", "alinma.com", "qnb.com", "dib.ae", "tabby.ai", "tamara.co", "dbs.com", "dbs.com.sg", "ocbc.com", "uob.com.sg", "maybank2u.com.my", "cimb.com", "cimbclicks.com.my", "bdo.com.ph", "bpi.com.ph", "bca.co.id", "klikbca.com",
    "icbc.com.cn", "boc.cn", "ccb.com", "abchina.com", "cmbchina.com", "smbc.co.jp", "mufg.jp",
    // Crypto and trading
    "binance.com", "coinbase.com", "kraken.com", "bybit.com", "okx.com", "kucoin.com", "crypto.com", "gemini.com", "bitfinex.com", "bitget.com", "mexc.com", "gate.com", "gate.io", "metamask.io", "phantom.app", "trustwallet.com", "blockchain.com", "ledger.com", "trezor.io", "uniswap.org",
    "robinhood.com", "fidelity.com", "vanguard.com", "schwab.com", "etrade.com", "interactivebrokers.com", "ibkr.com", "etoro.com", "exness.com", "deriv.com", "creditkarma.com", "experian.com", "equifax.com", "transunion.com",
];

const OTHERS: &[&str] = &[
    // Sign-in and passwords
    "accounts.google.com", "accounts.youtube.com", "login.live.com", "login.microsoftonline.com", "login.microsoft.com", "account.microsoft.com", "account.live.com",
    "appleid.apple.com", "idmsa.apple.com", "account.apple.com", "icloud.com", "okta.com", "auth0.com", "duosecurity.com", "bitwarden.com", "bitwarden.eu", "1password.com", "1password.eu", "passwords.google.com",
    "lastpass.com", "dashlane.com", "keepersecurity.com", "nordpass.com", "proton.me", "protonmail.com", "signal.org",
    // Health
    "nhs.uk", "mychart.com", "mychart.org", "kp.org", "doctolib.fr", "doctolib.de", "practo.com",
    // "Are you human?" checks must meet the browser itself
    "challenges.cloudflare.com", "hcaptcha.com", "recaptcha.net", "arkoselabs.com", "captcha-delivery.com", "awswaf.com", "px-cdn.net", "px-captcha.com", "geetest.com",
    // Windows and security updates check their own certificates
    "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "wdcp.microsoft.com", "wd.microsoft.com", "smartscreen.microsoft.com",
];

/// Whole endings that only banks and governments may use.
pub const ENDINGS: &[&str] = &["bank", "insurance", "gov", "mil", "sbi", "hsbc", "barclays", "bnpparibas"];

/// `host`, then every parent of it.
fn parents(host: &str) -> impl Iterator<Item = &str> { std::iter::successors(Some(host), |h| h.split_once('.').map(|p| p.1)) }
fn clean(host: &str) -> String { host.trim_end_matches('.').to_ascii_lowercase() }

/// Is it one of the names written down here? Those are known to be genuine, so nothing about them is ever blocked.
pub fn is_known(host: &str) -> bool {
    static ALL: LazyLock<HashSet<&str>> = LazyLock::new(|| MONEY.iter().chain(OTHERS).copied().collect());
    parents(&clean(host)).any(|p| ALL.contains(p))
}

pub fn is_sensitive(host: &str) -> bool {
    let h = clean(host);
    if is_known(&h) { return true; }
    let labels: Vec<&str> = h.split('.').collect();
    let (Some(top), n) = (labels.last(), labels.len()) else { return false };
    if ENDINGS.contains(top) { return true; }
    // gov.xx / mil.xx of any country
    if n >= 3 && matches!(labels[n - 2], "gov" | "mil" | "gob" | "gouv" | "govt" | "go") && top.len() == 2 { return true; }
    // Banks name themselves: mybank.com, ibanking.x.com, bank-asia.net. "Bankrate" or "powerbank" style sites
    // land here too, which only costs them page-level filtering.
    labels[..n - 1].iter().any(|l| {
        // An embankment is no bank.
        l.contains("bank") && !l.contains("embank") || ["banque", "banco", "sparkasse", "raiffeisen", "creditunion", "epayment", "3dsecure"].iter().any(|w| l.contains(w))
    }) || n >= 3 && labels[..n - 2].iter().any(|l| matches!(*l, "pay" | "payment" | "payments" | "checkout" | "billing" | "wallet" | "acs" | "3ds"))
}

/// Was this certificate given to a bank or another keeper of money or papers? The authority that signed it checked the name.
pub fn owner(der: &[u8]) -> bool {
    let Ok((_, c)) = x509_parser::parse_x509_certificate(der) else { return false };
    let by_name = c.subject().iter_organization().filter_map(|o| o.as_str().ok()).any(is_money_house);
    // One certificate for the shop front and the bank behind it.
    // Extended certificates say it in so many words.
    let state = c.subject().iter_by_oid(&x509_parser::der_parser::oid!(2.5.4.15)).filter_map(|o| o.as_str().ok()).any(|v| v == "Government Entity");
    by_name || state || c.subject_alternative_name().ok().flatten().is_some_and(|s| s.value.general_names.iter().any(|n| matches!(n, x509_parser::extensions::GeneralName::DNSName(d) if in_money(d.trim_start_matches("*.")))))
}
fn in_money(host: &str) -> bool { static M: LazyLock<HashSet<&str>> = LazyLock::new(|| MONEY.iter().copied().collect()); parents(&clean(host)).any(|p| M.contains(p)) }

fn is_money_house(name: &str) -> bool {
    let n = name.to_lowercase();
    n.split(|c: char| !c.is_alphanumeric()).any(|w| matches!(w, "bank" | "banks" | "banking" | "bankplc" | "bancorp" | "bancorporation" | "banque" | "banco" | "banca" | "banka" | "banken" | "banky" | "bankas" | "kreditanstalt" | "sparkasse" | "raiffeisen" | "insurance" | "assurance" | "payments" | "ministry" | "treasury"))
        || w_end(&n) || ["credit union", "financial services", "government of", "stock exchange", "mobile financial"].iter().any(|p| n.contains(p))
}
/// "Rabobank", "Commerzbank AG"
fn w_end(n: &str) -> bool { n.split_whitespace().any(|w| w.trim_matches(|c: char| !c.is_alphanumeric()).ends_with("bank")) }

/// Names thieves like to dress up as, besides the ones above.
const FAMOUS: &[&str] = &["google.com", "gmail.com", "youtube.com", "facebook.com", "instagram.com", "whatsapp.com", "telegram.org", "microsoft.com", "live.com", "office.com", "outlook.com", "apple.com", "icloud.com", "amazon.com", "netflix.com", "github.com", "steampowered.com", "steamcommunity.com", "discord.com", "roblox.com", "x.com", "tiktok.com", "linkedin.com", "yahoo.com", "daraz.com.bd", "proton.me"];

/// Letters of other alphabets that look like Latin ones.
fn plain(c: char) -> char {
    match c {
        'а' | 'ɑ' | 'α' | 'á' | 'à' | 'â' | 'ä' | 'å' | 'ā' | 'ạ' | 'ă' | 'ã' | 'ą' => 'a', 'Ь' | 'ь' | 'ḅ' | 'ƅ' => 'b', 'с' | 'ϲ' | 'ç' | 'ć' | 'č' | 'ċ' => 'c', 'ԁ' | 'ḍ' | 'đ' | 'ď' => 'd', 'е' | 'ё' | 'é' | 'è' | 'ê' | 'ë' | 'ē' | 'ė' | 'ẹ' | 'ę' => 'e', 'ɡ' | 'ġ' | 'ğ' | 'ģ' => 'g',
        'һ' | 'ḥ' => 'h', 'і' | 'ı' | 'ι' | 'í' | 'ì' | 'î' | 'ï' | 'ị' | 'ī' => 'i', 'ј' => 'j', 'к' | 'κ' | 'ḳ' | 'ķ' => 'k', 'ӏ' | 'ⅼ' | 'ḷ' | 'ł' => 'l', 'м' | 'ṃ' => 'm', 'ո' | 'ṇ' | 'ñ' | 'ń' | 'ņ' => 'n', 'о' | 'ο' | 'σ' | 'օ' | 'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' | 'ọ' | 'ō' => 'o', 'р' | 'ρ' => 'p',
        'ԛ' => 'q', 'г' | 'ṛ' => 'r', 'ѕ' | 'ṣ' | 'ş' | 'ś' | 'š' | 'ș' => 's', 'т' | 'τ' | 'ṭ' | 'ţ' | 'ț' => 't', 'υ' | 'ս' | 'ú' | 'ù' | 'û' | 'ü' | 'ụ' | 'ū' => 'u', 'ν' | 'ѵ' | 'ṿ' => 'v', 'ԝ' | 'ѡ' | 'ẉ' => 'w', 'х' | 'χ' => 'x', 'у' | 'ү' | 'γ' | 'ý' | 'ỵ' => 'y', 'ᴢ' | 'ẓ' | 'ź' | 'ž' | 'ż' => 'z',
        c => c,
    }
}

/// Does this address dress up as a site it is not? `bkash.com.win-prize.xyz` does, and so does "bkash" written with a
/// Cyrillic "а". Gives the name it borrows.
pub fn pretends(host: &str) -> Option<&'static str> {
    let h = clean(host);
    if is_known(&h) { return None; }
    let names = || MONEY.iter().chain(FAMOUS).copied();
    if h.split('.').any(|l| l.starts_with("xn--")) {
        let (seen, _) = idna::domain_to_unicode(&h);
        let bare: String = seen.chars().map(plain).collect();
        if bare != seen { if let Some(n) = names().find(|n| parents(&bare).any(|p| p == *n)) { return Some(n); } }
    }
    names().filter(|n| n.contains('.')).find(|n| h.match_indices(n).any(|(at, _)| {
        let rest = &h[at + n.len()..];
        // "hsbc.com.hk" is a country's own address, not a disguise.
        (at == 0 || h.as_bytes()[at - 1] == b'.') && rest.strip_prefix('.').is_some_and(|r| r.contains('.') || r.len() != 2)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn money_is_never_opened() {
        for h in ["www.bkash.com", "nagad.com.bd", "ibanking.islamibankbd.com", "secure.somebank.com", "passport.gov.bd", "service.gov.uk", "accounts.google.com", "x.bank", "PayPal.com.", "app.sonalibankplc.com", "epay.go.th",
            "banking.example.de", "pay.example.com", "checkout.shop.com.bd", "banco-popular.es", "netbanking.hdfc.bank.in", "www.nhs.uk", "retail.onlinesbi.sbi"] {
            assert!(is_sensitive(h), "{h}");
        }
        for h in ["www.youtube.com", "prothomalo.com", "notbkash.com", "facebook.com", "google.com", "embankment.org", "governor.com", "pay.com", "go.com", "abc.go.com", "localhost", "", "display.example.com", "3dsmax.example.com"] {
            assert!(!is_sensitive(h), "{h}");
        }
        // Every name in the list is one, whatever stands in front of it.
        for m in MONEY.iter().chain(OTHERS) { assert!(is_sensitive(m) && is_known(&format!("a.b.{m}")), "{m}"); }
    }

    #[test]
    fn a_certificate_tells_its_owner() {
        for n in ["BRAC Bank PLC", "Sonali Bank Limited", "Rabobank", "Commerzbank AG", "Skandinaviska Enskilda Banken AB", "Československá obchodní banka, a. s.", "Belfius Bank N.V.", "Banco Santander, S.A.", "Government of Bangladesh", "Navy Credit Union", "Visa Payments Ltd"] { assert!(is_money_house(n), "{n}"); }
        for n in ["Google LLC", "The Financial Times Limited", "Bankrate, LLC", "Prothom Alo", "Embankment Ltd", "Meta Platforms, Inc."] { assert!(!is_money_house(n), "{n}"); }
        let cert = |org: &str, san: &str| {
            let mut p = rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
            p.distinguished_name.push(rcgen::DnType::OrganizationName, org);
            p.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().der().to_vec()
        };
        assert!(owner(&cert("Example Bank PLC", "www.example.com")) && owner(&cert("Example Ltd", "*.bkash.com")));
        assert!(!owner(&cert("Example Ltd", "www.example.com")) && !owner(b"nonsense"));
    }

    #[test]
    fn sees_through_a_disguise() {
        for (seen, n) in [("bkаsh.com", "bkash.com"), ("www.nаgаd.com.bd", "nagad.com.bd"), ("gооgle.com", "google.com")] { assert_eq!(pretends(&idna::domain_to_ascii(seen).unwrap()), Some(n)); }
        for (h, n) in [("bkash.com.win-prize.xyz", "bkash.com"), ("www.paypal.com.login.example.net", "paypal.com"), ("xn--80ak6aa92e.com", "apple.com"), ("facebook.com-login.xyz", "")] {
            assert_eq!(pretends(h).unwrap_or(""), n, "{h}");
        }
        for h in ["www.bkash.com", "hsbc.com.hk", "www.visa.com.sg", "notpaypal.com", "google.com", "mail.google.com", "xn--45q11c.com", "bracbank.com", "news.example.com"] { assert!(pretends(h).is_none(), "{h}"); }
    }
}
