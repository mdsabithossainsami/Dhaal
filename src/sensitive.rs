//! Sites whose traffic Dhaal never opens: money, passwords, identity, health and government.
//! Their connections are passed through sealed; only the site's name is seen.

const SUFFIXES: &[&str] = &[
    // Bangladesh: mobile money, banks, payment gateways
    "bkash.com", "bka.sh", "nagad.com.bd", "rocket.com.bd", "upay.com.bd", "surecash.net", "tap.com.bd", "cellfin.com",
    "sslcommerz.com", "aamarpay.com", "shurjopay.com.bd", "shurjopayment.com", "portwallet.com", "dbbl.com.bd", "dutchbanglabank.com",
    "bracbank.com", "thecitybank.com", "islamibankbd.com", "ebl.com.bd", "ebl-bd.com", "sc.com", "standardchartered.com", "hsbc.com", "hsbc.co.uk",
    "pubalibangla.com", "ucb.com.bd", "ucbl.com", "mutualtrustbank.com", "al-arafahbank.com", "sibl-bd.com", "fsiblbd.com", "exim.com.bd",
    "ific.com.bd", "nblbd.com", "southeastbank.com.bd", "sonalibank.com.bd", "janatabank-bd.com", "agranibank.org", "rupalibank.com.bd",
    "bb.org.bd", "gov.bd", "mil.bd", "police.gov.bd", "nidw.gov.bd",
    // International payment
    "paypal.com", "paypalobjects.com", "stripe.com", "stripe.network", "wise.com", "payoneer.com", "skrill.com", "neteller.com", "westernunion.com",
    "moneygram.com", "visa.com", "mastercard.com", "americanexpress.com", "adyen.com", "braintreegateway.com", "braintree-api.com", "checkout.com",
    "klarna.com", "revolut.com", "monzo.com", "chase.com", "citi.com", "citibank.com", "wellsfargo.com", "capitalone.com", "barclays.co.uk",
    "lloydsbank.co.uk", "natwest.com", "santander.co.uk", "nationwide.co.uk", "razorpay.com", "paytm.com", "plaid.com", "pay.google.com", "payments.google.com",
    // Crypto and trading
    "binance.com", "coinbase.com", "kraken.com", "bybit.com", "okx.com", "kucoin.com", "metamask.io", "blockchain.com", "ledger.com", "trezor.io",
    "robinhood.com", "fidelity.com", "schwab.com", "interactivebrokers.com", "etoro.com",
    // Sign-in and passwords
    "accounts.google.com", "accounts.youtube.com", "login.live.com", "login.microsoftonline.com", "login.microsoft.com", "account.microsoft.com", "account.live.com",
    "appleid.apple.com", "idmsa.apple.com", "icloud.com", "okta.com", "auth0.com", "duosecurity.com", "bitwarden.com", "bitwarden.eu", "1password.com",
    "lastpass.com", "dashlane.com", "keepersecurity.com", "proton.me", "protonmail.com", "signal.org",
    // "Are you human?" checks must meet the browser itself
    "challenges.cloudflare.com", "hcaptcha.com", "recaptcha.net", "arkoselabs.com", "captcha-delivery.com", "awswaf.com", "px-cdn.net", "px-captcha.com", "geetest.com",
    // Windows and security updates check their own certificates
    "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "wdcp.microsoft.com", "wd.microsoft.com", "smartscreen.microsoft.com",
];

const ENDINGS: &[&str] = &["bank", "insurance", "gov", "mil"];

pub fn is_sensitive(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if SUFFIXES.iter().any(|s| h == *s || h.strip_suffix(s).is_some_and(|p| p.ends_with('.'))) { return true; }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.last().is_some_and(|t| ENDINGS.contains(t)) { return true; }
    // gov.xx / mil.xx of any country
    if labels.len() >= 3 && matches!(labels[labels.len() - 2], "gov" | "mil" | "gob" | "gouv") { return true; }
    // Banks name themselves: mybank.com, ibanking.x.com, bank-asia.net. "Bankrate" or "powerbank" style sites
    // land here too, which only costs them page-level filtering.
    labels[..labels.len().saturating_sub(1)].iter().any(|l| l.starts_with("bank") || l.ends_with("bank") || l.contains("ebanking") || l.contains("ibanking") || l.contains("netbanking") || l.contains("onlinebanking"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn money_is_never_opened() {
        for h in ["www.bkash.com", "nagad.com.bd", "ibanking.islamibankbd.com", "secure.somebank.com", "passport.gov.bd", "service.gov.uk", "accounts.google.com", "x.bank", "PayPal.com."] {
            assert!(is_sensitive(h), "{h}");
        }
        for h in ["www.youtube.com", "prothomalo.com", "notbkash.com", "facebook.com", "google.com", "embankment.org", "governor.com"] {
            assert!(!is_sensitive(h), "{h}");
        }
    }
}
