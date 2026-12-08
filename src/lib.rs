//! Sign [CyberSource Secure Acceptance Hosted Checkout][docs] requests and verify the
//! signed replies.
//!
//! Secure Acceptance sends the customer to a CyberSource-hosted payment page. Your server
//! builds a form whose fields are signed with HMAC-SHA256, the browser posts it to
//! CyberSource, and CyberSource posts a signed reply back to your receipt URL. This crate
//! does both halves. It has no HTTP client and no web framework dependency, so it works
//! with Axum, Actix, Loco, Rocket or anything else.
//!
//! **Every field you pass is signed by default**, so the customer can't change the amount,
//! currency or reference number in the browser.
//!
//! ```
//! use cybersource_secure_acceptance::{Environment, SecureAcceptance};
//!
//! let sa = SecureAcceptance::new("profile-id", "access-key", "secret-key", Environment::Sandbox);
//!
//! // 1. Build the signed form and send it to the browser.
//! let fields = sa.fields([
//!     ("transaction_type", "sale"),
//!     ("reference_number", "ORDER-1001"),
//!     ("amount", "49.99"),
//!     ("currency", "USD"),
//! ])?;
//! let html = sa.redirect_html(&fields); // auto-submitting form to sa.endpoint()
//!
//! // 2. On your receipt URL, verify what CyberSource posts back.
//! # let posted = fields.clone().into_vec();
//! match sa.response(posted) {
//!     Ok(reply) if reply.accepted() => { /* compare reply.amount() with your order, mark it paid once */ }
//!     Ok(reply) => { /* declined, cancelled or review: reply.decision() */ }
//!     Err(err) => { /* forged or expired: reject with 403 */ }
//! }
//! # Ok::<(), cybersource_secure_acceptance::Error>(())
//! ```
//!
//! [docs]: https://developer.cybersource.com/docs/cybs/en-us/sa/developer/all/sa-hosted/secure-acceptance.html

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

type HmacSha256 = Hmac<Sha256>;

/// Fields CyberSource requires in every request.
pub const REQUIRED_FIELDS: [&str; 4] =
    ["transaction_type", "reference_number", "amount", "currency"];

/// Allowed difference, in seconds, between CyberSource's clock and yours when checking reply age.
pub const CLOCK_SKEW_SECONDS: i64 = 300;

const DATE_FORMAT: &[time::format_description::BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");

/// Which CyberSource environment to post the form to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    /// `https://testsecureacceptance.cybersource.com/pay`
    Sandbox,
    /// `https://secureacceptance.cybersource.com/pay`
    Production,
}

impl Environment {
    /// The Hosted Checkout payment URL for this environment.
    pub fn endpoint(self) -> &'static str {
        match self {
            Environment::Sandbox => "https://testsecureacceptance.cybersource.com/pay",
            Environment::Production => "https://secureacceptance.cybersource.com/pay",
        }
    }
}

/// Errors returned by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// One or more of [`REQUIRED_FIELDS`] is missing or empty.
    MissingFields(Vec<String>),
    /// The reply's signature is missing or doesn't match.
    InvalidSignature,
    /// The reply is correctly signed but older than the configured maximum age.
    ExpiredReply,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MissingFields(names) => write!(
                f,
                "missing Secure Acceptance field(s): {}",
                names.join(", ")
            ),
            Error::InvalidSignature => f.write_str("Secure Acceptance signature is invalid"),
            Error::ExpiredReply => {
                f.write_str("Secure Acceptance reply is older than the allowed maximum age")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Signs Secure Acceptance requests and verifies replies for one profile.
#[derive(Clone)]
pub struct SecureAcceptance {
    profile_id: String,
    access_key: String,
    secret_key: String,
    endpoint: String,
    locale: String,
    max_reply_age: Option<i64>,
}

impl fmt::Debug for SecureAcceptance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureAcceptance")
            .field("profile_id", &self.profile_id)
            .field("access_key", &self.access_key)
            .field("secret_key", &"[redacted]")
            .field("endpoint", &self.endpoint)
            .field("locale", &self.locale)
            .field("max_reply_age", &self.max_reply_age)
            .finish()
    }
}

impl SecureAcceptance {
    /// Credentials from Business Center → Payment Configuration → Secure Acceptance Settings.
    pub fn new(
        profile_id: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        environment: Environment,
    ) -> Self {
        Self {
            profile_id: profile_id.into(),
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            endpoint: environment.endpoint().to_owned(),
            locale: "en".to_owned(),
            max_reply_age: None,
        }
    }

    /// Post to a different URL, e.g. a regional endpoint.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Language of the hosted page (default `en`).
    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = locale.into();
        self
    }

    /// Reject signed replies whose `signed_date_time` is older than `seconds`.
    ///
    /// Off by default. CyberSource's docs don't say whether the reply's `signed_date_time`
    /// is the time of the reply or of the original request, so test a full (and a slow)
    /// checkout on your profile before turning this on. Processing each order only once is
    /// the main protection against a resent reply either way.
    pub fn with_max_reply_age(mut self, seconds: u64) -> Self {
        self.max_reply_age = Some(i64::try_from(seconds).unwrap_or(i64::MAX));
        self
    }

    /// The URL the form posts to.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Build the complete, signed set of form fields. Every field is signed.
    ///
    /// Adds `access_key`, `profile_id`, `transaction_uuid`, `signed_date_time` and `locale`
    /// (your values win if you pass them), then `unsigned_field_names`,
    /// `signed_field_names` and `signature`. Any `signature`, `signed_field_names` or
    /// `unsigned_field_names` you pass is ignored.
    pub fn fields<I, K, V>(&self, params: I) -> Result<Fields, Error>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.fields_with_unsigned(params, &[])
    }

    /// Like [`fields`](Self::fields), but leaves the named fields unsigned so the browser can
    /// fill them in (e.g. card fields in Silent Order POST). Leave this alone unless you
    /// know you need it.
    pub fn fields_with_unsigned<I, K, V>(
        &self,
        params: I,
        unsigned: &[&str],
    ) -> Result<Fields, Error>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut fields = Fields(vec![
            ("access_key".into(), self.access_key.clone()),
            ("profile_id".into(), self.profile_id.clone()),
            ("transaction_uuid".into(), uuid::Uuid::new_v4().to_string()),
            (
                "signed_date_time".into(),
                format_date(OffsetDateTime::now_utc()),
            ),
            ("locale".into(), self.locale.clone()),
        ]);
        for (key, value) in params {
            fields.set(key.into(), value.into());
        }
        for reserved in ["signature", "signed_field_names", "unsigned_field_names"] {
            fields.remove(reserved);
        }

        let missing: Vec<String> = REQUIRED_FIELDS
            .iter()
            .filter(|name| fields.get(name).is_none_or(str::is_empty))
            .map(|name| (*name).to_owned())
            .collect();
        if !missing.is_empty() {
            return Err(Error::MissingFields(missing));
        }

        let mut unsigned_names: Vec<&str> = Vec::new();
        for name in unsigned {
            if !unsigned_names.contains(name) {
                unsigned_names.push(name);
            }
        }
        let (unsigned_values, mut signed): (Vec<_>, Vec<_>) = fields
            .0
            .into_iter()
            .partition(|(key, _)| unsigned_names.contains(&key.as_str()));

        signed.push(("unsigned_field_names".into(), unsigned_names.join(",")));
        signed.push(("signed_field_names".into(), String::new()));
        let names = signed
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>()
            .join(",");
        signed.last_mut().expect("just pushed").1 = names;

        let mut signed = Fields(signed);
        let signature = self.sign(&signed);
        signed.0.push(("signature".into(), signature));
        signed.0.extend(unsigned_values);
        Ok(signed)
    }

    /// HMAC-SHA256 over `name=value` pairs joined by commas, in `signed_field_names` order,
    /// base64-encoded. Missing fields sign as empty values.
    pub fn sign(&self, fields: &Fields) -> String {
        sign_with(&self.secret_key, |name| fields.get(name))
    }

    /// Check the signature on a POST from CyberSource (receipt, cancel or notification URL).
    ///
    /// Accepts any `(name, value)` pairs, e.g. a parsed form body. If a name repeats, the last
    /// value wins. Returns `false` if the signature or `signed_field_names` is missing, if a
    /// field named there is missing, or if the signature doesn't match. The comparison is
    /// constant-time.
    pub fn verify<I, K, V>(&self, payload: I) -> bool
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.verify_map(&collect(payload))
    }

    /// Whether a reply is recent enough. Always `true` unless
    /// [`with_max_reply_age`](Self::with_max_reply_age) is set; then `signed_date_time` must
    /// be one of the signed fields and no older than that, with [`CLOCK_SKEW_SECONDS`] of
    /// tolerance for a clock that runs ahead.
    pub fn is_fresh<I, K, V>(&self, payload: I) -> bool
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.is_fresh_at(&collect(payload), OffsetDateTime::now_utc())
    }

    /// [`is_fresh`](Self::is_fresh) at a given time, for tests.
    pub fn is_fresh_at(&self, payload: &HashMap<String, String>, now: OffsetDateTime) -> bool {
        let Some(max_age) = self.max_reply_age else {
            return true;
        };
        let signed = payload
            .get("signed_field_names")
            .map(String::as_str)
            .unwrap_or_default();
        if !signed.split(',').any(|name| name == "signed_date_time") {
            return false;
        }
        let Some(signed_at) = payload
            .get("signed_date_time")
            .and_then(|value| parse_date(value))
        else {
            return false;
        };
        let age = (now - signed_at).whole_seconds();
        age <= max_age && age >= -CLOCK_SKEW_SECONDS
    }

    /// Verify a reply and return its signed fields.
    ///
    /// Fails with [`Error::InvalidSignature`] if the signature doesn't match, or
    /// [`Error::ExpiredReply`] if a maximum age is set and the reply is too old. Fields that
    /// weren't signed are dropped, so nothing in the result can have been added by someone
    /// else.
    pub fn response<I, K, V>(&self, payload: I) -> Result<Reply, Error>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let map = collect(payload);
        if !self.verify_map(&map) {
            return Err(Error::InvalidSignature);
        }
        if !self.is_fresh_at(&map, OffsetDateTime::now_utc()) {
            return Err(Error::ExpiredReply);
        }
        let signed_names: Vec<&str> = map["signed_field_names"].split(',').collect();
        let fields = map
            .iter()
            .filter(|(key, _)| signed_names.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Ok(Reply { fields })
    }

    /// A complete HTML page with an auto-submitting form that posts `fields` to
    /// [`endpoint`](Self::endpoint). Names and values are HTML-escaped. Includes a submit
    /// button for browsers without JavaScript.
    pub fn redirect_html(&self, fields: &Fields) -> String {
        let mut inputs = String::new();
        for (name, value) in fields.iter() {
            inputs.push_str(&format!(
                "        <input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
                escape_html(name),
                escape_html(value)
            ));
        }
        format!(
            "<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\">\n    <meta name=\"robots\" content=\"noindex\">\n    <title>Redirecting to payment…</title>\n</head>\n<body>\n    <form id=\"cybersource-secure-acceptance\" action=\"{}\" method=\"post\">\n{}        <noscript><button type=\"submit\">Continue to payment</button></noscript>\n    </form>\n    <script>document.getElementById('cybersource-secure-acceptance').submit();</script>\n</body>\n</html>\n",
            escape_html(&self.endpoint),
            inputs
        )
    }

    fn verify_map(&self, payload: &HashMap<String, String>) -> bool {
        if self.secret_key.is_empty() {
            return false;
        }
        let (Some(signature), Some(names)) =
            (payload.get("signature"), payload.get("signed_field_names"))
        else {
            return false;
        };
        if names.is_empty() || !names.split(',').all(|name| payload.contains_key(name)) {
            return false;
        }
        let expected = sign_with(&self.secret_key, |name| {
            payload.get(name).map(String::as_str)
        });
        expected.as_bytes().ct_eq(signature.as_bytes()).into()
    }
}

/// Ordered form fields. Order matters: it's the order of `signed_field_names`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fields(Vec<(String, String)>);

impl Fields {
    /// The value of a field, if present.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Iterate over `(name, value)` pairs in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }

    /// Number of fields.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no fields.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The fields as `(name, value)` pairs, e.g. to render your own form.
    pub fn into_vec(self) -> Vec<(String, String)> {
        self.0
    }

    fn set(&mut self, key: String, value: String) {
        match self.0.iter_mut().find(|(existing, _)| *existing == key) {
            Some(slot) => slot.1 = value,
            None => self.0.push((key, value)),
        }
    }

    fn remove(&mut self, key: &str) {
        self.0.retain(|(existing, _)| existing != key);
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for Fields {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut fields = Fields::default();
        for (key, value) in iter {
            fields.set(key.into(), value.into());
        }
        fields
    }
}

impl IntoIterator for Fields {
    type Item = (String, String);
    type IntoIter = std::vec::IntoIter<(String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// A verified Secure Acceptance reply. Only signed fields are kept.
///
/// Always compare [`amount`](Self::amount) and [`currency`](Self::currency) with your own
/// order before fulfilling it, and process each order only once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    fields: HashMap<String, String>,
}

impl Reply {
    /// `ACCEPT`, `REVIEW`, `DECLINE`, `ERROR` or `CANCEL`.
    pub fn decision(&self) -> Option<&str> {
        self.get("decision")
    }

    /// The decision is `ACCEPT`.
    pub fn accepted(&self) -> bool {
        self.decision() == Some("ACCEPT")
    }

    /// The decision is `REVIEW`: money may be held, but review before fulfilling.
    pub fn requires_review(&self) -> bool {
        self.decision() == Some("REVIEW")
    }

    /// The decision is `CANCEL`: the customer cancelled on the hosted page.
    pub fn cancelled(&self) -> bool {
        self.decision() == Some("CANCEL")
    }

    /// CyberSource reason code, e.g. `100` for success.
    pub fn reason_code(&self) -> Option<&str> {
        self.get("reason_code")
    }

    /// Human-readable message.
    pub fn message(&self) -> Option<&str> {
        self.get("message")
    }

    /// CyberSource transaction id.
    pub fn transaction_id(&self) -> Option<&str> {
        self.get("transaction_id")
    }

    /// The `reference_number` you sent (your order id).
    pub fn reference_number(&self) -> Option<&str> {
        self.get("req_reference_number")
    }

    /// The authorized amount (`auth_amount`), falling back to the requested `req_amount`.
    pub fn amount(&self) -> Option<&str> {
        self.get("auth_amount").or_else(|| self.get("req_amount"))
    }

    /// The requested currency.
    pub fn currency(&self) -> Option<&str> {
        self.get("req_currency")
    }

    /// The payment token, when the profile creates one.
    pub fn payment_token(&self) -> Option<&str> {
        self.get("payment_token")
            .or_else(|| self.get("req_payment_token"))
    }

    /// Any signed field.
    pub fn get(&self, field: &str) -> Option<&str> {
        self.fields.get(field).map(String::as_str)
    }

    /// All signed fields.
    pub fn fields(&self) -> &HashMap<String, String> {
        &self.fields
    }
}

fn sign_with<'a>(secret: &str, lookup: impl Fn(&str) -> Option<&'a str>) -> String {
    let names = lookup("signed_field_names").unwrap_or_default();
    let data = names
        .split(',')
        .map(|name| format!("{name}={}", lookup(name).unwrap_or_default()))
        .collect::<Vec<_>>()
        .join(",");
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(data.as_bytes());
    BASE64.encode(mac.finalize().into_bytes())
}

fn collect<I, K, V>(payload: I) -> HashMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    payload
        .into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect()
}

fn format_date(at: OffsetDateTime) -> String {
    at.format(DATE_FORMAT)
        .expect("fixed format is valid for any UTC date")
}

fn parse_date(value: &str) -> Option<OffsetDateTime> {
    PrimitiveDateTime::parse(value, DATE_FORMAT)
        .ok()
        .map(PrimitiveDateTime::assume_utc)
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
