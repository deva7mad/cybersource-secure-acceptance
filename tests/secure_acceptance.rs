use std::collections::HashMap;

use cybersource_secure_acceptance::{
    CLOCK_SKEW_SECONDS, Environment, Error, Fields, SecureAcceptance,
};
use time::macros::datetime;

const SECRET: &str = "sa-secret-key";

fn sa() -> SecureAcceptance {
    SecureAcceptance::new("PROFILE-1", "ACCESS-1", SECRET, Environment::Sandbox)
}

fn params() -> Vec<(&'static str, &'static str)> {
    vec![
        ("transaction_type", "sale"),
        ("reference_number", "ORDER-1001"),
        ("amount", "49.99"),
        ("currency", "USD"),
        ("bill_to_email", "jane@example.com"),
    ]
}

/// A reply signed by the PHP package (laravel-cybersource 2.1.1, `SecureAcceptance::sign`).
fn php_reply() -> Vec<(&'static str, &'static str)> {
    vec![
        ("decision", "ACCEPT"),
        ("reason_code", "100"),
        ("transaction_id", "7000000000000000000000"),
        ("req_reference_number", "ORDER-1001"),
        ("req_amount", "49.99"),
        ("req_currency", "USD"),
        ("auth_amount", "49.99"),
        ("signed_date_time", "2026-12-08T10:00:00Z"),
        ("message", "Request was processed successfully."),
        (
            "signed_field_names",
            "decision,reason_code,transaction_id,req_reference_number,req_amount,req_currency,auth_amount,signed_date_time,message,signed_field_names",
        ),
        ("signature", "WGEJE+Udkx2pjuDQUKStx58NGNvz4/V7g3V4meE4SGo="),
    ]
}

/// A full request built by the PHP package's `SecureAcceptance::fields()`.
fn php_request() -> Vec<(&'static str, &'static str)> {
    vec![
        ("access_key", "ACCESS-1"),
        ("profile_id", "PROFILE-1"),
        ("transaction_uuid", "25e18c92-41ac-42b8-8062-4d87024f7df7"),
        ("signed_date_time", "2026-12-08T07:19:48Z"),
        ("locale", "en"),
        ("transaction_type", "sale"),
        ("reference_number", "ORDER-1001"),
        ("amount", "49.99"),
        ("currency", "USD"),
        ("bill_to_forename", "Zoë \"Z\" <O'Brien> & co, ltd"),
        ("bill_to_email", "zoe@example.com"),
        ("unsigned_field_names", ""),
        (
            "signed_field_names",
            "access_key,profile_id,transaction_uuid,signed_date_time,locale,transaction_type,reference_number,amount,currency,bill_to_forename,bill_to_email,unsigned_field_names,signed_field_names",
        ),
        ("signature", "YLuTjWJgAOKLh+y+q7RRj7iYaOjaux/m8cYSmw+s9eI="),
    ]
}

fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn set(pairs: &mut Vec<(&'static str, &'static str)>, key: &str, value: &'static str) {
    pairs
        .iter_mut()
        .find(|(k, _)| *k == key)
        .expect("field exists")
        .1 = value;
}

// ---- Interop with the PHP implementation --------------------------------------------------

#[test]
fn signs_exactly_like_the_php_package() {
    let reply: Fields = php_reply()
        .into_iter()
        .filter(|(k, _)| *k != "signature")
        .collect();
    assert_eq!(
        sa().sign(&reply),
        "WGEJE+Udkx2pjuDQUKStx58NGNvz4/V7g3V4meE4SGo="
    );

    let request: Fields = php_request()
        .into_iter()
        .filter(|(k, _)| *k != "signature")
        .collect();
    assert_eq!(
        sa().sign(&request),
        "YLuTjWJgAOKLh+y+q7RRj7iYaOjaux/m8cYSmw+s9eI="
    );
}

#[test]
fn verifies_what_the_php_package_signed() {
    assert!(sa().verify(php_reply()));
    assert!(
        sa().verify(php_request()),
        "unicode and HTML characters sign identically"
    );
}

// ---- Building requests --------------------------------------------------------------------

#[test]
fn signs_every_field_including_the_amount() {
    let fields = sa().fields(params()).unwrap();

    assert_eq!(fields.get("access_key"), Some("ACCESS-1"));
    assert_eq!(fields.get("profile_id"), Some("PROFILE-1"));
    assert_eq!(fields.get("locale"), Some("en"));
    assert_eq!(fields.get("unsigned_field_names"), Some(""));
    assert_eq!(fields.get("transaction_uuid").unwrap().len(), 36);
    let date = fields.get("signed_date_time").unwrap();
    assert!(
        date.len() == 20 && date.ends_with('Z') && &date[10..11] == "T",
        "{date}"
    );

    let signed: Vec<&str> = fields
        .get("signed_field_names")
        .unwrap()
        .split(',')
        .collect();
    for (name, _) in params() {
        assert!(signed.contains(&name), "{name} must be signed");
    }
    assert!(signed.contains(&"signed_field_names"));
    assert!(!signed.contains(&"signature"));
    assert!(sa().verify(fields));
}

#[test]
fn field_order_matches_the_php_package() {
    let fields = sa().fields(params()).unwrap();
    let names: Vec<&str> = fields.iter().map(|(k, _)| k).collect();
    assert_eq!(
        names,
        [
            "access_key",
            "profile_id",
            "transaction_uuid",
            "signed_date_time",
            "locale",
            "transaction_type",
            "reference_number",
            "amount",
            "currency",
            "bill_to_email",
            "unsigned_field_names",
            "signed_field_names",
            "signature",
        ]
    );
}

#[test]
fn each_request_gets_a_new_transaction_uuid() {
    let a = sa().fields(params()).unwrap();
    let b = sa().fields(params()).unwrap();
    assert_ne!(a.get("transaction_uuid"), b.get("transaction_uuid"));
}

#[test]
fn tampering_with_the_amount_breaks_the_signature() {
    let mut fields = sa().fields(params()).unwrap().into_vec();
    fields.iter_mut().find(|(k, _)| k == "amount").unwrap().1 = "0.01".into();
    assert!(!sa().verify(fields));
}

#[test]
fn caller_cannot_override_signature_fields() {
    let mut p = params();
    p.push(("signature", "x"));
    p.push(("signed_field_names", "amount"));
    p.push(("unsigned_field_names", "amount"));
    let fields = sa().fields(p).unwrap();

    assert_ne!(fields.get("signature"), Some("x"));
    assert_eq!(fields.get("unsigned_field_names"), Some(""));
    assert!(fields.get("signed_field_names").unwrap().contains("amount"));
}

#[test]
fn caller_values_replace_defaults_in_place() {
    let mut p = params();
    p.push(("locale", "ar-xn"));
    let fields = sa().fields(p).unwrap();
    assert_eq!(fields.get("locale"), Some("ar-xn"));
    assert_eq!(fields.iter().position(|(k, _)| k == "locale"), Some(4));
}

#[test]
fn unsigned_fields_are_listed_but_not_signed() {
    let mut p = params();
    p.push(("card_type", "001"));
    let fields = sa()
        .fields_with_unsigned(p, &["card_type", "card_number", "card_type"])
        .unwrap();

    assert_eq!(
        fields.get("unsigned_field_names"),
        Some("card_type,card_number")
    );
    assert_eq!(fields.get("card_type"), Some("001"));
    assert!(
        !fields
            .get("signed_field_names")
            .unwrap()
            .contains("card_type")
    );

    let mut tampered = fields.into_vec();
    tampered
        .iter_mut()
        .find(|(k, _)| k == "card_type")
        .unwrap()
        .1 = "002".into();
    assert!(sa().verify(tampered), "unsigned fields may change");
}

#[test]
fn requires_the_core_fields() {
    let p: Vec<_> = params()
        .into_iter()
        .filter(|(k, _)| *k != "amount")
        .collect();
    assert_eq!(
        sa().fields(p),
        Err(Error::MissingFields(vec!["amount".into()]))
    );

    let mut empty = params();
    set(&mut empty, "currency", "");
    assert_eq!(
        sa().fields(empty),
        Err(Error::MissingFields(vec!["currency".into()]))
    );
}

#[test]
fn endpoints() {
    assert_eq!(
        sa().endpoint(),
        "https://testsecureacceptance.cybersource.com/pay"
    );
    let prod = SecureAcceptance::new("p", "a", "s", Environment::Production);
    assert_eq!(
        prod.endpoint(),
        "https://secureacceptance.cybersource.com/pay"
    );
    assert_eq!(
        prod.with_endpoint("https://example.test/pay").endpoint(),
        "https://example.test/pay"
    );
}

#[test]
fn redirect_html_posts_escaped_fields() {
    let mut p = params();
    p.push(("bill_to_forename", "\"><script>alert(1)</script>"));
    let html = sa().redirect_html(&sa().fields(p).unwrap());

    assert!(html.contains("action=\"https://testsecureacceptance.cybersource.com/pay\""));
    assert!(html.contains("name=\"amount\" value=\"49.99\""));
    assert!(html.contains("name=\"signature\""));
    assert!(html.contains(".submit()"));
    assert!(!html.contains("<script>alert(1)"));
    assert!(html.contains("&quot;&gt;&lt;script&gt;"));
}

#[test]
fn debug_output_hides_the_secret() {
    assert!(!format!("{:?}", sa()).contains(SECRET));
}

// ---- Verifying replies --------------------------------------------------------------------

#[test]
fn reads_a_verified_reply() {
    let reply = sa().response(php_reply()).unwrap();
    assert!(reply.accepted());
    assert!(!reply.requires_review() && !reply.cancelled());
    assert_eq!(reply.decision(), Some("ACCEPT"));
    assert_eq!(reply.reason_code(), Some("100"));
    assert_eq!(reply.reference_number(), Some("ORDER-1001"));
    assert_eq!(reply.amount(), Some("49.99"));
    assert_eq!(reply.currency(), Some("USD"));
    assert_eq!(reply.transaction_id(), Some("7000000000000000000000"));
    assert_eq!(reply.payment_token(), None);
}

#[test]
fn forged_replies_are_rejected() {
    let mut flipped = php_reply();
    set(&mut flipped, "decision", "DECLINE");
    assert!(!sa().verify(flipped.clone()));
    assert_eq!(sa().response(flipped), Err(Error::InvalidSignature));

    assert!(!sa().verify([("decision", "ACCEPT")]));
    assert!(!sa().verify(Vec::<(String, String)>::new()));

    let missing: Vec<_> = php_reply()
        .into_iter()
        .filter(|(k, _)| *k != "req_amount")
        .collect();
    assert!(
        !sa().verify(missing),
        "a field named in signed_field_names is missing"
    );

    let mut bad_sig = php_reply();
    set(&mut bad_sig, "signature", "not-base64-at-all");
    assert!(!sa().verify(bad_sig));

    let wrong_key = SecureAcceptance::new(
        "PROFILE-1",
        "ACCESS-1",
        "other-secret",
        Environment::Sandbox,
    );
    assert!(!wrong_key.verify(php_reply()));

    let no_key = SecureAcceptance::new("PROFILE-1", "ACCESS-1", "", Environment::Sandbox);
    assert!(!no_key.verify(php_reply()));
}

#[test]
fn unsigned_reply_fields_are_dropped() {
    let mut reply = php_reply();
    reply.push(("injected", "value"));
    assert!(sa().verify(reply.clone()));
    assert_eq!(sa().response(reply).unwrap().get("injected"), None);
}

#[test]
fn last_value_wins_for_repeated_names() {
    let mut reply = php_reply();
    reply.push(("decision", "DECLINE"));
    assert!(
        !sa().verify(reply),
        "a repeated field overrides the signed one, so the signature fails"
    );
}

// ---- Optional reply age check -------------------------------------------------------------

#[test]
fn age_check_is_off_by_default() {
    let mut old = php_reply();
    set(&mut old, "signed_date_time", "2001-01-01T00:00:00Z");
    assert!(sa().is_fresh(old));
}

#[test]
fn age_check_accepts_recent_and_rejects_old_replies() {
    let sa = sa().with_max_reply_age(900);
    let now = datetime!(2026-12-08 10:10:00 UTC);
    let at = |value: &'static str| {
        let mut reply = php_reply();
        set(&mut reply, "signed_date_time", value);
        map(&reply)
    };

    assert!(sa.is_fresh_at(&at("2026-12-08T10:00:00Z"), now));
    assert!(
        sa.is_fresh_at(&at("2026-12-08T09:55:00Z"), now),
        "exactly 900 seconds"
    );
    assert!(!sa.is_fresh_at(&at("2026-12-08T09:54:59Z"), now));
    assert!(
        sa.is_fresh_at(&at("2026-12-08T10:14:00Z"), now),
        "small clock skew is tolerated"
    );
    assert!(
        !sa.is_fresh_at(&at("2026-12-08T10:15:01Z"), now),
        "beyond {CLOCK_SKEW_SECONDS}s in the future"
    );
    assert!(!sa.is_fresh_at(&at("not-a-date"), now));
}

#[test]
fn age_check_requires_signed_date_time_to_be_signed() {
    let sa = sa().with_max_reply_age(900);
    let mut reply = map(&php_reply());
    let names = reply["signed_field_names"].replace("signed_date_time,", "");
    reply.insert("signed_field_names".into(), names);
    assert!(!sa.is_fresh_at(&reply, datetime!(2026-12-08 10:00:00 UTC)));
}

/// Re-signs `fields` with `signed_date_time` set to `date`.
fn resigned_at(fields: Fields, date: &str) -> Vec<(String, String)> {
    let mut fields: Fields = fields
        .into_iter()
        .filter(|(k, _)| k != "signature")
        .map(|(k, v)| {
            if k == "signed_date_time" {
                (k, date.to_owned())
            } else {
                (k, v)
            }
        })
        .collect();
    let signature = sa().sign(&fields);
    fields = fields
        .into_iter()
        .chain([("signature".to_owned(), signature)])
        .collect();
    fields.into_vec()
}

#[test]
fn expired_replies_are_rejected_by_response() {
    let fresh = sa().fields(params()).unwrap();
    let strict = sa().with_max_reply_age(900);
    assert!(strict.response(fresh.clone()).is_ok());

    let old = resigned_at(fresh, "2020-01-01T00:00:00Z");
    assert!(
        sa().response(old.clone()).is_ok(),
        "no age limit by default"
    );
    assert_eq!(strict.response(old), Err(Error::ExpiredReply));
}

#[test]
fn errors_display_clearly() {
    assert_eq!(
        Error::MissingFields(vec!["amount".into(), "currency".into()]).to_string(),
        "missing Secure Acceptance field(s): amount, currency"
    );
    assert_eq!(
        Error::InvalidSignature.to_string(),
        "Secure Acceptance signature is invalid"
    );
}
