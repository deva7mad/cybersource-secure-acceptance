<div align="center">

# 🔐 cybersource-secure-acceptance

**Sign CyberSource Secure Acceptance Hosted Checkout requests and verify the signed replies, in Rust.**

[![crates.io](https://img.shields.io/crates/v/cybersource-secure-acceptance.svg)](https://crates.io/crates/cybersource-secure-acceptance)
[![docs.rs](https://docs.rs/cybersource-secure-acceptance/badge.svg)](https://docs.rs/cybersource-secure-acceptance)
[![CI](https://github.com/deva7mad/cybersource-secure-acceptance/actions/workflows/ci.yml/badge.svg)](https://github.com/deva7mad/cybersource-secure-acceptance/actions/workflows/ci.yml)
[![License](https://img.shields.io/crates/l/cybersource-secure-acceptance.svg)](#license)
[![Docs site](https://img.shields.io/badge/docs-site-ce422b)](https://deva7mad.github.io/cybersource-secure-acceptance/)

</div>

[Secure Acceptance Hosted Checkout](https://developer.cybersource.com/docs/cybs/en-us/sa/developer/all/sa-hosted/secure-acceptance.html) sends the customer to a CyberSource-hosted payment page. Your server builds a form signed with HMAC-SHA256, the browser posts it to CyberSource, and CyberSource posts a signed reply back to your receipt URL. This crate does both halves.

- 🔏 **Every field is signed by default**, so the customer can't change the amount, currency or order in the browser.
- ✅ **Replies are verified in constant time**, and fields that weren't signed are dropped.
- ⏱️ **Optional replay guard** rejects signed replies older than a limit you choose.
- 🧩 **No HTTP client, no web framework.** Use it with Axum, Actix, Loco, Rocket or anything else.
- 🤝 **Byte-for-byte compatible** with [`deva7mad/laravel-cybersource`](https://github.com/deva7mad/laravel-cybersource) (PHP); the tests use vectors from it.

> [!TIP]
> For the CyberSource **REST API** (payments, tokens, Unified Checkout capture contexts), use the [`cybersource`](https://crates.io/crates/cybersource) crate. This crate covers the Hosted Checkout form flow, which isn't part of the REST API, and the two work side by side.

## 🚀 Quick start

```toml
[dependencies]
cybersource-secure-acceptance = "0.1"
```

Get the profile id, access key and secret key from **Business Center → Payment Configuration → Secure Acceptance Settings**.

```rust
use cybersource_secure_acceptance::{Environment, Error, SecureAcceptance};

let sa = SecureAcceptance::new("profile-id", "access-key", "secret-key", Environment::Sandbox);

// 1. Build the signed form for an order
let fields = sa.fields([
    ("transaction_type", "sale"),
    ("reference_number", "ORDER-1001"),
    ("amount", "49.99"),
    ("currency", "USD"),
    ("override_custom_receipt_page", "https://shop.example/cybersource/receipt"),
])?;

// 2. Send it to the browser: an auto-submitting form that posts to CyberSource
let html = sa.redirect_html(&fields);
```

Then verify what CyberSource posts to your receipt URL. `posted_form` is the parsed form body, as `(name, value)` pairs or a `HashMap<String, String>`:

```rust
match sa.response(posted_form) {
    Ok(reply) if reply.accepted() => {
        // Signed doesn't mean "the amount you expected": compare it with your order,
        // and mark the order paid only once.
        let order = reply.reference_number();
        let paid = reply.amount();
    }
    Ok(reply) => { /* reply.decision(): DECLINE, REVIEW, CANCEL or ERROR */ }
    Err(Error::InvalidSignature | Error::ExpiredReply) => { /* respond 403 */ }
    Err(other) => { /* only fields() returns other errors */ }
}
```

<details>
<summary><b>🦀 Full Axum example</b></summary>

```rust,ignore
use axum::{extract::State, response::{Html, IntoResponse}, routing::post, Form, Router};
use cybersource_secure_acceptance::{Environment, SecureAcceptance};
use std::{collections::HashMap, sync::Arc};

async fn pay(State(sa): State<Arc<SecureAcceptance>>) -> impl IntoResponse {
    let fields = sa
        .fields([
            ("transaction_type", "sale"),
            ("reference_number", "ORDER-1001"), // from your order
            ("amount", "49.99"),
            ("currency", "USD"),
        ])
        .expect("required fields are set");
    Html(sa.redirect_html(&fields))
}

// CyberSource posts here. Don't put CSRF protection on this route: the signature replaces it.
async fn receipt(State(sa): State<Arc<SecureAcceptance>>, Form(form): Form<HashMap<String, String>>) -> impl IntoResponse {
    match sa.response(form) {
        Ok(reply) if reply.accepted() => "paid".into_response(),
        Ok(_) => "not paid".into_response(),
        Err(_) => axum::http::StatusCode::FORBIDDEN.into_response(),
    }
}

#[tokio::main]
async fn main() {
    let sa = Arc::new(SecureAcceptance::new("profile-id", "access-key", "secret-key", Environment::Sandbox));
    let app = Router::new()
        .route("/pay", post(pay))
        .route("/cybersource/receipt", post(receipt))
        .with_state(sa);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

</details>

<details>
<summary><b>🔄 How the flow works</b></summary>

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Your Rust app
    participant C as CyberSource hosted page
    B->>A: POST /pay
    A-->>B: redirect_html(): every field signed
    B->>C: signed fields
    Note over B,C: customer enters card details on CyberSource
    C-->>B: redirect with signed reply
    B->>A: POST /cybersource/receipt
    A->>A: response(): verify, compare amount, mark paid once
```

</details>

## 📋 API

| | |
|---|---|
| `SecureAcceptance::new(profile, access_key, secret, env)` | Credentials for one profile |
| `.with_endpoint(url)` / `.with_locale(locale)` | Override the hosted page URL or language |
| `.with_max_reply_age(seconds)` | Optional replay guard (see below) |
| `.fields(params)` | Signed form fields. Adds `access_key`, `profile_id`, `transaction_uuid`, `signed_date_time` and `locale` |
| `.fields_with_unsigned(params, &["card_number", ...])` | Leave named fields unsigned (Silent Order POST) |
| `.redirect_html(&fields)` | Auto-submitting HTML form, values escaped |
| `.verify(payload)` | `true` if the signature matches |
| `.response(payload)` | Verified `Reply` with only signed fields, or `Error` |
| `reply.decision()`, `.accepted()`, `.requires_review()`, `.cancelled()` | What happened |
| `reply.reference_number()`, `.amount()`, `.currency()`, `.transaction_id()`, `.payment_token()`, `.get(name)` | Signed reply fields |

`fields()` fails with `Error::MissingFields` unless `transaction_type`, `reference_number`, `amount` and `currency` are set. Payloads are any `(name, value)` pairs, such as a parsed form body. If a name repeats, the last value wins.

## 🔂 Repeated replies

A valid signed reply can reach you more than once: CyberSource may post it to both the receipt page and the notification URL, and anyone who captured it could resend it. The signature stops anyone from changing the order, amount or decision, but not from resending the same reply.

- **Handle each order once.** Check it isn't already paid, or store `transaction_id()` in a unique column.
- **Optionally** call `.with_max_reply_age(3600)` to reject replies whose signed `signed_date_time` is older than an hour (`Error::ExpiredReply`). It's off by default because CyberSource's docs don't say whether that timestamp is the reply's or the original request's. Test a full, slow checkout before turning it on.

## 💻 Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --example sign_request
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
