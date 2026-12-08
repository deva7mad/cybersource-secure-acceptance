//! Prints a signed Secure Acceptance request, one `name=value` per line.
//!
//! ```sh
//! cargo run --example sign_request
//! ```

use cybersource_secure_acceptance::{Environment, SecureAcceptance};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sa = SecureAcceptance::new(
        "PROFILE-1",
        "ACCESS-1",
        "sa-secret-key",
        Environment::Sandbox,
    );

    let fields = sa.fields([
        ("transaction_type", "sale"),
        ("reference_number", "ORDER-1001"),
        ("amount", "49.99"),
        ("currency", "USD"),
        ("bill_to_forename", "Zoë \"Z\" <O'Brien> & co, ltd"),
    ])?;

    for (name, value) in fields.iter() {
        println!("{name}={value}");
    }
    Ok(())
}
