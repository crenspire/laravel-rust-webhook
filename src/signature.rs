//! Signing webhooks, and checking the signatures of the calls an endpoint receives.

use std::time::Duration;

use hmac::{Hmac as HmacSha, KeyInit, Mac};
use laravel::errors::Status;
use laravel::http::Request;
use laravel::time::Timestamp;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::Endpoint;

/// Why an endpoint refused a call. A call without a signature is answered with a `401`, and a
/// call with a wrong or expired signature with a `403`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Status)]
pub enum SignatureError {
    /// The call has no signature header.
    #[error("The webhook call has no signature.")]
    #[status(401)]
    Missing,
    /// The call's signature doesn't match its body.
    #[error("The webhook call's signature is invalid.")]
    #[status(403)]
    Invalid,
    /// The call's signed timestamp is further from now than the validator's tolerance.
    #[error("The webhook call's signature has expired.")]
    #[status(403)]
    Expired,
}

impl SignatureError {
    /// The status the call is answered with: `401` or `403`.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Missing => 401,
            Self::Invalid | Self::Expired => 403,
        }
    }
}

/// Checks the signature of a call to an [`Endpoint`].
///
/// `validate` receives the request, its raw body, and the endpoint, with its secret and signature
/// header filled in. Use [`Hmac`], [`GitHub`], or [`Stripe`], or write one of your own:
///
/// ```
/// use crenspire_webhook::{Endpoint, SignatureError, SignatureValidator};
/// use laravel::http::Request;
///
/// /// Accepts calls whose `X-Token` header is the endpoint's secret.
/// struct Token;
///
/// impl SignatureValidator for Token {
///     fn validate(&self, request: &Request, _payload: &[u8], endpoint: &Endpoint) -> Result<(), SignatureError> {
///         match request.header("x-token") {
///             None => Err(SignatureError::Missing),
///             Some(token) if crenspire_webhook::equal(token.as_bytes(), endpoint.secret().as_bytes()) => Ok(()),
///             Some(_) => Err(SignatureError::Invalid),
///         }
///     }
/// }
/// ```
pub trait SignatureValidator: Send + Sync + 'static {
    /// Returns `Ok(())` for a valid signature, or why the call is refused.
    ///
    /// # Errors
    ///
    /// Returns the [`SignatureError`] that refuses the call.
    fn validate(&self, request: &Request, payload: &[u8], endpoint: &Endpoint) -> Result<(), SignatureError>;

    /// The header the validator reads when the endpoint sets none, or `None` for the package's
    /// `WEBHOOK_SIGNATURE_HEADER`.
    fn default_header(&self) -> Option<&'static str> {
        None
    }

    /// Whether the endpoint needs a secret. When it does and has none, the application doesn't
    /// boot. Defaults to `true`.
    fn needs_secret(&self) -> bool {
        true
    }
}

/// Returns the hex-encoded HMAC-SHA256 of `payload` with `secret`: the signature that sent
/// webhooks carry and that [`Hmac`] expects.
///
/// ```
/// let signature = crenspire_webhook::sign(b"{}", "secret");
///
/// assert_eq!(signature.len(), 64);
/// ```
#[must_use]
pub fn sign(payload: &[u8], secret: &str) -> String {
    hex::encode(mac(secret, [payload]))
}

/// The HMAC-SHA256 of the parts of a message, as bytes.
fn mac<'a>(secret: &str, parts: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    // HMAC accepts keys of any length, so this never fails.
    let Ok(mut mac) = <HmacSha<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()) else {
        return Vec::new();
    };
    for part in parts {
        mac.update(part);
    }

    mac.finalize().into_bytes().to_vec()
}

/// Compares two byte strings in constant time (for strings of the same length).
#[must_use]
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Whether `sent`, a hex signature, is `expected`, ignoring case and surrounding space.
fn matches_hex(sent: &str, expected: &[u8]) -> bool {
    hex::decode(sent.trim()).is_ok_and(|sent| !expected.is_empty() && equal(&sent, expected))
}

/// The signature header's value, or [`SignatureError::Missing`].
fn header<'a>(request: &'a Request, endpoint: &Endpoint) -> Result<&'a str, SignatureError> {
    request
        .header(endpoint.signature_header())
        .filter(|value| !value.trim().is_empty())
        .ok_or(SignatureError::Missing)
}

/// The default validator: the signature header holds the hex-encoded HMAC-SHA256 of the raw body,
/// keyed with the endpoint's secret. It reads `WEBHOOK_SIGNATURE_HEADER` unless the endpoint sets
/// its own header.
#[derive(Debug, Clone, Copy, Default)]
pub struct Hmac;

impl SignatureValidator for Hmac {
    fn validate(&self, request: &Request, payload: &[u8], endpoint: &Endpoint) -> Result<(), SignatureError> {
        let sent = header(request, endpoint)?;
        if matches_hex(sent, &mac(endpoint.secret(), [payload])) {
            Ok(())
        } else {
            Err(SignatureError::Invalid)
        }
    }
}

/// The validator for GitHub's webhooks: the `X-Hub-Signature-256` header holds `sha256=` and the
/// hex HMAC-SHA256 of the raw body.
#[derive(Debug, Clone, Copy, Default)]
pub struct GitHub;

impl SignatureValidator for GitHub {
    fn validate(&self, request: &Request, payload: &[u8], endpoint: &Endpoint) -> Result<(), SignatureError> {
        let sent = header(request, endpoint)?;
        match sent.trim().strip_prefix("sha256=") {
            Some(signature) if matches_hex(signature, &mac(endpoint.secret(), [payload])) => Ok(()),
            _ => Err(SignatureError::Invalid),
        }
    }

    fn default_header(&self) -> Option<&'static str> {
        Some("X-Hub-Signature-256")
    }
}

/// The validator for Stripe-style signatures: the `Stripe-Signature` header holds
/// `t=<unix time>,v1=<signature>`, where the signature is the hex HMAC-SHA256 of
/// `<unix time>.<raw body>`.
///
/// The header may hold several `v1` signatures (while a secret is rolled), and any one may match.
/// A timestamp more than `tolerance` away from now fails with [`SignatureError::Expired`]; a
/// tolerance of zero accepts any timestamp. Stripe recommends five minutes.
#[derive(Debug, Clone, Copy)]
pub struct Stripe {
    tolerance: Duration,
}

impl Stripe {
    /// A validator that accepts timestamps at most `tolerance` from now.
    #[must_use]
    pub const fn new(tolerance: Duration) -> Self {
        Self { tolerance }
    }
}

impl Default for Stripe {
    /// A validator with Stripe's recommended tolerance of five minutes.
    fn default() -> Self {
        Self::new(Duration::from_secs(300))
    }
}

impl SignatureValidator for Stripe {
    fn validate(&self, request: &Request, payload: &[u8], endpoint: &Endpoint) -> Result<(), SignatureError> {
        let sent = header(request, endpoint)?;
        let mut timestamp = None;
        let mut signatures = Vec::new();
        for part in sent.split(',') {
            match part.trim().split_once('=') {
                Some(("t", value)) => timestamp = Some(value),
                Some(("v1", value)) => signatures.push(value),
                _ => {}
            }
        }
        let (Some(timestamp), false) = (timestamp, signatures.is_empty()) else {
            return Err(SignatureError::Invalid);
        };
        let Ok(unix) = timestamp.parse::<i64>() else {
            return Err(SignatureError::Invalid);
        };

        let expected = mac(endpoint.secret(), [timestamp.as_bytes(), b".".as_slice(), payload]);
        // Compare every signature, so the time taken doesn't tell which one matched.
        let matched = signatures
            .iter()
            .fold(false, |matched, signature| matches_hex(signature, &expected) | matched);
        if !matched {
            return Err(SignatureError::Invalid);
        }

        if !self.tolerance.is_zero() {
            let now = laravel::now().timestamp().as_second();
            let age = now.abs_diff(unix);
            if age > self.tolerance.as_secs() {
                return Err(SignatureError::Expired);
            }
        }

        Ok(())
    }

    fn default_header(&self) -> Option<&'static str> {
        Some("Stripe-Signature")
    }
}

/// Returns a `Stripe-Signature` header value for `payload` signed with `secret` at `time`, as
/// [`Stripe`] expects. Use it in tests, or to sign Stripe-style webhooks of your own.
#[must_use]
pub fn stripe_header(payload: &[u8], secret: &str, time: Timestamp) -> String {
    let timestamp = time.as_second().to_string();
    let signature = hex::encode(mac(secret, [timestamp.as_bytes(), b".".as_slice(), payload]));

    format!("t={timestamp},v1={signature}")
}
