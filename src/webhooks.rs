//! The `Webhooks` service: the package's settings and endpoints.

use std::collections::HashMap;
use std::sync::Arc;

use crate::config::WebhookConfig;
use crate::endpoint::Endpoint;

/// Computes the signature of a sent webhook from its JSON body and its secret.
pub type Signer = Arc<dyn Fn(&[u8], &str) -> String + Send + Sync>;

/// The package's service: its settings, its endpoints with their secrets filled in, and its
/// signer. Inject it with `Inject<Webhooks>`, or resolve it with `laravel::resolve`.
pub struct Webhooks {
    config: WebhookConfig,
    endpoints: Vec<Endpoint>,
    signer: Signer,
}

impl std::fmt::Debug for Webhooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Webhooks")
            .field("config", &self.config)
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

impl Webhooks {
    pub(crate) fn new(
        config: WebhookConfig,
        endpoints: &[Endpoint],
        secrets: &HashMap<String, String>,
        signer: Signer,
    ) -> Self {
        let endpoints = endpoints
            .iter()
            .map(|endpoint| {
                endpoint
                    .clone()
                    .resolve(secrets.get(endpoint.name()), &config.signature_header)
            })
            .collect();

        Self {
            config,
            endpoints,
            signer,
        }
    }

    /// The settings the package registered with.
    #[must_use]
    pub const fn config(&self) -> &WebhookConfig {
        &self.config
    }

    /// Every endpoint, with its secret and signature header filled in.
    #[must_use]
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    /// The endpoint named `name`.
    #[must_use]
    pub fn endpoint(&self, name: &str) -> Option<&Endpoint> {
        self.endpoints.iter().find(|endpoint| endpoint.name() == name)
    }

    /// The endpoint that receives calls at `path`.
    #[must_use]
    pub fn endpoint_at(&self, path: &str) -> Option<&Endpoint> {
        self.endpoints.iter().find(|endpoint| endpoint.path() == path)
    }

    /// The signature of a sent webhook's `body` with `secret`.
    #[must_use]
    pub fn sign(&self, body: &[u8], secret: &str) -> String {
        (self.signer)(body, secret)
    }

    /// Descriptions of each setting that can't work.
    pub(crate) fn problems(&self) -> Vec<String> {
        let config = &self.config;
        let mut problems = Vec::new();
        if config.signature_header.trim().is_empty() {
            problems.push("the signature header has no name: set `WEBHOOK_SIGNATURE_HEADER`".to_owned());
        }
        if config.timeout.is_zero() {
            problems
                .push("webhooks can't wait 0 seconds for a response: set `WEBHOOK_TIMEOUT` to 1 or more".to_owned());
        }
        if config.tries == 0 || config.tries > crate::MAX_TRIES {
            problems.push(format!(
                "webhooks can't be tried {} times: set `WEBHOOK_TRIES` between 1 and {}",
                config.tries,
                crate::MAX_TRIES
            ));
        }
        if config.prune_days == 0 {
            problems.push("received calls can't be kept for 0 days: set `WEBHOOK_PRUNE_DAYS` to 1 or more".to_owned());
        }

        let mut names = Vec::new();
        let mut paths = Vec::new();
        for endpoint in &self.endpoints {
            problems.extend(endpoint.problems());
            if names.contains(&endpoint.name()) {
                problems.push(format!(
                    "two endpoints are named `{}`: give each a name of its own",
                    endpoint.name()
                ));
            }
            if paths.contains(&endpoint.path()) {
                problems.push(format!(
                    "two endpoints receive calls at `{}`: give each a path of its own",
                    endpoint.path()
                ));
            }
            names.push(endpoint.name());
            paths.push(endpoint.path());
        }

        problems
    }
}
