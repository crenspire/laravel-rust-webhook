//! The endpoints that receive webhooks.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::http::{Request, Response};
use laravel::queue::Job;

use crate::call::WebhookCall;
use crate::signature::{Hmac, SignatureValidator};

/// A boxed future, as the endpoint's processing functions return.
pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Processes a stored call: runs the endpoint's handler, or dispatches its job on a queue.
type Processor = Arc<dyn Fn(WebhookCall, Option<String>) -> BoxFuture<laravel::Result<()>> + Send + Sync>;

/// How an endpoint processes its stored calls.
#[derive(Clone)]
pub(crate) enum Process {
    /// In the package's [`ProcessCall`](crate::ProcessCall) job, with this function.
    Handle(Arc<dyn Fn(WebhookCall) -> BoxFuture<laravel::Result<()>> + Send + Sync>),
    /// By dispatching a job of the application's own.
    Job(Processor),
}

type ShouldProcess = Arc<dyn Fn(&Request, &[u8]) -> bool + Send + Sync>;
type Respond = Arc<dyn Fn(&Request, Option<&WebhookCall>) -> Response + Send + Sync>;

/// Webhooks the application receives from one provider, such as Stripe or GitHub, at a path of
/// its own.
///
/// Calls whose signature is valid are stored in the `webhook_calls` table and processed on the
/// queue: by [`handle`](Self::handle) in the package's [`ProcessCall`](crate::ProcessCall) job, or
/// by the job that [`job`](Self::job) returns.
///
/// ```no_run
/// use std::time::Duration;
///
/// use crenspire_webhook::{Endpoint, Stripe, WebhookCall};
///
/// let stripe = Endpoint::new("stripe", "/webhooks/stripe")
///     .validator(Stripe::new(Duration::from_secs(300)))
///     .handle(handle_stripe);
///
/// async fn handle_stripe(call: WebhookCall) -> laravel::Result<()> {
///     // Process call.payload...
///     Ok(())
/// }
/// ```
#[derive(Clone)]
pub struct Endpoint {
    name: String,
    path: String,
    secret: String,
    signature_header: Option<String>,
    validator: Arc<dyn SignatureValidator>,
    should_process: Option<ShouldProcess>,
    store_headers: Option<Vec<String>>,
    pub(crate) process: Option<Process>,
    respond: Option<Respond>,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("name", &self.name)
            .field("path", &self.path)
            .field("signature_header", &self.signature_header)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// An endpoint named `name` (such as `"stripe"`, stored in each call's `name` column) that
    /// receives calls at `path` (such as `"/webhooks/stripe"`), with the default [`Hmac`]
    /// validator. Its route has no session and no CSRF check.
    #[must_use]
    pub fn new(name: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            path: path.into(),
            secret: String::new(),
            signature_header: None,
            validator: Arc::new(Hmac),
            should_process: None,
            store_headers: None,
            process: None,
            respond: None,
        }
    }

    /// Sets the signing secret the provider shares with you. Unless set, it is read from
    /// `WEBHOOK_<NAME>_SECRET` (see [`secret_variable`](crate::secret_variable)).
    #[must_use]
    pub fn signing_secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = secret.into();
        self
    }

    /// Sets the header that carries the signature. Unless set, it is the validator's own header
    /// (`Stripe-Signature` for [`Stripe`](crate::Stripe), `X-Hub-Signature-256` for
    /// [`GitHub`](crate::GitHub)), or `WEBHOOK_SIGNATURE_HEADER`.
    #[must_use]
    pub fn signature_header_name(mut self, header: impl Into<String>) -> Self {
        self.signature_header = Some(header.into());
        self
    }

    /// Sets the validator that checks each call's signature, which is [`Hmac`] unless set.
    #[must_use]
    pub fn validator(mut self, validator: impl SignatureValidator) -> Self {
        self.validator = Arc::new(validator);
        self
    }

    /// Decides whether a call with a valid signature is stored and processed, such as to ignore
    /// event types the application doesn't handle. A refused call still gets a successful
    /// response.
    #[must_use]
    pub fn should_process(mut self, filter: impl Fn(&Request, &[u8]) -> bool + Send + Sync + 'static) -> Self {
        self.should_process = Some(Arc::new(filter));
        self
    }

    /// Stores only these request headers with each call. Unless set, every header is stored; an
    /// empty list stores none.
    #[must_use]
    pub fn store_headers<S: Into<String>>(mut self, headers: impl IntoIterator<Item = S>) -> Self {
        self.store_headers = Some(headers.into_iter().map(Into::into).collect());
        self
    }

    /// Processes each stored call with `handle`, in the package's
    /// [`ProcessCall`](crate::ProcessCall) job. An error is stored in the call's `exception`
    /// column and fails the job. Set `handle` or [`job`](Self::job).
    #[must_use]
    pub fn handle<F, Fut>(mut self, handle: F) -> Self
    where
        F: Fn(WebhookCall) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<()>> + Send + 'static,
    {
        self.process = Some(Process::Handle(Arc::new(move |call| Box::pin(handle(call)))));
        self
    }

    /// Processes each stored call with a job of the application's own, which `job` builds and the
    /// package dispatches in place of [`ProcessCall`](crate::ProcessCall). Record the outcome
    /// with [`mark_processed`](crate::mark_processed) and [`mark_failed`](crate::mark_failed).
    #[must_use]
    pub fn job<J, F>(mut self, job: F) -> Self
    where
        J: Job,
        F: Fn(&WebhookCall) -> J + Send + Sync + 'static,
    {
        self.process = Some(Process::Job(Arc::new(move |call, queue| {
            let mut dispatch = laravel::queue::dispatch(job(&call));
            if let Some(queue) = queue {
                dispatch = dispatch.on_queue(queue);
            }
            Box::pin(async move { dispatch.await.map(|_| ()) })
        })));
        self
    }

    /// Returns the response to a call with a valid signature. The call is `None` when
    /// [`should_process`](Self::should_process) refused it. Unless set, the response is a `200`
    /// with `{"message":"ok"}`.
    #[must_use]
    pub fn respond(
        mut self,
        respond: impl Fn(&Request, Option<&WebhookCall>) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.respond = Some(Arc::new(respond));
        self
    }

    /// The endpoint's name, such as `"stripe"`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The path the endpoint receives calls at, such as `"/webhooks/stripe"`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The signing secret, which is empty until the package fills it in from the environment.
    #[must_use]
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// The header that carries the signature, once the package has filled in its default.
    #[must_use]
    pub fn signature_header(&self) -> &str {
        self.signature_header.as_deref().unwrap_or("Signature")
    }

    /// The endpoint's validator.
    #[must_use]
    pub fn signature_validator(&self) -> &dyn SignatureValidator {
        &*self.validator
    }

    /// Fills in the secret and the signature header the endpoint didn't set.
    pub(crate) fn resolve(mut self, secret: Option<&String>, default_header: &str) -> Self {
        if self.secret.is_empty()
            && let Some(secret) = secret
        {
            self.secret.clone_from(secret);
        }
        if self.signature_header.is_none() {
            let header = self.validator.default_header().unwrap_or(default_header);
            self.signature_header = Some(header.to_owned());
        }
        self
    }

    pub(crate) fn accepts(&self, request: &Request, payload: &[u8]) -> bool {
        self.should_process
            .as_ref()
            .is_none_or(|filter| filter(request, payload))
    }

    pub(crate) fn response(&self, request: &Request, call: Option<&WebhookCall>) -> Option<Response> {
        self.respond.as_ref().map(|respond| respond(request, call))
    }

    /// The request headers the endpoint stores, as a JSON object of arrays.
    pub(crate) fn headers(&self, request: &Request) -> serde_json::Value {
        let mut stored = serde_json::Map::new();
        for (name, value) in request.headers() {
            let keep = self
                .store_headers
                .as_ref()
                .is_none_or(|names| names.iter().any(|kept| kept.eq_ignore_ascii_case(name.as_str())));
            let Ok(value) = value.to_str() else { continue };
            if keep {
                let entry = stored
                    .entry(name.as_str().to_owned())
                    .or_insert_with(|| serde_json::Value::Array(Vec::new()));
                if let serde_json::Value::Array(values) = entry {
                    values.push(value.into());
                }
            }
        }

        serde_json::Value::Object(stored)
    }

    /// Descriptions of each setting of the endpoint that can't work.
    pub(crate) fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.name.is_empty() {
            problems.push(format!(
                "the endpoint at `{}` has no name: give it one, such as `stripe`",
                self.path
            ));
        }
        if !self.path.starts_with('/') {
            problems.push(format!(
                "the endpoint `{}` has the path `{}`: give it a path that starts with `/`, such as `/webhooks/{}`",
                self.name, self.path, self.name
            ));
        }
        if self.process.is_none() {
            problems.push(format!(
                "the endpoint `{}` doesn't process its calls: give it `handle` or `job`",
                self.name
            ));
        }
        if self.validator.needs_secret() && self.secret.is_empty() {
            problems.push(format!(
                "the endpoint `{}` has no signing secret: set `{}`, or call `signing_secret`",
                self.name,
                crate::secret_variable(&self.name)
            ));
        }

        problems
    }
}
