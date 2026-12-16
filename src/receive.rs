//! Receiving webhooks: the endpoints' route handler, and the job that processes stored calls.

use laravel::container::Inject;
use laravel::event::Event;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::model::create;
use laravel::queue::{Attempt, Queueable, job};

use crate::call::{WebhookCall, mark_failed, mark_processed};
use crate::endpoint::{Endpoint, Process};
use crate::signature::SignatureError;
use crate::webhooks::Webhooks;

/// Dispatched when an [`Endpoint`] refuses a call because its signature is missing, wrong, or
/// expired.
#[derive(Debug, Clone, Event)]
pub struct InvalidSignature {
    /// The name of the endpoint that refused the call.
    pub endpoint: String,
    /// The full URL the call was posted to.
    pub url: String,
    /// The address the call came from.
    pub ip: String,
    /// Why the call was refused; its status is the response's: `401` or `403`.
    pub error: SignatureError,
}

/// Dispatched when an endpoint's `handle` function fails to process a stored call.
#[derive(Debug, Clone, Event)]
pub struct CallFailed {
    /// The call, with its exception stored.
    pub call: WebhookCall,
    /// The error `handle` returned.
    pub error: laravel::Error,
}

/// `POST <endpoint path>`: verifies a webhook call's signature against its raw body, stores the
/// call, and queues its processing. The package registers it for each endpoint's path, without a
/// session or a CSRF check.
///
/// # Errors
///
/// Fails with a [`SignatureError`] (`401` or `403`) for a call whose signature isn't valid, and
/// when the call can't be stored or queued.
pub async fn receive(webhooks: Inject<Webhooks>, request: Request) -> laravel::Result<Response> {
    let path = request
        .current_route()
        .map_or_else(|| request.path().to_owned(), |route| route.uri().to_owned());
    let Some(endpoint) = webhooks.endpoint_at(&path) else {
        return Err(laravel::abort(404));
    };
    let body = request.content().map(|bytes| bytes.to_vec()).unwrap_or_default();

    if let Err(error) = endpoint.signature_validator().validate(&request, &body, endpoint) {
        let refused = InvalidSignature {
            endpoint: endpoint.name().to_owned(),
            url: request.full_url(),
            ip: request.ip().to_string(),
            error: error.clone(),
        };
        if let Err(listener) = laravel::event::dispatch(refused).await {
            laravel::report(listener);
        }

        return Err(error.into());
    }

    if !endpoint.accepts(&request, &body) {
        return Ok(respond(endpoint, &request, None));
    }

    let (url, headers) = (request.full_url(), endpoint.headers(&request));
    let call = store(endpoint.name(), url, headers, &body).await?;
    if let Err(error) = dispatch_processing(endpoint, &call, webhooks.config().queue.clone()).await {
        // On a queue that runs jobs at once (sync), the error is the processing's, which the
        // call already records: answering with an error would only make the provider send the
        // call again.
        match WebhookCall::find(call.id).await {
            Ok(Some(fresh)) if fresh.exception.is_some() => laravel::report(error),
            _ => return Err(error),
        }
    }

    Ok(respond(endpoint, &request, Some(&call)))
}

/// The endpoint's response to a call with a valid signature.
fn respond(endpoint: &Endpoint, request: &Request, call: Option<&WebhookCall>) -> Response {
    endpoint
        .response(request, call)
        .unwrap_or_else(|| Json(serde_json::json!({ "message": "ok" })).into_response())
}

/// Stores a call with a valid signature in `webhook_calls`.
async fn store(name: &str, url: String, headers: serde_json::Value, body: &[u8]) -> laravel::Result<WebhookCall> {
    let payload: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    let raw_payload = String::from_utf8_lossy(body).into_owned();

    create!(WebhookCall {
        name,
        url,
        headers,
        payload,
        raw_payload,
    })
    .await
}

/// Queues the processing of `call`.
async fn dispatch_processing(endpoint: &Endpoint, call: &WebhookCall, queue: Option<String>) -> laravel::Result<()> {
    match &endpoint.process {
        Some(Process::Job(dispatch)) => dispatch(call.clone(), queue).await,
        _ => {
            let mut dispatch = ProcessCall { call_id: call.id }.dispatch();
            if let Some(queue) = queue {
                dispatch = dispatch.on_queue(queue);
            }
            dispatch.await.map(|_| ())
        }
    }
}

/// Processes a stored call again on the queue, such as one whose processing failed.
///
/// # Errors
///
/// Fails when no endpoint has the call's name, or when the processing can't be queued.
pub async fn process(call: &WebhookCall) -> laravel::Result<()> {
    let webhooks = laravel::resolve::<Webhooks>().await?;
    let Some(endpoint) = webhooks.endpoint(&call.name) else {
        return Err(laravel::Error::msg(format!(
            "no webhook endpoint is named `{}`, which received the call {}",
            call.name, call.id
        )));
    };

    dispatch_processing(endpoint, call, webhooks.config().queue.clone()).await
}

/// The job that processes a stored call with its endpoint's `handle` function. It stores the
/// outcome in the call: `processed_at` when `handle` succeeds, or the error in `exception` when it
/// fails.
#[derive(Debug, Clone, Queueable)]
pub struct ProcessCall {
    /// The key of the call in `webhook_calls`.
    pub call_id: i64,
}

#[job(name = "webhook.process-call")]
impl ProcessCall {
    async fn handle(self, webhooks: Inject<Webhooks>, attempt: &Attempt) -> laravel::Result<()> {
        let Some(mut call) = WebhookCall::find(self.call_id).await? else {
            // The call was pruned or deleted before it could run.
            attempt.delete();
            return Ok(());
        };
        let handle = match webhooks
            .endpoint(&call.name)
            .and_then(|endpoint| endpoint.process.clone())
        {
            Some(Process::Handle(handle)) => handle,
            _ => {
                attempt.fail(laravel::Error::msg(format!(
                    "no webhook endpoint named `{}` handles calls, so the call {} can't be processed",
                    call.name, call.id
                )));
                return Ok(());
            }
        };

        if let Err(error) = handle(call.clone()).await {
            if let Err(failed) = mark_failed(&mut call, &error).await {
                laravel::report(failed);
            }
            if let Err(listener) = laravel::event::dispatch(CallFailed {
                call,
                error: error.clone(),
            })
            .await
            {
                laravel::report(listener);
            }

            return Err(error);
        }

        mark_processed(&mut call).await
    }
}
