//! The blind service's HTTP routes, merged beside the drop service's.
//!
//! | Route | Body | Answer |
//! | --- | --- | --- |
//! | `GET /blind/v1/info` | none | `200`, the encoded `wire::Info` |
//! | `POST /blind/v1/request` | one encoded request | `200`, the encoded reply (refusals included) |
//! | `POST /blind/v1/proof` | an encoded `wire::ProofRequest` | `200`, the 64-byte proof; `400` |
//!
//! Any other status means the request never reached the service: `413` over the size limit,
//! `503` the in-flight cap. Requests run on blocking threads; replies carry
//! `cache-control: no-store`. Nothing is logged.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rowboat_blind::{BlindService, wire};
use tokio::sync::Semaphore;

/// Limits of the blind routes.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests handled at once; beyond it `503` at once.
    pub max_in_flight: usize,
}

impl Limits {
    /// The drop server's in-flight cap, shared in size (each route set has its own).
    pub fn from_http(h: &baton_drop_http::HttpConfig) -> Self {
        Self {
            max_in_flight: h.max_in_flight.max(1),
        }
    }
}

struct Shared {
    service: Arc<BlindService>,
    info: Bytes,
    slots: Semaphore,
}

fn bytes(body: impl Into<Bytes>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body.into(),
    )
        .into_response()
}

async fn info(State(s): State<Arc<Shared>>) -> Response {
    bytes(s.info.clone())
}

async fn request(State(s): State<Arc<Shared>>, body: Bytes) -> Response {
    let Ok(_permit) = s.slots.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let service = s.service.clone();
    match tokio::task::spawn_blocking(move || service.handle(&body)).await {
        Ok(reply) => bytes(reply),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn proof(State(s): State<Arc<Shared>>, body: Bytes) -> Response {
    let Ok(_permit) = s.slots.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match wire::decode_proof_request(&body).and_then(|r| s.service.proof(&r)) {
        Ok(sig) => bytes(sig.to_vec()),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// The routes for `service`.
pub fn router(service: Arc<BlindService>, limits: Limits) -> Router {
    let max = service.config().max_request;
    let shared = Arc::new(Shared {
        info: Bytes::from(wire::encode_info(&service.info())),
        slots: Semaphore::new(limits.max_in_flight),
        service,
    });
    Router::new()
        .route("/blind/v1/info", get(info))
        .route("/blind/v1/request", post(request))
        .route("/blind/v1/proof", post(proof))
        .layer(DefaultBodyLimit::max(max))
        .with_state(shared)
}
