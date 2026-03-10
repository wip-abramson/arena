//! # Arena Guest
//!
//! WASI HTTP guest that provides:
//! - Echo endpoint (GET/POST any path)
//! - Crypto skill endpoints (key generation, signing, verification)

#![cfg(target_arch = "wasm32")]

use axum::extract::Path;
use axum::routing::{any, get, post};
use axum::{Json, Router};
use omnia_sdk::HttpResult;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use tracing::Level;
use wasip3::exports::http::handler::Guest;
use wasip3::http::types::{ErrorCode, Request as WasiRequest, Response};

use omnia_wasi_crypto::crypto;

struct ArenaGuest;
wasip3::http::service::export!(ArenaGuest);

impl Guest for ArenaGuest {
    #[omnia_wasi_otel::instrument(name = "arena_guest_handle", level = Level::DEBUG)]
    async fn handle(request: WasiRequest) -> Result<Response, ErrorCode> {
        let router = Router::new()
            .route("/keys", post(generate_keypair))
            .route("/keys/{key_id}", get(get_public_key))
            .route("/sign", post(sign_message))
            .route("/verify", post(verify_signature))
            .route("/{*path}", any(echo));
        omnia_wasi_http::serve(router, request).await
    }
}

// ---------------------------------------------------------------------------
// Crypto skill endpoints
// ---------------------------------------------------------------------------

#[omnia_wasi_otel::instrument]
async fn generate_keypair() -> HttpResult<Json<Value>> {
    let key_id = crypto::generate_keypair()
        .await
        .map_err(|e| omnia_sdk::server_error!("keygen failed: {e}"))?;

    Ok(Json(json!({ "key_id": key_id })))
}

#[omnia_wasi_otel::instrument]
async fn get_public_key(Path(key_id): Path<String>) -> HttpResult<Json<Value>> {
    let pubkey = crypto::public_key(key_id)
        .await
        .map_err(|e| omnia_sdk::server_error!("pubkey failed: {e}"))?;

    Ok(Json(json!({ "public_key": hex::encode(pubkey) })))
}

#[derive(Deserialize)]
struct SignRequest {
    key_id: String,
    message: String,
}

#[omnia_wasi_otel::instrument]
async fn sign_message(Json(req): Json<SignRequest>) -> HttpResult<Json<Value>> {
    let signature = crypto::sign(req.key_id, req.message)
        .await
        .map_err(|e| omnia_sdk::server_error!("sign failed: {e}"))?;

    Ok(Json(json!({ "signature": hex::encode(signature) })))
}

#[derive(Deserialize)]
struct VerifyRequest {
    public_key: String,
    message: String,
    signature: String,
}

#[omnia_wasi_otel::instrument]
async fn verify_signature(Json(req): Json<VerifyRequest>) -> HttpResult<Json<Value>> {
    let pubkey_bytes = hex::decode(&req.public_key)
        .map_err(|e| omnia_sdk::bad_request!("bad public_key hex: {e}"))?;
    let sig_bytes = hex::decode(&req.signature)
        .map_err(|e| omnia_sdk::bad_request!("bad signature hex: {e}"))?;

    let valid = crypto::verify(pubkey_bytes, req.message, sig_bytes)
        .await
        .map_err(|e| omnia_sdk::server_error!("verify failed: {e}"))?;

    Ok(Json(json!({ "valid": valid })))
}

// ---------------------------------------------------------------------------
// Echo (preserved from original)
// ---------------------------------------------------------------------------

#[omnia_wasi_otel::instrument]
async fn echo(request: axum::extract::Request) -> HttpResult<Json<Value>> {
    use http_body_util::BodyExt;

    let (parts, body) = request.into_parts();

    let method = parts.method.to_string();
    let path = parts.uri.path().to_string();
    let query = parts
        .uri
        .query()
        .map(|s| s.to_string())
        .unwrap_or_default();

    let headers: HashMap<String, String> = parts
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();

    let body_bytes = body
        .collect()
        .await
        .map_err(|_| omnia_sdk::server_error!("Failed to read request body"))?
        .to_bytes();
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    Ok(Json(json!({
        "method": method,
        "path": path,
        "query": if query.is_empty() { Value::Null } else { Value::String(query) },
        "headers": headers,
        "body": body_str
    })))
}
