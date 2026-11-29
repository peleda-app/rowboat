use std::sync::Arc;

use async_trait::async_trait;
use rowboat_blind::BlindService;
use rowboat_blind::wire::{self, ProofRequest};

/// Why a transport could not carry a request. Kinds only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The instance could not be reached or answered with something other than a reply.
    #[error("unreachable")]
    Unreachable,
    /// The instance refused the proof request.
    #[error("refused")]
    Refused,
}

/// How raw requests reach one blind sync instance.
///
/// Guarantees of an implementation: `request` returns the instance's reply bytes unchanged (the
/// client decodes and bounds them), or `Unreachable` when no reply came; it never retries a
/// request on its own, since the instance remembers nonces and a retry is the client's call.
#[async_trait]
pub trait Transport: Send + Sync {
    /// The instance's encoded `Info` (`GET /blind/v1/info`).
    async fn info(&self) -> Result<Vec<u8>, TransportError>;
    /// One signed request (`POST /blind/v1/request`); the encoded reply.
    async fn request(&self, raw: Vec<u8>) -> Result<Vec<u8>, TransportError>;
    /// The instance's half of its blind node certificate (`POST /blind/v1/proof`): 64 bytes.
    async fn proof(&self, request: Vec<u8>) -> Result<Vec<u8>, TransportError>;
}

/// A [`Transport`] to a [`BlindService`] in the same process: tests, and a node that hosts its
/// own instance.
pub struct InProcess(pub Arc<BlindService>);

#[async_trait]
impl Transport for InProcess {
    async fn info(&self) -> Result<Vec<u8>, TransportError> {
        Ok(wire::encode_info(&self.0.info()))
    }

    async fn request(&self, raw: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        Ok(self.0.handle(&raw))
    }

    async fn proof(&self, request: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        let req: ProofRequest =
            wire::decode_proof_request(&request).map_err(|_| TransportError::Refused)?;
        self.0
            .proof(&req)
            .map(|p| p.to_vec())
            .map_err(|_| TransportError::Refused)
    }
}
