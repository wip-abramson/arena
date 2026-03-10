//! Default in-memory secp256k1 implementation.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::Result;
use futures::FutureExt;
use omnia::Backend;
use parking_lot::RwLock;
use rand::thread_rng;
use secp256k1::{PublicKey, Secp256k1, SecretKey, ecdsa::Signature};
use sha2::{Digest, Sha256};
use tracing::instrument;

use crate::host::WasiCryptoCtx;
use crate::host::generated::arena::crypto::crypto::Error;

type FutureResult<T> = omnia::FutureResult<T>;

/// Options for the crypto backend.
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions;

impl omnia::FromEnv for ConnectOptions {
    fn from_env() -> Result<Self> {
        Ok(Self)
    }
}

/// In-memory secp256k1 crypto backend.
///
/// Keys are held in memory and lost on restart. Cloneable via Arc
/// so the runtime macro can share the backend across requests.
#[derive(Debug, Clone)]
pub struct CryptoDefault {
    secp: Secp256k1<secp256k1::All>,
    keys: Arc<RwLock<HashMap<String, SecretKey>>>,
    counter: Arc<AtomicU64>,
}

impl Backend for CryptoDefault {
    type ConnectOptions = ConnectOptions;

    #[instrument]
    async fn connect_with(_options: Self::ConnectOptions) -> Result<Self> {
        tracing::debug!("initializing in-memory secp256k1 crypto backend");
        Ok(Self {
            secp: Secp256k1::new(),
            keys: Arc::new(RwLock::new(HashMap::new())),
            counter: Arc::new(AtomicU64::new(0)),
        })
    }
}

impl WasiCryptoCtx for CryptoDefault {
    fn generate_keypair(&self) -> FutureResult<String> {
        let id = self.counter.fetch_add(1, Ordering::Relaxed);
        let key_id = format!("key-{id}");

        let secret_key = SecretKey::new(&mut thread_rng());

        tracing::debug!(key_id = %key_id, "generated keypair");
        self.keys.write().insert(key_id.clone(), secret_key);

        async move { Ok(key_id) }.boxed()
    }

    fn public_key(&self, key_id: String) -> FutureResult<Vec<u8>> {
        let keys = self.keys.read();
        let result = match keys.get(&key_id) {
            Some(sk) => {
                let pk = PublicKey::from_secret_key(&self.secp, sk);
                Ok(pk.serialize().to_vec())
            }
            None => Err(Error::KeyNotFound.into()),
        };
        async move { result }.boxed()
    }

    fn sign(&self, key_id: String, message: String) -> FutureResult<Vec<u8>> {
        let keys = self.keys.read();
        let result = match keys.get(&key_id) {
            Some(sk) => {
                let digest = Sha256::digest(message.as_bytes());
                let msg = secp256k1::Message::from_digest(digest.into());
                let sig = self.secp.sign_ecdsa(&msg, sk);
                tracing::debug!(key_id = %key_id, "signed message");
                Ok(sig.serialize_compact().to_vec())
            }
            None => Err(Error::KeyNotFound.into()),
        };
        async move { result }.boxed()
    }

    fn verify(
        &self,
        pubkey: Vec<u8>,
        message: String,
        signature: Vec<u8>,
    ) -> FutureResult<bool> {
        let result: std::result::Result<bool, Error> = (|| {
            let pk = PublicKey::from_slice(&pubkey).map_err(|_| Error::InvalidKey)?;
            let sig =
                Signature::from_compact(&signature).map_err(|_| Error::InvalidSignature)?;
            let digest = Sha256::digest(message.as_bytes());
            let msg = secp256k1::Message::from_digest(digest.into());
            Ok(self.secp.verify_ecdsa(&msg, &sig, &pk).is_ok())
        })();
        async move { result.map_err(Into::into) }.boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sign_and_verify() {
        let crypto = CryptoDefault::connect_with(ConnectOptions).await.unwrap();

        let key_id = crypto.generate_keypair().await.unwrap();
        let pubkey = crypto.public_key(key_id.clone()).await.unwrap();

        let message = "hello world".to_string();
        let signature = crypto.sign(key_id, message.clone()).await.unwrap();

        assert_eq!(pubkey.len(), 33, "compressed pubkey should be 33 bytes");
        assert_eq!(signature.len(), 64, "compact signature should be 64 bytes");

        let valid = crypto
            .verify(pubkey.clone(), message.clone(), signature.clone())
            .await
            .unwrap();
        assert!(valid, "signature should be valid");

        let invalid = crypto
            .verify(pubkey, "wrong message".to_string(), signature)
            .await
            .unwrap();
        assert!(!invalid, "signature should not verify with wrong message");
    }

    #[tokio::test]
    async fn unknown_key_returns_error() {
        let crypto = CryptoDefault::connect_with(ConnectOptions).await.unwrap();

        let result = crypto.public_key("nonexistent".to_string()).await;
        assert!(result.is_err());

        let result = crypto
            .sign("nonexistent".to_string(), "msg".to_string())
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn multiple_keys_are_independent() {
        let crypto = CryptoDefault::connect_with(ConnectOptions).await.unwrap();

        let k1 = crypto.generate_keypair().await.unwrap();
        let k2 = crypto.generate_keypair().await.unwrap();
        assert_ne!(k1, k2);

        let pk1 = crypto.public_key(k1.clone()).await.unwrap();
        let pk2 = crypto.public_key(k2.clone()).await.unwrap();
        assert_ne!(pk1, pk2);

        let msg = "test".to_string();
        let sig1 = crypto.sign(k1, msg.clone()).await.unwrap();
        let sig2 = crypto.sign(k2, msg.clone()).await.unwrap();

        // sig1 verifies with pk1 but not pk2
        assert!(crypto.verify(pk1.clone(), msg.clone(), sig1.clone()).await.unwrap());
        assert!(!crypto.verify(pk2.clone(), msg.clone(), sig1).await.unwrap());

        // sig2 verifies with pk2 but not pk1
        assert!(crypto.verify(pk2, msg.clone(), sig2.clone()).await.unwrap());
        assert!(!crypto.verify(pk1, msg, sig2).await.unwrap());
    }
}
