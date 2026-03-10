//! Host implementation for the arena:crypto WASI capability.

pub mod default_impl;
mod crypto_impl;

mod generated {
    pub use self::arena::crypto::crypto::Error;

    wasmtime::component::bindgen!({
        world: "imports",
        path: "wit",
        imports: {
            default: store | tracing | trappable,
        },
        trappable_error_type: {
            "arena:crypto/crypto.error" => Error,
        },
    });
}

use std::fmt::Debug;

pub use omnia::FutureResult;
use omnia::{Host, Server, State};
use wasmtime::component::{HasData, Linker};
use wasmtime_wasi::ResourceTable;

use self::generated::arena::crypto::crypto;
pub use self::default_impl::CryptoDefault;
use self::generated::Error;

/// Result type for crypto operations.
pub type Result<T, E = Error> = anyhow::Result<T, E>;

/// Host-side service for `arena:crypto`.
#[derive(Debug)]
pub struct WasiCrypto;

impl HasData for WasiCrypto {
    type Data<'a> = WasiCryptoCtxView<'a>;
}

impl<T> Host<T> for WasiCrypto
where
    T: WasiCryptoView + 'static,
{
    fn add_to_linker(linker: &mut Linker<T>) -> anyhow::Result<()> {
        Ok(crypto::add_to_linker::<_, Self>(linker, T::crypto)?)
    }
}

impl<S> Server<S> for WasiCrypto where S: State {}

/// Trait that provides access to the crypto context from the store.
pub trait WasiCryptoView: Send {
    /// Return a [`WasiCryptoCtxView`] from a mutable reference to self.
    fn crypto(&mut self) -> WasiCryptoCtxView<'_>;
}

/// View into the crypto context and resource table.
pub struct WasiCryptoCtxView<'a> {
    /// Mutable reference to the crypto context.
    pub ctx: &'a mut dyn WasiCryptoCtx,

    /// Mutable reference to the resource table.
    pub table: &'a mut ResourceTable,
}

/// Trait implemented by the backend that actually performs crypto operations.
pub trait WasiCryptoCtx: Debug + Send + Sync + 'static {
    /// Generate a new secp256k1 keypair, returning an opaque key ID.
    fn generate_keypair(&self) -> FutureResult<String>;

    /// Return the compressed public key bytes for the given key ID.
    fn public_key(&self, key_id: String) -> FutureResult<Vec<u8>>;

    /// SHA-256 hash the message then sign with the key. Returns compact signature.
    fn sign(&self, key_id: String, message: String) -> FutureResult<Vec<u8>>;

    /// SHA-256 hash the message then verify the signature against the public key.
    fn verify(
        &self,
        pubkey: Vec<u8>,
        message: String,
        signature: Vec<u8>,
    ) -> FutureResult<bool>;
}

impl From<anyhow::Error> for Error {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err.to_string())
    }
}

/// Macro to implement `WasiCryptoView` for a store context type.
#[macro_export]
macro_rules! omnia_wasi_view {
    ($store_ctx:ty, $field_name:ident) => {
        impl omnia_wasi_crypto::WasiCryptoView for $store_ctx {
            fn crypto(&mut self) -> omnia_wasi_crypto::WasiCryptoCtxView<'_> {
                omnia_wasi_crypto::WasiCryptoCtxView {
                    ctx: &mut self.$field_name,
                    table: &mut self.table,
                }
            }
        }
    };
}
