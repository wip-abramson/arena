//! WASI method dispatch — bridges generated host traits to our WasiCryptoCtx.

use wasmtime::component::Accessor;

use crate::host::generated::arena::crypto::crypto::Error;
use crate::host::generated::arena::crypto::crypto::{Host, HostWithStore};
use crate::host::{Result, WasiCrypto, WasiCryptoCtxView};

impl HostWithStore for WasiCrypto {
    async fn generate_keypair<T>(accessor: &Accessor<T, Self>) -> Result<String> {
        Ok(accessor
            .with(|mut store| store.get().ctx.generate_keypair())
            .await?)
    }

    async fn public_key<T>(
        accessor: &Accessor<T, Self>,
        key_id: String,
    ) -> Result<Vec<u8>> {
        Ok(accessor
            .with(|mut store| store.get().ctx.public_key(key_id))
            .await?)
    }

    async fn sign<T>(
        accessor: &Accessor<T, Self>,
        key_id: String,
        message: String,
    ) -> Result<Vec<u8>> {
        Ok(accessor
            .with(|mut store| store.get().ctx.sign(key_id, message))
            .await?)
    }

    async fn verify<T>(
        accessor: &Accessor<T, Self>,
        pubkey: Vec<u8>,
        message: String,
        signature: Vec<u8>,
    ) -> Result<bool> {
        Ok(accessor
            .with(|mut store| store.get().ctx.verify(pubkey, message, signature))
            .await?)
    }
}

impl Host for WasiCryptoCtxView<'_> {
    fn convert_error(&mut self, err: Error) -> wasmtime::Result<Error> {
        Ok(err)
    }
}
