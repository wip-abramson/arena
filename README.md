# Arena

Omnia-based Docker runtime with an HTTP echo handler and TEE-ready cryptographic signing. The guest runs as a WebAssembly component inside a sandboxed Omnia runtime.

## Quick Start

```bash
# Build and run with Docker
docker compose up --build

# In another terminal — generate a keypair, sign, and verify
curl -X POST http://localhost:8080/keys
# => {"key_id":"key-0"}

curl http://localhost:8080/keys/key-0
# => {"public_key":"02ab3f..."}

curl -X POST http://localhost:8080/sign \
  -H "Content-Type: application/json" \
  -d '{"key_id": "key-0", "message": "hello world"}'
# => {"signature":"3045..."}

# Use the public_key and signature from the responses above:
curl -X POST http://localhost:8080/verify \
  -H "Content-Type: application/json" \
  -d '{"public_key": "03f72de75753ee68c0478486e9dbb84e74118f63afce615c8d82e537dd9f55156c", "message": "hello world", "signature": "30dfdd38cbeefbb1d4d661e319773ef51c253fbd4e4d42863d5e1fa32f4946a24ac3334e432617bd443ea393258b7344045673dccf1b53437b517822e0c4e9e3"}'
# => {"valid":true}

# Echo still works on any other path
curl -X POST http://localhost:8080/any/path -H "X-Custom: foo" -d '{"hello":"world"}'

# Stop
docker compose down
```

## Local Development

```bash
# Build guest (WASM) and runtime
cargo build -p arena-guest --target wasm32-wasip2
cargo build -p arena-runtime

# Run
./target/debug/arena-runtime run ./target/wasm32-wasip2/debug/arena_guest.wasm
```

The server listens on `http://localhost:8080`.

## Crypto Endpoints

The runtime exposes secp256k1 cryptographic operations as HTTP endpoints. Private keys never leave the host — the WASM guest can only reference them by opaque ID.

### Generate a keypair

```bash
curl -X POST http://localhost:8080/keys
```

```json
{ "key_id": "key-0" }
```

### Get a public key

```bash
curl http://localhost:8080/keys/key-0
```

```json
{ "public_key": "02a1b2c3..." }
```

The public key is returned as a hex-encoded 33-byte compressed secp256k1 point.

### Sign a message

```bash
curl -X POST http://localhost:8080/sign \
  -H "Content-Type: application/json" \
  -d '{"key_id": "key-0", "message": "hello world"}'
```

```json
{ "signature": "3045..." }
```

The message is SHA-256 hashed before signing. The signature is a hex-encoded 64-byte compact ECDSA signature.

### Verify a signature

```bash
curl -X POST http://localhost:8080/verify \
  -H "Content-Type: application/json" \
  -d '{
    "public_key": "02a1b2c3...",
    "message": "hello world",
    "signature": "3045..."
  }'
```

```json
{ "valid": true }
```

All hex values (`public_key`, `signature`) should be provided without a `0x` prefix.

## Echo Endpoint

Any request that doesn't match a crypto route falls through to the echo handler, which returns the request details as JSON:

```bash
curl -X POST http://localhost:8080/anything -H "X-Custom: foo" -d '{"hello":"world"}'
```

```json
{
  "method": "POST",
  "path": "/anything",
  "query": null,
  "headers": { "x-custom": "foo", "content-type": "application/json" },
  "body": "{\"hello\":\"world\"}"
}
```

## Tests

```bash
# Unit tests for the crypto crate (secp256k1 sign/verify)
cargo test -p omnia-wasi-crypto

# Integration test (requires building artifacts first)
cargo build -p arena-guest --target wasm32-wasip2
cargo build -p arena-runtime
cargo test -p arena-runtime --test echo_integration
```

## Project Structure

```
├── crypto/       Crypto WASI capability (omnia-wasi-crypto)
│   ├── wit/      WIT interface definition (arena:crypto@0.1.0)
│   └── src/      Host: secp256k1 backend, Guest: WIT bindings
├── guest/        WASM component compiled to wasm32-wasip2
├── runtime/      Omnia host runtime (WasiHttp + WasiOtel + WasiCrypto)
├── docs/         Design documents
├── Dockerfile    Multi-stage production build
└── docker-compose.yml
```
