# WasiCrypto Design — secp256k1 for TEE-Protected Agent Skills

## Goal

Enable AI agents to invoke cryptographic operations (key generation, signing,
verification) without ever seeing the private key material. The private key
lives exclusively in the Omnia host runtime, protected by the WASM sandbox
and (in production) by a TEE.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│  AI Agent (external LLM — Claude, etc.)             │
│                                                     │
│  Skills / Tools:                                    │
│  ┌─────────────────────────────────────────┐        │
│  │ sign_message(key_id, message) -> sig    │──HTTP──┐
│  │ get_public_key(key_id) -> pubkey        │──HTTP──┤
│  │ verify(pubkey, message, sig) -> bool    │──HTTP──┤
│  │ generate_key() -> key_id               │──HTTP──┤
│  └─────────────────────────────────────────┘        │
└─────────────────────────────────────────────────────┘
                                                      │
┌─────────────────────────────────────────────────────┐
│  Omnia Runtime (TEE)                                │
│  ┌───────────────────────────────────┐              │
│  │  Guest (WASM) — Skill Gateway     │◄─────────────┘
│  │                                   │              │
│  │  POST /keys       -> generate()   │──WASI call──┐│
│  │  GET  /keys/:id   -> pubkey()     │──WASI call──┤│
│  │  POST /sign       -> sign()       │──WASI call──┤│
│  │  POST /verify     -> verify()     │──WASI call──┤│
│  └───────────────────────────────────┘             ││
│  ┌───────────────────────────────────┐             ││
│  │  Host: WasiCrypto                 │◄────────────┘│
│  │  - secp256k1 keygen/sign/verify   │              │
│  │  - keys held in memory            │              │
│  │  - persists via WasiVault         │              │
│  └──────────────┬────────────────────┘              │
│  ┌──────────────▼────────────────────┐              │
│  │  Host: WasiVault (internal)       │              │
│  │  - stores serialised key bytes    │              │
│  │  - not exposed to guest           │              │
│  └───────────────────────────────────┘              │
└─────────────────────────────────────────────────────┘
```

## Security Properties

1. **Private key never crosses the WASM boundary** — the guest can only
   reference keys by opaque ID.
2. **WASM sandbox** — even a compromised guest cannot read host memory.
3. **TEE isolation** — in production the host runs in encrypted memory;
   the operator cannot extract keys.
4. **Attestation** — remote parties can verify the exact guest code running
   inside a genuine TEE, establishing trust in the signing key.

## WIT Interface

```wit
package omnia:crypto@0.1.0;

interface crypto {
  variant error {
    key-not-found,
    invalid-signature,
    invalid-key,
    other(string),
  }

  /// Generate a new secp256k1 keypair. Returns an opaque key ID.
  generate-keypair: async func() -> result<string, error>;

  /// Return the compressed public key (33 bytes) for the given key ID.
  public-key: async func(key-id: string) -> result<list<u8>, error>;

  /// Sign a 32-byte message hash. Returns a 64-byte compact signature.
  sign: async func(key-id: string, message: list<u8>) -> result<list<u8>, error>;

  /// Verify a signature against a public key (no key-id needed).
  verify: async func(
    pubkey: list<u8>,
    message: list<u8>,
    signature: list<u8>,
  ) -> result<bool, error>;
}

world imports {
  import crypto;
}
```

## Crate Structure

Crate name: `omnia-wasi-crypto` (follows omnia naming convention required
by the `omnia::runtime!` macro).

```
crypto/
├── Cargo.toml
├── wit/
│   └── crypto.wit          # arena:crypto@0.1.0 WIT interface
└── src/
    ├── lib.rs              # conditional host/guest re-exports
    ├── guest.rs            # wit-bindgen bindings for wasm32
    ├── host.rs             # WasiCrypto struct, Host<T> impl, traits, view macro
    └── host/
        ├── crypto_impl.rs  # HostWithStore WASI method dispatch
        └── default_impl.rs # In-memory secp256k1 backend (CryptoDefault)
```

## Guest HTTP Endpoints

| Method | Path          | Body                              | Response                        |
|--------|---------------|-----------------------------------|---------------------------------|
| POST   | `/keys`       | `{}`                              | `{ "key_id": "..." }`          |
| GET    | `/keys/:id`   | —                                 | `{ "public_key": "0x..." }`    |
| POST   | `/sign`       | `{ "key_id": "...", "message": "0x..." }` | `{ "signature": "0x..." }` |
| POST   | `/verify`     | `{ "public_key": "0x...", "message": "0x...", "signature": "0x..." }` | `{ "valid": true }` |

## Dependencies

- `secp256k1` (with `rand-std` feature) — key generation, signing, verification
- `omnia` / `wasmtime` — host capability plumbing
- `wit-bindgen` — guest-side WIT bindings
- `uuid` or similar — opaque key ID generation

## Open Questions

- Key persistence: use WasiVault internally, or derive deterministically
  from a TEE-sealed seed?
- Should `generate-keypair` accept a label/alias for the key?
- Rate limiting or access control on key generation?
