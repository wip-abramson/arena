---
name: crypto
description: "TEE-protected secp256k1 cryptographic operations — generate keypairs, sign messages, verify signatures. Keys never leave the runtime. Use when you need to generate keys, sign data, or verify signatures."
argument-hint: "[operation] [args...]"
allowed-tools: Bash(curl *)
---

# TEE Crypto Skill

You have access to secp256k1 cryptographic operations running inside a TEE-protected WASM sandbox at `http://localhost:8080`. Private keys never leave the runtime — you can only reference them by opaque key ID.

All messages are SHA-256 hashed before signing/verification. All hex values use no `0x` prefix.

## Operations

### Generate a keypair

```bash
curl -s -X POST http://localhost:8080/keys
```

Response: `{"key_id":"key-0"}`

The `key_id` is an opaque identifier. Store it — you need it for signing and public key retrieval.

### Get a public key

```bash
curl -s http://localhost:8080/keys/{key_id}
```

Response: `{"public_key":"02ab3f..."}`

Returns a hex-encoded 33-byte compressed secp256k1 public key.

### Sign a message

```bash
curl -s -X POST http://localhost:8080/sign \
  -H "Content-Type: application/json" \
  -d '{"key_id": "KEY_ID", "message": "MESSAGE"}'
```

Response: `{"signature":"3045..."}`

Returns a hex-encoded 64-byte compact ECDSA signature.

### Verify a signature

```bash
curl -s -X POST http://localhost:8080/verify \
  -H "Content-Type: application/json" \
  -d '{"public_key": "PUBKEY_HEX", "message": "MESSAGE", "signature": "SIG_HEX"}'
```

Response: `{"valid":true}` or `{"valid":false}`

## Task

Perform the requested cryptographic operation: $ARGUMENTS

Steps:
1. Determine which operation is needed (generate, get-pubkey, sign, or verify)
2. Call the appropriate endpoint using curl
3. Parse the JSON response
4. If the operation requires chaining (e.g. "sign this message" implies generating a key first if none exists), perform all necessary steps
5. Report results clearly — show key IDs, public keys, and signatures
