# ML-DSA-JS

[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) (FIPS 204) post-quantum signatures for browsers, Bun, Deno and Node.js, compiled to WebAssembly from the RustCrypto [`ml-dsa`](https://crates.io/crates/ml-dsa) crate.

ML-DSA is the signature algorithm NIST standardized to replace RSA and elliptic curve signatures such as Ed25519 and ECDSA, which quantum computers can break.

```bash
npm i @rabbit-company/ml-dsa
```

## Usage

```js
import MlDsa from "@rabbit-company/ml-dsa";

const { publicKey, secretKey } = await MlDsa.ML_DSA_65.generateKeyPair();

const signature = await MlDsa.ML_DSA_65.sign("4d7f2a9c1e8b", secretKey, { context: "my-app invoice v1" });
const valid = await MlDsa.ML_DSA_65.verify(signature, "4d7f2a9c1e8b", publicKey, { context: "my-app invoice v1" });
```

| Parameter set | NIST category | Secret key | Public key  | Signature   |
| ------------- | ------------- | ---------- | ----------- | ----------- |
| `ML_DSA_44`   | 2             | 32 bytes   | 1,312 bytes | 2,420 bytes |
| `ML_DSA_65`   | 3             | 32 bytes   | 1,952 bytes | 3,309 bytes |
| `ML_DSA_87`   | 5             | 32 bytes   | 2,592 bytes | 4,627 bytes |

- The secret key is the 32 byte seed of FIPS 204 key generation. The same seed gives the same key pair in every implementation that follows FIPS 204.
- Signing is hedged: every signature mixes in fresh randomness, so signing the same message twice gives two different signatures. Both verify.
- The optional `context` (at most 255 bytes) is the FIPS 204 context string. A signature only verifies with the context it was made with. Use a different context for each kind of message you sign.
- This is pure ML-DSA. The pre-hashed variant (HashML-DSA) is not included.
- Signatures with the wrong length, another context or from another parameter set are refused.
- Secret keys and randomness are wiped from WebAssembly memory after every call. The WebAssembly module is embedded and loads on first use.
- Tested against the NIST ACVP test vectors for key generation, signing and verification.

## Building

```bash
bun run build-rust   # test the Rust code, compile it to WebAssembly and embed it
bun run build        # bundle the module
bun test
```

`build-rust` needs the `wasm32-unknown-unknown` Rust target.
