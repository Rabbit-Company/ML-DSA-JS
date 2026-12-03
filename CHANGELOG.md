# Changelog

## 1.0.0

- First release: key generation, signing and verification with ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204), built from RustCrypto `ml-dsa` 0.1 and compiled to WebAssembly.
- Hedged signing with fresh randomness and support for FIPS 204 context strings.
- Secret keys and randomness are wiped from WebAssembly memory after every call.
- Tested against the NIST ACVP test vectors.
