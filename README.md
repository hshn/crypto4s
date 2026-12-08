# crypto4s [![Test](https://github.com/hshn/crypto4s/actions/workflows/test.yml/badge.svg)](https://github.com/hshn/crypto4s/actions/workflows/test.yml)

`crypto4s` is a Scala library for cryptographic operations. It provides a set of utilities and abstractions to work with various cryptographic algorithms and data types.

## Features
- Support for multiple cryptographic algorithms (RSA, ECDSA P-384, AES, SHA-1, SHA-256, SHA-384, SHA-512, HMAC, Argon2)
- Signatures: RS256, and ES384 in the JOSE R||S form
- Type-safe abstractions for cryptographic operations
- X.509 certificates: read DER-encoded RSA and P-384 certificates, and create self-signed ones with `crypto4s-bouncycastle`
