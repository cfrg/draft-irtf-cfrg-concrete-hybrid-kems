# Test Vector Verification

This Go program checks `test-vectors.json` and `negative-test-vectors.json` against an
implementation of the hybrid KEMs built only on the Go standard library (`crypto/mlkem`,
`crypto/ecdh`, and `crypto/sha3`).  It shares no code or cryptographic dependencies with the Rust
reference implementation that generates the vectors.

```bash
go run . ../test-vectors.json ../negative-test-vectors.json
```

Go 1.26 or later is required, for deterministic ML-KEM encapsulation.

For each positive vector, the program recomputes every field from `seed` and `randomness`, and
also decapsulates `ciphertext`.  For each negative vector, it checks that the operation returns an
error, and prints the error.

This program is maintained alongside the reference implementation, so it does not replace
verification of the vectors by other implementors.
