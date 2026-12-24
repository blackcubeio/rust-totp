# blackcube-totp — Extension

The crate does not extend by configuration: it has one struct, four settings and the keys. A new behaviour is a change of the struct, made in the PHP, in the Node and here together, so that the three keep giving the same codes.

## Changing the crate

In this order:

1. Change the PHP class (`blackcube/totp`, `src/Totp.php`) and take from it the codes of the new case: they become new entries of `PHP_VECTORS` (`tests/totp.rs`).
2. Change `src/totp.rs`: the same rule, the same check, the same message.
3. Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`: the RFC vectors and every PHP vector stay green, every example of `docs/` runs.
4. Document it in the page of `docs/` and the part of `llm-doc/` it belongs to, and in `README.md` if the table of topics changes.

Conventions of the existing code to copy: explicit comparisons (`== true`, `== false`, never `!`; `bool_comparison` is allowed in `Cargo.toml` for that), `match` rather than `if … else`, one exit per function, the key identifier as last argument (`Option<&str>`), a setter that checks then returns the `Totp`, a doc comment that states the rule, lines of 120 characters (`rustfmt.toml`).

## What is internal

Not exported from `src/lib.rs`, hence not reachable:

| Internal | File |
|---|---|
| `MIN_LENGTH`, `MAX_LENGTH`, `FUTURE_STEPS`, `KEY_BYTES` | `src/totp.rs` |
| `Totp::composite_key`, `counter`, `now`, `generate_code`, `is_same_code` | `src/totp.rs` |
| `Algorithm::hmac` | `src/algorithm.rs` |
| `normalize`, `decode`, `encode`, `LENIENT_BASE32` | `src/base32.rs` |

## Not extensible

| Element | Reason |
|---|---|
| steps after the current one | always one (`FUTURE_STEPS`); the window only reaches into the past |
| length | 6 to 10 digits: the truncated value, 31 bits, gives no more |
| algorithm | the five of `Algorithm`, each with a digest of 20 bytes at least; a sixth is a change of the enum |
| key format | Base32 only; no raw bytes, no hexadecimal |
| T0 of RFC 6238 | always 0 (the Unix epoch), as in the PHP |
| storage of the keys | in memory, in the `Totp`; persisting them is the caller's job |
| settings after start-up | the setters need `&mut`: a shared `Totp` does not change |
