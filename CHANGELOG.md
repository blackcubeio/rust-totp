# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.0.0] - 2026-12-24

The port of `blackcube/totp` 3.0.0.

- `Totp`: `generate`, `validate`, `generate_key`; the common key and named keys (`set_key`); a key derived for one
  use, with a derivation parameter.
- The settings `window`, `step`, `length` and `algorithm`, common or of one key identifier, with their setters and
  getters; `TotpOptions` for the common ones.
- `Algorithm`: `sha1`, `sha224`, `sha256`, `sha384`, `sha512`.
- `TotpError`: what is refused, with the messages of the PHP.
- Documentation: `docs/` for developers, `llm-doc/` for LLMs, shipped in the crate; the examples of `docs/` are
  compiled by the tests.
