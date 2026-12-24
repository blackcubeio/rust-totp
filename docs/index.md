# Documentation — blackcube-totp

Time-based one-time passwords of RFC 6238: a code of six to ten digits computed from a secret key and the time, that
changes every step and that the server validates without storing it. The crate is the port of `blackcube/totp`: a
code generated in PHP validates here, and the other way round.

## What this crate gives you

```text
  PHP (blackcube/totp)                          Rust, with this crate
  $totp->setKey($key, 'login')                  totp.set_key(key, Some("login"))?
  $totp->generate(keyIdentifier: 'login')       totp.generate(None, None, Some("login"))?
  $totp->validate($token, 'user-42')            totp.validate(token, Some("user-42"), None, None)?
  new Totp(step: 300)                           Totp::new(TotpOptions { step: 300, ..TotpOptions::default() })?
```

## Contents

| File | Topic |
|---|---|
| [installation.md](installation.md) | Install, import, the `Totp` of the application, the tests |
| [codes.md](codes.md) | Generating and validating a code, the window, the step, the length, the algorithm |
| [keys.md](keys.md) | The common key, named keys, derived keys, a new key, Base32 |

## When to use what

| You want to… | Use |
|---|---|
| A code for an authenticator app | `Totp::default()`, `set_key(key, None)`, `validate(token, None, None, None)` |
| A new secret for a user | `generate_key()` |
| Several secrets in one object (login, reset, captcha) | `set_key(key, Some(key_identifier))`, then the identifier as last argument |
| One secret, one code per user, form or challenge | a derivation parameter: `generate(Some(parameter), …)`, `validate(token, Some(parameter), …)` |
| A code that lasts minutes, not seconds | `step` and `window`: see [codes.md](codes.md) |
| A code of a given moment | the `timestamp` argument, in seconds |

## Conventions

- **The value first, the key identifier last.** Every method takes the key identifier as its last argument; with
  `None`, it works on the common value. A setter returns the `Totp`: the calls chain.
- **The common key is not a fallback.** An identifier no key was set under is an error, it never borrows the common
  key.
- **Settings are common unless a key identifier has its own.** The options of `Totp::new` are the common settings;
  `set_window(10, Some("login"))` changes the window of `login` and nothing else.
- **A mistake is refused where it is made.** A setting out of range, a key that is empty or not Base32, an unknown
  algorithm name are a `TotpError` in the setter, not when a code is computed.
- **Set, then shared.** The setters take the `Totp` as `&mut`: the keys and the settings are given while the
  application starts. `generate` and `validate` take it as `&`: once built, it is shared by every request.
- **Timestamps in seconds**, as in the PHP.
- **Same codes as the PHP.** Every case of the PHP class is replayed by the tests: see
  [installation.md](installation.md).
