# kira-cdp

Pure-Rust Tier 2 authenticated server browser engine extracted from [`kira-bots/kirabot`](https://github.com/kira-bots/kirabot).

## Modules

- **`launcher`** — Chromium/Chrome discovery, isolated user-data/tmp sandboxing, and CDP pipe launch.
- **`cdp`** — Pure-Rust Chrome DevTools Protocol client over stdio pipes / WebSockets (zero OpenSSL).
- **`session`** — High-level `BrowserService` session manager, navigation, actions, cookie/storage sync, and human takeover.
- **`snapshot`** — Compact accessibility-tree & interactive-ref snapshot extraction.
- **`screencast`** — Ack-paced JPEG screencast streaming for remote takeover UIs.
- **`ssrf_proxy`** — DNS-rebinding & private-IP/CIDR-safe HTTP/CONNECT proxy (`classify_ip`, `canonical_host`, `parse_strict_ip`, `blocked_host_name`).
- **`hitl_guard`** — Deterministic human-in-the-loop guard for sensitive auth/payment/CAPTCHA/OTP actions.
- **`profile_vault`** — XChaCha20-Poly1305 + HKDF-SHA256 encrypted persistent browser profile vault.

## Usage

```toml
[dependencies]
kira-cdp = { git = "https://github.com/kira-bots/kira-cdp.git", tag = "v0.1.0" }
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
