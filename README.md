# Kira CDP (`kira-bots/kira-cdp`)

Zero-OpenSSL Rust **Chrome DevTools Protocol (CDP)** automation engine powering Tier 2 authenticated server browsing, SSRF-enforced proxying, human-in-the-loop (HITL) safety gates, encrypted profile vaults, and ack-paced mobile takeover screencasting for **Kira Bot**.

---

## 1. Role in the 9-Repository Ecosystem

| Repo | Relationship |
| :--- | :--- |
| **`kira-bots/kira-cdp`** (this repo) | Standalone Rust library crate (`kira-cdp`) implementing headless Chrome lifecycle, CDP WebSocket protocol, DOM/AX snapshotting, SSRF proxy, and screencast control. |
| **`kira-bots/kira-daemon`** | Primary consumer via Cargo Git tag dependency (`kira-cdp = { git = "...", tag = "v0.1.0" }`), mounted into `server.rs` through `browser_hook.rs`. |
| **`kira-bots/kira-browser-kit`** | Kotlin client adapter (`DaemonBrowserAdapter`) and Compose UI (`RemoteBrowserCanvas`) speaking `browser.*` JSON-RPC to `kira-cdp` via `kira-daemon`. |

Sibling repos: `kirabot`, `kira-llm-kit`, `kira-security-kit`, `kira-mcp-kit`, `kira-agent-core`, `kira-ui-kit`.

---

## 2. Source & Module Map

```text
kira-cdp/src/
├── lib.rs            # Public crate exports
├── cdp.rs            # Pure-Rustls CDP WebSocket transport, session multiplex, request/event dispatch
├── launcher.rs       # Headless Chrome/Chromium binary discovery & hardened process flags
├── session.rs        # `BrowserService` JSON-RPC router (`browser.open`, `snapshot`, `act`, `screenshot`, `takeover.*`, `sync_session`, `close`, hibernation)
├── snapshot.rs       # Compact interactive `@eN` element extraction, batching, query/selector filtering
├── screencast.rs     # Ack-paced `Page.startScreencast` controller (quality 45..65, maxWidth 540..720, drop-oldest, 0 KB/s idle, LLM blindness, Passkey detection)
├── hitl_guard.rs     # Consequential action detector (payments, passwords, destructive submits) + annotated highlight screenshot
├── profile_vault.rs  # At-rest XChaCha20-Poly1305 sealing/unsealing of persistent Chrome profile archives
└── ssrf_proxy.rs     # Shared IPv4/IPv6 classifier (`classify_ip`, `canonical_host`, `blocked_host_name`) + local HTTP CONNECT SSRF proxy
```

---

## 3. Core Contracts & Security Invariants

1. **Total LLM Blindness During Human Takeover:**
   - Calling `browser.takeover.start` immediately flips `ScreencastController::takeover_active = true`, rejecting all LLM `browser.snapshot`, `browser.act`, and `browser.screenshot` calls with `LlmBlindDuringTakeover` until `browser.takeover.stop` finishes.
   - `browser.takeover.stop` bounds `Page.stopScreencast` with a timeout and unconditionally calls `end_takeover()`, purging buffered frames and returning idle bandwidth to **0 KB/s**.
2. **Strict SSRF Defense (`ssrf_proxy.rs`):**
   - Blocks loopback, RFC1918, CGNAT/Tailscale (`100.64.0.0/10`), link-local/metadata (`169.254.169.254`), IPv6 ULA/site-local/NAT64/6to4/mapped-IPv4, single-label hosts, and `.local`/`.lan`/`.internal` suffixes — reused directly by `kira-daemon` as well.
3. **Zero-Idle Resource Discipline:**
   - Sessions hibernate and seal profiles via `hibernate_all_sessions()` on idle timeout or daemon shutdown/OTA restart.
4. **Encrypted Cookie/Session Sync:**
   - Supports injecting cookies & `localStorage` from a phone's `WKWebView` / Android WebView into Chrome's CDP jar (`browser.sync_session`) with verification count.

---

## 4. Zero-macOS Linux CI & Release Workflow

- CI runs exclusively on **`ubuntu-24.04`** (`.github/workflows/ci.yml`): `cargo test --locked`, `cargo clippy`, and zero-OpenSSL dependency audit.
- **Publish / Consume:** Tag `vX.Y.Z` on `main`, wait for green CI, then update the `tag = "vX.Y.Z"` pin in `kira-daemon/kira-daemon/Cargo.toml` (and sync `kira-daemon/Cargo.lock`).
