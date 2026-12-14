# Changelog

All notable changes to `io.paymos:netbeans-paymos` are documented in this file.

## [1.0.0] - 2026-12-14

### Added
- Initial release of **Paymos Crypto Payments for Apache NetBeans** (`io.paymos:netbeans-paymos:1.0.0`, `packaging=nbm`).
- Non-intrusive dockable `PaymosTopComponent` (**Window -> Paymos Crypto Payments**, closed by default on startup, `PERSISTENCE_NEVER`).
- **Webhook Verifier (Offline)** tab with constant-time `X-Webhook-Signature` verification, multi-secret and dual-`v1=` rotation, replay tolerance checks, local test header generator, and parsed event envelope inspection.
- **Merchant API Inspector** tab running off the Swing EDT via `SwingWorker` against `https://api.paymos.io` with canonical `HMAC-SHA256` signing, `GET /v1/time`, `POST /v1/invoices`, `GET /v1/invoices`, `GET /v1/invoices/{id}`, `POST /v1/invoices/{id}/cancel`, and `GET /v1/balances`.
- **Canonical Reference** tab covering all 5 supported assets (4 stablecoins + gold-backed `XAUT`), 13 mainnet deposit / 11 withdrawal networks, pricing, Remote MCP snippet, and official `paymos.io` documentation links.
- Zero third-party runtime dependencies (pure Java 17 stdlib + public stable Apache NetBeans APIs `RELEASE240`) and full 20/20 Paymos conformance vector test suite.
