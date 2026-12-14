# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `netbeans-paymos`, please email **security@paymos.io** with reproduction details. Please do not open a public GitHub issue for undisclosed security vulnerabilities.

## Security Architecture

- **Zero Credential Persistence:** API keys, API secrets, and webhook signing secrets are held exclusively in transient Swing memory (`JPasswordField`), wiped when cleared or when the Paymos tool window closes, and never stored in NetBeans preferences or disk files.
- **Strict Prefix Validation & Redaction:** Merchant API keys are strictly validated against `pk_live_*`, `pk_test_*`, `rk_live_*`, and `rk_test_*`. Public widget keys (`wgt_*`) and control characters are rejected. Active secrets and signed `HMAC-SHA256` headers are redacted from error summaries and UI output.
- **Transport Hardening:** The Merchant API client targets `https://api.paymos.io` over HTTPS only, disables HTTP redirects (`HttpClient.Redirect.NEVER`) so signed `Authorization` headers cannot leak across origins, bounds HTTP response sizes (2 MiB cap), and runs all I/O off the Swing EDT.
- **Strict Checkout URL Allowlist:** Checkout `payment_url` links are verified before enabling browser launch: `https://` scheme only, `paymos.io` or `*.paymos.io` host only, no embedded credentials, no explicit ports, no `%25` multi-encoding or encoded control bytes, and no raw or percent-encoded path traversal sequences.
- **Fail-Closed Offline Webhook Verification:** `PaymosWebhookVerifier` verifies `X-Webhook-Signature` over exact raw UTF-8 payload bytes using constant-time `MessageDigest.isEqual`, enforces bounded payload size (1 MiB) and overflow-safe replay tolerance windows, and never transmits secrets.
