# Paymos Crypto Payments for Apache NetBeans

Official Apache NetBeans IDE plugin (`io.paymos:netbeans-paymos`) for [Paymos](https://paymos.io), a custodial crypto payment processor accepting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (**11 withdrawal networks**; `NEAR` and `SUI` are deposit-only).

## Features

Open the dockable tool window via **Window -> Paymos Crypto Payments** (closed by default on startup so it stays out of your way):

1. **Webhook Verifier (Offline)**
   - Verifies `X-Webhook-Signature` (`t=<unix>,v1=<64-lower-hex>[,v1=<64-lower-hex>]`) locally over exact raw UTF-8 body bytes using constant-time `MessageDigest.isEqual`.
   - Supports dual-`v1=` header rotation and multi-secret rotation with configurable replay tolerance (default `300s`).
   - Generates valid test headers locally and inspects parsed Paymos event envelope fields (`event_id`, `event_type`, `version`, `occurred_at`, `data`) without transmitting secrets anywhere.
2. **Merchant API Inspector**
   - Connects strictly over HTTPS to the single shared Paymos Merchant API host `https://api.paymos.io` (Live or Sandbox is selected automatically by key prefix: `pk_live_*` / `pk_test_*` for Payment operations, `rk_live_*` / `rk_test_*` for Payout operations).
   - Signs requests using canonical `HMAC-SHA256` (`Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp`), with redirects disabled (`HttpClient.Redirect.NEVER`) and bounded response sizes.
   - Supports `GET /v1/time` (parses `server_time` and displays local clock skew), `POST /v1/invoices`, `GET /v1/invoices`, `GET /v1/invoices/{id}`, `POST /v1/invoices/{id}/cancel`, and `GET /v1/balances`.
   - Runs all network I/O off the Swing EDT via `SwingWorker`, validates checkout `payment_url` values strictly against `https://` + `paymos.io` / `*.paymos.io` without traversal or credentials, and keeps credentials strictly in transient IDE memory (never persisted to disk or preferences; secrets are masked and redacted from errors).
3. **Canonical Reference**
   - Quick reference for all 5 supported assets (4 stablecoins + gold-backed `XAUT`), 13 mainnet deposit / 11 withdrawal networks, 45 fiat invoicing currencies, fee schedule, one-click Remote MCP JSON snippet (`https://app.paymos.io/connect/merchant-mcp`), and official Paymos documentation links.

## Compatibility

- Built with `org.apache.netbeans.utilities:nbm-maven-plugin` against public stable Apache NetBeans APIs (`RELEASE240`) with zero implementation-version or friend-only module dependencies, targeting **Apache NetBeans 24+**.
- Requires **Java 17+**.
- **Zero third-party runtime dependencies** (pure Java 17 standard library + provided NetBeans platform APIs).

## Installation

### From Apache NetBeans Plugin Portal / Update Center
1. Open **Tools -> Plugins -> Available Plugins** in Apache NetBeans.
2. Search for **Paymos Crypto Payments** and click **Install**.

### From `.nbm` Archive (Maven Central / Release)
1. Download `netbeans-paymos-1.0.0.nbm` from Maven Central (`io.paymos:netbeans-paymos:1.0.0`) or GitHub Releases.
2. In Apache NetBeans, open **Tools -> Plugins -> Downloaded -> Add Plugins...**, select the `.nbm` file, and complete the wizard.

## Build & Verify

```bash
mvn -B -ntp verify
```

Outputs:
- Installable NetBeans Module archive: `target/netbeans-paymos-1.0.0.nbm`
- Module JAR, sources JAR, and Javadoc JAR in `target/`
- JUnit 5 conformance suite (all 20/20 Paymos signing & webhook vectors) and Failsafe `.nbm` archive verification (`Info/info.xml`, manifest, icons, and dependency checks)

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset:
- **Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Invoicing:** 45 ISO 4217 fiat currencies or crypto.
- **Pricing:** 1.0% standard incoming processing fee (down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed network fee only).

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Verify Webhooks](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)

## License

MIT — see [LICENSE](LICENSE).
