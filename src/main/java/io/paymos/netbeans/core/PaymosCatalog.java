package io.paymos.netbeans.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical Paymos product, wire-protocol, asset, network, currency, and documentation catalog.
 */
public final class PaymosCatalog {

    /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
    public static final String DEFAULT_API_BASE_URL = "https://api.paymos.io";

    /** Merchant Dashboard URL. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Official remote OAuth 2.1 Streamable HTTP Merchant MCP endpoint. */
    public static final String REMOTE_MCP_URL = "https://app.paymos.io/connect/merchant-mcp";

    /** Canonical webhook signature HTTP header. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Canonical request timestamp HTTP header. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical Authorization scheme prefix. */
    public static final String AUTH_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Plugin version matching {@code pom.xml}. */
    public static final String PLUGIN_VERSION = "1.0.0";

    /** Canonical User-Agent header sent by the Inspector client. */
    public static final String USER_AGENT = "paymos-netbeans/" + PLUGIN_VERSION;

    /** Summary of custodial processing model and fee schedule. */
    public static final String PRODUCT_SUMMARY =
            "Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset. "
                    + "Accepts 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet deposit "
                    + "networks (11 withdrawal networks; NEAR and SUI are deposit-only), with invoicing in 45 fiat "
                    + "currencies or crypto. Standard incoming processing fee is 1.0% per settled transfer (down to "
                    + "0.3% on request for high-volume merchants), with 0% Paymos withdrawal commission (disclosed "
                    + "network fee only).";

    /** Supported Paymos crypto asset metadata. */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /** Supported Paymos mainnet network metadata. */
    public record SupportedNetwork(String code, String displayName, boolean depositsEnabled, boolean withdrawalsEnabled) {
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }

        /** Returns a concise human-readable withdrawal capability label. */
        public String withdrawalLabel() {
            return withdrawalsEnabled ? "Enabled" : "Deposit-only";
        }
    }

    /** Verified documentation link entry. */
    public record DocLink(String title, String url, String summary) {
        public DocLink {
            Objects.requireNonNull(title, "title");
            Objects.requireNonNull(url, "url");
            Objects.requireNonNull(summary, "summary");
        }
    }

    /**
     * All 5 supported crypto assets: 4 stablecoins (USDT, USDC, USD1, DAI) and 1 gold-backed asset (XAUT).
     */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed token)")
    );

    /**
     * All 13 supported mainnet deposit networks (11 withdrawal networks; NEAR and SUI are deposit-only).
     */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", true, true),
            new SupportedNetwork("ERC20", "Ethereum", true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", true, true),
            new SupportedNetwork("POLYGON", "Polygon", true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", true, true),
            new SupportedNetwork("BASE", "Base", true, true),
            new SupportedNetwork("TON", "TON", true, true),
            new SupportedNetwork("AVAX", "Avalanche", true, true),
            new SupportedNetwork("SOL", "Solana", true, true),
            new SupportedNetwork("NEAR", "NEAR", true, false),
            new SupportedNetwork("SUI", "Sui", true, false),
            new SupportedNetwork("PLASMA", "Plasma", true, true)
    );

    /**
     * Canonical 45 ISO 4217 fiat invoicing currencies mapped to minor-unit decimal precision.
     */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        // Major two-decimal currencies first for convenient UI selection, followed by the full canonical set
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        // Zero-decimal currencies (4)
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        // Three-decimal currencies (2)
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);
    }

    /** Verified live Paymos documentation and product URLs. */
    public static final List<DocLink> DOC_LINKS = List.of(
            new DocLink("Paymos Home", "https://paymos.io", "Custodial crypto payment processor overview"),
            new DocLink("API Overview", "https://paymos.io/docs/overview", "Merchant API architecture, signing, and quickstart"),
            new DocLink("Verify Webhooks", "https://paymos.io/docs/webhooks/verify", "X-Webhook-Signature HMAC-SHA256 verification guide"),
            new DocLink("Supported Currencies", "https://paymos.io/docs/supported-currencies", "4 stablecoins, gold-backed XAUT, 13 deposit networks, 45 fiat currencies"),
            new DocLink("Sandbox Testing", "https://paymos.io/docs/testing", "Testing invoices, deposits, refunds, and payouts with pk_test_ / rk_test_ keys"),
            new DocLink("Error Codes", "https://paymos.io/docs/errors/codes", "RFC 9457 Problem Details catalog and remediation"),
            new DocLink("Pricing", "https://paymos.io/pricing", "1.0% standard incoming fee (down to 0.3% on request), 0% Paymos withdrawal commission"),
            new DocLink("Privacy Policy", "https://paymos.io/privacy", "Paymos data protection and privacy notice")
    );

    private PaymosCatalog() {
    }

    /**
     * Builds the canonical remote MCP client configuration JSON snippet for {@value #REMOTE_MCP_URL}.
     *
     * @return formatted JSON configuration snippet
     */
    public static String remoteMcpConfigJson() {
        Map<String, Object> server = new LinkedHashMap<>();
        server.put("type", "http");
        server.put("url", REMOTE_MCP_URL);
        Map<String, Object> servers = new LinkedHashMap<>();
        servers.put("paymos", server);
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("mcpServers", servers);
        return PaymosJson.prettyPrint(root);
    }
}
