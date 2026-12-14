package io.paymos.netbeans.core;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Security validation, key classification, checkout URL allowlisting, and secret redaction helpers.
 */
public final class PaymosSecurity {

    private static final int MAX_KEY_LENGTH = 256;
    private static final int MAX_URL_LENGTH = 2048;
    private static final Pattern AUTH_HEADER_REDACT =
            Pattern.compile("HMAC-SHA256\\s+[^\\s,;\"]+");
    private static final Pattern SECRET_TOKEN_REDACT =
            Pattern.compile("(?:sk_live_|sk_test_|rs_live_|rs_test_|whsec_)[A-Za-z0-9_\\-]{4,}");

    private PaymosSecurity() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        PAYMENT("Payment"),
        PAYOUT("Payout");

        private final String displayName;

        KeyRole(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Paymos environment determined purely by API key prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        LIVE("Live"),
        SANDBOX("Sandbox");

        private final String displayName;

        KeyEnvironment(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Validated metadata parsed from a Paymos Merchant API key. */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
    }

    /**
     * Validates and classifies a Paymos Merchant API key ({@code pk_live_*}, {@code pk_test_*},
     * {@code rk_live_*}, {@code rk_test_*}). Explicitly rejects widget public keys ({@code wgt_*})
     * and keys containing whitespace or control characters.
     *
     * @param apiKey Merchant API key
     * @return key role, environment, and masked representation
     * @throws IllegalArgumentException if the key is blank, malformed, or uses a disallowed prefix
     */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)) {
            throw new IllegalArgumentException("API key must not contain whitespace or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests. "
                            + "Use a Payment key (pk_live_* / pk_test_*) or Payout key (rk_live_* / rk_test_*).");
        }
        if (apiKey.startsWith("pk_live_") && apiKey.length() > "pk_live_".length()) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_") && apiKey.length() > "pk_test_".length()) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_") && apiKey.length() > "rk_live_".length()) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_test_") && apiKey.length() > "rk_test_".length()) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        throw new IllegalArgumentException(
                "API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.");
    }

    /**
     * Validates a Paymos API signing secret without echoing its value.
     *
     * @param apiSecret Merchant API signing secret
     * @throws IllegalArgumentException if blank or containing ASCII control characters
     */
    public static void validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isBlank()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        for (int i = 0; i < apiSecret.length(); i++) {
            char c = apiSecret.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                throw new IllegalArgumentException("API secret must not contain control characters.");
            }
        }
    }

    /**
     * Returns a masked display representation of an API key suitable for UI labels and logs.
     *
     * @param key raw API key
     * @return masked key string
     */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(empty)";
        }
        if (key.length() <= 12) {
            int prefixLen = Math.min(4, key.length());
            return key.substring(0, prefixLen) + "****";
        }
        return key.substring(0, 8) + "..." + key.substring(key.length() - 4);
    }

    /**
     * Redacts active secrets, signed {@code HMAC-SHA256} headers, and known Paymos secret token
     * prefixes from text before displaying it in UI panels or error details.
     *
     * @param text text to sanitize
     * @param activeSecrets optional active secrets to scrub verbatim
     * @return redacted string (or empty string if {@code text} is null)
     */
    public static String redactSecrets(String text, String... activeSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = text;
        if (activeSecrets != null) {
            for (String secret : activeSecrets) {
                if (secret != null && !secret.isEmpty()) {
                    sanitized = sanitized.replace(secret, "[REDACTED]");
                }
            }
        }
        sanitized = AUTH_HEADER_REDACT.matcher(sanitized).replaceAll("HMAC-SHA256 [REDACTED]");
        sanitized = SECRET_TOKEN_REDACT.matcher(sanitized).replaceAll("[REDACTED]");
        return sanitized;
    }

    /**
     * Strictly validates a Paymos hosted checkout {@code payment_url} returned by the API.
     *
     * <p>Enforces:
     * <ul>
     *   <li>{@code https://} scheme only</li>
     *   <li>Host is {@code paymos.io} or a strict subdomain {@code *.paymos.io}</li>
     *   <li>No embedded credentials (userinfo) and no explicit port syntax</li>
     *   <li>Non-root checkout path with no ASCII control characters, whitespace, backslashes,
     *       double-encoding ({@code %25}), or path traversal ({@code ..} / encoded equivalents)</li>
     * </ul>
     *
     * @param url candidate checkout URL
     * @return validated {@link URI}
     * @throws IllegalArgumentException if validation fails
     */
    public static URI validateCheckoutUrl(String url) {
        return validatePaymosHttpsUrlInternal(url, true, "Checkout payment_url");
    }

    /**
     * Strictly validates any Paymos HTTPS URL (including apex documentation and dashboard origins
     * such as {@code https://paymos.io} or {@code https://app.paymos.io}) prior to opening in a browser.
     *
     * @param url candidate Paymos HTTPS URL
     * @return validated {@link URI}
     * @throws IllegalArgumentException if validation fails
     */
    public static URI validatePaymosHttpsUrl(String url) {
        return validatePaymosHttpsUrlInternal(url, false, "Paymos URL");
    }

    private static URI validatePaymosHttpsUrlInternal(String url, boolean requireNonRootPath, String label) {
        if (url == null || url.isEmpty()) {
            throw new IllegalArgumentException(label + " must not be empty.");
        }
        if (url.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException(label + " exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(url) || url.indexOf('\\') >= 0) {
            throw new IllegalArgumentException(label + " contains disallowed characters.");
        }

        final URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(label + " is not a valid URI.");
        }

        if (!uri.isAbsolute() || uri.getScheme() == null
                || !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException(label + " must use https://.");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException(label + " must not contain credentials.");
        }
        String rawAuthority = uri.getRawAuthority();
        if (uri.getPort() != -1 || (rawAuthority != null && rawAuthority.indexOf(':') >= 0)) {
            throw new IllegalArgumentException(label + " must not specify an explicit port.");
        }
        String host = uri.getHost();
        if (host == null || !isAllowedPaymosHost(host)) {
            throw new IllegalArgumentException(
                    label + " host must be paymos.io or a *.paymos.io subdomain.");
        }
        String rawPath = uri.getRawPath();
        if (requireNonRootPath) {
            if (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath)) {
                throw new IllegalArgumentException(label + " must include a checkout path.");
            }
        }
        if (rawPath != null && !rawPath.isEmpty()) {
            checkNoPathTraversal(rawPath, label);
        }
        if (uri.getRawQuery() != null && containsDisallowedPercentEncoding(uri.getRawQuery())) {
            throw new IllegalArgumentException(label + " query contains disallowed characters.");
        }
        if (uri.getRawFragment() != null && containsDisallowedPercentEncoding(uri.getRawFragment())) {
            throw new IllegalArgumentException(label + " fragment contains disallowed characters.");
        }
        return uri;
    }

    /**
     * Validates an API origin URL (absolute origin without path, query, fragment, or userinfo).
     *
     * @param baseUrl candidate API base URL
     * @param allowLoopbackHttp whether {@code http://} is permitted strictly for loopback test hosts
     * @return normalized base URL without trailing slash
     * @throws IllegalArgumentException if invalid or insecure
     */
    public static String validateApiBaseUrl(String baseUrl, boolean allowLoopbackHttp) {
        if (baseUrl == null || baseUrl.isEmpty()) {
            throw new IllegalArgumentException("API base URL is required.");
        }
        if (baseUrl.length() > MAX_URL_LENGTH || containsWhitespaceOrControl(baseUrl) || baseUrl.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("API base URL contains disallowed characters.");
        }
        final URI uri;
        try {
            uri = URI.create(baseUrl);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("API base URL is not a valid URI.");
        }
        if (!uri.isAbsolute() || uri.getHost() == null) {
            throw new IllegalArgumentException("API base URL must be an absolute origin.");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("API base URL must not contain credentials, query, or fragment.");
        }
        String rawPath = uri.getRawPath();
        if (rawPath != null && !rawPath.isEmpty() && !"/".equals(rawPath)) {
            throw new IllegalArgumentException("API base URL must be an origin without a path.");
        }
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new IllegalArgumentException("API base URL port is out of range.");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        boolean isLoopback = "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
        if (!"https".equals(scheme) && !(allowLoopbackHttp && "http".equals(scheme) && isLoopback)) {
            throw new IllegalArgumentException("API base URL must use https://.");
        }
        return baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
    }

    private static boolean isAllowedPaymosHost(String host) {
        String lower = host.toLowerCase(Locale.ROOT);
        if (lower.startsWith(".") || lower.endsWith(".") || lower.contains("..")) {
            return false;
        }
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!ok) {
                return false;
            }
        }
        return "paymos.io".equals(lower) || lower.endsWith(".paymos.io");
    }

    private static void checkNoPathTraversal(String rawPath, String label) {
        if (rawPath.contains("//")) {
            throw new IllegalArgumentException(label + " path must not contain empty segments.");
        }
        if (containsDisallowedPercentEncoding(rawPath)) {
            throw new IllegalArgumentException(label + " path contains disallowed percent-encoded sequences.");
        }
        String lowerRaw = rawPath.toLowerCase(Locale.ROOT);
        if (lowerRaw.contains("%2e") || lowerRaw.contains("%2f")) {
            throw new IllegalArgumentException(label + " path contains disallowed encoded path separators or dots.");
        }
        validatePathSegments(rawPath, label);

        final String decoded;
        try {
            decoded = URLDecoder.decode(rawPath.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(label + " path contains malformed percent-encoding.");
        }
        if (decoded.indexOf('\\') >= 0 || containsControlChar(decoded) || decoded.contains("//")) {
            throw new IllegalArgumentException(label + " decoded path contains disallowed characters.");
        }
        validatePathSegments(decoded, label);
    }

    private static void validatePathSegments(String path, String label) {
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException(label + " path must not contain traversal segments.");
            }
        }
    }

    /**
     * Rejects malformed percent-encoding, double/multi-encoding ({@code %25}), encoded backslash
     * ({@code %5c}), and any percent-encoded ASCII control byte ({@code %00}..{@code %1f}, {@code %7f}).
     */
    private static boolean containsDisallowedPercentEncoding(String raw) {
        for (int i = 0; i < raw.length(); i++) {
            if (raw.charAt(i) != '%') {
                continue;
            }
            if (i + 2 >= raw.length()) {
                return true;
            }
            int hi = asciiHexDigit(raw.charAt(i + 1));
            int lo = asciiHexDigit(raw.charAt(i + 2));
            if (hi < 0 || lo < 0) {
                return true;
            }
            int decodedByte = (hi << 4) | lo;
            if (decodedByte <= 0x1F || decodedByte == 0x7F || decodedByte == '%' || decodedByte == '\\') {
                return true;
            }
            i += 2;
        }
        return false;
    }

    private static int asciiHexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    private static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                return true;
            }
        }
        return false;
    }
}
