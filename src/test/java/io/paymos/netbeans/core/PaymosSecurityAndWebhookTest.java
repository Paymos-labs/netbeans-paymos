package io.paymos.netbeans.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Security, rotation, replay-boundary, checkout URL allowlist, key-classification,
 * secret-redaction, JSON-hardening, and catalog-integrity tests.
 */
class PaymosSecurityAndWebhookTest {

    @Test
    void multiSecretRotationAndDualV1HeaderVerification() {
        byte[] body = "{\"event_id\":\"evt_rot\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_rot\"}}"
                .getBytes(StandardCharsets.UTF_8);
        String oldSecret = "whsec_old_rotation_secret";
        String newSecret = "whsec_new_rotation_secret";

        String rotatedHeader = PaymosWebhookVerifier.generateRotatedHeader(oldSecret, newSecret, body, 1700000000L);

        PaymosWebhookVerifier.VerificationResult byNew = PaymosWebhookVerifier.verify(
                List.of("whsec_unrelated", newSecret), rotatedHeader, body, 1700000000L, 300L);
        assertTrue(byNew.valid());
        assertEquals(1, byNew.matchedSecretIndex());
        assertEquals(1, byNew.matchedSignatureIndex());

        PaymosWebhookVerifier.VerificationResult byOld = PaymosWebhookVerifier.verify(
                List.of(oldSecret), rotatedHeader, body, 1700000000L, 300L);
        assertTrue(byOld.valid());
        assertEquals(0, byOld.matchedSecretIndex());
        assertEquals(0, byOld.matchedSignatureIndex());
    }

    @Test
    void timestampSkewExactBoundariesAndOverflowSafety() {
        byte[] body = "{\"event_id\":\"evt_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}"
                .getBytes(StandardCharsets.UTF_8);
        String secret = "whsec_boundary";
        String header = PaymosWebhookVerifier.generateHeader(secret, body, 1700000000L);

        assertTrue(PaymosWebhookVerifier.verify(secret, header, body, 1700000300L, 300L).valid());
        assertTrue(PaymosWebhookVerifier.verify(secret, header, body, 1699999700L, 300L).valid());

        PaymosWebhookVerifier.VerificationResult tooOld =
                PaymosWebhookVerifier.verify(secret, header, body, 1700000301L, 300L);
        assertFalse(tooOld.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, tooOld.reason());

        PaymosWebhookVerifier.VerificationResult tooFuture =
                PaymosWebhookVerifier.verify(secret, header, body, 1699999699L, 300L);
        assertFalse(tooFuture.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, tooFuture.reason());

        PaymosWebhookVerifier.VerificationResult negTol =
                PaymosWebhookVerifier.verify(secret, header, body, 1700000000L, -1L);
        assertFalse(negTol.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, negTol.reason());

        String extremeHeader = PaymosWebhookVerifier.generateHeader(secret, body, Long.MAX_VALUE);
        PaymosWebhookVerifier.VerificationResult extreme =
                PaymosWebhookVerifier.verify(secret, extremeHeader, body, 1700000000L, 300L);
        assertFalse(extreme.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, extreme.reason());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "t=1700000000",
            "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "t=1700000000,t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "t=-10,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "t=abc,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "t=1700000000,v1=deadbeef",
            "t=1700000000,v1=8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B",
            "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b,",
            "garbage_without_equals",
            "t=01700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "t=1700000000,v1=NOT_HEX_GARBAGE,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "t=1700000000,v1=8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "\u0000t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "t=1700000000,\r\nv1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    })
    void malformedWebhookHeadersRejected(String badHeader) {
        PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verify(
                "whsec_test_secret", badHeader, "{}".getBytes(StandardCharsets.UTF_8), 1700000000L, 300L);
        assertFalse(res.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER, res.reason());
        assertFalse(res.message().contains("whsec_test_secret"));
    }

    @Test
    void oversizedWebhookHeaderAndTooManyV1EntriesRejected() {
        String validSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        StringBuilder tooManyV1 = new StringBuilder("t=1700000000");
        for (int i = 0; i <= PaymosWebhookVerifier.MAX_V1_SIGNATURES; i++) {
            tooManyV1.append(",v1=").append(validSig);
        }
        PaymosWebhookVerifier.VerificationResult res1 = PaymosWebhookVerifier.verify(
                "whsec_test_secret", tooManyV1.toString(), "{}".getBytes(StandardCharsets.UTF_8), 1700000000L, 300L);
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER, res1.reason());

        String oversizedHeader = "t=1700000000,v1=" + validSig + "," + " ".repeat(PaymosWebhookVerifier.MAX_HEADER_LENGTH);
        PaymosWebhookVerifier.VerificationResult res2 = PaymosWebhookVerifier.verify(
                "whsec_test_secret", oversizedHeader, "{}".getBytes(StandardCharsets.UTF_8), 1700000000L, 300L);
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER, res2.reason());
    }

    @Test
    void tamperedPayloadAndOversizedPayloadRejectedWithoutEchoingSecret() {
        String secret = "whsec_do_not_echo_this_secret";
        byte[] original = "{\"amount\":\"10.00\"}".getBytes(StandardCharsets.UTF_8);
        byte[] tampered = "{\"amount\":\"10.01\"}".getBytes(StandardCharsets.UTF_8);
        String header = PaymosWebhookVerifier.generateHeader(secret, original, 1700000000L);

        PaymosWebhookVerifier.VerificationResult mismatch =
                PaymosWebhookVerifier.verify(secret, header, tampered, 1700000000L, 300L);
        assertFalse(mismatch.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.SIGNATURE_MISMATCH, mismatch.reason());
        assertFalse(mismatch.message().contains(secret));

        byte[] oversized = new byte[PaymosWebhookVerifier.MAX_PAYLOAD_BYTES + 1];
        PaymosWebhookVerifier.VerificationResult tooBig =
                PaymosWebhookVerifier.verify(secret, header, oversized, 1700000000L, 300L);
        assertFalse(tooBig.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE, tooBig.reason());
    }

    @Test
    void validCheckoutUrlsAccepted() {
        URI hosted = PaymosSecurity.validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_123");
        assertEquals("checkout.paymos.io", hosted.getHost());

        URI shortPay = PaymosSecurity.validateCheckoutUrl("https://pay.paymos.io/i/inv_123");
        assertEquals("pay.paymos.io", shortPay.getHost());

        URI apex = PaymosSecurity.validateCheckoutUrl("https://paymos.io/docs/overview");
        assertEquals("paymos.io", apex.getHost());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "http://checkout.paymos.io/invoice/inv_123",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://evil.example/invoice/inv_123",
            "https://evilpaymos.io/invoice/inv_123",
            "https://paymos.io.evil.example/invoice/inv_123",
            "https://user:pass@checkout.paymos.io/invoice/inv_123",
            "https://checkout.paymos.io:8443/invoice/inv_123",
            "https://checkout.paymos.io:443/invoice/inv_123",
            "https://checkout.paymos.io:/invoice/inv_123",
            "https://checkout.paymos.io/",
            "https://checkout.paymos.io/invoice/../admin",
            "https://checkout.paymos.io/invoice/%2e%2e/admin",
            "https://checkout.paymos.io/invoice/%252e%252e/admin",
            "https://checkout.paymos.io/invoice/%25252e%25252e/admin",
            "https://checkout.paymos.io/invoice/%2525252e%2525252e/admin",
            "https://checkout.paymos.io/invoice/inv_123?x=%09",
            "https://checkout.paymos.io/invoice/inv_123?x=%250d%250a",
            "https://checkout.paymos.io/invoice/inv_123#%7f",
            "https://checkout.paymos.io/invoice/inv_123%5cfoo",
            "https://checkout.paymos.io/invoice/inv_123\\foo",
            "https://checkout.paymos.io/invoice/inv_123\r\nX-Injected: 1",
            "https://checkout.paymos.io//invoice/inv_123"
    })
    void hostileCheckoutUrlsRejected(String badUrl) {
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.validateCheckoutUrl(badUrl));
    }

    @Test
    void paymosHttpsUrlAllowlistAcceptsApexAndDocsAndRejectsNonPaymos() {
        assertEquals("paymos.io", PaymosSecurity.validatePaymosHttpsUrl("https://paymos.io").getHost());
        assertEquals("app.paymos.io", PaymosSecurity.validatePaymosHttpsUrl("https://app.paymos.io").getHost());
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSecurity.validatePaymosHttpsUrl("https://evil.example/docs"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSecurity.validatePaymosHttpsUrl("file:///etc/passwd"));
    }

    @Test
    void requestSignerRejectsNullAndControlChars() {
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.stringToSign(null, "GET", "/v1/time", "", new byte[0]));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.stringToSign("1700000000\nEVIL", "GET", "/v1/time", "", new byte[0]));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.stringToSign("1700000000", "GET", "v1/time", "", new byte[0]));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRequestSigner.stringToSign("1700000000", "GET", "/v1/time\r\n", "", new byte[0]));
    }

    @Test
    void apiKeyClassificationAndWgtRejection() {
        PaymosSecurity.KeyMetadata pkLive = PaymosSecurity.classifyApiKey("pk_live_1234567890abcdef");
        assertEquals(PaymosSecurity.KeyRole.PAYMENT, pkLive.role());
        assertEquals(PaymosSecurity.KeyEnvironment.LIVE, pkLive.environment());
        assertFalse(pkLive.maskedKey().contains("1234567890ab"));

        PaymosSecurity.KeyMetadata pkTest = PaymosSecurity.classifyApiKey("pk_test_abcdef123456");
        assertEquals(PaymosSecurity.KeyRole.PAYMENT, pkTest.role());
        assertEquals(PaymosSecurity.KeyEnvironment.SANDBOX, pkTest.environment());

        PaymosSecurity.KeyMetadata rkLive = PaymosSecurity.classifyApiKey("rk_live_abcdef123456");
        assertEquals(PaymosSecurity.KeyRole.PAYOUT, rkLive.role());
        assertEquals(PaymosSecurity.KeyEnvironment.LIVE, rkLive.environment());

        PaymosSecurity.KeyMetadata rkTest = PaymosSecurity.classifyApiKey("rk_test_abcdef123456");
        assertEquals(PaymosSecurity.KeyRole.PAYOUT, rkTest.role());
        assertEquals(PaymosSecurity.KeyEnvironment.SANDBOX, rkTest.environment());

        IllegalArgumentException wgtLive = assertThrows(
                IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("wgt_live_public_123"));
        assertTrue(wgtLive.getMessage().contains("wgt_*"));

        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("wgt_test_public_123"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_live_"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("pk_test_abc\nxyz"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSecurity.classifyApiKey("unknown_key_123"));
    }

    @Test
    void secretRedactionRemovesActiveSecretsAndTokenPatterns() {
        String activeSecret = "custom_active_secret_value_999";
        String input = "Header Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= "
                + "leaked " + activeSecret + " and sk_live_abcdef123456 and key_whsec_9876543210";
        String redacted = PaymosSecurity.redactSecrets(input, activeSecret);

        assertFalse(redacted.contains(activeSecret));
        assertFalse(redacted.contains("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="));
        assertFalse(redacted.contains("sk_live_abcdef123456"));
        assertFalse(redacted.contains("whsec_9876543210"));
        assertTrue(redacted.contains("[REDACTED]"));
    }

    @Test
    void jsonCodecStrictRfc8259AndHardening() {
        Map<String, Object> parsed = PaymosJson.parseObject(
                "{\"str\":\"hello\\n\\uD83D\\uDE80\",\"int\":1700000000,\"dec\":10.50,\"flag\":true,\"nil\":null,\"arr\":[1,2]}");
        assertEquals("hello\n\uD83D\uDE80", parsed.get("str"));
        assertEquals(1700000000L, parsed.get("int"));
        assertEquals(new BigDecimal("10.50"), parsed.get("dec"));
        assertEquals(Boolean.TRUE, parsed.get("flag"));
        assertTrue(parsed.containsKey("nil"));
        assertEquals(null, parsed.get("nil"));
        assertNotNull(PaymosJson.prettyPrint(parsed));

        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":01}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":1} trailing"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":\"raw\nnewline\"}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":1,\"a\":2}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("\"\\u\uFF10\uFF10\uFF14\uFF11\""));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("\"\\u\u0660\u0660\u0664\u0661\""));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("\"\uD800\""));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("\"\uDC00\""));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.stringify("\uD800"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("1" + "0".repeat(PaymosJson.MAX_NUMBER_CHARS)));

        // Exact depth 64 allowed; depth 65 rejected even for empty containers
        assertNotNull(PaymosJson.parse("[".repeat(PaymosJson.MAX_DEPTH) + "]".repeat(PaymosJson.MAX_DEPTH)));
        assertThrows(PaymosJson.JsonException.class,
                () -> PaymosJson.parse("[".repeat(PaymosJson.MAX_DEPTH + 1) + "]".repeat(PaymosJson.MAX_DEPTH + 1)));
    }

    @Test
    void canonicalCatalogIntegrity() {
        assertEquals(5, PaymosCatalog.SUPPORTED_ASSETS.size());
        long stablecoins = PaymosCatalog.SUPPORTED_ASSETS.stream()
                .filter(a -> "Stablecoin".equals(a.category())).count();
        long gold = PaymosCatalog.SUPPORTED_ASSETS.stream()
                .filter(a -> "XAUT".equals(a.symbol()) && "Gold-backed asset".equals(a.category())).count();
        assertEquals(4, stablecoins);
        assertEquals(1, gold);

        assertEquals(13, PaymosCatalog.SUPPORTED_NETWORKS.size());
        long withdrawals = PaymosCatalog.SUPPORTED_NETWORKS.stream()
                .filter(PaymosCatalog.SupportedNetwork::withdrawalsEnabled).count();
        assertEquals(11, withdrawals);
        List<String> depositOnly = PaymosCatalog.SUPPORTED_NETWORKS.stream()
                .filter(n -> !n.withdrawalsEnabled())
                .map(PaymosCatalog.SupportedNetwork::code)
                .toList();
        assertEquals(List.of("NEAR", "SUI"), depositOnly);

        assertEquals(45, PaymosCatalog.FIAT_CURRENCIES.size());
        assertEquals(4, PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 0).count());
        assertEquals(2, PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 3).count());
        assertEquals(39, PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 2).count());

        assertTrue(PaymosCatalog.remoteMcpConfigJson().contains("https://app.paymos.io/connect/merchant-mcp"));
    }
}
