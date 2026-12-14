package io.paymos.netbeans.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Self-contained Paymos SDK conformance suite pinning all 20/20 canonical vectors from
 * {@code plugins/sdk-conformance/contract.json}.
 */
class ConformanceVectorsTest {

    private static final String TON_SECRET = "whsec_sdk_fixture";
    private static final long TON_NOW = 1700000000L;

    record FieldExpectation(String[] path, Object expectedValue) {
    }

    record TonWebhookVector(
            String name,
            String eventId,
            String eventType,
            int version,
            String header,
            String rawBody,
            List<FieldExpectation> expectations
    ) {
        @Override
        public String toString() {
            return name;
        }
    }

    @Test
    void vector01_postSigning() {
        String body = "{\"amount\":\"10.00\"}";
        assertEquals(
                "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
                PaymosRequestSigner.bodyHash(body.getBytes(StandardCharsets.UTF_8))
        );

        String canonical = PaymosRequestSigner.stringToSign(
                "1700000000", "POST", "/v1/invoices", "", body);
        String sig = PaymosRequestSigner.sign("sk_test_secret", canonical);
        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", sig);

        String auth = PaymosRequestSigner.authorizationHeader(
                "pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices", "", body);
        assertEquals("HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", auth);
    }

    @Test
    void vector02_postEmptyBodySigning() {
        assertEquals("", PaymosRequestSigner.bodyHash(new byte[0]));
        assertEquals("", PaymosRequestSigner.bodyHash(null));

        String path = "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel";
        String canonical = PaymosRequestSigner.stringToSign(
                "1700000000", "POST", path, "", "");
        assertTrue(canonical.endsWith("\n"), "Empty-body canonical string must end with trailing newline");

        String sig = PaymosRequestSigner.sign("sk_test_secret", canonical);
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", sig);

        String auth = PaymosRequestSigner.authorizationHeader(
                "pk_test_key", "sk_test_secret", "1700000000", "POST", path, "", "");
        assertEquals("HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", auth);
    }

    @Test
    void vector03_getQuerySigning() {
        Map<String, Object> filters = new LinkedHashMap<>();
        filters.put("status", List.of("paid_over", "paid"));
        filters.put("project_id", "prj/a");
        filters.put("limit", 50);

        String query = PaymosRequestSigner.buildQuery(filters);
        assertEquals("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", query);

        String canonical = PaymosRequestSigner.stringToSign(
                "1700000000", "GET", "/v1/invoices", query, "");
        String sig = PaymosRequestSigner.sign("sk_test_secret", canonical);
        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", sig);
    }

    @Test
    void vector04_webhookDualV1Signature() {
        String rawBody = "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,"
                + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}";
        String expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        String header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
                + "v1=" + expectedSig;

        assertEquals(
                "t=1700000000,v1=" + expectedSig,
                PaymosWebhookVerifier.generateHeader(
                        "whsec_test_secret", rawBody.getBytes(StandardCharsets.UTF_8), 1700000000L)
        );

        PaymosWebhookVerifier.VerificationResult result = PaymosWebhookVerifier.verifyAndParseEnvelope(
                List.of("whsec_test_secret"),
                header,
                rawBody.getBytes(StandardCharsets.UTF_8),
                1700000000L,
                300L
        );

        assertTrue(result.valid(), () -> "Expected valid webhook: " + result.message());
        assertEquals(1700000000L, result.timestamp());
        assertEquals(0, result.matchedSecretIndex());
        assertEquals(1, result.matchedSignatureIndex());
        assertNotNull(result.event());
        assertEquals("evt_123", result.event().eventId());
        assertEquals("invoice.paid", result.event().eventType());
        assertEquals(1, result.event().version());
        assertEquals(1700000000L, result.event().occurredAt());
        assertEquals("inv_123", PaymosJson.getPath(result.event().data(), "invoice_id"));
    }

    @ParameterizedTest(name = "TON vector [{index}]: {0}")
    @MethodSource("tonWebhookVectors")
    void vectors05to20_tonWebhooks(TonWebhookVector vector) {
        PaymosWebhookVerifier.VerificationResult result = PaymosWebhookVerifier.verifyAndParseEnvelope(
                List.of(TON_SECRET),
                vector.header(),
                vector.rawBody().getBytes(StandardCharsets.UTF_8),
                TON_NOW,
                300L
        );

        assertTrue(result.valid(), () -> vector.name() + " failed: " + result.message());
        assertNotNull(result.event());
        assertEquals(vector.eventId(), result.event().eventId());
        assertEquals(vector.eventType(), result.event().eventType());
        assertEquals(vector.version(), result.event().version());
        assertEquals(TON_NOW, result.event().occurredAt());

        for (FieldExpectation exp : vector.expectations()) {
            Object actual = PaymosJson.getPath(result.event().data(), exp.path());
            assertEquals(
                    exp.expectedValue(),
                    actual,
                    () -> vector.name() + " field " + String.join(".", exp.path())
            );
        }
    }

    static List<TonWebhookVector> tonWebhookVectors() {
        String rawAddr = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e";
        String rawContract = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe";
        String friendlyAddr = "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA";
        String friendlyContract = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";

        return List.of(
                // 5. invoice_raw
                new TonWebhookVector(
                        "invoice_raw",
                        "evt_invoice_raw",
                        "invoice.paid",
                        1,
                        "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
                        "{\"event_id\":\"evt_invoice_raw\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"" + rawAddr + "\",\"contract_address\":\"" + rawContract + "\",\"expected\":\"10.50\"}}}",
                        List.of(
                                exp(rawAddr, "payment", "address"),
                                exp(rawContract, "payment", "contract_address"),
                                exp("10.50", "payment", "expected"),
                                exp("TON", "payment", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 6. withdrawal_raw
                new TonWebhookVector(
                        "withdrawal_raw",
                        "evt_withdrawal_raw",
                        "withdrawal.completed",
                        1,
                        "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
                        "{\"event_id\":\"evt_withdrawal_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"" + rawAddr + "\"}}",
                        List.of(
                                exp(rawAddr, "destination_address"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 7. refund_raw
                new TonWebhookVector(
                        "refund_raw",
                        "evt_refund_raw",
                        "withdrawal.completed",
                        1,
                        "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
                        "{\"event_id\":\"evt_refund_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"" + rawAddr + "\",\"first_sender\":\"" + rawAddr + "\",\"created_at\":1700000000,\"completed_at\":1700000000}}",
                        List.of(
                                exp(rawAddr, "destination_address"),
                                exp(rawAddr, "first_sender"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test"),
                                exp("inv_1", "invoice_id"),
                                exp("overpayment", "mode"),
                                exp("refund-order-1", "external_order_id"),
                                exp(Boolean.TRUE, "is_final"),
                                exp(1700000000L, "created_at"),
                                exp(1700000000L, "completed_at")
                        )
                ),
                // 8. channel_deposit_raw
                new TonWebhookVector(
                        "channel_deposit_raw",
                        "evt_channel_deposit_raw",
                        "payment_channel.deposit.confirmed",
                        1,
                        "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
                        "{\"event_id\":\"evt_channel_deposit_raw\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"" + rawContract + "\",\"source_address\":\"" + rawAddr + "\",\"destination_address\":\"" + rawAddr + "\"}}",
                        List.of(
                                exp(rawContract, "contract_address"),
                                exp(rawAddr, "source_address"),
                                exp(rawAddr, "destination_address"),
                                exp("10.50", "gross"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 9. invoice_friendly
                new TonWebhookVector(
                        "invoice_friendly",
                        "evt_invoice_friendly",
                        "invoice.paid",
                        1,
                        "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
                        "{\"event_id\":\"evt_invoice_friendly\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"" + friendlyAddr + "\",\"contract_address\":\"" + friendlyContract + "\",\"expected\":\"10.50\"}}}",
                        List.of(
                                exp(friendlyAddr, "payment", "address"),
                                exp(friendlyContract, "payment", "contract_address"),
                                exp("10.50", "payment", "expected"),
                                exp("TON", "payment", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 10. withdrawal_friendly
                new TonWebhookVector(
                        "withdrawal_friendly",
                        "evt_withdrawal_friendly",
                        "withdrawal.completed",
                        1,
                        "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
                        "{\"event_id\":\"evt_withdrawal_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"" + friendlyAddr + "\"}}",
                        List.of(
                                exp(friendlyAddr, "destination_address"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 11. refund_friendly
                new TonWebhookVector(
                        "refund_friendly",
                        "evt_refund_friendly",
                        "withdrawal.completed",
                        1,
                        "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
                        "{\"event_id\":\"evt_refund_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"" + friendlyAddr + "\",\"first_sender\":\"" + friendlyAddr + "\",\"created_at\":1700000000,\"completed_at\":1700000000,\"type\":\"refund\",\"project_id\":\"prj_1\"}}",
                        List.of(
                                exp(friendlyAddr, "destination_address"),
                                exp(friendlyAddr, "first_sender"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test"),
                                exp("inv_1", "invoice_id"),
                                exp("overpayment", "mode"),
                                exp("refund-order-1", "external_order_id"),
                                exp(Boolean.TRUE, "is_final"),
                                exp(1700000000L, "created_at"),
                                exp(1700000000L, "completed_at"),
                                exp("refund", "type"),
                                exp("prj_1", "project_id")
                        )
                ),
                // 12. channel_deposit_friendly
                new TonWebhookVector(
                        "channel_deposit_friendly",
                        "evt_channel_deposit_friendly",
                        "payment_channel.deposit.confirmed",
                        1,
                        "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
                        "{\"event_id\":\"evt_channel_deposit_friendly\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"" + friendlyContract + "\",\"source_address\":\"" + friendlyAddr + "\",\"destination_address\":\"" + friendlyAddr + "\"}}",
                        List.of(
                                exp(friendlyContract, "contract_address"),
                                exp(friendlyAddr, "source_address"),
                                exp(friendlyAddr, "destination_address"),
                                exp("10.50", "gross"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 13. invoice_v1
                new TonWebhookVector(
                        "invoice_v1",
                        "evt_invoice_v1",
                        "invoice.paid",
                        1,
                        "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
                        "{\"event_id\":\"evt_invoice_v1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"" + rawAddr + "\",\"contract_address\":\"" + rawContract + "\",\"expected\":\"10.50\"}}}",
                        List.of(
                                exp(rawAddr, "payment", "address"),
                                exp(rawContract, "payment", "contract_address"),
                                exp("10.50", "payment", "expected"),
                                exp("TON", "payment", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 14. withdrawal_v1
                new TonWebhookVector(
                        "withdrawal_v1",
                        "evt_withdrawal_v1",
                        "withdrawal.completed",
                        1,
                        "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
                        "{\"event_id\":\"evt_withdrawal_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"" + rawAddr + "\"}}",
                        List.of(
                                exp(rawAddr, "destination_address"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 15. refund_v1
                new TonWebhookVector(
                        "refund_v1",
                        "evt_refund_v1",
                        "withdrawal.completed",
                        1,
                        "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
                        "{\"event_id\":\"evt_refund_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"" + rawAddr + "\",\"first_sender\":\"" + rawAddr + "\"}}",
                        List.of(
                                exp(rawAddr, "destination_address"),
                                exp(rawAddr, "first_sender"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test"),
                                exp("refund", "type"),
                                exp("inv_1", "invoice_id")
                        )
                ),
                // 16. channel_deposit_v1
                new TonWebhookVector(
                        "channel_deposit_v1",
                        "evt_channel_deposit_v1",
                        "payment_channel.deposit.confirmed",
                        1,
                        "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
                        "{\"event_id\":\"evt_channel_deposit_v1\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"" + rawContract + "\",\"source_address\":\"" + rawAddr + "\",\"destination_address\":\"" + rawAddr + "\"}}",
                        List.of(
                                exp(rawContract, "contract_address"),
                                exp(rawAddr, "source_address"),
                                exp(rawAddr, "destination_address"),
                                exp("10.50", "gross"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 17. invoice_v2
                new TonWebhookVector(
                        "invoice_v2",
                        "evt_invoice_v2",
                        "invoice.paid",
                        2,
                        "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
                        "{\"event_id\":\"evt_invoice_v2\",\"event_type\":\"invoice.paid\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"" + friendlyAddr + "\",\"contract_address\":\"" + friendlyContract + "\",\"expected\":\"10.50\"}}}",
                        List.of(
                                exp(friendlyAddr, "payment", "address"),
                                exp(friendlyContract, "payment", "contract_address"),
                                exp("10.50", "payment", "expected"),
                                exp("TON", "payment", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 18. withdrawal_v2
                new TonWebhookVector(
                        "withdrawal_v2",
                        "evt_withdrawal_v2",
                        "withdrawal.completed",
                        2,
                        "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
                        "{\"event_id\":\"evt_withdrawal_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"" + friendlyAddr + "\"}}",
                        List.of(
                                exp(friendlyAddr, "destination_address"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                ),
                // 19. refund_v2
                new TonWebhookVector(
                        "refund_v2",
                        "evt_refund_v2",
                        "withdrawal.completed",
                        2,
                        "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
                        "{\"event_id\":\"evt_refund_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"" + friendlyAddr + "\",\"first_sender\":\"" + friendlyAddr + "\"}}",
                        List.of(
                                exp(friendlyAddr, "destination_address"),
                                exp(friendlyAddr, "first_sender"),
                                exp("10.50", "amount"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test"),
                                exp("refund", "type"),
                                exp("inv_1", "invoice_id")
                        )
                ),
                // 20. channel_deposit_v2
                new TonWebhookVector(
                        "channel_deposit_v2",
                        "evt_channel_deposit_v2",
                        "payment_channel.deposit.confirmed",
                        2,
                        "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
                        "{\"event_id\":\"evt_channel_deposit_v2\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"" + friendlyContract + "\",\"source_address\":\"" + friendlyAddr + "\",\"destination_address\":\"" + friendlyAddr + "\"}}",
                        List.of(
                                exp(friendlyContract, "contract_address"),
                                exp(friendlyAddr, "source_address"),
                                exp(friendlyAddr, "destination_address"),
                                exp("10.50", "gross"),
                                exp("TON", "network"),
                                exp(Boolean.FALSE, "is_test")
                        )
                )
        );
    }

    private static FieldExpectation exp(Object value, String... path) {
        return new FieldExpectation(path, value);
    }
}
