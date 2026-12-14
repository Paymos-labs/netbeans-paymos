package io.paymos.netbeans.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link PaymosApiClient} covering signing, {@code GET /v1/time}, invoices,
 * balances, HTTPS enforcement, bounded responses, RFC 9457 Problem Details, retries, and secret redaction.
 */
class PaymosApiClientTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC);

    record CapturedRequest(String method, URI uri, Map<String, String> headers, String body) {
    }

    @Test
    void getServerTimeParsesServerTimeAndComputesSkew() {
        List<CapturedRequest> captured = new ArrayList<>();
        PaymosApiClient client = clientWith(
                "pk_test_key",
                "sk_test_secret",
                (method, uri, headers, body, timeout, maxBytes) -> {
                    captured.add(new CapturedRequest(method, uri, headers, new String(body, StandardCharsets.UTF_8)));
                    return new PaymosApiClient.RawResponse(200, "{\"server_time\":1700000004}", Map.of());
                }
        );

        PaymosApiClient.ServerTimeResult result = client.getServerTime();
        assertEquals(1700000004L, result.serverTime());
        assertEquals(1700000000L, result.localTime());
        assertEquals(4L, result.skewSeconds());

        assertEquals(1, captured.size());
        CapturedRequest req = captured.get(0);
        assertEquals("GET", req.method());
        assertEquals("https://api.paymos.io/v1/time", req.uri().toString());
        assertEquals("1700000000", req.headers().get("X-Request-Timestamp"));
        assertEquals("", req.body());
        assertEquals(
                PaymosRequestSigner.authorizationHeader(
                        "pk_test_key", "sk_test_secret", "1700000000", "GET", "/v1/time", "", ""),
                req.headers().get("Authorization")
        );
    }

    @Test
    void createInvoiceValidatesCheckoutUrlAndRejectsHostileUrl() {
        PaymosApiClient okClient = clientWith(
                "pk_test_key",
                "sk_test_secret",
                (method, uri, headers, body, timeout, maxBytes) -> {
                    assertEquals("POST", method);
                    assertEquals("https://api.paymos.io/v1/invoices", uri.toString());
                    assertEquals("application/json", headers.get("Content-Type"));
                    return new PaymosApiClient.RawResponse(
                            201,
                            "{\"invoice_id\":\"inv_1\",\"status\":\"awaiting_client\",\"payment_url\":\"https://checkout.paymos.io/invoice/inv_1\"}",
                            Map.of()
                    );
                }
        );

        PaymosApiClient.ApiCallResult created = okClient.createInvoice(
                new PaymosApiClient.CreateInvoiceInput("prj_1", "47.00", "USD", "ord_1"));
        assertTrue(created.isSuccess());
        assertEquals(URI.create("https://checkout.paymos.io/invoice/inv_1"), created.validatedCheckoutUrl());

        PaymosApiClient hostileClient = clientWith(
                "pk_test_key",
                "sk_test_secret",
                (method, uri, headers, body, timeout, maxBytes) -> new PaymosApiClient.RawResponse(
                        201,
                        "{\"invoice_id\":\"inv_1\",\"payment_url\":\"https://evil.example/invoice/inv_1\"}",
                        Map.of()
                )
        );
        PaymosApiClient.PaymosClientException hostileEx = assertThrows(
                PaymosApiClient.PaymosClientException.class,
                () -> hostileClient.createInvoice(
                        new PaymosApiClient.CreateInvoiceInput("prj_1", "47.00", "USD", "ord_1")));
        assertEquals(201, hostileEx.statusCode());
        assertTrue(hostileEx.getMessage().contains("unsafe checkout payment_url"));

        assertThrows(IllegalArgumentException.class, () -> okClient.createInvoice(
                new PaymosApiClient.CreateInvoiceInput("", "47.00", "USD", "ord_1")));
        assertThrows(IllegalArgumentException.class, () -> okClient.createInvoice(
                new PaymosApiClient.CreateInvoiceInput("prj_1", "47.00", "USD", "")));
    }

    @Test
    void listInvoicesGetInvoiceCancelWithReasonAndEmptyBodySigning() {
        List<CapturedRequest> captured = new ArrayList<>();
        PaymosApiClient client = clientWith(
                "pk_test_key",
                "sk_test_secret",
                (method, uri, headers, body, timeout, maxBytes) -> {
                    captured.add(new CapturedRequest(method, uri, headers, new String(body, StandardCharsets.UTF_8)));
                    return new PaymosApiClient.RawResponse(200, "{\"items\":[]}", Map.of());
                }
        );

        client.listInvoices(new PaymosApiClient.InvoiceListFilter(
                50, null, "prj/a", List.of("paid_over", "paid")));
        client.getInvoice("inv/special");
        client.cancelInvoice("inv_74BPZFhr9qy9Uz2fbRkdJX", "customer_requested");
        client.execute("POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", null);

        assertThrows(IllegalArgumentException.class,
                () -> client.cancelInvoice("inv_74BPZFhr9qy9Uz2fbRkdJX", ""));
        assertThrows(IllegalArgumentException.class,
                () -> client.cancelInvoice("inv_74BPZFhr9qy9Uz2fbRkdJX", null));

        assertEquals(4, captured.size());
        assertEquals(
                "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
                captured.get(0).uri().toString()
        );
        assertEquals(
                "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
                captured.get(0).headers().get("Authorization")
        );

        assertEquals("https://api.paymos.io/v1/invoices/inv%2Fspecial", captured.get(1).uri().toString());

        assertEquals(
                "https://api.paymos.io/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
                captured.get(2).uri().toString()
        );
        assertEquals("{\"reason\":\"customer_requested\"}", captured.get(2).body());

        assertEquals("", captured.get(3).body());
        assertEquals(
                "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
                captured.get(3).headers().get("Authorization")
        );
    }

    @Test
    void getBalancesWithPayoutKey() {
        PaymosApiClient client = clientWith(
                "rk_test_payout_key",
                "rs_test_payout_secret",
                (method, uri, headers, body, timeout, maxBytes) -> {
                    assertEquals("GET", method);
                    assertEquals("https://api.paymos.io/v1/balances", uri.toString());
                    return new PaymosApiClient.RawResponse(
                            200, "[{\"currency\":\"USDT\",\"available\":\"125.50\"}]", Map.of());
                }
        );

        assertEquals(PaymosSecurity.KeyRole.PAYOUT, client.keyMetadata().role());
        assertEquals(PaymosSecurity.KeyEnvironment.SANDBOX, client.keyMetadata().environment());
        PaymosApiClient.ApiCallResult result = client.getBalances();
        assertTrue(result.isSuccess());
        assertTrue(result.parsedJson() instanceof List<?>);
    }

    @Test
    void problemDetailsParsingAndSecretRedaction() {
        String secret = "sk_test_super_secret_do_not_expose";
        String multiProblemJson = "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,"
                + "\"detail\":\"Validation failed for " + secret + ".\",\"code\":\"validation_failed\","
                + "\"errors\":[{\"code\":\"field_required\",\"field\":\"address\",\"message\":\"Required.\"}]}";

        PaymosApiClient client = clientWith(
                "pk_test_key",
                secret,
                (method, uri, headers, body, timeout, maxBytes) ->
                        new PaymosApiClient.RawResponse(400, multiProblemJson, Map.of())
        );

        PaymosApiClient.PaymosClientException ex = assertThrows(
                PaymosApiClient.PaymosClientException.class,
                () -> client.getInvoice("inv_bad")
        );
        assertEquals(400, ex.statusCode());
        assertNotNull(ex.problemDetails());
        assertEquals("validation_failed", ex.problemDetails().code());
        assertEquals(1, ex.problemDetails().errors().size());
        assertEquals("field_required", ex.problemDetails().errors().get(0).code());
        assertEquals("address", ex.problemDetails().errors().get(0).field());
        assertFalse(ex.getMessage().contains(secret));
        assertFalse(ex.problemDetails().detail().contains(secret));
    }

    @Test
    void httpsOnlyEnforcementAndBoundedResponseSize() throws IOException {
        assertThrows(
                IllegalArgumentException.class,
                () -> new PaymosApiClient("pk_test_key", "sk_test_secret", "http://api.paymos.io")
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> new PaymosApiClient("pk_test_key", "sk_test_secret", "https://api.paymos.io/v1")
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> new PaymosApiClient("pk_test_key", "sk_test_secret", "https://user:pass@api.paymos.io")
        );

        byte[] small = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
        assertEquals("{\"ok\":true}", PaymosApiClient.readBoundedUtf8(new ByteArrayInputStream(small), 64));

        byte[] tooLarge = new byte[2048];
        assertThrows(
                IOException.class,
                () -> PaymosApiClient.readBoundedUtf8(new ByteArrayInputStream(tooLarge), 1024)
        );
    }

    @Test
    void retrySemanticsMatchContract() {
        AtomicInteger getCalls = new AtomicInteger();
        PaymosApiClient retryGet = new PaymosApiClient(
                "pk_test_key",
                "sk_test_secret",
                "https://api.paymos.io",
                false,
                (method, uri, headers, body, timeout, maxBytes) -> {
                    int n = getCalls.incrementAndGet();
                    if (n == 1) {
                        return new PaymosApiClient.RawResponse(503, "{\"detail\":\"busy\"}", Map.of());
                    }
                    return new PaymosApiClient.RawResponse(200, "{\"server_time\":1700000000}", Map.of());
                },
                FIXED_CLOCK,
                2,
                Duration.ZERO,
                Duration.ofSeconds(5),
                65536
        );
        assertEquals(1700000000L, retryGet.getServerTime().serverTime());
        assertEquals(2, getCalls.get());

        // POST must NOT retry on 500
        AtomicInteger post500Calls = new AtomicInteger();
        PaymosApiClient noRetryPost = new PaymosApiClient(
                "pk_test_key",
                "sk_test_secret",
                "https://api.paymos.io",
                false,
                (method, uri, headers, body, timeout, maxBytes) -> {
                    post500Calls.incrementAndGet();
                    return new PaymosApiClient.RawResponse(500, "{\"detail\":\"err\"}", Map.of());
                },
                FIXED_CLOCK,
                2,
                Duration.ZERO,
                Duration.ofSeconds(5),
                65536
        );
        assertThrows(
                PaymosApiClient.PaymosClientException.class,
                () -> noRetryPost.cancelInvoice("inv_1", "timeout_test")
        );
        assertEquals(1, post500Calls.get());

        // POST DOES retry on 429
        AtomicInteger post429Calls = new AtomicInteger();
        PaymosApiClient retryPost429 = new PaymosApiClient(
                "pk_test_key",
                "sk_test_secret",
                "https://api.paymos.io",
                false,
                (method, uri, headers, body, timeout, maxBytes) -> {
                    int n = post429Calls.incrementAndGet();
                    if (n == 1) {
                        return new PaymosApiClient.RawResponse(429, "{}", Map.of("Retry-After", List.of("0")));
                    }
                    return new PaymosApiClient.RawResponse(200, "{\"status\":\"cancelled\"}", Map.of());
                },
                FIXED_CLOCK,
                2,
                Duration.ZERO,
                Duration.ofSeconds(5),
                65536
        );
        assertTrue(retryPost429.cancelInvoice("inv_1", "retry_test").isSuccess());
        assertEquals(2, post429Calls.get());
    }

    @Test
    void slowlorisBodyReadEnforcesEndToEndTimeoutAndNoRedirectsAndBoundedStream() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/v1/time", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0); // chunked
            try (OutputStream out = exchange.getResponseBody()) {
                out.write("{\"server_".getBytes(StandardCharsets.UTF_8));
                out.flush();
                Thread.sleep(2000);
                out.write("time\":1700000000}".getBytes(StandardCharsets.UTF_8));
            } catch (InterruptedException | IOException ignored) {
                // client cancelled on timeout
            }
        });
        server.createContext("/v1/balances", exchange -> {
            exchange.getResponseHeaders().set("Location", "https://evil.example/steal");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.createContext("/v1/invoices", exchange -> {
            byte[] huge = ("{\"data\":\"" + "a".repeat(8192) + "\"}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, huge.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(huge);
            } catch (IOException ignored) {
                // aborted when subscriber exceeds maxBytes
            }
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();

            // 1. Slow-body read must abort within request timeout (~250 ms), not wait 2000 ms
            PaymosApiClient slowClient = new PaymosApiClient(
                    "pk_test_key",
                    "sk_test_secret",
                    baseUrl,
                    true,
                    PaymosApiClient.defaultTransport(),
                    FIXED_CLOCK,
                    0,
                    Duration.ZERO,
                    Duration.ofMillis(250),
                    65536
            );
            long t0 = System.nanoTime();
            assertThrows(PaymosApiClient.PaymosClientException.class, slowClient::getServerTime);
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            assertTrue(elapsedMs < 1500, "Slow body read must time out promptly, elapsed=" + elapsedMs + "ms");

            // 2. 302 redirect must NEVER be followed
            PaymosApiClient redirectClient = new PaymosApiClient(
                    "rk_test_key",
                    "rs_test_secret",
                    baseUrl,
                    true,
                    PaymosApiClient.defaultTransport(),
                    FIXED_CLOCK,
                    0,
                    Duration.ZERO,
                    Duration.ofSeconds(3),
                    65536
            );
            PaymosApiClient.PaymosClientException redirEx = assertThrows(
                    PaymosApiClient.PaymosClientException.class, redirectClient::getBalances);
            assertEquals(302, redirEx.statusCode());

            // 3. Streaming response exceeding maxResponseBytes fails closed
            PaymosApiClient cappedClient = new PaymosApiClient(
                    "pk_test_key",
                    "sk_test_secret",
                    baseUrl,
                    true,
                    PaymosApiClient.defaultTransport(),
                    FIXED_CLOCK,
                    0,
                    Duration.ZERO,
                    Duration.ofSeconds(3),
                    2048
            );
            PaymosApiClient.PaymosClientException capEx = assertThrows(
                    PaymosApiClient.PaymosClientException.class,
                    () -> cappedClient.listInvoices(PaymosApiClient.InvoiceListFilter.empty()));
            assertTrue(capEx.getMessage().contains("maximum size limit"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void repeatedClientInstantiationReusesSharedHttpClientWithoutSelectorThreadLeak() {
        // Warm shared client once
        new PaymosApiClient("pk_test_key_0", "sk_test_secret_0");
        long before = countSelectorManagerThreads();
        for (int i = 1; i <= 10; i++) {
            new PaymosApiClient("pk_test_key_" + i, "sk_test_secret_" + i);
        }
        long after = countSelectorManagerThreads();
        assertEquals(before, after, "Shared HttpClient must not leak SelectorManager threads per instance");
    }

    private static long countSelectorManagerThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().contains("SelectorManager"))
                .count();
    }

    private static PaymosApiClient clientWith(
            String apiKey, String apiSecret, PaymosApiClient.Transport transport) {
        return new PaymosApiClient(
                apiKey,
                apiSecret,
                PaymosCatalog.DEFAULT_API_BASE_URL,
                false,
                transport,
                FIXED_CLOCK,
                0,
                Duration.ZERO,
                Duration.ofSeconds(5),
                PaymosApiClient.DEFAULT_MAX_RESPONSE_BYTES
        );
    }
}
