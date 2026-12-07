package net.hymma.licensing;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

import static net.hymma.licensing.TestRunner.assertEquals;
import static net.hymma.licensing.TestRunner.assertTrue;
import static net.hymma.licensing.TestRunner.expectLicenseError;

/**
 * End-to-end client flow against a local mock of the license API.
 *
 * <p>The mock serves the checked-in signed vectors and a fixed
 * {@code GET /api/DateTime} (2026-07-10T00:00:00Z). HLM_TIMESYNC=off (set by
 * run-tests.sh — Java cannot setenv for its own process) makes the native
 * client resolve its trusted evaluation time from that endpoint, so the
 * expected statuses are deterministic regardless of the real clock.
 */
final class FlowTests {

    static final String PRODUCT = "PRD_01KWWPEPM0N070BDAHJ7G09RGV";
    static final String MACHINE =
            "KS8E9QAZBQTE92M8XKPX8A7KT3SDK2V8AV65AM4VKRBSX5T7S8GG";
    static final String DEAD_URL = "http://127.0.0.1:1/api/";

    // ------------------------------------------------------------------ //
    // mock license API                                                     //
    // ------------------------------------------------------------------ //

    static final class MockApi implements HttpHandler {
        private static final Pattern CODE_NULL =
                Pattern.compile("\"Code\"\\s*:\\s*null");
        private static final Pattern CODE_SET =
                Pattern.compile("\"Code\"\\s*:\\s*\"");

        final Map<String, String> jwsByCase;
        volatile String licenseCase = "rs256-trial-valid";
        volatile int failStatus; // 0 = healthy
        volatile String failBody = "{}";

        MockApi(Map<String, String> jwsByCase) {
            this.jwsByCase = jwsByCase;
        }

        void reset() {
            licenseCase = "rs256-trial-valid";
            failStatus = 0;
            failBody = "{}";
        }

        @Override
        public void handle(HttpExchange ex) throws IOException {
            String body = new String(ex.getRequestBody().readAllBytes(),
                    StandardCharsets.UTF_8);
            String method = ex.getRequestMethod();
            String path = ex.getRequestURI().getPath();

            if (failStatus != 0) {
                send(ex, failStatus, failBody);
            } else if ("GET".equals(method) && path.startsWith("/api/DateTime")) {
                send(ex, 200, "\"2026-07-10T00:00:00Z\"");
            } else if ("GET".equals(method) && path.startsWith("/api/computer")) {
                send(ex, 200, "{\"id\":\"PC_01KWVTRYM7AXBT1V56M2N3E3AB\"}");
            } else if ("GET".equals(method) && path.startsWith("/api/license")) {
                send(ex, 200, jwsByCase.get(licenseCase));
            } else if ("POST".equals(method)) {
                send(ex, 201, "{}");
            } else if ("PATCH".equals(method) && path.startsWith("/api/license")) {
                if (CODE_NULL.matcher(body).find()) {
                    licenseCase = "rs256-receipt-unregistered";
                } else if (CODE_SET.matcher(body).find()) {
                    licenseCase = "rs256-paid-valid";
                }
                send(ex, 204, "");
            } else {
                send(ex, 404, "{}");
            }
        }

        private static void send(HttpExchange ex, int code, String body)
                throws IOException {
            byte[] data = body.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(code, data.length == 0 ? -1 : data.length);
            if (data.length > 0) {
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(data);
                }
            }
            ex.close();
        }
    }

    // ------------------------------------------------------------------ //
    // tests                                                                //
    // ------------------------------------------------------------------ //

    static LicenseClient client(String jwks, String base, String licPath) {
        return client(jwks, base, licPath, false);
    }

    static LicenseClient client(String jwks, String base, String licPath,
            boolean allowTestModeLicenses) {
        LicenseClientOptions.Builder b = LicenseClientOptions.builder()
                .baseUrl(base)
                .productId(PRODUCT)
                .clientApiKey("PUB_test")
                .jwksJson(jwks)
                .format(SignedFormat.RS256)
                .machineId(MACHINE)
                .machineName("SHOP-FLOOR-01")
                .licensePath(licPath);
        if (allowTestModeLicenses) {
            b.allowTestModeLicenses(true);
        }
        return new LicenseClient(b.build());
    }

    @SuppressWarnings("unchecked")
    static void run(TestRunner t) throws Exception {
        Map<String, Object> vec = VectorTests.load("vectors.json");
        Map<String, String> jwsByCase = new HashMap<>();
        for (Object caseObj : (List<Object>) vec.get("Cases")) {
            Map<String, Object> c = (Map<String, Object>) caseObj;
            jwsByCase.put((String) c.get("Name"), (String) c.get("Jws"));
        }
        String jwks = "[" + Json.write(vec.get("RsaJwk")) + "]";

        MockApi api = new MockApi(jwsByCase);
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/api/", api);
        srv.setExecutor(Executors.newCachedThreadPool());
        srv.start();
        String base = "http://127.0.0.1:" + srv.getAddress().getPort() + "/api/";

        try {
            t.test("flow: trial -> activate -> offline cache -> deactivate", () -> {
                api.reset();
                Path lic = Path.of(System.getProperty("java.io.tmpdir"),
                        "hlm-java-flow-test-" + ProcessHandle.current().pid() + ".lic");
                Files.deleteIfExists(lic);
                try {
                    try (LicenseClient c = client(jwks, base, lic.toString())) {
                        assertEquals(LicenseStatus.VALID_TRIAL, c.check(), "check");
                        assertEquals("LIC_01KWVTRYMCAGWHTCVBYFGNJDA0",
                                c.licenseId(), "licenseId");
                        assertEquals("CADshift Nesting", c.productName(),
                                "productName");
                        assertTrue(c.trialEnd().isPresent(),
                                "trialEnd should be present");
                        assertTrue(c.liveMode(), "the trial is a live license");

                        assertEquals(LicenseStatus.VALID,
                                c.activate("RCPT-CODE-1234"), "activate");
                        assertEquals("jane@example.com", c.buyerEmail(),
                                "buyerEmail");
                        assertEquals("floor-1", c.metadata("seat"),
                                "metadata(seat)");
                        assertTrue(c.liveMode(), "liveMode should be true");
                        assertTrue(c.expires().isPresent(),
                                "expires should be present");
                    }

                    // a fresh client on a dead URL must surface the cached license
                    try (LicenseClient c = client(jwks, DEAD_URL, lic.toString())) {
                        assertEquals(LicenseStatus.VALID, c.check(),
                                "offline check from cache");
                    }

                    try (LicenseClient c = client(jwks, base, lic.toString())) {
                        assertEquals(LicenseStatus.VALID, c.check(),
                                "check before deactivate");
                        assertEquals(LicenseStatus.RECEIPT_UNREGISTERED,
                                c.deactivate(), "deactivate");
                    }
                } finally {
                    Files.deleteIfExists(lic);
                }
            });

            t.test("401 -> INVALID_API_KEY", () -> {
                api.reset();
                api.failStatus = 401;
                try (LicenseClient c = client(jwks, base, null)) {
                    LicenseException e = expectLicenseError(c::check);
                    assertEquals(LicenseException.INVALID_API_KEY, e.code(),
                            "error code");
                }
            });

            t.test("402 -> TRIAL_QUOTA_EXCEEDED with server detail", () -> {
                api.reset();
                api.failStatus = 402;
                api.failBody = "{\"error\":\"trial_quota\",\"detail\":"
                        + "\"Active-trial quota exhausted for this vendor.\"}";
                try (LicenseClient c = client(jwks, base, null)) {
                    LicenseException e = expectLicenseError(c::check);
                    assertEquals(LicenseException.TRIAL_QUOTA_EXCEEDED, e.code(),
                            "error code");
                    assertTrue(e.detail().contains("quota"),
                            "detail should mention quota: " + e.detail());
                }
            });

            t.test("offline without cache -> NETWORK_FAILURE", () -> {
                api.reset();
                try (LicenseClient c = client(jwks, DEAD_URL, null)) {
                    LicenseException e = expectLicenseError(c::check);
                    assertEquals(LicenseException.NETWORK_FAILURE, e.code(),
                            "error code");
                    // ...and it says what failed, naming the host to allow
                    assertEquals(NetworkFailure.CONNECTION, e.networkFailure(),
                            "network failure");
                    assertEquals(NetworkFailure.CONNECTION, c.lastNetworkFailure(),
                            "lastNetworkFailure");
                    assertTrue(e.detail().startsWith("Could not connect to 127.0.0.1."),
                            "detail names the host: " + e.detail());
                }
            });

            t.test("407 from a proxy -> NETWORK_FAILURE / PROXY", () -> {
                api.reset();
                api.failStatus = 407;
                try (LicenseClient c = client(jwks, base, null)) {
                    LicenseException e = expectLicenseError(c::check);
                    assertEquals(LicenseException.NETWORK_FAILURE, e.code(),
                            "error code");
                    assertEquals(NetworkFailure.PROXY, e.networkFailure(),
                            "network failure");
                }
            });

            t.test("import: genuine file installs, refusals leave the cache", () -> {
                Path dir = Files.createTempDirectory("hlm-java-import-");
                Path cache = dir.resolve("cache.lic");
                String trial = jwsByCase.get("rs256-trial-valid");
                String paid = jwsByCase.get("rs256-paid-valid");
                Files.writeString(cache, trial);
                try {
                    try (LicenseClient c = client(jwks, DEAD_URL, cache.toString())) {
                        assertEquals(cache.toString(), c.licensePath(), "licensePath");

                        LicenseImportResult r = c.importLicense(
                                jwsByCase.get("rs256-tampered-payload"));
                        assertEquals(LicenseImportOutcome.SIGNATURE_INVALID, r.outcome(),
                                "tampered");
                        assertEquals(trial, Files.readString(cache), "cache untouched");

                        r = c.importLicense("not a license at all");
                        assertEquals(LicenseImportOutcome.NOT_A_LICENSE_FILE, r.outcome(),
                                "garbage");

                        r = c.importLicenseFile(dir.resolve("missing.lic"));
                        assertEquals(LicenseImportOutcome.NOT_A_LICENSE_FILE, r.outcome(),
                                "missing file");
                        assertTrue(r.message().startsWith("The file could not be read"),
                                "missing file message: " + r.message());
                        assertEquals(trial, Files.readString(cache), "cache untouched");

                        Path src = dir.resolve("downloaded.lic");
                        Files.writeString(src, paid + "\r\n");
                        r = c.importLicenseFile(src);
                        assertTrue(r.succeeded(), "genuine: " + r);
                        assertEquals("License file installed.", r.message(), "message");
                        assertEquals(cache.toString(), r.installedPath().orElse(""),
                                "installedPath");
                        assertEquals("LIC_01KWVTRYMCAGWHTCVBYFGNJDA0", c.licenseId(),
                                "adopted");
                        assertEquals(paid, Files.readString(cache), "cache replaced");
                    }
                    try (LicenseClient other = new LicenseClient(LicenseClientOptions.builder()
                            .baseUrl(DEAD_URL).productId(PRODUCT).clientApiKey("PUB_test")
                            .jwksJson(jwks).machineId("OTHER" + "0".repeat(47))
                            .machineName("SHOP-FLOOR-01").licensePath(cache.toString())
                            .build())) {
                        LicenseImportResult r = other.importLicense(trial);
                        assertEquals(LicenseImportOutcome.WRONG_COMPUTER, r.outcome(),
                                "other computer");
                        assertTrue(r.message().contains("for the computer SHOP-FLOOR-01"),
                                "message: " + r.message());
                        assertEquals(paid, Files.readString(cache), "cache untouched");
                    }
                } finally {
                    Files.deleteIfExists(dir.resolve("downloaded.lic"));
                    Files.deleteIfExists(cache);
                    Files.deleteIfExists(dir);
                }
            });

            // -- test-mode licenses (LiveMode false, from the sandbox) ------ //

            t.test("test mode: refused online by default, nothing changes", () -> {
                api.reset();
                Path dir = Files.createTempDirectory("hlm-java-testmode-");
                Path cache = dir.resolve("cache.lic");
                try {
                    // first run: refused, nothing adopted or cached
                    api.licenseCase = "rs256-trial-testmode";
                    try (LicenseClient c = client(jwks, base, cache.toString())) {
                        LicenseException e = expectLicenseError(c::check);
                        assertEquals(LicenseException.TEST_MODE, e.code(), "error code");
                        assertTrue(e.detail().contains("test-mode license"),
                                "detail says why: " + e.detail());
                        assertEquals("", c.licenseId(), "nothing adopted");
                        assertTrue(!Files.exists(cache), "nothing cached");
                    }

                    // a live license is held; the server then hands out a
                    // test-mode one: refused, the license held and the cache stay
                    api.licenseCase = "rs256-trial-valid";
                    try (LicenseClient c = client(jwks, base, cache.toString())) {
                        assertEquals(LicenseStatus.VALID_TRIAL, c.check(), "live trial");
                        byte[] before = Files.readAllBytes(cache);

                        api.licenseCase = "rs256-trial-testmode";
                        LicenseException e = expectLicenseError(c::refresh);
                        assertEquals(LicenseException.TEST_MODE, e.code(), "error code");
                        assertEquals(LicenseStatus.VALID_TRIAL, c.status(), "status held");
                        assertEquals("LIC_01KWVTRYMCAGWHTCVBYFGNJDA0", c.licenseId(),
                                "license held");
                        assertTrue(c.liveMode(), "the held license is still live");
                        assertTrue(java.util.Arrays.equals(before, Files.readAllBytes(cache)),
                                "cache file byte-identical");
                    }
                } finally {
                    Files.deleteIfExists(cache);
                    Files.deleteIfExists(dir);
                }
            });

            t.test("test mode: accepted online with the opt-in", () -> {
                api.reset();
                api.licenseCase = "rs256-trial-testmode";
                Path dir = Files.createTempDirectory("hlm-java-testmode-");
                Path cache = dir.resolve("cache.lic");
                try (LicenseClient c = client(jwks, base, cache.toString(), true)) {
                    assertEquals(LicenseStatus.VALID_TRIAL, c.check(), "check");
                    assertTrue(!c.liveMode(), "liveMode is false");
                    assertEquals("LIC_01KWVTRYMCAGWHTCVBYFGNJDA0", c.licenseId(),
                            "licenseId");
                    assertEquals(jwsByCase.get("rs256-trial-testmode"),
                            Files.readString(cache), "cached");
                } finally {
                    Files.deleteIfExists(cache);
                    Files.deleteIfExists(dir);
                }
            });

            t.test("test mode: import refused by default, installed with the opt-in", () -> {
                Path dir = Files.createTempDirectory("hlm-java-testmode-");
                Path cache = dir.resolve("cache.lic");
                String testMode = jwsByCase.get("rs256-trial-testmode");
                Files.writeString(cache, jwsByCase.get("rs256-paid-valid"));
                byte[] before = Files.readAllBytes(cache);
                try {
                    try (LicenseClient c = client(jwks, DEAD_URL, cache.toString())) {
                        LicenseImportResult r = c.importLicense(testMode);
                        assertEquals(LicenseImportOutcome.TEST_MODE_LICENSE, r.outcome(),
                                "outcome");
                        assertTrue(!r.succeeded(), "not succeeded");
                        assertTrue(r.installedPath().isEmpty(), "no installedPath");
                        assertTrue(r.message().contains("test-mode license"),
                                "message: " + r.message());
                        assertEquals("", c.licenseId(), "nothing adopted");
                        assertTrue(java.util.Arrays.equals(before, Files.readAllBytes(cache)),
                                "cache file byte-identical");
                    }
                    try (LicenseClient c = client(jwks, DEAD_URL, cache.toString(), true)) {
                        LicenseImportResult r = c.importLicense(testMode);
                        assertTrue(r.succeeded(), "opt-in: " + r);
                        assertEquals(cache.toString(), r.installedPath().orElse(""),
                                "installedPath");
                        assertTrue(!c.liveMode(), "liveMode is false");
                        assertEquals(testMode, Files.readString(cache), "cache replaced");
                    }
                } finally {
                    Files.deleteIfExists(cache);
                    Files.deleteIfExists(dir);
                }
            });
        } finally {
            srv.stop(0);
        }
    }

    private FlowTests() {
    }
}
