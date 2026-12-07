package net.hymma.licensing;

/**
 * Options for {@link LicenseClient}.
 *
 * @param baseUrl      server base URL; null uses https://license-management.com/api/
 * @param productId    the sellable product (PRD_...) — required
 * @param clientApiKey the vendor's CLIENT key (PUB_...) — required; never ship a MST_ key
 * @param jwksJson     vendor public key(s): one JWK object or a JSON array of JWKs
 *                     (GET /api/signingkeys.json) — required; bake this into the app
 * @param format       signed-license wire format; null defaults to RS256
 * @param validDays    requested license-file validity window; 0 = server default (90)
 * @param machineId    override the hardware fingerprint (tests, containers); null derives it
 * @param machineName  this computer's name as sent to the server; null derives it
 * @param licensePath  offline cache path for the signed license; null disables caching
 * @param allowTestModeLicenses accept test-mode licenses (LiveMode false, issued by
 *                     the license server's sandbox for a test API key). Default
 *                     false: one is refused with {@link LicenseException#TEST_MODE}
 *                     and an import answers {@link LicenseImportOutcome#TEST_MODE_LICENSE}.
 *                     Set it only in your own test builds. It exists only in code
 *                     (no environment variable, file or registry value), so a
 *                     customer cannot turn it on.
 */
public record LicenseClientOptions(
        String baseUrl,
        String productId,
        String clientApiKey,
        String jwksJson,
        SignedFormat format,
        int validDays,
        String machineId,
        String machineName,
        String licensePath,
        boolean allowTestModeLicenses) {

    public LicenseClientOptions {
        if (format == null) {
            format = SignedFormat.RS256;
        }
    }

    /** The options before test-mode licenses existed: they are refused. */
    public LicenseClientOptions(String baseUrl, String productId,
            String clientApiKey, String jwksJson, SignedFormat format,
            int validDays, String machineId, String machineName,
            String licensePath) {
        this(baseUrl, productId, clientApiKey, jwksJson, format, validDays,
                machineId, machineName, licensePath, false);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String baseUrl;
        private String productId;
        private String clientApiKey;
        private String jwksJson;
        private SignedFormat format = SignedFormat.RS256;
        private int validDays;
        private String machineId;
        private String machineName;
        private String licensePath;
        private boolean allowTestModeLicenses;

        public Builder baseUrl(String v) {
            this.baseUrl = v;
            return this;
        }

        public Builder productId(String v) {
            this.productId = v;
            return this;
        }

        public Builder clientApiKey(String v) {
            this.clientApiKey = v;
            return this;
        }

        public Builder jwksJson(String v) {
            this.jwksJson = v;
            return this;
        }

        public Builder format(SignedFormat v) {
            this.format = v;
            return this;
        }

        public Builder validDays(int v) {
            this.validDays = v;
            return this;
        }

        public Builder machineId(String v) {
            this.machineId = v;
            return this;
        }

        public Builder machineName(String v) {
            this.machineName = v;
            return this;
        }

        public Builder licensePath(String v) {
            this.licensePath = v;
            return this;
        }

        /**
         * Accept test-mode licenses (LiveMode false, from the license server's
         * sandbox). Default false: they are refused. Call this only in your own
         * test builds; a customer cannot enable it.
         */
        public Builder allowTestModeLicenses(boolean v) {
            this.allowTestModeLicenses = v;
            return this;
        }

        public LicenseClientOptions build() {
            return new LicenseClientOptions(baseUrl, productId, clientApiKey,
                    jwksJson, format, validDays, machineId, machineName,
                    licensePath, allowTestModeLicenses);
        }
    }
}
