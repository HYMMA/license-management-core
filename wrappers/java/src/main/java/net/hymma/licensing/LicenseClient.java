package net.hymma.licensing;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Optional;

/**
 * High-level licensing client (check / activate / deactivate / refresh).
 *
 * <p>Thin facade over the native hymmalm core. All license logic — JWS
 * verification, status rules, machine fingerprinting, the REST client flow,
 * retry policy and clock-tamper resistance — lives in the native library so
 * every language wrapper behaves identically; this class only marshals.
 *
 * <p>One instance per thread, or serialize calls yourself — same rule as the
 * native handle it wraps.
 *
 * <p>Test-mode licenses (LiveMode false, issued by the license server's sandbox
 * for a test API key) are refused by default: check / activate / deactivate /
 * refresh throw {@link LicenseException} with {@link LicenseException#TEST_MODE},
 * an import answers {@link LicenseImportOutcome#TEST_MODE_LICENSE}, and nothing
 * is cached. Set
 * {@link LicenseClientOptions.Builder#allowTestModeLicenses(boolean)} only in
 * your own test builds; there is no environment variable, file or registry
 * value for it, so a customer cannot enable it.
 *
 * <pre>{@code
 * try (var client = new LicenseClient(LicenseClientOptions.builder()
 *         .productId("PRD_01KWWPEPM0N070BDAHJ7G09RGV")
 *         .clientApiKey("PUB_...")                     // never a MST_ key
 *         .jwksJson(Files.readString(Path.of("signingkeys.json")))
 *         .licensePath(home.resolve(".myapp/license.lic").toString())
 *         .build())) {
 *     LicenseStatus status = client.check();           // trial bootstrap on first run
 *     if (status == LicenseStatus.INVALID_TRIAL) {
 *         client.activate(userEnteredReceiptCode);
 *     }
 * }
 * }</pre>
 */
public final class LicenseClient implements AutoCloseable {

    private MemorySegment handle;

    public LicenseClient(LicenseClientOptions options) {
        if (options == null) {
            throw new NullPointerException("options");
        }
        handle = Native.create(options.baseUrl(), options.productId(),
                options.clientApiKey(), options.jwksJson(),
                options.format().code(), options.validDays(),
                options.machineId(), options.machineName(),
                options.licensePath());
        if (handle.address() == 0) {
            throw new IllegalArgumentException(
                    "hlm_ffi_create rejected the options (missing product/key/"
                    + "JWKS, or no hardware fingerprint available on this platform)");
        }
        if (options.allowTestModeLicenses()) {
            int r = Native.setAllowTestMode(handle, true);
            if (r != 0) {
                close();
                throw new LicenseException(r);
            }
        }
    }

    // -- operations ------------------------------------------------------ //

    /** Silent check; on a fresh machine this also bootstraps the trial. */
    public LicenseStatus check() {
        return guard(Native.check(handle()));
    }

    /** Attach a purchased receipt code to this machine's license. */
    public LicenseStatus activate(String receiptCode) {
        return guard(Native.activate(handle(), receiptCode));
    }

    /** Free this machine's seat (uninstall flow). */
    public LicenseStatus deactivate() {
        return guard(Native.deactivate(handle()));
    }

    /** Fetch a fresh signed license, ignoring the cache. */
    public LicenseStatus refresh() {
        return guard(Native.refresh(handle()));
    }

    // -- state ------------------------------------------------------------ //

    public LicenseStatus status() {
        return LicenseStatus.fromCode(Native.status(handle()));
    }

    public String statusName() {
        return Native.statusName(handle());
    }

    public String licenseId() {
        return Native.licenseId(handle());
    }

    public String productName() {
        return Native.productName(handle());
    }

    public String buyerEmail() {
        return Native.buyerEmail(handle());
    }

    public boolean liveMode() {
        return Native.liveMode(handle()) != 0;
    }

    public int lastHttpStatus() {
        return Native.lastHttpStatus(handle());
    }

    /** License expiry (UTC); empty when the license carries none. */
    public Optional<Instant> expires() {
        return fromUnix(Native.expires(handle()));
    }

    /** Trial end (UTC); empty when the license carries none. */
    public Optional<Instant> trialEnd() {
        return fromUnix(Native.trialEnd(handle()));
    }

    /** Receipt expiry (UTC); empty when the license carries none. */
    public Optional<Instant> receiptExpires() {
        return fromUnix(Native.receiptExpires(handle()));
    }

    /** A metadata value from the signed license ("" when absent). */
    public String metadata(String key) {
        return Native.metadata(handle(), key);
    }

    /**
     * Why the server could not be reached on the last call. Also set when
     * {@link #check()} succeeded from the cached file because the network
     * failed — a UI can then offer {@link #importLicenseFile(Path)}.
     */
    public NetworkFailure lastNetworkFailure() {
        return NetworkFailure.fromCode(Native.lastNetworkFailure(handle()));
    }

    /**
     * The license cache file this client reads and writes ("" when none) —
     * for a host UI to show where the license lives.
     */
    public String licensePath() {
        return Native.licensePath(handle());
    }

    /**
     * Install a signed license the user obtained outside the online flow
     * (vendor portal, email) on a computer that cannot reach the server. It
     * is verified exactly as the offline cache is — vendor signature,
     * product, this computer — before it replaces anything, so a wrong or
     * tampered file never displaces a working one. Never touches the
     * network. Throws {@link LicenseException} only for misuse (e.g. a
     * client without a license path).
     */
    public LicenseImportResult importLicense(String document) {
        if (document == null) {
            throw new NullPointerException("document");
        }
        int r = Native.importLicense(handle(), document);
        LicenseImportOutcome outcome = LicenseImportOutcome.fromCode(r);
        if (outcome == null) {
            throw new LicenseException(r);
        }
        return new LicenseImportResult(outcome, Native.lastErrorDetail(handle()),
                outcome == LicenseImportOutcome.INSTALLED ? licensePath() : null);
    }

    /** Read, verify and install the license file at {@code source}. */
    public LicenseImportResult importLicenseFile(Path source) {
        String document;
        try {
            document = Files.readString(source, StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException e) {
            return new LicenseImportResult(LicenseImportOutcome.NOT_A_LICENSE_FILE,
                    "The file could not be read: " + e.getMessage(), null);
        }
        return importLicense(document);
    }

    // -- statics ------------------------------------------------------------ //

    /**
     * This machine's hardware fingerprint (52-char Crockford Base32) —
     * identical to the .NET SDK's DeviceId on the same machine.
     */
    public static String machineId() {
        return Native.machineId();
    }

    /**
     * Identity v2: the MachineGuid fingerprint on Windows (unique per Windows
     * install — the v1 sources collide across machines); identical to
     * {@link #machineId()} on POSIX.
     */
    public static String machineIdV2() {
        return Native.machineIdV2();
    }

    /** This computer's name, as the SDK would send it. */
    public static String machineName() {
        return Native.machineName();
    }

    /**
     * Offline one-shot: verify a signed license string against
     * {@code jwksJson} and report its status at {@code now} (null uses the
     * system clock). Throws {@link LicenseException} when the string is
     * tampered or malformed, or when it is bound to a different product or
     * machine than expected. A test-mode license (from the license server's
     * sandbox) is refused with {@link LicenseException#TEST_MODE}; see the
     * overload with {@code allowTestMode}.
     */
    public static LicenseStatus verify(String jws, String jwksJson,
            String expectedProductId, String expectedMachineId, Instant now) {
        return verify(jws, jwksJson, expectedProductId, expectedMachineId, now,
                false);
    }

    /**
     * {@link #verify(String, String, String, String, Instant)} with the
     * vendor's test-mode opt-in: {@code allowTestMode = true} accepts a
     * test-mode license (LiveMode false). Pass true only in your own test
     * builds; false refuses one with {@link LicenseException#TEST_MODE}.
     */
    public static LicenseStatus verify(String jws, String jwksJson,
            String expectedProductId, String expectedMachineId, Instant now,
            boolean allowTestMode) {
        long unix = now == null ? 0 : now.getEpochSecond();
        int[] status = new int[1];
        int r = Native.verifyEx(jws, jwksJson, expectedProductId,
                expectedMachineId, unix, allowTestMode, status);
        if (r != 0) {
            throw new LicenseException(r);
        }
        return LicenseStatus.fromCode(status[0]);
    }

    // -- lifecycle ------------------------------------------------------------ //

    @Override
    public void close() {
        if (handle != null && handle.address() != 0) {
            Native.destroy(handle);
        }
        handle = MemorySegment.NULL;
    }

    private MemorySegment handle() {
        if (handle == null || handle.address() == 0) {
            throw new IllegalStateException("LicenseClient is closed");
        }
        return handle;
    }

    private LicenseStatus guard(int err) {
        if (err != 0) {
            throw new LicenseException(err, Native.lastErrorDetail(handle()),
                    err == LicenseException.NETWORK_FAILURE
                            ? lastNetworkFailure() : NetworkFailure.NONE);
        }
        return status();
    }

    private static Optional<Instant> fromUnix(long seconds) {
        return seconds == Long.MIN_VALUE
                ? Optional.empty()
                : Optional.of(Instant.ofEpochSecond(seconds));
    }
}
