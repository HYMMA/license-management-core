# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-12-08

0.3.0 with the publishing fixes; no library or wrapper code changed. The v0.3.0 tag reached
crates.io, PyPI, Maven Central and the GitHub release, but not NuGet or npm, and its Go tag was
not pushed. 0.3.1 is the first version with the test-mode refusal on NuGet
(`LicenseManagement.Core`) and npm (`hymmalm`), and Go gets `wrappers/go/v0.3.1`.

### Fixed

- **NuGet publishing** uses nuget.org trusted publishing: the job exchanges its GitHub OIDC
  token for a short-lived key (`NuGet/login`, pinned to a commit). The stored API key it used
  had expired.
- **npm publishing** passes `--allow-same-version` to `npm version`: package.json already
  carries the release version, and without it npm stopped with "Version not changed" (npm has
  neither 0.2.0 nor 0.3.0 for this reason).

## [0.3.0] - 2026-12-08

### Changed (behaviour change)

- **Test-mode licenses are refused by default.** A license issued by the
  license server's test mode (sandbox) carries `LiveMode: false`. It was
  accepted like a live one; now every check refuses it with
  `HLM_E_TEST_MODE` (-16, "test-mode license refused"): `hlm_license_check`,
  `hlm_license_check_machine`, the client's online fetch and offline cache,
  `hlm_ffi_verify`, and the license-file import (new outcome
  `HLM_IMPORT_TEST_MODE` = 7, `TestModeLicense`). The check runs after the
  signature and the product/computer bindings, and the license is still
  filled in so a UI can say what it is. A refused license changes nothing:
  it is not cached, a license the client already held stays (status
  included), and an import writes nothing. A test-mode file found in the
  cache is not used: the client fetches, as for any cache it cannot use.
  `last_error` / `hlm_ffi_last_error_detail` carries
  `HLM_TEST_MODE_MESSAGE`. A license without a `LiveMode` claim is live, as
  before.
- **Upgrading: test builds need the opt-in, in code.** Test flows that use a
  test API key must opt in after the upgrade:
  `hlm_client_set_allow_test_mode(c, 1)` after `hlm_client_init`,
  `HLM_CHECK_ALLOW_TEST_MODE` with `hlm_license_check_opts` /
  `hlm_license_import_ex`, `hlm_ffi_set_allow_test_mode(c, 1)` after
  `hlm_ffi_create`, `hlm_ffi_verify_ex(..., allow_test_mode = 1, ...)`, or the
  wrapper's `AllowTestModeLicenses` option. There is deliberately no
  environment variable, file or registry value for it: a customer must not be
  able to turn it on. A library cannot see the caller's build type, so
  "release builds refuse" means "refuse unless the vendor's code opts in".

### Added

- `hlm_license_check_opts`, `hlm_license_import_ex`, `HLM_CHECK_ALLOW_TEST_MODE`,
  `hlm_client_set_allow_test_mode`, `hlm_ffi_set_allow_test_mode`,
  `hlm_ffi_verify_ex`, `HLM_E_TEST_MODE`, `HLM_IMPORT_TEST_MODE`,
  `HLM_TEST_MODE_MESSAGE`.

### Wrappers (each refuses by default; the opt-in is set in code at creation)

| Wrapper | Version (every package is published at the tag's version, v0.3.0) | Client opt-in | Offline verify opt-in | Error / import outcome |
|---|---|---|---|---|
| .NET (`LicenseManagement.Core`) | from the tag | `LicenseClientOptions.AllowTestModeLicenses` | `Verify(..., allowTestMode: true)` | `LicenseError.TestMode` / `LicenseImportOutcome.TestModeLicense` |
| Python (`hymmalm`) | 0.3.0 | `LicenseClient(..., allow_test_mode_licenses=True)` | `verify(..., allow_test_mode=True)` | `LicenseErrorCode.TEST_MODE` / `LicenseImportOutcome.TEST_MODE_LICENSE` |
| Rust (`hymmalm`) | 0.3.0 | `LicenseClientOptions::allow_test_mode_licenses` | `verify_with_options(.., VerifyOptions { allow_test_mode_licenses: true })` | `LicenseError::TEST_MODE` / `LicenseImportOutcome::TestModeLicense` |
| Go | tag `wrappers/go/v0.3.0` | `Options.AllowTestModeLicenses` | `VerifyWithOptions(.., VerifyOptions{AllowTestModeLicenses: true})` | `ErrTestMode` / `ImportTestModeLicense` |
| Java | 0.3.0 | `LicenseClientOptions.Builder.allowTestModeLicenses(true)` | `verify(..., now, true)` | `LicenseException.TEST_MODE` / `LicenseImportOutcome.TEST_MODE_LICENSE` |
| Node | 0.3.0 | `{ allowTestModeLicenses: true }` | `verify(..., now, true)` | `LicenseErrorCode.TestMode` / `LicenseImportOutcome.TestModeLicense` |
| PHP | from the tag | `allowTestModeLicenses: true` | `verify(..., allowTestMode: true)` | `LicenseException::TEST_MODE` / `LicenseImportOutcome::TestModeLicense` |

The existing `verify` / `Verify` call shapes keep working and refuse.

### Binary compatibility

- `hlm_client_cfg` is **unchanged**: the opt-in is not a config field. It is
  `hlm_client.allow_test_mode`, appended at the end of `hlm_client`, which
  `hlm_client_init` zeroes (= refuse) and only
  `hlm_client_set_allow_test_mode` sets. So a caller compiled against the 0.2
  header passes the same `hlm_client_cfg` as before and gets the refusal;
  there is no field it could leave uninitialised. `hlm_client` grows by one
  `int`: code that embeds or allocates the struct itself must be rebuilt
  against the 0.3 header, as for every release so far (the struct carries no
  size or version field; the C API is consumed from source). Linking an
  object compiled against the 0.2 header with 0.3 code is NOT supported: its
  `hlm_client` is smaller than `hlm_client_init` clears. Through the shared
  library (the only binary interface) an old caller gets the refusal. The shared
  library's ABI is the `hlm_ffi_*` surface, where the client is an opaque
  handle: existing exports are unchanged and the two new ones are additions.
- Test vectors: `rs256-trial-valid` (and its EdDSA re-signing) is now a live
  trial (`LiveMode: true`); the new `rs256-trial-testmode` /
  `eddsa-trial-testmode` cases carry `LiveMode: false` and `"TestMode": true`.
  `vectors.json` was regenerated (fresh RSA/EC keys).

### Tests

- **Machine identity v2 is pinned again.** The known-answer vector for
  `hlm_machine_id_win_v2` (the fingerprint of the MachineGuid alone:
  `f47ac10b-58cc-4372-a567-0e02b2c3d479` →
  `HX00R9BP27PNTC60WSG7NHGGEGR7VYH4SXRAHT9C7T0MFNKX5HR0`) was added to
  `vectors.json` by hand with v2 and dropped when the file was regenerated
  for the fixture expiries in 0.2.0. It is back, with the value 0.1.5
  shipped, and `tools/vectorgen` now generates it so a regeneration keeps it.
  No behaviour change: the v2 code is the same since 0.1.5.

## [0.2.0] - 2026-10-15

### Added

- **Say what failed when the server is unreachable.** A transport failure is
  still `HLM_E_HTTP`, but the client now records why — `hlm_net_failure`:
  `NameResolution` (DNS), `SecureConnection` (TLS), `Proxy`, `Timeout`,
  `Connection`, `Unknown` — in `hlm_client.last_net_failure`
  (`hlm_ffi_last_network_failure`), and puts an end-user message that names
  the host to allow in `last_error` (`hlm_ffi_last_error_detail`), worded as
  the .NET SDK 3.5.0 words it. Every online action used to read "network
  failure", which sent an App Store reviewer whose company DNS refused to
  resolve the server (Windows 11004, `WSANO_DATA`) to check an internet
  connection that was fine. The cause stays visible when `check()` falls
  back to the cached file. Transports report the cause through the new
  `hlm_http_response.failure`; `hlm_net_failure_from_winhttp` /
  `hlm_net_failure_from_curl` map WinHTTP/Winsock errors and CURLcodes, and
  `hlm_net_message` formats the message. A proxy's 407 is classified as
  `Proxy` and not retried.
- **Install a license file by hand** (`hlm_license_import`,
  `hlm_client_import`, `hlm_ffi_import_license`,
  `hlm_ffi_import_license_file`): for computers that cannot reach the
  server, the customer downloads their signed license from the vendor's
  portal (or receives it by email) and the app installs it. The file is
  verified exactly as the offline cache is — vendor signature, product, this
  computer — BEFORE it replaces anything, so a wrong or tampered file never
  displaces a working one. Outcomes (`hlm_import_result`): `Installed`,
  `NotALicenseFile`, `NoPublicKey`, `SignatureInvalid`, `WrongProduct`,
  `WrongComputer`, `WriteFailed`, each with an end-user message
  (`hlm_import_message`). Never touches the network.
- `hlm_ffi_license_path` exposes the license cache file a client reads and
  writes, so a host UI can show it.
- `hlm_license_check_machine`: `hlm_license_check` binding to this machine
  under identity v2 or the legacy v1 id.
- All seven wrappers (.NET, Python, Rust, Go, Java, Node, PHP) expose the
  network failure cause (on the client and on the error), license-file
  import (`ImportLicense` / `ImportLicenseFile` returning outcome + message)
  and the license path.

### Changed

- **WinHTTP uses the system proxy like a browser, before Windows 8.1 too.**
  The session already asked for `WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY`
  (WPAD/PAC/Internet Options); on Windows older than 8.1, which rejects it,
  it now falls back to `WINHTTP_ACCESS_TYPE_DEFAULT_PROXY` instead of
  failing every request. A proxy's Negotiate/NTLM 407 challenge is answered
  once with the signed-in user's Windows credentials (autologon policy LOW
  on that request only, after the proxy asked) — an authenticating company
  proxy used to fail the license check while the browser worked.
- `HLM_MAX_ERROR_DETAIL` is 512 (was 256) so a network message naming the
  host twice is never truncated; `hlm_client` grows accordingly — rebuild
  code that embeds the struct.

### Fixed

- **The offline load accepts a file bound to this machine's legacy (v1) id**
  when `machine_id_legacy` is configured, as the .NET SDK's
  `ComputerIdValidatorHandler` does. A file issued before the server
  re-keyed the machine to identity v2 was refused offline as another
  computer's and re-fetched — impossible without a network.

## [0.1.5] - 2026-09-25

### Fixed

- **Machine identity v2** (`hlm_machine_id_win_v2` / `hlm_ffi_machine_id_v2`):
  fingerprint of the Windows `MachineGuid` (unique per Windows install).
  The v1 sources collide across unrelated machines — `ProcessorId` is shared
  by every CPU of the same model and OEM baseboards often report placeholder
  serials — which handed one customer's expired-trial row to another customer's
  brand-new install. `hlm_client_cfg` gains `machine_id_legacy`: when set, the
  client sends it as `LegacyMacAddress` (POST body and GET query, along with
  `name`) so the server can re-key the machine's existing row to the v2 id
  instead of minting a fresh trial. `hlm_ffi_create` with `machine_id == NULL`
  now derives v2 + v1-legacy automatically (v1 alone when no `MachineGuid`).
  POSIX ids were already install-unique and are unchanged. Upgrading is
  seamless for existing installs: the server re-keys their machine rows.

## [0.1.2] - [0.1.4] - 2026-07-13

Released without separate notes; together they added:

### Added

- Maven Central publishing on `v*` tags (`net.hymma:hymmalm`): release jars
  bundle all five platform libraries under `/native/` and the Java loader
  extracts the right one at runtime — same batteries-included install as
  pip/npm. Sources + javadoc attached, artifacts GPG-signed, uploaded via
  the Central Portal (`CENTRAL_USERNAME`/`CENTRAL_PASSWORD`,
  `GPG_PRIVATE_KEY`/`GPG_PASSPHRASE`).

- **Portable Ed25519 (EdDSA) verification** in the built-in crypto backend —
  dependency-free C99 (16-bit-limb field arithmetic, no `__int128`, MSVC and
  32-bit MCU friendly), with RFC 8032 canonicality checks (rejects S ≥ L
  malleability and off-curve points). `format=eddsa` licenses now verify
  everywhere without a custom crypto port. New SHA-512 primitive.
- **POSIX ports** (Linux/macOS): libcurl HTTP transport (dlopen'd at runtime —
  no link-time dependency), `/etc/machine-id`-based fingerprint on Linux and
  `gethostuuid()` on macOS (`hlm_machine_id_posix`), `gethostname()` machine
  name, `nanosleep` retry backoff, and an SNTP trusted-time cascade
  (`pool.ntp.org`, `HLM_NTP_HOST` override, `HLM_TIMESYNC=off` opt-out).
  `hlm_ffi_create` now works out of the box on non-Windows platforms.
- **Language wrappers with test suites**: Python (`ctypes`), Node.js
  (`koffi`), Go (`cgo`), Java (FFM / `java.lang.foreign`), PHP (`FFI`) and
  Rust (self-contained crate that also serves Tauri apps) under `wrappers/`.
  Every wrapper replays the signed JWS vectors and runs the full client flow
  (trial bootstrap → activate → offline cache → deactivate, plus error
  classification) against a local mock API.
- EdDSA test vectors (`tests/vectors/vectors-eddsa.json`, generated by
  `tools/eddsa-vectorgen`); `hlm_tests` accepts multiple vector files.
- CI: build matrix extended to gcc/clang/MSVC across linux-x64, linux-arm64,
  windows-x64, macos-x64 and macos-arm64, with per-wrapper test jobs; NuGet
  package now bundles linux-arm64 and osx-x64 native runtimes too.
- Publishing: the Go module and Rust crate are self-contained (C core
  vendored via `sync-csrc.sh`, drift-checked in CI). Go releases via
  `wrappers/go/vX.Y.Z` tags (no registry); the `hymmalm` crate publishes to
  crates.io automatically on `v*` tags (`CARGO_REGISTRY_TOKEN`); PyPI
  publishing on `v*` tags builds one binary wheel per platform (native
  library bundled, linux wheels vetted/retagged by auditwheel) plus a pure
  sdist (`PYPI_API_TOKEN`); npm publishing on `v*` tags bundles all five
  platform libraries under `prebuilt/` in one package (`NPM_TOKEN`).

## [0.1.1] - 2026-07-10

### Added

- Server refusals are classified into dedicated errors (HLM_E_TRIAL_QUOTA,
  HLM_E_PAID_FORMAT_REQUIRED, HLM_E_PLAN_LIMIT) and the server's
  human-readable detail is captured (hlm_ffi_last_error_detail); the .NET
  wrapper surfaces both via LicenseError / LicenseException.Detail.
- NuGet publishing of LicenseManagement.Core (win-x64 / linux-x64 /
  osx-arm64 native runtimes bundled) on release tags.

### Changed

- .NET wrapper renamed Hymma.Lm.Core -> LicenseManagement.Core to match the
  LicenseManagement.* package family; repo renamed to license-management-core.
- Release assets renamed to licMngm-core-<version>-<os>-<arch>.zip.

## [0.1.0] - 2026-07-10

Initial release.

### Added

- Portable C99 core: compact JWS verification (RS256, ES256) with
  dependency-free RSA PKCS#1 v1.5 and ECDSA P-256 verifiers; JWK key parsing;
  license payload model and the License-Management.com status state machine.
- Windows CNG crypto backend (cross-checked against the portable verifiers in
  every test run).
- REST client flow matching the .NET LicenseManagement.EndUser SDK: register
  computer, obtain / activate / deactivate licenses, offline cache, ApiHttp
  retry policy (3 attempts, Retry-After, exponential backoff, 401/403
  terminal), TimeSyncDiagnostic-style trusted-time cascade
  (w32time → SNTP → GET DateTime → local clock).
- Machine fingerprint byte-identical to the .NET SDK's DeviceId pipeline
  (SMBIOS baseboard serial + CPUID → SHA-256 → Crockford Base32).
- Ports: WinHTTP transport, file storage, system clock, Windows sleep; all
  replaceable for embedded targets. `HLM_BN_MAX_LIMBS` build knob for
  ES256-only MCU builds.
- Flat FFI ABI (`hlm_ffi.h`) and the .NET reference wrapper
  (`LicenseManagement.Core`, netstandard2.0).
- Test suites: FIPS/RFC unit vectors, .NET-cross-signed JWS vectors, and a
  scripted mock-transport suite mirroring the .NET SDK's test concepts.

### Known limitations

- EdDSA (Ed25519) verification requires a custom crypto port (portable
  implementation on the roadmap).
- Built-in HTTP/fingerprint ports are Windows-only; POSIX ports planned.
- P-256 verification favors reviewability over speed (~100 ms desktop).

[Unreleased]: https://github.com/HYMMA/license-management-core/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/HYMMA/license-management-core/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/HYMMA/license-management-core/releases/tag/v0.1.0
