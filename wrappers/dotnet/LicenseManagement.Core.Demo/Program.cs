// Offline smoke test of the .NET wrapper against the generated test vectors.
// Proves the whole P/Invoke chain: C# -> hymmalm.dll -> portable crypto.
// (No network calls — online flows are exercised against the sandbox server.)
using System.Text.Json;
using LicenseManagement.Core;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: demo <path-to-vectors.json>");
    return 2;
}

var doc = JsonDocument.Parse(File.ReadAllText(args[0]));
var root = doc.RootElement;

string rsaJwk = root.GetProperty("RsaJwk").GetRawText();
string ecJwk = root.GetProperty("EcJwk").GetRawText();
string jwks = "[" + rsaJwk + "," + ecJwk + "]";

Console.WriteLine($"MachineId (native): {LicenseClient.GetMachineId()}");

const string TestModeMessage = "This is a test-mode license (from the license server's sandbox). " +
                               "This version of the app accepts live licenses only.";

int pass = 0, fail = 0, testModeCases = 0;
foreach (var c in root.GetProperty("Cases").EnumerateArray())
{
    string name = c.GetProperty("Name").GetString()!;
    string jws = c.GetProperty("Jws").GetString()!;
    bool valid = c.GetProperty("Valid").GetBoolean();
    bool testMode = c.TryGetProperty("TestMode", out var tm) && tm.ValueKind == JsonValueKind.True;
    DateTime? now = c.TryGetProperty("NowUtc", out var n) && n.ValueKind == JsonValueKind.String
        ? DateTime.Parse(n.GetString()!, null, System.Globalization.DateTimeStyles.AdjustToUniversal)
        : null;

    if (valid && testMode)
    {
        // a genuine LiveMode-false license: refused by default, accepted only with the opt-in
        testModeCases++;
        string expected = c.GetProperty("ExpectedStatus").GetString()!;
        try
        {
            var refusedStatus = LicenseClient.Verify(jws, jwks, nowUtc: now);
            Console.WriteLine($"FAIL {name}: accepted by default ({refusedStatus})");
            fail++;
        }
        catch (LicenseException ex)
        {
            bool ok = ex.Error == LicenseError.TestMode && ex.NativeError == -16;
            Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name}: refused by default ({ex.Message})");
            if (ok) pass++; else fail++;
        }
        try
        {
            var status = LicenseClient.Verify(jws, jwks, nowUtc: now, allowTestMode: true);
            bool ok = status.ToString() == expected;
            Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name} with allowTestMode: {status}");
            if (ok) pass++; else fail++;
        }
        catch (LicenseException ex)
        {
            Console.WriteLine($"FAIL {name} with allowTestMode: rejected ({ex.Message})");
            fail++;
        }
        continue;
    }

    try
    {
        var status = LicenseClient.Verify(jws, jwks, nowUtc: now);
        string? expected = c.TryGetProperty("ExpectedStatus", out var e) && e.ValueKind == JsonValueKind.String
            ? e.GetString() : null;

        bool ok = valid && (expected == null || status.ToString() == expected);
        Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name}: {status}");
        if (ok) pass++; else fail++;
    }
    catch (LicenseException ex)
    {
        bool ok = !valid;
        Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name}: rejected ({ex.Message})");
        if (ok) pass++; else fail++;
    }
}

void Expect(bool ok, string name)
{
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name}");
    if (ok) pass++; else fail++;
}

// guards the loop above against silently testing nothing
Expect(testModeCases > 0, $"vectors carry a test-mode case ({testModeCases})");

// ---- license file installed by hand --------------------------------------
const string Product = "PRD_01KWWPEPM0N070BDAHJ7G09RGV";
const string Machine = "KS8E9QAZBQTE92M8XKPX8A7KT3SDK2V8AV65AM4VKRBSX5T7S8GG";
string Case(string name) => root.GetProperty("Cases").EnumerateArray()
    .First(c => c.GetProperty("Name").GetString() == name).GetProperty("Jws").GetString()!;

var dir = Path.Combine(Path.GetTempPath(), "hlm-dotnet-import-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(dir);
try
{
    var cache = Path.Combine(dir, "cache.lic");
    File.WriteAllText(cache, Case("rs256-trial-valid"));
    LicenseClient NewClient(string machine, bool allowTestMode = false) => new(new LicenseClientOptions
    {
        BaseUrl = "http://127.0.0.1:1/api/", ProductId = Product, ClientApiKey = "PUB_TEST",
        JwksJson = jwks, MachineId = machine, MachineName = "SHOP-FLOOR-01", LicensePath = cache,
        AllowTestModeLicenses = allowTestMode,
    });

    using (var client = NewClient(Machine))
    {
        Expect(client.LicensePath == cache, "import: license path exposed");

        var r = client.ImportLicense(Case("rs256-tampered-payload"));
        Expect(r.Outcome == LicenseImportOutcome.SignatureInvalid && !r.Succeeded, "import tampered: refused");
        Expect(File.ReadAllText(cache) == Case("rs256-trial-valid"), "import tampered: cache untouched");

        r = client.ImportLicense("not a license");
        Expect(r.Outcome == LicenseImportOutcome.NotALicenseFile, "import garbage: not a license");

        r = client.ImportLicenseFile(Path.Combine(dir, "missing.lic"));
        Expect(r.Outcome == LicenseImportOutcome.NotALicenseFile && r.Message.StartsWith("The file could not be read"),
               "import missing file: not a license, says why");

        var good = Path.Combine(dir, "downloaded.lic");
        File.WriteAllText(good, Case("rs256-paid-valid") + "\r\n");
        r = client.ImportLicenseFile(good);
        Expect(r.Succeeded && r.InstalledPath == cache && r.Message == "License file installed.", "import genuine: installed");
        Expect(File.ReadAllText(cache) == Case("rs256-paid-valid"), "import genuine: cache replaced");
        Expect(client.LicenseId == "LIC_01KWVTRYMCAGWHTCVBYFGNJDA0", "import genuine: license adopted");
    }

    using (var other = NewClient("OTHERMACHINE0000000000000000000000000000000000000000"))
    {
        var r = other.ImportLicense(Case("rs256-trial-valid"));
        Expect(r.Outcome == LicenseImportOutcome.WrongComputer &&
               r.Message == "This license file is for the computer SHOP-FLOOR-01. Download the file for this computer.",
               "import other computer: refused with the computer's name");
        Expect(File.ReadAllText(cache) == Case("rs256-paid-valid"), "import other computer: cache untouched");
    }

    // ---- test-mode license: refused by default, installed with the opt-in --
    var cacheBytes = File.ReadAllBytes(cache);
    using (var client = NewClient(Machine))
    {
        var r = client.ImportLicense(Case("rs256-trial-testmode"));
        Expect(r.Outcome == LicenseImportOutcome.TestModeLicense && (int)r.Outcome == 7 && !r.Succeeded &&
               r.InstalledPath == null && r.Message == TestModeMessage,
               $"import test-mode: refused by default ({r.Outcome})");
        Expect(File.ReadAllBytes(cache).SequenceEqual(cacheBytes), "import test-mode: cache byte-identical");
    }
    using (var client = NewClient(Machine, allowTestMode: true))
    {
        var r = client.ImportLicense(Case("rs256-trial-testmode"));
        Expect(r.Succeeded && r.InstalledPath == cache, $"import test-mode with AllowTestModeLicenses: installed ({r.Outcome})");
        Expect(!client.LiveMode, "import test-mode with AllowTestModeLicenses: LiveMode false");
        Expect(File.ReadAllText(cache) == Case("rs256-trial-testmode"), "import test-mode with AllowTestModeLicenses: cache replaced");
    }

    // ---- network failure says what failed ---------------------------------
    File.Delete(cache);
    using (var offline = NewClient(Machine))
    {
        try
        {
            offline.Check();
            Expect(false, "network: refused connection raises");
        }
        catch (LicenseException ex)
        {
            Expect(ex.Error == LicenseError.NetworkFailure && ex.NetworkFailure == NetworkFailure.Connection,
                   $"network: refused connection -> Connection ({ex.NetworkFailure})");
            Expect(ex.Detail.StartsWith("Could not connect to 127.0.0.1."), "network: message names the host");
        }
    }
}
finally
{
    Directory.Delete(dir, true);
}

Console.WriteLine($"{pass} passed, {fail} failed");
return fail == 0 ? 0 : 1;
