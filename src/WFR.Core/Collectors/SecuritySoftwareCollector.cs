using System.Management;
using System.Runtime.Versioning;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Biztonsági szoftverek" sor és jogosultsági mátrix:
/// a ROOT\SecurityCenter2 WMI-névtér admin jogot igényel - hiányában a modul
/// "nincs hozzáférés" állapotot ad, nem hamis sikert.
/// A WFR saját futása alatt észlelt AV-interferenciát (1. fejezet, v1.9) a Windows Defender
/// MSFT_MpThreatDetection eseményei közül azok jelzik, amelyek érintett erőforrása a WFR
/// saját futtatható könyvtárára vagy az aktuális ügy kimeneti könyvtárára esik, és a
/// futás kezdete után történtek. Ez Defender-specifikus jel - más gyártótól nem nyerhető ki
/// hasonlóan egyszerűen, ezt a korlátot a riport is jelzi.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SecuritySoftwareCollector : ICollector
{
    private readonly DateTimeOffset _runStartUtc;
    private readonly IReadOnlyList<string> _ownPathsToWatch;

    public SecuritySoftwareCollector(DateTimeOffset runStartUtc, IReadOnlyList<string> ownPathsToWatch)
    {
        _runStartUtc = runStartUtc;
        _ownPathsToWatch = ownPathsToWatch;
    }

    public string ModuleName => Loc.T("Biztonsági szoftverek", "Security software");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        var securityCenterAccessDenied = false;

        var antiVirusProducts = QuerySecurityCenter2(
            "AntiVirusProduct", fieldErrors, ref securityCenterAccessDenied, cancellationToken)
            .Select(mo => ToAntiVirusProductInfo(mo))
            .ToList();

        var firewallProducts = QuerySecurityCenter2(
            "FirewallProduct", fieldErrors, ref securityCenterAccessDenied, cancellationToken)
            .Select(mo => ToFirewallProductInfo(mo))
            .ToList();

        var defenderStatus = QueryDefenderStatus(fieldErrors);
        var interferenceDetections = QueryInterferenceDetections(fieldErrors, cancellationToken);

        var data = new SecuritySoftwareData(antiVirusProducts, firewallProducts, defenderStatus, interferenceDetections, fieldErrors);
        var findingCount = antiVirusProducts.Count + firewallProducts.Count + (defenderStatus is null ? 0 : 1) + interferenceDetections.Count;

        var status = securityCenterAccessDenied && antiVirusProducts.Count == 0 && firewallProducts.Count == 0
            ? ModuleStatus.NincsHozzaferes
            : fieldErrors.Count > 0
                ? (findingCount > 0 ? ModuleStatus.Reszleges : ModuleStatus.Hiba)
                : (findingCount > 0 ? ModuleStatus.SikerTalalattal : ModuleStatus.SikerTalalatNelkul);

        var observationParts = new List<string>();
        if (interferenceDetections.Count > 0)
        {
            observationParts.Add(Loc.T($"⚠ {interferenceDetections.Count} AV-interferencia észlelve a WFR saját futása alatt!", $"⚠ {interferenceDetections.Count} antivirus interference detections during WFR's own run!"));
        }
        if (fieldErrors.Count > 0)
        {
            observationParts.Add(string.Join("; ", fieldErrors));
        }

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: "WMI (root\\SecurityCenter2, root\\Microsoft\\Windows\\Defender)",
            Observation: observationParts.Count == 0 ? null : string.Join(" ", observationParts),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: securityCenterAccessDenied ? Loc.T("admin szükséges (SecurityCenter2 WMI-névtér)", "admin rights required (SecurityCenter2 WMI namespace)") : null,
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }

    private static List<ManagementBaseObject> QuerySecurityCenter2(
        string className, List<string> fieldErrors, ref bool accessDenied, CancellationToken cancellationToken)
    {
        var results = new List<ManagementBaseObject>();
        try
        {
            var scope = new ManagementScope(@"root\SecurityCenter2");
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery($"SELECT * FROM {className}"));
            foreach (var mo in searcher.Get())
            {
                cancellationToken.ThrowIfCancellationRequested();
                results.Add(mo);
            }
        }
        catch (ManagementException ex) when (ex.ErrorCode is ManagementStatus.AccessDenied or ManagementStatus.NotFound)
        {
            accessDenied = true;
            fieldErrors.Add($"SecurityCenter2\\{className}: {ex.Message}");
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"SecurityCenter2\\{className}: {ex.Message}");
        }

        return results;
    }

    private static AntiVirusProductInfo ToAntiVirusProductInfo(ManagementBaseObject mo)
    {
        var name = mo["displayName"]?.ToString() ?? "?";
        var (enabled, upToDate) = DecodeProductState(mo["productState"]);
        return new AntiVirusProductInfo(name, enabled, upToDate, "SecurityCenter2");
    }

    private static FirewallProductInfo ToFirewallProductInfo(ManagementBaseObject mo)
    {
        var name = mo["displayName"]?.ToString() ?? "?";
        var (enabled, _) = DecodeProductState(mo["productState"]);
        return new FirewallProductInfo(name, enabled, "SecurityCenter2");
    }

    /// <summary>
    /// A productState bitmezőnek nincs hivatalos Microsoft dokumentációja; ez a közösség
    /// által széles körben használt, közelítő értelmezés (nem garantált minden verzión).
    /// </summary>
    private static (bool? Enabled, bool? UpToDate) DecodeProductState(object? productStateValue)
    {
        if (productStateValue is null || !int.TryParse(productStateValue.ToString(), out var productState))
        {
            return (null, null);
        }

        var hex = productState.ToString("X6");
        if (hex.Length != 6)
        {
            return (null, null);
        }

        var enabledHex = hex.Substring(2, 2);
        var signatureHex = hex.Substring(4, 2);
        bool? enabled = enabledHex is "10" or "11";
        bool? upToDate = signatureHex == "00";
        return (enabled, upToDate);
    }

    private static DefenderStatusInfo? QueryDefenderStatus(List<string> fieldErrors)
    {
        try
        {
            var scope = new ManagementScope(@"root\Microsoft\Windows\Defender");
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_MpComputerStatus"));
            foreach (var mo in searcher.Get())
            {
                DateTimeOffset? lastUpdated = null;
                if (mo["AntivirusSignatureLastUpdated"] is string cimDate && !string.IsNullOrEmpty(cimDate))
                {
                    lastUpdated = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(cimDate));
                }

                return new DefenderStatusInfo(
                    mo["AntivirusEnabled"] as bool?,
                    mo["RealTimeProtectionEnabled"] as bool?,
                    mo["AntispywareEnabled"] as bool?,
                    lastUpdated);
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Defender\\MSFT_MpComputerStatus: {ex.Message} (Defendert kikapcsolhatta egy harmadik féltől származó AV)", $"Defender\\MSFT_MpComputerStatus: {ex.Message} (a third-party antivirus may have disabled Defender)"));
        }

        return null;
    }

    private List<AvInterferenceDetection> QueryInterferenceDetections(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var result = new List<AvInterferenceDetection>();
        try
        {
            var scope = new ManagementScope(@"root\Microsoft\Windows\Defender");
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_MpThreatDetection"));
            foreach (var mo in searcher.Get())
            {
                cancellationToken.ThrowIfCancellationRequested();

                DateTimeOffset? detectionTime = null;
                if (mo["InitialDetectionTime"] is string cimDate && !string.IsNullOrEmpty(cimDate))
                {
                    detectionTime = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(cimDate));
                }

                if (detectionTime is null || detectionTime < _runStartUtc)
                {
                    continue;
                }

                var resources = (mo["Resources"] as string[])?.ToList() ?? [];
                var touchesOwnPaths = resources.Any(r => _ownPathsToWatch.Any(p =>
                    r.StartsWith(p, StringComparison.OrdinalIgnoreCase)));
                if (!touchesOwnPaths)
                {
                    continue;
                }

                var threatStatusId = mo["ThreatStatusID"] as byte? ?? 0;
                result.Add(new AvInterferenceDetection(
                    mo["DetectionID"]?.ToString() ?? "?",
                    mo["ProcessName"]?.ToString(),
                    resources,
                    detectionTime,
                    DecodeThreatStatus(threatStatusId)));
            }
        }
        catch (Exception ex)
        {
            // Nem hiba, ha Defender nem az aktív AV vagy a névtér nem érhető el - ilyenkor
            // a 0.1 nem tud AV-interferenciát észlelni, ezt a riport is jelzi.
            fieldErrors.Add($"Defender\\MSFT_MpThreatDetection: {ex.Message}");
        }

        return result;
    }

    private static string DecodeThreatStatus(byte threatStatusId) => threatStatusId switch
    {
        1 => "Detected",
        2 => "Cleaned",
        3 => "Quarantined",
        4 => "Removed",
        5 => "Allowed",
        6 => "Blocked",
        _ => $"Unknown ({threatStatusId})",
    };
}
