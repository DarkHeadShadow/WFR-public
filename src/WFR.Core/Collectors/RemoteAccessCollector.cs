using System.Runtime.Versioning;
using Microsoft.Win32;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Távoli hozzáférés" sor. A "minden változatot fel kell ismerni"
/// mintát követi (lásd Böngészők/Kommunikáció): néhány jól dokumentált, valódi kapcsolat-nyomra
/// (RDP kliens-előzmény registry) tényleges kinyerés, minden más eszközre (AnyDesk, TeamViewer,
/// VNC-variánsok stb.) tartalék felismerés a telepítési nyilvántartásból.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RemoteAccessCollector : ICollector
{
    private static readonly string[] RemoteAccessToolKeywords =
    [
        "AnyDesk", "TeamViewer", "Chrome Remote Desktop", "UltraViewer", "RustDesk",
        "Supremo", "LogMeIn", "GoToMyPC", "GoTo Resolve", "Splashtop", "ConnectWise",
        "ScreenConnect", "VNC", "TightVNC", "UltraVNC", "RealVNC", "Parsec", "NoMachine",
        "Remote Utilities", "DWService", "AeroAdmin", "Zoho Assist",
    ];

    public string ModuleName => Loc.T("Távoli hozzáférés", "Remote access");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();

        var rdpHistory = CollectRdpConnectionHistory(fieldErrors);
        var rdpInboundEnabled = CheckRdpInboundEnabled(fieldErrors);
        var detectedTools = DetectRemoteAccessTools(fieldErrors, cancellationToken);

        var data = new RemoteAccessData(rdpHistory, rdpInboundEnabled, detectedTools, fieldErrors);
        var findingCount = rdpHistory.Count + detectedTools.Count;

        var status = fieldErrors.Count > 0 && findingCount == 0
            ? ModuleStatus.Hiba
            : (findingCount > 0 ? ModuleStatus.SikerTalalattal : ModuleStatus.SikerTalalatNelkul);

        var observationParts = new List<string>();
        if (rdpInboundEnabled == true)
        {
            observationParts.Add(Loc.T("A gépen a bejövő RDP (Távoli asztal) engedélyezve van.", "Incoming RDP (Remote Desktop) is enabled on this machine."));
        }
        if (fieldErrors.Count > 0)
        {
            observationParts.Add(string.Join("; ", fieldErrors));
        }

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: Loc.T("Registry (RDP kliens-előzmény, Terminal Server beállítás) + telepítési nyilvántartás", "Registry (RDP client history, Terminal Server setting) + installed programs"),
            Observation: observationParts.Count == 0 ? null : string.Join(" ", observationParts),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó RDP-előzményéhez admin szükséges", "admin rights required for other users' RDP history"),
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }

    /// <summary>
    /// Az RDP kliens (mstsc.exe) minden korábban kézzel megadott célszervert eltárol a saját
    /// felhasználói registry ágában - ez tényleges, konkrét kapcsolat-nyom, nem csak feltételezés.
    /// </summary>
    private static List<RdpConnectionInfo> CollectRdpConnectionHistory(List<string> fieldErrors)
    {
        var result = new List<RdpConnectionInfo>();
        try
        {
            using var serversKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Terminal Server Client\Servers");
            if (serversKey is null)
            {
                return result;
            }

            foreach (var serverName in serversKey.GetSubKeyNames())
            {
                using var serverKey = serversKey.OpenSubKey(serverName);
                var usernameHint = serverKey?.GetValue("UsernameHint") as string;
                result.Add(new RdpConnectionInfo(serverName, usernameHint));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"RDP kliens-előzmény: {ex.Message}", $"RDP client history: {ex.Message}"));
        }

        return result;
    }

    /// <summary>
    /// Jelzi, ha a vizsgált gép saját maga is elfogad bejövő RDP-kapcsolatot
    /// (fDenyTSConnections=0) - ez önmagában nem kapcsolat-nyom, csak a lehetőség ténye.
    /// </summary>
    private static bool? CheckRdpInboundEnabled(List<string> fieldErrors)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server");
            return key?.GetValue("fDenyTSConnections") switch
            {
                int denyValue => denyValue == 0,
                _ => null,
            };
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"RDP bejövő engedélyezettség: {ex.Message}", $"RDP inbound setting: {ex.Message}"));
            return null;
        }
    }

    private static List<string> DetectRemoteAccessTools(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var result = new List<string>();
        try
        {
            var installedApps = InstalledAppsEnumerator.EnumerateAll(fieldErrors, cancellationToken);
            foreach (var app in installedApps)
            {
                if (RemoteAccessToolKeywords.Any(k => AppNameKeywordMatcher.LooksLikeActualApp(app.DisplayName, k)))
                {
                    result.Add(app.DisplayName);
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Távoli hozzáférés szoftverek keresése: {ex.Message}", $"Searching remote access software: {ex.Message}"));
        }

        return result;
    }
}
