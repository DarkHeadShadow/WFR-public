using System.Diagnostics.Eventing.Reader;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Xml.Linq;
using WFR.Core.Sensitive;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Wi-Fi előzmények" sor és jogosultsági mátrix: az ismert
/// hálózatok listája normál felhasználói joggal is elérhető. A mentett jelszó kiolvasását
/// eredetileg kemény, csak adminként sikerülő OS-szintű korlátnak feltételeztük - ezt a
/// feltételezést egy valódi Wi-Fi adapterrel/hálózattal végzett teszt (v4.2) MEGCÁFOLTA:
/// nem admin felhasználóval, natív WLAN API-val ÉS a "netsh wlan show profile key=clear"
/// paranccsal is sikeresen kiolvasható volt egy "All User Profile" hatókörű, ténylegesen
/// mentett profil jelszava. A pontos hozzáférési szabály feltehetően profil-hatókörtől
/// (all-user vs. per-user) és/vagy csoportházirendtől függ, ezért a kód NEM feltételez
/// admin-szükségletet előre - a <see cref="CollectorResult.PermissionConstraint"/> csak
/// akkor jelez admin-korlátot, ha ténylegesen hozzáférés-megtagadás történt (lásd lent,
/// <c>keyAccessDeniedCount</c>). A jelszó a nyílt adatba/riportba SOSEM kerül bele -
/// csak a <see cref="CollectorOutput.SensitiveFindings"/> csatornán, ami a jelszóval védett
/// AES-256 PDF-be kerül (3. fejezet, "Érzékeny adatkezelés").
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WifiCollector : ICollector
{
    private static readonly XNamespace WlanNs = "http://www.microsoft.com/networking/WLAN/profile/v1";

    public string ModuleName => Loc.T("Wi-Fi előzmények", "Wi-Fi history");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();

        bool hasWifiAdapter;
        try
        {
            hasWifiAdapter = NetworkInterface.GetAllNetworkInterfaces()
                .Any(ni => ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211);
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Wi-Fi adapter észlelése: {ex.Message}", $"Detecting Wi-Fi adapter: {ex.Message}"));
            hasWifiAdapter = false;
        }

        if (!hasWifiAdapter)
        {
            var noAdapterData = new WifiData(false, [], [], fieldErrors);
            var noAdapterResult = new CollectorResult(
                ModuleName: ModuleName,
                Status: fieldErrors.Count == 0 ? ModuleStatus.SikerTalalatNelkul : ModuleStatus.Reszleges,
                FindingCount: 0,
                Source: "System.Net.NetworkInformation",
                Observation: fieldErrors.Count == 0 ? Loc.T("Nincs Wi-Fi adapter a gépen.", "No Wi-Fi adapter in this machine.") : string.Join("; ", fieldErrors),
                Timestamp: DateTimeOffset.UtcNow,
                RuleSetVersion: null,
                PermissionConstraint: null,
                ErrorType: null);
            return Task.FromResult(new CollectorOutput(noAdapterResult, noAdapterData));
        }

        var profiles = new List<WifiProfileInfo>();
        var sensitiveFindings = new List<SensitiveFinding>();
        var keyAccessDeniedCount = 0;

        try
        {
            foreach (var wlanInterface in WlanNativeInterop.EnumerateInterfaces())
            {
                cancellationToken.ThrowIfCancellationRequested();
                foreach (var raw in WlanNativeInterop.GetProfiles(wlanInterface.Guid))
                {
                    var (authentication, encryption) = ParseAuthEncryption(raw.BasicXml);
                    var keyMaterial = ParseKeyMaterial(raw.PlaintextXml);

                    string accessStatus;
                    bool? passwordAvailable;
                    if (keyMaterial is not null)
                    {
                        accessStatus = Loc.T("olvasható", "readable");
                        passwordAvailable = true;
                        sensitiveFindings.Add(new SensitiveFinding(
                            Loc.T("Wi-Fi jelszó", "Wi-Fi password"),
                            $"SSID: {raw.ProfileName}",
                            Loc.T($"Hitelesítés: {authentication ?? "?"} / {encryption ?? "?"}", $"Authentication: {authentication ?? "?"} / {encryption ?? "?"}"),
                            keyMaterial));
                    }
                    else if (raw.KeyAccessDenied)
                    {
                        accessStatus = Loc.T("nincs hozzáférés (admin szükséges)", "access denied (admin rights required)");
                        passwordAvailable = false;
                        keyAccessDeniedCount++;
                    }
                    else if (raw.KeyErrorMessage is not null)
                    {
                        accessStatus = raw.KeyErrorMessage;
                        passwordAvailable = null;
                    }
                    else
                    {
                        // Nincs statikus megosztott kulcs (pl. 802.1X vállalati hitelesítés) -
                        // ilyenkor nincs mit kiolvasni, ez nem hiba.
                        accessStatus = Loc.T("nincs egyszerű megosztott kulcs", "no simple pre-shared key");
                        passwordAvailable = false;
                    }

                    profiles.Add(new WifiProfileInfo(raw.ProfileName, authentication, encryption, passwordAvailable, accessStatus));
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"WLAN API: {ex.Message}");
        }

        var connectionHistory = QueryConnectionHistory(fieldErrors);

        var data = new WifiData(true, profiles, connectionHistory, fieldErrors);
        var findingCount = profiles.Count + connectionHistory.Count;

        var status = fieldErrors.Count > 0 && profiles.Count == 0
            ? ModuleStatus.Hiba
            : profiles.Count == 0
                ? ModuleStatus.SikerTalalatNelkul
                : (fieldErrors.Count > 0 || keyAccessDeniedCount > 0)
                    ? ModuleStatus.Reszleges
                    : ModuleStatus.SikerTalalattal;

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: "WLAN API (wlanapi.dll) + Event Log (Microsoft-Windows-WLAN-AutoConfig/Operational)",
            Observation: fieldErrors.Count == 0 ? null : string.Join("; ", fieldErrors),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: keyAccessDeniedCount > 0 ? Loc.T("mentett Wi-Fi jelszó kiolvasásához admin szükséges", "admin rights required to read saved Wi-Fi passwords") : null,
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data, sensitiveFindings.Count > 0 ? sensitiveFindings : null));
    }

    private static (string? Authentication, string? Encryption) ParseAuthEncryption(string profileXml)
    {
        try
        {
            var doc = XDocument.Parse(profileXml);
            var authEncryption = doc.Descendants(WlanNs + "authEncryption").FirstOrDefault();
            return (
                authEncryption?.Element(WlanNs + "authentication")?.Value,
                authEncryption?.Element(WlanNs + "encryption")?.Value);
        }
        catch
        {
            return (null, null);
        }
    }

    private static string? ParseKeyMaterial(string? plaintextXml)
    {
        if (plaintextXml is null)
        {
            return null;
        }

        try
        {
            var doc = XDocument.Parse(plaintextXml);
            return doc.Descendants(WlanNs + "keyMaterial").FirstOrDefault()?.Value;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Legjobb erőfeszítés alapú csatlakozási előzmény a WLAN-AutoConfig eseménynaplóból
    /// (8001-es esemény = sikeres csatlakozás). Az esemény adatmezőinek pontos neve
    /// build-függő lehet; ha az SSID/profil mező nem azonosítható, csak az időbélyeg kerül
    /// rögzítésre - ez nem hiba, csak részlegesebb adat.
    /// </summary>
    private static List<WifiConnectionHistoryEntry> QueryConnectionHistory(List<string> fieldErrors)
    {
        var result = new List<WifiConnectionHistoryEntry>();
        try
        {
            var query = new EventLogQuery(
                "Microsoft-Windows-WLAN-AutoConfig/Operational", PathType.LogName, "*[System[(EventID=8001)]]");
            using var reader = new EventLogReader(query);

            for (var i = 0; i < 20; i++)
            {
                using var record = reader.ReadEvent();
                if (record is null)
                {
                    break;
                }

                string? profileName = TryExtractProfileName(record);
                if (record.TimeCreated is { } created)
                {
                    result.Add(new WifiConnectionHistoryEntry(profileName, new DateTimeOffset(created)));
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"WLAN-AutoConfig eseménynapló: {ex.Message}", $"WLAN-AutoConfig event log: {ex.Message}"));
        }

        return result;
    }

    private static string? TryExtractProfileName(EventRecord record)
    {
        try
        {
            var doc = XDocument.Parse(record.ToXml());
            XNamespace eventNs = "http://schemas.microsoft.com/win/2004/08/events/event";
            return doc.Descendants(eventNs + "Data")
                .FirstOrDefault(d => (string?)d.Attribute("Name") is "ProfileName" or "SSID")
                ?.Value;
        }
        catch
        {
            return null;
        }
    }
}
