using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Text;
using System.Xml.Linq;
using Microsoft.Win32;
using WFR.Core.Sensitive;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Registry/Event Logs" sor (0.3 kör). A projektgazdai döntés
/// (2026.09.21) szerint a kiválasztás elve: CSAK olyan artefaktumok, amelyek NORMÁL
/// felhasználói joggal is olvashatók - így minden itt szereplő elem admin nélkül is
/// működik. A Security eseménynapló (4624/4625 bejelentkezési események) admin-korlátos
/// (lásd jogosultsági mátrix), ezért tudatosan KIMARADT - dokumentált, jövőbeli
/// bővítési lehetőség, nem elfelejtett hiányosság.
///
/// Célzott artefaktumok:
/// 1. Autóstart (Run/RunOnce, HKLM+HKCU+WOW6432Node) - klasszikus perzisztencia-jel.
/// 2. UserAssist (HKCU) - GUI-program végrehajtási előzmény, ROT13-dekódolt névvel.
/// 3. RecentDocs (HKCU, csak a felső szintű kulcs) - nemrég megnyitott dokumentumok.
/// 4. Automatikusan induló Win32-szolgáltatások (HKLM\SYSTEM\...\Services, Start=Automatic,
///    driverek kiszűrve a Type mező alapján) - kiegészíti (nem duplikálja) a Folyamatok
///    és szolgáltatások modult azzal, hogy leállított állapotú szolgáltatásokat is mutat.
/// 5. System eseménynapló: 7045 (új szolgáltatás telepítve), 6005/6006 (rendszer el-/leáll),
///    6008 (váratlan leállás).
/// 6. Application eseménynapló hibaesemények - ÖSSZESÍTVE (szolgáltató+darabszám+utolsó
///    előfordulás), nem részletes dump, mert nyersen túl zajos lenne célzott triázshoz.
/// 7. PowerShell Operational napló (4104, "Script Block Logging") - csak akkor van benne
///    adat, ha ez a naplózás a gépen engedélyezve volt (alapból gyakran KI van kapcsolva).
///    A szkript SZÖVEGE érzékeny lehet (jelszó/kulcs kerülhet bele) - ezért a teljes
///    tartalom a <see cref="CollectorOutput.SensitiveFindings"/> csatornán, a jelszóval
///    védett AES-256 PDF-be kerül; a nyílt riportba csak darabszám és időpont.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RegistryEventLogCollector : ICollector
{
    private const int MaxSystemLogEvents = 200;
    private const int MaxApplicationErrorEventsScanned = 500;
    private const int MaxPowerShellScriptBlocks = 30;
    private const int MaxRecentDocsEntries = 200;

    public string ModuleName => Loc.T("Registry és eseménynapló", "Registry and event log");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        var sensitiveFindings = new List<SensitiveFinding>();

        var autostart = CollectAutostartEntries(fieldErrors, cancellationToken);
        var userAssist = CollectUserAssistEntries(fieldErrors, cancellationToken);
        var recentDocs = CollectRecentDocs(fieldErrors, cancellationToken);
        var services = CollectAutoStartServices(fieldErrors, cancellationToken);
        var systemLogEvents = CollectSystemLogEvents(fieldErrors, cancellationToken);
        var applicationErrors = CollectApplicationErrorSummary(fieldErrors, cancellationToken);
        var (psCount, psLast) = CollectPowerShellScriptBlocks(sensitiveFindings, fieldErrors, cancellationToken);

        var data = new RegistryEventLogData(
            autostart, userAssist, recentDocs, services, systemLogEvents, applicationErrors,
            psCount, psLast, fieldErrors);

        var findingCount = autostart.Count + userAssist.Count + recentDocs.Count + services.Count
            + systemLogEvents.Count + applicationErrors.Count + psCount;

        var status = fieldErrors.Count > 0 && findingCount == 0
            ? ModuleStatus.Hiba
            : findingCount == 0
                ? ModuleStatus.SikerTalalatNelkul
                : (fieldErrors.Count > 0 ? ModuleStatus.Reszleges : ModuleStatus.SikerTalalattal);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: "Registry (Run/RunOnce, UserAssist, RecentDocs, Services) + Event Log (System, Application, Microsoft-Windows-PowerShell/Operational)",
            Observation: BuildObservation(systemLogEvents.Count, psCount, fieldErrors),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó HKCU-adataihoz (UserAssist, RecentDocs, autóstart) admin szükséges; a Security eseménynapló (bejelentkezési események) tudatosan nem célzott ebben a körben", "admin rights required for other users' HKCU data (UserAssist, RecentDocs, autostart); the Security event log (logon events) is deliberately not targeted in this round"),
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data, sensitiveFindings.Count > 0 ? sensitiveFindings : null));
    }

    /// <summary>Korlát-elérés jelzése a valódi hibáktól elkülönítve, a BrowserCollector
    /// mintáját követve - a korlát elérése önmagában NEM módosítja a modul-állapotot.</summary>
    private static string? BuildObservation(int systemLogEventCount, int psScriptBlockCount, List<string> fieldErrors)
    {
        var parts = new List<string>();
        if (systemLogEventCount >= MaxSystemLogEvents)
        {
            parts.Add(Loc.T($"System eseménynapló: elérte a {MaxSystemLogEvents}-es megjelenítési korlátot, további releváns események lehetnek a naplóban.", $"System event log: display limit of {MaxSystemLogEvents} reached, the log may contain more relevant events."));
        }
        if (psScriptBlockCount >= MaxPowerShellScriptBlocks)
        {
            parts.Add(Loc.T($"PowerShell parancsblokk-napló: elérte a {MaxPowerShellScriptBlocks}-es megjelenítési korlátot, további bejegyzések lehetnek a naplóban.", $"PowerShell script block log: display limit of {MaxPowerShellScriptBlocks} reached, the log may contain more entries."));
        }
        if (fieldErrors.Count > 0)
        {
            parts.Add(string.Join("; ", fieldErrors));
        }
        return parts.Count == 0 ? null : string.Join(" ", parts);
    }

    // --- 1. Autóstart (Run/RunOnce) -------------------------------------------------------

    private static List<AutostartEntryInfo> CollectAutostartEntries(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var entries = new List<AutostartEntryInfo>();
        (RegistryKey Root, string Path, string Scope)[] locations =
        [
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", Loc.T("Gépszintű (HKLM)\\Run", "Machine-wide (HKLM)\\Run")),
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", Loc.T("Gépszintű (HKLM)\\RunOnce", "Machine-wide (HKLM)\\RunOnce")),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", Loc.T("Gépszintű, 32-bit (HKLM\\WOW6432Node)\\Run", "Machine-wide, 32-bit (HKLM\\WOW6432Node)\\Run")),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", Loc.T("Gépszintű, 32-bit (HKLM\\WOW6432Node)\\RunOnce", "Machine-wide, 32-bit (HKLM\\WOW6432Node)\\RunOnce")),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", Loc.T("Felhasználói (HKCU)\\Run", "Per-user (HKCU)\\Run")),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", Loc.T("Felhasználói (HKCU)\\RunOnce", "Per-user (HKCU)\\RunOnce")),
        ];

        foreach (var (root, path, scope) in locations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var key = root.OpenSubKey(path);
                if (key is null)
                {
                    continue;
                }

                var lastWrite = RegistryKeyTimeHelper.TryGetLastWriteTimeUtc(key);
                foreach (var valueName in key.GetValueNames())
                {
                    var command = key.GetValue(valueName) as string;
                    if (string.IsNullOrWhiteSpace(command))
                    {
                        continue;
                    }
                    entries.Add(new AutostartEntryInfo(scope, valueName, command, lastWrite));
                }
            }
            catch (Exception ex)
            {
                fieldErrors.Add(Loc.T($"Autóstart ({scope}): {ex.Message}", $"Autostart ({scope}): {ex.Message}"));
            }
        }

        return entries;
    }

    // --- 2. UserAssist ----------------------------------------------------------------------

    private static List<UserAssistEntryInfo> CollectUserAssistEntries(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var entries = new List<UserAssistEntryInfo>();
        try
        {
            using var userAssistKey = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (userAssistKey is null)
            {
                return entries;
            }

            foreach (var guidSubKeyName in userAssistKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    using var countKey = userAssistKey.OpenSubKey($@"{guidSubKeyName}\Count");
                    if (countKey is null)
                    {
                        continue;
                    }

                    foreach (var valueName in countKey.GetValueNames())
                    {
                        if (countKey.GetValue(valueName) is not byte[] data)
                        {
                            continue;
                        }

                        var decodedName = Rot13(valueName);
                        if (decodedName.StartsWith("UEME_CTL", StringComparison.OrdinalIgnoreCase))
                        {
                            // Ismert, nem program-végrehajtást jelentő UserAssist álbejegyzés
                            // (belső munkamenet-számláló) - a szakirodalomban dokumentált zaj.
                            continue;
                        }

                        var (runCount, lastExecution) = TryParseUserAssistBinary(data);
                        entries.Add(new UserAssistEntryInfo(decodedName, runCount, lastExecution));
                    }
                }
                catch (Exception ex)
                {
                    fieldErrors.Add($"UserAssist ({guidSubKeyName}): {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"UserAssist: {ex.Message}");
        }

        return entries;
    }

    private static string Rot13(string input)
    {
        var chars = input.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            var c = chars[i];
            if (c is >= 'a' and <= 'z')
            {
                chars[i] = (char)('a' + ((c - 'a' + 13) % 26));
            }
            else if (c is >= 'A' and <= 'Z')
            {
                chars[i] = (char)('A' + ((c - 'A' + 13) % 26));
            }
        }
        return new string(chars);
    }

    /// <summary>
    /// Nem hivatalosan dokumentált, de széles körben ismert Windows 7+ UserAssist bináris
    /// formátum (72 bájt): offset 4 = futtatásszámláló (nyers érték - egyes Windows-verziókon
    /// ismert, kis eltolási torzítással bír, ezt NEM próbáljuk "korrigálni", a nyers értéket
    /// adjuk vissza), offset 60 = utolsó futtatás FILETIME. Ha a hossz nem elegendő, vagy az
    /// időbélyeg irreális (pl. 1990 előtti), null-t adunk vissza hibás adat jelzésére.
    /// </summary>
    private static (uint? RunCount, DateTimeOffset? LastExecution) TryParseUserAssistBinary(byte[] data)
    {
        uint? runCount = null;
        DateTimeOffset? lastExecution = null;

        try
        {
            if (data.Length >= 8)
            {
                runCount = BitConverter.ToUInt32(data, 4);
            }

            if (data.Length >= 68)
            {
                var fileTime = BitConverter.ToInt64(data, 60);
                if (fileTime > 0)
                {
                    var candidate = DateTimeOffset.FromFileTime(fileTime).ToUniversalTime();
                    if (candidate.Year is >= 1990 and <= 2100)
                    {
                        lastExecution = candidate;
                    }
                }
            }
        }
        catch
        {
            // Váratlan bináris formátum - a részlegesen sikerült mezők megmaradnak.
        }

        return (runCount, lastExecution);
    }

    // --- 3. RecentDocs ------------------------------------------------------------------------

    private static List<RecentDocEntryInfo> CollectRecentDocs(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var entries = new List<RecentDocEntryInfo>();
        try
        {
            using var recentDocsKey = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs");
            if (recentDocsKey is null)
            {
                return entries;
            }

            foreach (var valueName in recentDocsKey.GetValueNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (entries.Count >= MaxRecentDocsEntries)
                {
                    break;
                }
                if (valueName.Equals("MRUListEx", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (recentDocsKey.GetValue(valueName) is not byte[] data)
                {
                    continue;
                }

                var fileName = TryExtractLeadingUtf16String(data);
                if (fileName is not null)
                {
                    entries.Add(new RecentDocEntryInfo(fileName));
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"RecentDocs: {ex.Message}");
        }

        return entries;
    }

    /// <summary>
    /// A RecentDocs bináris értékei egy shell item (nem hivatalosan dokumentált, de széles
    /// körben ismert szerkezet) - a fájlnév jellemzően UTF-16LE, nullával lezárt szöveggel
    /// kezdődik, ezt a prefixet olvassuk ki. Ha a kinyert szöveg üres/értelmezhetetlen, null.
    /// </summary>
    private static string? TryExtractLeadingUtf16String(byte[] data)
    {
        try
        {
            var end = 0;
            while (end + 1 < data.Length && !(data[end] == 0 && data[end + 1] == 0))
            {
                end += 2;
            }
            if (end == 0)
            {
                return null;
            }
            var text = Encoding.Unicode.GetString(data, 0, end);
            return string.IsNullOrWhiteSpace(text) ? null : text;
        }
        catch
        {
            return null;
        }
    }

    // --- 4. Automatikusan induló szolgáltatások (registry) -----------------------------------

    private static List<ServiceRegistryEntryInfo> CollectAutoStartServices(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var services = new List<ServiceRegistryEntryInfo>();
        try
        {
            using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesKey is null)
            {
                return services;
            }

            foreach (var serviceName in servicesKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    using var serviceKey = servicesKey.OpenSubKey(serviceName);
                    if (serviceKey is null)
                    {
                        continue;
                    }

                    if (serviceKey.GetValue("Start") is not int start || start != 2)
                    {
                        continue; // csak "Automatic" indítású - driverek/kézi/letiltott kimarad
                    }

                    if (serviceKey.GetValue("Type") is not int type || (type & 0x30) == 0)
                    {
                        continue; // nem Win32-szolgáltatás (SERVICE_WIN32_*), hanem driver
                    }

                    var displayName = serviceKey.GetValue("DisplayName") as string;
                    var imagePath = serviceKey.GetValue("ImagePath") as string;
                    services.Add(new ServiceRegistryEntryInfo(serviceName, displayName, imagePath, "Automatikus"));
                }
                catch (Exception ex)
                {
                    fieldErrors.Add($"Services ({serviceName}): {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"Services: {ex.Message}");
        }

        return services;
    }

    // --- 5. System eseménynapló ---------------------------------------------------------------

    private static List<SystemLogEventInfo> CollectSystemLogEvents(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var events = new List<SystemLogEventInfo>();
        try
        {
            var query = new EventLogQuery(
                "System", PathType.LogName,
                "*[System[(EventID=7045 or EventID=6005 or EventID=6006 or EventID=6008)]]");
            using var reader = new EventLogReader(query);

            for (var i = 0; i < MaxSystemLogEvents; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record is null)
                {
                    break;
                }

                var label = record.Id switch
                {
                    7045 => Loc.T("Új szolgáltatás telepítve", "New service installed"),
                    6005 => Loc.T("Rendszer elindult (eseménynapló-szolgáltatás elindult)", "System started (event log service started)"),
                    6006 => Loc.T("Rendszer szabályosan leállt", "System shut down cleanly"),
                    6008 => Loc.T("Váratlan leállás (előző leállás nem volt szabályos)", "Unexpected shutdown (previous shutdown was not clean)"),
                    _ => Loc.T($"Esemény {record.Id}", $"Event {record.Id}"),
                };

                string? detail = record.Id == 7045
                    ? TryExtractEventDataField(record, "ServiceName")
                    : null;

                var timeCreated = record.TimeCreated is { } t ? new DateTimeOffset(t) : (DateTimeOffset?)null;
                events.Add(new SystemLogEventInfo(record.Id, label, detail, timeCreated));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"System eseménynapló: {ex.Message}", $"System event log: {ex.Message}"));
        }

        return events;
    }

    private static string? TryExtractEventDataField(EventRecord record, string fieldName)
    {
        try
        {
            var doc = XDocument.Parse(record.ToXml());
            XNamespace eventNs = "http://schemas.microsoft.com/win/2004/08/events/event";
            return doc.Descendants(eventNs + "Data")
                .FirstOrDefault(d => (string?)d.Attribute("Name") == fieldName)
                ?.Value;
        }
        catch
        {
            return null;
        }
    }

    // --- 6. Application eseménynapló - hibaesemények összesítve ------------------------------

    private static List<ApplicationErrorSummaryInfo> CollectApplicationErrorSummary(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var summary = new Dictionary<string, (int Count, DateTimeOffset? Last)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var query = new EventLogQuery("Application", PathType.LogName, "*[System[(Level=2)]]");
            using var reader = new EventLogReader(query);

            for (var i = 0; i < MaxApplicationErrorEventsScanned; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record is null)
                {
                    break;
                }

                var provider = record.ProviderName ?? Loc.T("(ismeretlen forrás)", "(unknown source)");
                var timeCreated = record.TimeCreated is { } t ? new DateTimeOffset(t) : (DateTimeOffset?)null;

                if (summary.TryGetValue(provider, out var existing))
                {
                    var newLast = existing.Last is null || (timeCreated is not null && timeCreated > existing.Last)
                        ? timeCreated : existing.Last;
                    summary[provider] = (existing.Count + 1, newLast);
                }
                else
                {
                    summary[provider] = (1, timeCreated);
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Application eseménynapló: {ex.Message}", $"Application event log: {ex.Message}"));
        }

        return summary
            .Select(kv => new ApplicationErrorSummaryInfo(kv.Key, kv.Value.Count, kv.Value.Last))
            .OrderByDescending(s => s.Count)
            .ToList();
    }

    // --- 7. PowerShell Operational (4104, script block logging) ------------------------------

    private static (int Count, DateTimeOffset? LastSeenUtc) CollectPowerShellScriptBlocks(
        List<SensitiveFinding> sensitiveFindings, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var count = 0;
        DateTimeOffset? lastSeen = null;

        try
        {
            var query = new EventLogQuery(
                "Microsoft-Windows-PowerShell/Operational", PathType.LogName, "*[System[(EventID=4104)]]");
            using var reader = new EventLogReader(query);

            for (var i = 0; i < MaxPowerShellScriptBlocks; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record is null)
                {
                    break;
                }

                var scriptText = TryExtractEventDataField(record, "ScriptBlockText");
                if (string.IsNullOrWhiteSpace(scriptText))
                {
                    continue;
                }

                var timeCreated = record.TimeCreated is { } t ? new DateTimeOffset(t) : (DateTimeOffset?)null;
                sensitiveFindings.Add(new SensitiveFinding(
                    "PowerShell parancsblokk",
                    "Microsoft-Windows-PowerShell/Operational (4104)",
                    timeCreated?.ToString("yyyy-MM-dd HH:mm:ss'Z'") ?? Loc.T("ismeretlen időpont", "unknown time"),
                    scriptText));

                count++;
                if (lastSeen is null || (timeCreated is not null && timeCreated > lastSeen))
                {
                    lastSeen = timeCreated;
                }
            }
        }
        catch (EventLogNotFoundException)
        {
            // A csatorna nem létezik ezen a Windows-kiadáson/verzión - ez nem hiba, csak
            // annyit jelent, hogy a Script Block Logging funkció nincs jelen.
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"PowerShell Operational eseménynapló: {ex.Message}", $"PowerShell Operational event log: {ex.Message}"));
        }

        return (count, lastSeen);
    }
}
