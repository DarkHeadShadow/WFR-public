using System.Globalization;
using System.Net;
using System.Text;
using WFR.Core.Case;
using WFR.Core.Collectors;
using WFR.Core.Evidence;
using WFR.Core.Rules;
using WFR.Core.Localization;

namespace WFR.Core.Reporting;

/// <summary>
/// Projektterv 8. fejezet: ember számára olvasható HTML jelentés összeállítása.
/// "Az HTML riportban minden külső szöveg HTML-escape-elendő."
/// </summary>
public sealed class ReportRenderer
{
    public async Task RenderAsync(
        CaseContext context,
        IReadOnlyList<CollectorOutput> collectorOutputs,
        IReadOnlyList<EvidenceFile> evidenceFiles,
        string templatePath,
        string outputHtmlPath,
        CancellationToken cancellationToken)
    {
        var template = await File.ReadAllTextAsync(templatePath, cancellationToken).ConfigureAwait(false);

        var html = template
            .Replace("{{LOGO_BASE64}}", LogoResource.GetBase64())
            .Replace("{{SENSITIVE_FINDINGS_NOTICE}}", BuildSensitiveFindingsNotice(collectorOutputs, evidenceFiles))
            .Replace("{{CASE_ID}}", Escape(context.CaseId))
            .Replace("{{INVESTIGATOR}}", Escape(context.Investigator))
            .Replace("{{TARGET_MACHINE}}", Escape(context.TargetMachine))
            .Replace("{{RUN_ID}}", Escape(context.RunId))
            .Replace("{{STARTED_AT_LOCAL}}", Escape(context.StartedAtLocal.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture)))
            .Replace("{{STARTED_AT_UTC}}", Escape(context.StartedAtUtc.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture)))
            .Replace("{{WFR_VERSION}}", Escape(context.WfrVersion))
            .Replace("{{MODULES_TABLE_ROWS}}", BuildModulesTable(collectorOutputs))
            .Replace("{{SYSTEM_INFO_SECTION}}", BuildSystemInfoSection(collectorOutputs))
            .Replace("{{SECURITY_SOFTWARE_SECTION}}", BuildSecuritySoftwareSection(collectorOutputs))
            .Replace("{{USERS_SECTION}}", BuildUsersSection(collectorOutputs))
            .Replace("{{PROCESSES_SECTION}}", BuildProcessesSection(collectorOutputs))
            .Replace("{{NETWORK_SECTION}}", BuildNetworkSection(collectorOutputs))
            .Replace("{{WIFI_SECTION}}", BuildWifiSection(collectorOutputs))
            .Replace("{{USB_RECENT_SECTION}}", BuildUsbAndRecentUseSection(collectorOutputs))
            .Replace("{{BROWSER_SECTION}}", BuildBrowserSection(collectorOutputs))
            .Replace("{{COMMUNICATION_SECTION}}", BuildCommunicationSection(collectorOutputs))
            .Replace("{{REMOTE_ACCESS_SECTION}}", BuildRemoteAccessSection(collectorOutputs))
            .Replace("{{STORAGE_SYNC_SECTION}}", BuildStorageSyncSection(collectorOutputs))
            .Replace("{{INSTALLED_APPS_SECTION}}", BuildInstalledAppsSection(collectorOutputs))
            .Replace("{{CRYPTO_TRIAGE_SECTION}}", BuildCryptoTriageSection(collectorOutputs))
            .Replace("{{REGISTRY_EVENTLOG_SECTION}}", BuildRegistryEventLogSection(collectorOutputs))
            .Replace("{{EVIDENCE_TABLE_ROWS}}", BuildEvidenceTable(evidenceFiles))
            .Replace("{{GENERATED_AT}}", Escape(DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture)));

        await File.WriteAllTextAsync(outputHtmlPath, html, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Projektgazdai kérésre (2026.09.21): a riportban jól láthatóan jelezve legyen a mentett
    /// jelszavak/érzékeny találatok elérhetősége és egy konkrét "felnyitási tájékoztató" -
    /// hol van a titkosított PDF, és hogyan nyitható meg. A teljes érték itt SOSEM jelenik meg,
    /// csak a darabszám kategóriánként (3. fejezet, "Érzékeny adatkezelés").
    /// </summary>
    private static string BuildSensitiveFindingsNotice(IReadOnlyList<CollectorOutput> outputs, IReadOnlyList<EvidenceFile> evidenceFiles)
    {
        var allSensitive = outputs.SelectMany(o => o.SensitiveFindings ?? []).ToList();

        if (allSensitive.Count == 0)
        {
            return Loc.T("<div class=\"sensitive-notice none\"><h2>Mentett jelszavak / érzékeny találatok</h2>", "<div class=\"sensitive-notice none\"><h2>Saved passwords / sensitive findings</h2>") +
                   Loc.T("<p>Ebben a vizsgálatban nem történt érzékeny találat (pl. mentett jelszó, Wi-Fi kulcs, kripto seed-frázis vagy privát kulcs) - nem készült külön, titkosított PDF.</p></div>", "<p>This examination produced no sensitive findings (e.g. saved password, Wi-Fi key, crypto seed phrase or private key) - no separate encrypted PDF was created.</p></div>");
        }

        var byCategory = allSensitive
            .GroupBy(f => f.Category)
            .OrderByDescending(g => g.Count())
            .Select(g => Loc.T($"{Escape(g.Key)}: {g.Count()} db", $"{Escape(g.Key)}: {g.Count()}"));

        var pdfEvidence = evidenceFiles.FirstOrDefault(
            f => f.RelativePath.EndsWith("erzekeny-talalatok.pdf", StringComparison.OrdinalIgnoreCase));

        var sb = new StringBuilder();
        sb.Append(Loc.T("<div class=\"sensitive-notice\"><h2>&#9888; Mentett jelszavak / érzékeny találatok elérhetők</h2>", "<div class=\"sensitive-notice\"><h2>&#9888; Saved passwords / sensitive findings available</h2>"));
        sb.Append(Loc.T($"<p><strong>{allSensitive.Count} db érzékeny találat</strong> (", $"<p><strong>{allSensitive.Count} sensitive findings</strong> ("));
        sb.Append(string.Join("; ", byCategory));
        sb.Append(Loc.T(") található ebben a vizsgálatban. A teljes érték (jelszó, kulcs, seed-frázis stb.) ", ") were found in this examination. The full value (password, key, seed phrase etc.) ") +
                  Loc.T("<strong>ebben a nyílt riportban soha nem szerepel</strong> - kizárólag egy külön, jelszóval védett, ", "<strong>never appears in this open report</strong> - it is only available in a separate, password-protected, ") +
                  Loc.T("AES-256 titkosítású PDF-ben érhető el.</p>", "AES-256 encrypted PDF.</p>"));

        if (pdfEvidence is not null)
        {
            sb.Append(Loc.T("<p><strong>Felnyitási tájékoztató:</strong> nyisd meg a <code>", "<p><strong>How to open it:</strong> open the file <code>"));
            sb.Append(Escape(Path.GetFileName(pdfEvidence.RelativePath)));
            sb.Append(Loc.T("</code> fájlt (az ügykönyvtár <code>report</code> almappájában) bármelyik PDF-olvasóval, és add meg ", "</code> (in the <code>report</code> subfolder of the case folder) with any PDF reader and enter ") +
                      Loc.T("az ügy indításakor megadott titkosító jelszót. A fájl SHA-256 ellenőrzőösszege: <code>", "the encryption password given when the case was started. SHA-256 checksum of the file: <code>"));
            sb.Append(Escape(pdfEvidence.Sha256Hex));
            sb.Append(Loc.T("</code>.</p><p><em>Fontos: a WFR nem tartalmaz \"elfelejtett jelszó\" helyreállítási lehetőséget - ", "</code>.</p><p><em>Important: WFR has no \"forgotten password\" recovery - ") +
                      Loc.T("a jelszó nélkül a fájl nem nyitható meg.</em></p>", "without the password the file cannot be opened.</em></p>"));
        }
        else
        {
            sb.Append(Loc.T("<p><strong>Figyelem:</strong> érzékeny találat történt, de a titkosított PDF fájl nem szerepel ", "<p><strong>Warning:</strong> there were sensitive findings, but the encrypted PDF is not in ") +
                      Loc.T("az evidence-listában - ez váratlan állapot, mindenképp ellenőrizendő.</p>", "the evidence list - this is unexpected and must be checked.</p>"));
        }

        sb.Append("</div>");
        return sb.ToString();
    }

    private static string BuildModulesTable(IReadOnlyList<CollectorOutput> outputs)
    {
        var sb = new StringBuilder();
        foreach (var output in outputs)
        {
            var r = output.Result;
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(r.ModuleName)}</td>");
            sb.Append($"<td class=\"{StatusCssClass(r.Status)}\">{Escape(StatusLabel(r.Status))}</td>");
            sb.Append($"<td>{r.FindingCount}</td>");
            sb.Append($"<td>{Escape(r.Source)}</td>");
            sb.Append($"<td>{Escape(r.Observation ?? "-")}</td>");
            sb.Append($"<td>{Escape(r.PermissionConstraint ?? "-")}</td>");
            sb.Append("</tr>");
        }
        return sb.ToString();
    }

    private static string BuildSystemInfoSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var systemInfo = outputs.Select(o => o.Data).OfType<SystemInfoData>().FirstOrDefault();
        if (systemInfo is null)
        {
            return Loc.T("<p>Nincs rendszeradat ebben a futásban.</p>", "<p>No system data in this run.</p>");
        }

        var sb = new StringBuilder();
        sb.Append("<table>");
        sb.Append(Loc.T($"<tr><th>Operációs rendszer</th><td>{Escape(systemInfo.OperatingSystemCaption)} ({Escape(systemInfo.OperatingSystemVersion)}, build {Escape(systemInfo.OperatingSystemBuildNumber)})</td></tr>", $"<tr><th>Operating system</th><td>{Escape(systemInfo.OperatingSystemCaption)} ({Escape(systemInfo.OperatingSystemVersion)}, build {Escape(systemInfo.OperatingSystemBuildNumber)})</td></tr>"));
        sb.Append(Loc.T($"<tr><th>Gépnév</th><td>{Escape(systemInfo.ComputerName)}</td></tr>", $"<tr><th>Computer name</th><td>{Escape(systemInfo.ComputerName)}</td></tr>"));
        sb.Append(Loc.T($"<tr><th>Időzóna</th><td>{Escape(systemInfo.TimeZoneDisplayName)}</td></tr>", $"<tr><th>Time zone</th><td>{Escape(systemInfo.TimeZoneDisplayName)}</td></tr>"));
        sb.Append(Loc.T($"<tr><th>Alaplap sorozatszám</th><td>{Escape(systemInfo.MotherboardSerialNumber)}</td></tr>", $"<tr><th>Motherboard serial number</th><td>{Escape(systemInfo.MotherboardSerialNumber)}</td></tr>"));
        sb.Append($"<tr><th>CPU</th><td>{Escape(string.Join("; ", systemInfo.CpuModels))}</td></tr>");
        sb.Append($"<tr><th>GPU</th><td>{Escape(string.Join("; ", systemInfo.GpuModels))}</td></tr>");
        sb.Append($"<tr><th>RAM</th><td>{FormatBytes(systemInfo.TotalPhysicalMemoryBytes)}</td></tr>");
        sb.Append(Loc.T($"<tr><th>Lemezek</th><td>{Escape(string.Join("; ", systemInfo.Disks.Select(d => $"{d.Model} (S/N: {d.SerialNumber}, {FormatBytes(d.SizeBytes)})")))}</td></tr>", $"<tr><th>Disks</th><td>{Escape(string.Join("; ", systemInfo.Disks.Select(d => $"{d.Model} (S/N: {d.SerialNumber}, {FormatBytes(d.SizeBytes)})")))}</td></tr>"));
        sb.Append(Loc.T($"<tr><th>Kötetek</th><td>{Escape(string.Join("; ", systemInfo.Volumes.Select(v => $"{v.DriveLetter} {v.VolumeLabel} ({FormatBytes(v.SizeBytes)})")))}</td></tr>", $"<tr><th>Volumes</th><td>{Escape(string.Join("; ", systemInfo.Volumes.Select(v => $"{v.DriveLetter} {v.VolumeLabel} ({FormatBytes(v.SizeBytes)})")))}</td></tr>"));
        sb.Append(Loc.T($"<tr><th>Hálózati adapter MAC-címek</th><td>{Escape(string.Join("; ", systemInfo.NetworkAdapterMacAddresses))}</td></tr>", $"<tr><th>Network adapter MAC addresses</th><td>{Escape(string.Join("; ", systemInfo.NetworkAdapterMacAddresses))}</td></tr>"));
        sb.Append("</table>");

        if (systemInfo.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Nem olvasható mezők:</strong> ", "<p><strong>Unreadable fields:</strong> "));
            sb.Append(Escape(string.Join("; ", systemInfo.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildSecuritySoftwareSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var security = outputs.Select(o => o.Data).OfType<SecuritySoftwareData>().FirstOrDefault();
        if (security is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();

        if (security.InterferenceDetections.Count > 0)
        {
            sb.Append(Loc.T("<p style=\"color:#a3262c;font-weight:600;\">⚠ AV-interferencia észlelve a WFR saját futása alatt:</p>", "<p style=\"color:#a3262c;font-weight:600;\">⚠ Antivirus interference detected during WFR's own run:</p>"));
            sb.Append(Loc.T("<table><tr><th>Észlelés ID</th><th>Folyamat</th><th>Érintett erőforrás</th><th>Időpont</th><th>Állapot</th></tr>", "<table><tr><th>Detection ID</th><th>Process</th><th>Affected resource</th><th>Time</th><th>Status</th></tr>"));
            foreach (var d in security.InterferenceDetections)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(d.DetectionId)}</td>");
                sb.Append($"<td>{Escape(d.ProcessName ?? "-")}</td>");
                sb.Append($"<td>{Escape(string.Join("; ", d.Resources))}</td>");
                sb.Append($"<td>{Escape(d.DetectionTimeUtc?.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append($"<td>{Escape(d.ThreatStatus)}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }
        else
        {
            sb.Append(Loc.T("<p>AV-interferencia a WFR saját futása alatt: nem észlelhető (csak Windows Defender esetén vizsgálva, lásd megjegyzés lent).</p>", "<p>Antivirus interference during WFR's own run: none detected (checked for Windows Defender only, see note below).</p>"));
        }

        sb.Append(Loc.T("<h3>Víruskereső termékek (SecurityCenter2)</h3>", "<h3>Antivirus products (SecurityCenter2)</h3>"));
        if (security.AntiVirusProducts.Count == 0)
        {
            sb.Append(Loc.T("<p>Nincs adat (admin jog szükséges lehet).</p>", "<p>No data (admin rights may be required).</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Termék</th><th>Engedélyezve</th><th>Naprakész</th></tr>", "<table><tr><th>Product</th><th>Enabled</th><th>Up to date</th></tr>"));
            foreach (var av in security.AntiVirusProducts)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(av.DisplayName)}</td>");
                sb.Append($"<td>{FormatTriState(av.Enabled)}</td>");
                sb.Append($"<td>{FormatTriState(av.UpToDate)}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Tűzfal termékek (SecurityCenter2)</h3>", "<h3>Firewall products (SecurityCenter2)</h3>"));
        if (security.FirewallProducts.Count == 0)
        {
            sb.Append(security.AntiVirusProducts.Count > 0
                ? Loc.T("<p>Nincs bejegyzett tűzfaltermék. Ez nem feltétlenül jelenti, hogy nincs tűzfal - a beépített Windows Tűzfal ", "<p>No registered firewall product. This does not necessarily mean there is no firewall - the built-in Windows Firewall ") +
                  Loc.T("a SecurityCenter2\\FirewallProduct WMI-osztályban gyakran nem regisztrálja magát (ismert API-korlát), ", "often does not register itself in the SecurityCenter2\\FirewallProduct WMI class (known API limitation); ") +
                  Loc.T("csak a harmadik féltől származó tűzfaltermékek jelennek meg itt megbízhatóan.</p>", "only third-party firewall products appear here reliably.</p>")
                : Loc.T("<p>Nincs adat (admin jog szükséges lehet).</p>", "<p>No data (admin rights may be required).</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Termék</th><th>Engedélyezve</th></tr>", "<table><tr><th>Product</th><th>Enabled</th></tr>"));
            foreach (var fw in security.FirewallProducts)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(fw.DisplayName)}</td>");
                sb.Append($"<td>{FormatTriState(fw.Enabled)}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        if (security.DefenderStatus is { } ds)
        {
            sb.Append(Loc.T("<h3>Windows Defender állapot</h3>", "<h3>Windows Defender status</h3>"));
            sb.Append("<table>");
            sb.Append(Loc.T($"<tr><th>Vírusvédelem engedélyezve</th><td>{FormatTriState(ds.AntivirusEnabled)}</td></tr>", $"<tr><th>Antivirus enabled</th><td>{FormatTriState(ds.AntivirusEnabled)}</td></tr>"));
            sb.Append(Loc.T($"<tr><th>Valós idejű védelem engedélyezve</th><td>{FormatTriState(ds.RealTimeProtectionEnabled)}</td></tr>", $"<tr><th>Real-time protection enabled</th><td>{FormatTriState(ds.RealTimeProtectionEnabled)}</td></tr>"));
            sb.Append(Loc.T($"<tr><th>Kémprogram-védelem engedélyezve</th><td>{FormatTriState(ds.AntispywareEnabled)}</td></tr>", $"<tr><th>Antispyware enabled</th><td>{FormatTriState(ds.AntispywareEnabled)}</td></tr>"));
            sb.Append(Loc.T($"<tr><th>Vírusdefiníció frissítve</th><td>{Escape(ds.AntivirusSignatureLastUpdated?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "-")}</td></tr>", $"<tr><th>Virus definitions updated</th><td>{Escape(ds.AntivirusSignatureLastUpdated?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "-")}</td></tr>"));
            sb.Append("</table>");
        }

        if (security.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Nem olvasható mezők/névterek:</strong> ", "<p><strong>Unreadable fields/namespaces:</strong> "));
            sb.Append(Escape(string.Join("; ", security.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string FormatTriState(bool? value) => value switch
    {
        true => Loc.T("igen", "yes"),
        false => Loc.T("nem", "no"),
        null => "?",
    };

    private static string BuildUsersSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var users = outputs.Select(o => o.Data).OfType<UsersData>().FirstOrDefault();
        if (users is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        if (users.Accounts.Count == 0)
        {
            return Loc.T("<p>Felhasználói fiók: nem található.</p>", "<p>User account: none found.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T("<table><tr><th>Fiók</th><th>Teljes név</th><th>SID</th><th>Letiltva</th><th>Profilútvonal</th><th>Profil hozzáférés</th></tr>", "<table><tr><th>Account</th><th>Full name</th><th>SID</th><th>Disabled</th><th>Profile path</th><th>Profile access</th></tr>"));
        foreach (var account in users.Accounts)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(account.Name)}{(account.IsCurrentUser ? Loc.T(" (jelenlegi)", " (current)") : "")}</td>");
            sb.Append($"<td>{Escape(account.FullName ?? "-")}</td>");
            sb.Append($"<td>{Escape(account.Sid)}</td>");
            sb.Append($"<td>{(account.Disabled == true ? Loc.T("igen", "yes") : account.Disabled == false ? Loc.T("nem", "no") : "?")}</td>");
            sb.Append($"<td>{Escape(account.ProfilePath ?? "-")}</td>");
            sb.Append($"<td>{(account.ProfileAccessible == true ? Loc.T("elérhető", "accessible") : account.ProfileAccessible == false ? Loc.T("nincs hozzáférés", "access denied") : "?")}{(account.AccessNote is null ? "" : " (" + Escape(account.AccessNote) + ")")}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string BuildProcessesSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var processesData = outputs.Select(o => o.Data).OfType<ProcessesData>().FirstOrDefault();
        if (processesData is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T($"<h3>Folyamatok ({processesData.Processes.Count})</h3>", $"<h3>Processes ({processesData.Processes.Count})</h3>"));
        sb.Append(Loc.T("<table><tr><th>PID</th><th>Név</th><th>Elérési út</th></tr>", "<table><tr><th>PID</th><th>Name</th><th>Path</th></tr>"));
        foreach (var p in processesData.Processes)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{p.Pid}</td>");
            sb.Append($"<td>{Escape(p.Name)}</td>");
            sb.Append($"<td>{(p.PathAccessible ? Escape(p.ExecutablePath) : Escape(p.Note ?? Loc.T("nincs hozzáférés", "access denied")))}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");

        sb.Append(Loc.T($"<h3>Szolgáltatások ({processesData.Services.Count})</h3>", $"<h3>Services ({processesData.Services.Count})</h3>"));
        sb.Append(Loc.T("<table><tr><th>Név</th><th>Megjelenített név</th><th>Állapot</th></tr>", "<table><tr><th>Name</th><th>Display name</th><th>Status</th></tr>"));
        foreach (var s in processesData.Services)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(s.Name)}</td>");
            sb.Append($"<td>{Escape(s.DisplayName)}</td>");
            sb.Append($"<td>{Escape(s.Status)}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string BuildNetworkSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var networkData = outputs.Select(o => o.Data).OfType<NetworkData>().FirstOrDefault();
        if (networkData is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T("<h3>Hálózati adapterek</h3>", "<h3>Network adapters</h3>"));
        sb.Append(Loc.T("<table><tr><th>Név</th><th>Leírás</th><th>MAC</th><th>Állapot</th><th>IP-címek</th><th>DNS</th><th>Alapértelmezett átjáró</th></tr>", "<table><tr><th>Name</th><th>Description</th><th>MAC</th><th>Status</th><th>IP addresses</th><th>DNS</th><th>Default gateway</th></tr>"));
        foreach (var a in networkData.Adapters)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(a.Name)}</td>");
            sb.Append($"<td>{Escape(a.Description)}</td>");
            sb.Append($"<td>{Escape(a.MacAddress ?? "-")}</td>");
            sb.Append($"<td>{Escape(a.Status)}</td>");
            sb.Append($"<td>{Escape(string.Join("; ", a.IpAddresses))}</td>");
            sb.Append($"<td>{Escape(string.Join("; ", a.DnsAddresses))}</td>");
            sb.Append($"<td>{Escape(string.Join("; ", a.GatewayAddresses))}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");

        sb.Append(Loc.T($"<h3>Aktív TCP kapcsolatok ({networkData.ActiveTcpConnections.Count})</h3>", $"<h3>Active TCP connections ({networkData.ActiveTcpConnections.Count})</h3>"));
        sb.Append(Loc.T("<table><tr><th>Helyi cím</th><th>Távoli cím</th><th>Állapot</th></tr>", "<table><tr><th>Local address</th><th>Remote address</th><th>State</th></tr>"));
        foreach (var c in networkData.ActiveTcpConnections)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(c.LocalAddress)}:{c.LocalPort}</td>");
            sb.Append($"<td>{Escape(c.RemoteAddress)}:{c.RemotePort}</td>");
            sb.Append($"<td>{Escape(c.State)}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string BuildWifiSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var wifi = outputs.Select(o => o.Data).OfType<WifiData>().FirstOrDefault();
        if (wifi is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        if (!wifi.HasWifiAdapter)
        {
            return Loc.T("<p>Nincs Wi-Fi adapter a gépen.</p>", "<p>No Wi-Fi adapter in this machine.</p>");
        }

        if (wifi.Profiles.Count == 0)
        {
            return Loc.T("<p>Ismert Wi-Fi hálózat: nem található.</p>", "<p>Known Wi-Fi network: none found.</p>");
        }

        var sb = new StringBuilder();
        var passwordCount = wifi.Profiles.Count(p => p.PasswordAvailable == true);

        // Projektterv 3. fejezet: "Az általános HTML riportba csak a jelenlét ténye,
        // típusa, forrása és darabszáma kerül" - a teljes jelszó SOSEM itt.
        sb.Append(Loc.T($"<p><strong>Mentett Wi-Fi jelszavak:</strong> {passwordCount} db ", $"<p><strong>Saved Wi-Fi passwords:</strong> {passwordCount} ") +
                   Loc.T("(a teljes érték kizárólag a jelszóval védett, AES-256 titkosítású PDF-ben - lásd a kimenetfájlok listáját).</p>", "(full values only in the password-protected, AES-256 encrypted PDF - see the list of output files).</p>"));

        sb.Append(Loc.T("<table><tr><th>SSID</th><th>Hitelesítés</th><th>Titkosítás</th><th>Jelszó hozzáférés</th></tr>", "<table><tr><th>SSID</th><th>Authentication</th><th>Encryption</th><th>Password access</th></tr>"));
        foreach (var p in wifi.Profiles)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(p.ProfileName)}</td>");
            sb.Append($"<td>{Escape(p.Authentication ?? "-")}</td>");
            sb.Append($"<td>{Escape(p.Encryption ?? "-")}</td>");
            sb.Append($"<td>{Escape(p.PasswordAccessStatus)}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");

        if (wifi.ConnectionHistory.Count > 0)
        {
            sb.Append(Loc.T($"<h3>Csatlakozási előzmény (legutóbbi {wifi.ConnectionHistory.Count} bejegyzés)</h3>", $"<h3>Connection history (last {wifi.ConnectionHistory.Count} entries)</h3>"));
            sb.Append(Loc.T("<table><tr><th>Időpont (UTC)</th><th>Hálózat</th></tr>", "<table><tr><th>Time (UTC)</th><th>Network</th></tr>"));
            foreach (var h in wifi.ConnectionHistory)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(h.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture))}</td>");
                sb.Append($"<td>{Escape(h.ProfileName ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        if (wifi.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Hibák:</strong> ", "<p><strong>Errors:</strong> "));
            sb.Append(Escape(string.Join("; ", wifi.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildUsbAndRecentUseSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var usbData = outputs.Select(o => o.Data).OfType<UsbAndRecentUseData>().FirstOrDefault();
        if (usbData is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();

        sb.Append(Loc.T($"<h3>USB-eszközök ({usbData.UsbDevices.Count})</h3>", $"<h3>USB devices ({usbData.UsbDevices.Count})</h3>"));
        if (usbData.UsbDevices.Count == 0)
        {
            sb.Append(Loc.T("<p>Korábban csatlakoztatott USB-tárolóeszköz: nem található.</p>", "<p>Previously connected USB storage device: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Gyártó</th><th>Termék</th><th>Sorozatszám</th><th>Megjelenített név</th><th>Utolsó registry-módosítás (közelítő, UTC)</th></tr>", "<table><tr><th>Vendor</th><th>Product</th><th>Serial number</th><th>Friendly name</th><th>Last registry change (approximate, UTC)</th></tr>"));
            foreach (var d in usbData.UsbDevices)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(d.Vendor ?? "-")}</td>");
                sb.Append($"<td>{Escape(d.Product ?? "-")}</td>");
                sb.Append($"<td>{Escape(d.SerialNumber ?? "-")}</td>");
                sb.Append($"<td>{Escape(d.FriendlyName ?? "-")}</td>");
                sb.Append($"<td>{Escape(d.LastRegistryChangeUtc?.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
            sb.Append(Loc.T("<p><em>Az időpont a registry kulcs utolsó módosítása, ami közelítő jelzés a legutóbbi csatlakozásra - nem garantáltan pontos első/utolsó csatlakozási idő.</em></p>", "<p><em>The time is the last write of the registry key, an approximate indication of the latest connection - not a guaranteed first/last connection time.</em></p>"));
        }

        sb.Append(Loc.T($"<h3>Legutóbbi fájlok - Recent ({usbData.RecentItems.Count})</h3>", $"<h3>Recent files ({usbData.RecentItems.Count})</h3>"));
        if (usbData.RecentItems.Count == 0)
        {
            sb.Append(Loc.T("<p>Legutóbbi fájl bejegyzés: nem található.</p>", "<p>Recent file entry: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Név</th><th>Módosítva (UTC)</th><th>Létrehozva (UTC)</th><th>Méret</th></tr>", "<table><tr><th>Name</th><th>Modified (UTC)</th><th>Created (UTC)</th><th>Size</th></tr>"));
            foreach (var r in usbData.RecentItems)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(r.DisplayName)}</td>");
                sb.Append($"<td>{Escape(r.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture))}</td>");
                sb.Append($"<td>{Escape(r.CreationTimeUtc?.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append($"<td>{r.SizeBytes}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T($"<h3>Lomtár ({usbData.RecycleBinItems.Count})</h3>", $"<h3>Recycle Bin ({usbData.RecycleBinItems.Count})</h3>"));
        if (usbData.RecycleBinItems.Count == 0)
        {
            sb.Append(Loc.T("<p>Lomtár-bejegyzés: nem található.</p>", "<p>Recycle Bin entry: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Eredeti útvonal</th><th>Törölve (UTC)</th><th>Méret</th></tr>", "<table><tr><th>Original path</th><th>Deleted (UTC)</th><th>Size</th></tr>"));
            foreach (var rb in usbData.RecycleBinItems)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(rb.OriginalPath)}</td>");
                sb.Append($"<td>{Escape(rb.DeletedUtc.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture))}</td>");
                sb.Append($"<td>{rb.OriginalSizeBytes}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        if (usbData.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Hibák:</strong> ", "<p><strong>Errors:</strong> "));
            sb.Append(Escape(string.Join("; ", usbData.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildBrowserSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var browser = outputs.Select(o => o.Data).OfType<BrowserData>().FirstOrDefault();
        if (browser is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        if (browser.Profiles.Count == 0 && browser.OtherDetectedBrowsers.Count == 0)
        {
            return Loc.T("<p>Telepített böngésző: nem található.</p>", "<p>Installed browser: none found.</p>");
        }

        var sb = new StringBuilder();

        sb.Append(Loc.T("<h3>Telepítések és profilok - mély adatgyűjtéssel</h3>", "<h3>Installations and profiles - in-depth collection</h3>"));
        if (browser.Profiles.Count == 0)
        {
            sb.Append(Loc.T("<p>Nincs ilyen (Chrome/Edge/Brave/Vivaldi/Opera/Opera GX/Firefox profil).</p>", "<p>None (no Chrome/Edge/Brave/Vivaldi/Opera/Opera GX/Firefox profile).</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Böngésző</th><th>Profil</th></tr>", "<table><tr><th>Browser</th><th>Profile</th></tr>"));
            foreach (var p in browser.Profiles)
            {
                sb.Append($"<tr><td>{Escape(p.BrowserName)}</td><td>{Escape(p.ProfileName)}</td></tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Egyéb, telepítésből felismert böngésző (jelenlét csak)</h3>", "<h3>Other browsers detected from installation data (presence only)</h3>"));
        if (browser.OtherDetectedBrowsers.Count == 0)
        {
            sb.Append(Loc.T("<p>Nincs ilyen.</p>", "<p>None.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<p><em>A telepítési nyilvántartásból felismert, de profil-szintű adatgyűjtéssel nem támogatott böngészők - csak a jelenlét ténye.</em></p>", "<p><em>Browsers recognised from the installed programs list but not supported for profile-level collection - presence only.</em></p>"));
            sb.Append("<ul>");
            foreach (var name in browser.OtherDetectedBrowsers)
            {
                sb.Append($"<li>{Escape(name)}</li>");
            }
            sb.Append("</ul>");
        }

        // Projektterv 3. fejezet: "Az általános HTML riportba csak a jelenlét ténye, típusa,
        // forrása és darabszáma kerül" - a teljes jelszó SOSEM itt.
        sb.Append(Loc.T("<h3>Mentett jelszavak jelenléte</h3>", "<h3>Saved passwords present</h3>"));
        if (browser.PasswordSummaries.Count == 0)
        {
            sb.Append(Loc.T("<p>Mentett böngésző-jelszó: nem található.</p>", "<p>Saved browser password: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Böngésző</th><th>Profil</th><th>Mentett darabszám</th><th>Visszafejtve</th><th>Megjegyzés</th></tr>", "<table><tr><th>Browser</th><th>Profile</th><th>Saved</th><th>Decrypted</th><th>Note</th></tr>"));
            foreach (var ps in browser.PasswordSummaries)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(ps.BrowserName)}</td>");
                sb.Append($"<td>{Escape(ps.ProfileName)}</td>");
                sb.Append($"<td>{ps.SavedPasswordCount}</td>");
                sb.Append($"<td>{ps.DecryptedCount}</td>");
                sb.Append($"<td>{Escape(ps.AccessNote ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
            sb.Append(Loc.T("<p><em>A teljes érték kizárólag a jelszóval védett, AES-256 titkosítású PDF-ben - lásd a kimenetfájlok listáját.</em></p>", "<p><em>Full values only in the password-protected, AES-256 encrypted PDF - see the list of output files.</em></p>"));
        }

        sb.Append(Loc.T($"<h3>Böngészési előzmény (legutóbbi {browser.History.Count}, összesen {browser.HistoryTotalCount})</h3>", $"<h3>Browsing history (latest {browser.History.Count} of {browser.HistoryTotalCount})</h3>"));
        if (browser.History.Count == 0)
        {
            sb.Append(Loc.T("<p>Böngészési előzmény: nem található.</p>", "<p>Browsing history: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Böngésző/Profil</th><th>URL</th><th>Cím</th><th>Utolsó látogatás (UTC)</th><th>Látogatásszám</th></tr>", "<table><tr><th>Browser/Profile</th><th>URL</th><th>Title</th><th>Last visit (UTC)</th><th>Visits</th></tr>"));
            foreach (var h in browser.History)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(h.BrowserName)}/{Escape(h.ProfileName)}</td>");
                sb.Append($"<td>{Escape(h.Url)}</td>");
                sb.Append($"<td>{Escape(h.Title ?? "-")}</td>");
                sb.Append($"<td>{Escape(h.LastVisitTimeUtc?.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append($"<td>{h.VisitCount}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T($"<h3>Letöltési előzmény (legutóbbi {browser.Downloads.Count}, összesen {browser.DownloadsTotalCount})</h3>", $"<h3>Download history (latest {browser.Downloads.Count} of {browser.DownloadsTotalCount})</h3>"));
        if (browser.Downloads.Count == 0)
        {
            sb.Append(Loc.T("<p>Letöltési előzmény: nem található.</p>", "<p>Download history: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Böngésző/Profil</th><th>Célútvonal</th><th>URL</th><th>Kezdve (UTC)</th><th>Méret</th></tr>", "<table><tr><th>Browser/Profile</th><th>Target path</th><th>URL</th><th>Started (UTC)</th><th>Size</th></tr>"));
            foreach (var d in browser.Downloads)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(d.BrowserName)}/{Escape(d.ProfileName)}</td>");
                sb.Append($"<td>{Escape(d.TargetPath ?? "-")}</td>");
                sb.Append($"<td>{Escape(d.Url ?? "-")}</td>");
                sb.Append($"<td>{Escape(d.StartTimeUtc?.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append($"<td>{(d.ReceivedBytes is null ? "-" : d.ReceivedBytes.Value.ToString(CultureInfo.InvariantCulture))}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T($"<h3>Sütik - domain-összesítés ({browser.CookieDomains.Count})</h3>", $"<h3>Cookies - summary by domain ({browser.CookieDomains.Count})</h3>"));
        if (browser.CookieDomains.Count == 0)
        {
            sb.Append(Loc.T("<p>Süti: nem található.</p>", "<p>Cookie: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<p><em>Csak a domain és a darabszám - a süti tényleges értéke (gyakran munkamenet-token) nincs kiolvasva.</em></p>", "<p><em>Only the domain and the count - the actual cookie value (often a session token) is not read.</em></p>"));
            sb.Append(Loc.T("<table><tr><th>Böngésző/Profil</th><th>Domain</th><th>Sütik száma</th></tr>", "<table><tr><th>Browser/Profile</th><th>Domain</th><th>Cookies</th></tr>"));
            foreach (var c in browser.CookieDomains)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(c.BrowserName)}/{Escape(c.ProfileName)}</td>");
                sb.Append($"<td>{Escape(c.HostKey)}</td>");
                sb.Append($"<td>{c.CookieCount}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        if (browser.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Hibák/megjegyzések:</strong> ", "<p><strong>Errors/notes:</strong> "));
            sb.Append(Escape(string.Join("; ", browser.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildCommunicationSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var comm = outputs.Select(o => o.Data).OfType<CommunicationData>().FirstOrDefault();
        if (comm is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();

        // Projektterv 8. fejezet, pont 8: a Kommunikáció kategóriához explicit "nem található"
        // jelölés kell, ha nincs találat - nem hallgatható el csendben.
        sb.Append(Loc.T("<h3>E-mail kliensek</h3>", "<h3>E-mail clients</h3>"));
        if (comm.DetectedEmailClients.Count == 0)
        {
            sb.Append(Loc.T("<p>E-mail kliens: nem található.</p>", "<p>E-mail client: none found.</p>"));
        }
        else
        {
            sb.Append("<ul>");
            foreach (var client in comm.DetectedEmailClients)
            {
                sb.Append($"<li>{Escape(client)}</li>");
            }
            sb.Append("</ul>");
        }

        sb.Append(Loc.T("<h3>E-mail fiókok</h3>", "<h3>E-mail accounts</h3>"));
        if (comm.EmailAccounts.Count == 0)
        {
            sb.Append(Loc.T("<p>E-mail fiók: nem található (vagy a kliens nem támogatja a fiók-kinyerést ebben a verzióban).</p>", "<p>E-mail account: none found (or this version cannot extract accounts from the client).</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Kliens</th><th>E-mail cím</th><th>Forrás</th></tr>", "<table><tr><th>Client</th><th>E-mail address</th><th>Source</th></tr>"));
            foreach (var acct in comm.EmailAccounts)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(acct.ClientName)}</td>");
                sb.Append($"<td>{Escape(acct.EmailAddress ?? "-")}</td>");
                sb.Append($"<td>{Escape(acct.Source)}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Lehetséges webes levelezés (böngészési előzményből)</h3>", "<h3>Possible webmail use (from browsing history)</h3>"));
        if (comm.PossibleWebmailUsage.Count == 0)
        {
            sb.Append(Loc.T("<p>Webes levelezés felkeresése: nem található.</p>", "<p>Webmail visit: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<p><em>Ez csak azt jelzi, hogy a szolgáltatást felkeresték - NEM bizonyítja, hogy tényleges ", "<p><em>This only shows that the service was visited - it does NOT prove the user has an account there, ") +
                       Loc.T("fiókja van ott a felhasználónak, sem az üzenettartalmat nem mutatja.</em></p>", "and it shows no message content.</em></p>"));
            sb.Append(Loc.T("<table><tr><th>Böngésző/Profil</th><th>Szolgáltatás</th><th>Látogatásszám</th><th>Utolsó látogatás (UTC)</th></tr>", "<table><tr><th>Browser/Profile</th><th>Service</th><th>Visits</th><th>Last visit (UTC)</th></tr>"));
            foreach (var w in comm.PossibleWebmailUsage)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(w.BrowserName)}/{Escape(w.ProfileName)}</td>");
                sb.Append($"<td>{Escape(w.Domain)}</td>");
                sb.Append($"<td>{w.VisitCount}</td>");
                sb.Append($"<td>{Escape(w.LastVisitUtc?.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Csevegő-/üzenetküldő alkalmazások</h3>", "<h3>Chat/messaging applications</h3>"));
        if (comm.DetectedChatApps.Count == 0)
        {
            sb.Append(Loc.T("<p>Csevegő-/üzenetküldő alkalmazás: nem található.</p>", "<p>Chat/messaging application: none found.</p>"));
        }
        else
        {
            sb.Append("<ul>");
            foreach (var app in comm.DetectedChatApps)
            {
                sb.Append($"<li>{Escape(app)}</li>");
            }
            sb.Append("</ul>");
        }

        if (comm.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Hibák:</strong> ", "<p><strong>Errors:</strong> "));
            sb.Append(Escape(string.Join("; ", comm.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildRemoteAccessSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var remote = outputs.Select(o => o.Data).OfType<RemoteAccessData>().FirstOrDefault();
        if (remote is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();

        if (remote.RdpInboundEnabled == true)
        {
            sb.Append(Loc.T("<p style=\"color:#8a5a00;font-weight:600;\">⚠ A gépen a bejövő RDP (Távoli asztal) engedélyezve van.</p>", "<p style=\"color:#8a5a00;font-weight:600;\">⚠ Incoming RDP (Remote Desktop) is enabled on this machine.</p>"));
        }

        sb.Append(Loc.T("<h3>RDP kliens-előzmény (saját felhasználó)</h3>", "<h3>RDP client history (current user)</h3>"));
        if (remote.RdpConnectionHistory.Count == 0)
        {
            sb.Append(Loc.T("<p>RDP kapcsolat-előzmény: nem található.</p>", "<p>RDP connection history: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Szerver/cím</th><th>Felhasználónév (tipp)</th></tr>", "<table><tr><th>Server/address</th><th>User name (hint)</th></tr>"));
            foreach (var rdp in remote.RdpConnectionHistory)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(rdp.ServerNameOrAddress)}</td>");
                sb.Append($"<td>{Escape(rdp.UsernameHint ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Egyéb távoli hozzáférés szoftverek</h3>", "<h3>Other remote access software</h3>"));
        if (remote.DetectedRemoteAccessTools.Count == 0)
        {
            sb.Append(Loc.T("<p>Távoli hozzáférés szoftver: nem található.</p>", "<p>Remote access software: none found.</p>"));
        }
        else
        {
            sb.Append("<ul>");
            foreach (var tool in remote.DetectedRemoteAccessTools)
            {
                sb.Append($"<li>{Escape(tool)}</li>");
            }
            sb.Append("</ul>");
        }

        if (remote.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Hibák:</strong> ", "<p><strong>Errors:</strong> "));
            sb.Append(Escape(string.Join("; ", remote.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildStorageSyncSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var storage = outputs.Select(o => o.Data).OfType<StorageSyncData>().FirstOrDefault();
        if (storage is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();

        sb.Append(Loc.T("<h3>Mappázott hálózati meghajtók (NAS-nyom)</h3>", "<h3>Mapped network drives (NAS traces)</h3>"));
        if (storage.MappedNetworkDrives.Count == 0)
        {
            sb.Append(Loc.T("<p>Mappázott hálózati meghajtó: nem található.</p>", "<p>Mapped network drive: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Meghajtó</th><th>Távoli útvonal</th><th>Felhasználónév</th></tr>", "<table><tr><th>Drive</th><th>Remote path</th><th>User name</th></tr>"));
            foreach (var d in storage.MappedNetworkDrives)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(d.DriveLetter)}</td>");
                sb.Append($"<td>{Escape(d.RemotePath)}</td>");
                sb.Append($"<td>{Escape(d.UserName ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Korábban megadott hálózati útvonalak (előzmény)</h3>", "<h3>Previously entered network paths (history)</h3>"));
        if (storage.NetworkDriveMruHistory.Count == 0)
        {
            sb.Append(Loc.T("<p>Nincs ilyen előzmény.</p>", "<p>No such history.</p>"));
        }
        else
        {
            sb.Append("<ul>");
            foreach (var path in storage.NetworkDriveMruHistory)
            {
                sb.Append($"<li>{Escape(path)}</li>");
            }
            sb.Append("</ul>");
        }

        sb.Append(Loc.T("<h3>Felhőtárhely-fiókok (OneDrive/Dropbox)</h3>", "<h3>Cloud storage accounts (OneDrive/Dropbox)</h3>"));
        if (storage.CloudStorageAccounts.Count == 0)
        {
            sb.Append(Loc.T("<p>Felhőtárhely-fiók: nem található.</p>", "<p>Cloud storage account: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Szolgáltatás</th><th>E-mail</th><th>Szinkronmappa</th></tr>", "<table><tr><th>Service</th><th>E-mail</th><th>Sync folder</th></tr>"));
            foreach (var acc in storage.CloudStorageAccounts)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(acc.ServiceName)}</td>");
                sb.Append($"<td>{Escape(acc.AccountEmail ?? "-")}</td>");
                sb.Append($"<td>{Escape(acc.SyncFolderPath ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Egyéb felhőtárhely-kliensek (csak jelenlét)</h3>", "<h3>Other cloud storage clients (presence only)</h3>"));
        if (storage.DetectedCloudStorageClients.Count == 0)
        {
            sb.Append(Loc.T("<p>Egyéb felhőtárhely-kliens: nem található.</p>", "<p>Other cloud storage client: none found.</p>"));
        }
        else
        {
            sb.Append("<ul>");
            foreach (var client in storage.DetectedCloudStorageClients)
            {
                sb.Append($"<li>{Escape(client)}</li>");
            }
            sb.Append("</ul>");
        }

        if (storage.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Hibák:</strong> ", "<p><strong>Errors:</strong> "));
            sb.Append(Escape(string.Join("; ", storage.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildInstalledAppsSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var appsData = outputs.Select(o => o.Data).OfType<InstalledAppsData>().FirstOrDefault();
        if (appsData is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        if (appsData.Applications.Count == 0)
        {
            return Loc.T("<p>Telepített alkalmazás: nem található.</p>", "<p>Installed application: none found.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T("<table><tr><th>Név</th><th>Verzió</th><th>Kiadó</th><th>Telepítés dátuma</th><th>Hatókör</th></tr>", "<table><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Install date</th><th>Scope</th></tr>"));
        foreach (var app in appsData.Applications.OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(app.DisplayName)}</td>");
            sb.Append($"<td>{Escape(app.DisplayVersion ?? "-")}</td>");
            sb.Append($"<td>{Escape(app.Publisher ?? "-")}</td>");
            sb.Append($"<td>{Escape(app.InstallDate ?? "-")}</td>");
            sb.Append($"<td>{Escape(app.Scope)}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string BuildCryptoTriageSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var triage = outputs.Select(o => o.Data).OfType<CryptoTriageData>().FirstOrDefault();
        if (triage is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T($"<p>Szabálykészlet verziója: <code>{Escape(triage.RuleSetVersion)}</code></p>", $"<p>Rule set version: <code>{Escape(triage.RuleSetVersion)}</code></p>"));
        sb.Append(Loc.T("<p><em>A három tengely (alkalmazás-telepítés, böngésző-bővítmény, tárcafájl-felismerés) ", "<p><em>The three axes (application installation, browser extension, wallet file detection) ") +
                   Loc.T("egymástól FÜGGETLEN; nem vonható össze egyetlen végkövetkeztetéssé (4.1/4.3 fejezet).</em></p>", "are INDEPENDENT of each other and must not be merged into a single conclusion (chapter 4.1/4.3).</em></p>"));

        sb.Append(Loc.T("<h3>1. tengely - Alkalmazás-telepítés bizonyítéka</h3>", "<h3>Axis 1 - Evidence of installed applications</h3>"));
        sb.Append(BuildCryptoFindingsTable(triage.ApplicationFindings, Loc.T("Kriptovaluta-nyom (alkalmazás-telepítés): nem található.", "Cryptocurrency trace (installed application): none found.")));

        if (triage.RelatedRunningProcesses.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Kapcsolódó futó folyamatok:</strong> ", "<p><strong>Related running processes:</strong> "));
            sb.Append(Escape(string.Join("; ", triage.RelatedRunningProcesses)));
            sb.Append("</p>");
        }

        sb.Append(Loc.T("<h3>2. tengely - Böngésző-bővítmény jelenléte</h3>", "<h3>Axis 2 - Browser extensions present</h3>"));
        sb.Append(Loc.T("<p><em>Minden Chromium-alapú böngésző (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX) és a Firefox is vizsgálva (v4.11) - a Firefoxnál csak azoknál a wallet-eknél, amelyeknek ténylegesen van hivatalos Firefox-kiadása (jelenleg: MetaMask). Safari-nak nincs érdemi, aktuális Windows-kiadása, ezért mély kinyerést nem kap, csak a telepítés tényét jelzi a WFR (lásd Böngészők modul).</em></p>", "<p><em>All Chromium-based browsers (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX) and Firefox are checked (v4.11) - Firefox only for wallets that actually have an official Firefox release (currently: MetaMask). Safari has no meaningful current Windows release, so it gets no in-depth collection; WFR only reports its installation (see the Browsers module).</em></p>"));
        sb.Append(BuildCryptoFindingsTable(triage.BrowserExtensionFindings, Loc.T("Kriptovaluta-nyom (böngésző-bővítmény): nem található.", "Cryptocurrency trace (browser extension): none found.")));

        sb.Append(Loc.T("<h3>3. tengely - Tárcafájl-felismerés</h3>", "<h3>Axis 3 - Wallet file detection</h3>"));
        sb.Append(BuildCryptoFindingsTable(triage.WalletFileFindings, Loc.T("Kriptovaluta-nyom (tárcafájl): nem található.", "Cryptocurrency trace (wallet file): none found.")));

        sb.Append(Loc.T("<h3>4.2 bővítés - Kriptocímek kijelölt mappákban</h3>", "<h3>Extension 4.2 - Crypto addresses in selected folders</h3>"));
        sb.Append(Loc.T($"<p><em>Vizsgált mappák: Desktop/Documents/Downloads, kijelölt kiterjesztések. Átvizsgált fájlok: {triage.TextSearchScannedFileCount}.</em></p>", $"<p><em>Folders searched: Desktop/Documents/Downloads, selected extensions. Files scanned: {triage.TextSearchScannedFileCount}.</em></p>"));
        sb.Append(BuildCryptoAddressMatchesTable(triage.AddressMatches));

        if (triage.SkippedFiles.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Kihagyott fájlok:</strong> ", "<p><strong>Skipped files:</strong> "));
            sb.Append(Escape(string.Join("; ", triage.SkippedFiles)));
            sb.Append("</p>");
        }

        sb.Append(Loc.T("<h3>4.2 bővítés - Lehetséges seed-frázis / privát kulcs (érzékeny)</h3>", "<h3>Extension 4.2 - Possible seed phrase / private key (sensitive)</h3>"));
        sb.Append(triage.SensitiveSecretMatchCount > 0
            ? Loc.T($"<p>{triage.SensitiveSecretMatchCount} db lehetséges BIP-39 mnemonic frázis és/vagy Bitcoin WIF privát kulcs észlelve a kijelölt mappákban. " +
                    "A teljes érték KIZÁRÓLAG a jelszóval védett, titkosított PDF-ben található meg - itt csak a jelenlét ténye és darabszáma szerepel.</p>",
                    $"<p>{triage.SensitiveSecretMatchCount} possible BIP-39 mnemonic phrases and/or Bitcoin WIF private keys detected in the selected folders. " +
                    "Full values are ONLY in the password-protected, encrypted PDF - only presence and count are shown here.</p>")
            : Loc.T("<p>Lehetséges seed-frázis vagy privát kulcs: nem található.</p>", "<p>Possible seed phrase or private key: none found.</p>"));

        sb.Append(Loc.T("<h3>4.2 bővítés - Tőzsdéhez/blokklánc-szolgáltatáshoz köthető böngészési előzmény</h3>", "<h3>Extension 4.2 - Browsing history linked to exchanges/blockchain services</h3>"));
        sb.Append(BuildExchangeVisitsTable(triage.ExchangeVisits));

        if (triage.FieldErrors.Count > 0)
        {
            sb.Append(Loc.T("<p><strong>Hibák:</strong> ", "<p><strong>Errors:</strong> "));
            sb.Append(Escape(string.Join("; ", triage.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string BuildCryptoFindingsTable(IReadOnlyList<CryptoFinding> findings, string emptyMessage)
    {
        if (findings.Count == 0)
        {
            return $"<p>{Escape(emptyMessage)}</p>";
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T("<table><tr><th>Szabályazonosító</th><th>Megnevezés</th><th>Forrásútvonal</th><th>Méret</th>", "<table><tr><th>Rule ID</th><th>Name</th><th>Source path</th><th>Size</th>") +
                   Loc.T("<th>Módosítva</th><th>Hozzáférés</th><th>Megbízhatóság</th><th>SHA-256</th></tr>", "<th>Modified</th><th>Access</th><th>Confidence</th><th>SHA-256</th></tr>"));
        foreach (var f in findings)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(f.RuleId)}</td>");
            sb.Append($"<td>{Escape(f.DisplayName)}</td>");
            sb.Append($"<td>{Escape(f.SourcePath)}</td>");
            sb.Append($"<td>{(f.SizeBytes is null ? "-" : f.SizeBytes.Value.ToString(CultureInfo.InvariantCulture))}</td>");
            sb.Append($"<td>{Escape(f.LastWriteTimeUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
            sb.Append($"<td>{Escape(f.AccessStatus)}</td>");
            sb.Append($"<td>{Escape(FormatConfidence(f.Confidence))}</td>");
            sb.Append($"<td>{(f.Sha256Hash is null ? Escape(f.HashError ?? "-") : $"<code>{Escape(f.Sha256Hash)}</code>")}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string BuildCryptoAddressMatchesTable(IReadOnlyList<CryptoAddressMatch> matches)
    {
        if (matches.Count == 0)
        {
            return Loc.T("<p>Kriptocím (formátumegyezés) a kijelölt mappákban: nem található.</p>", "<p>Crypto address (format match) in the selected folders: none found.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T("<table><tr><th>Típus</th><th>Cím</th><th>Fájl</th><th>Sor</th></tr>", "<table><tr><th>Type</th><th>Address</th><th>File</th><th>Line</th></tr>"));
        foreach (var m in matches)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(m.AddressType)}</td>");
            sb.Append($"<td><code>{Escape(m.Address)}</code></td>");
            sb.Append($"<td>{Escape(m.SourceFilePath)}</td>");
            sb.Append($"<td>{m.LineNumber}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string BuildExchangeVisitsTable(IReadOnlyList<ExchangeVisit> visits)
    {
        if (visits.Count == 0)
        {
            return Loc.T("<p>Tőzsdéhez/blokklánc-szolgáltatáshoz köthető böngészési előzmény: nem található.</p>", "<p>Browsing history linked to exchanges/blockchain services: none found.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T("<table><tr><th>Szolgáltatás</th><th>Böngésző</th><th>Profil</th><th>Látogatások</th><th>Utolsó látogatás</th></tr>", "<table><tr><th>Service</th><th>Browser</th><th>Profile</th><th>Visits</th><th>Last visit</th></tr>"));
        foreach (var v in visits)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(v.ExchangeDisplayName)}</td>");
            sb.Append($"<td>{Escape(v.BrowserName)}</td>");
            sb.Append($"<td>{Escape(v.ProfileName)}</td>");
            sb.Append($"<td>{v.VisitCount}</td>");
            sb.Append($"<td>{Escape(v.LastVisitUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string BuildRegistryEventLogSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var data = outputs.Select(o => o.Data).OfType<RegistryEventLogData>().FirstOrDefault();
        if (data is null)
        {
            return Loc.T("<p>Ez a modul nem futott le ebben a vizsgálatban.</p>", "<p>This module did not run in this examination.</p>");
        }

        var sb = new StringBuilder();
        sb.Append(Loc.T("<p><em>A kiválasztás elve: csak normál felhasználói joggal is olvasható artefaktumok - ", "<p><em>Selection principle: only artefacts readable with standard user rights - ") +
                   Loc.T("a Security eseménynapló (bejelentkezési események) admin-korlátos, ezért ebben a körben ", "the Security event log (logon events) requires admin rights and is therefore ") +
                   Loc.T("tudatosan nem célzott.</em></p>", "deliberately not targeted in this round.</em></p>"));

        sb.Append(Loc.T("<h3>Autóstart (Run/RunOnce)</h3>", "<h3>Autostart (Run/RunOnce)</h3>"));
        if (data.AutostartEntries.Count == 0)
        {
            sb.Append(Loc.T("<p>Autóstart bejegyzés: nem található.</p>", "<p>Autostart entry: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Hatókör</th><th>Érték neve</th><th>Parancs</th><th>Kulcs utolsó írása</th></tr>", "<table><tr><th>Scope</th><th>Value name</th><th>Command</th><th>Key last written</th></tr>"));
            foreach (var a in data.AutostartEntries)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(a.Scope)}</td>");
                sb.Append($"<td>{Escape(a.ValueName)}</td>");
                sb.Append($"<td><code>{Escape(a.Command)}</code></td>");
                sb.Append($"<td>{Escape(a.KeyLastWriteUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>UserAssist (program-végrehajtási előzmény)</h3>", "<h3>UserAssist (program execution history)</h3>"));
        sb.Append(Loc.T("<p><em>ROT13-dekódolt program-útvonal/azonosító; a futtatásszám nyers, tárolt érték.</em></p>", "<p><em>ROT13-decoded program path/identifier; the run count is the raw stored value.</em></p>"));
        if (data.UserAssistEntries.Count == 0)
        {
            sb.Append(Loc.T("<p>UserAssist bejegyzés: nem található.</p>", "<p>UserAssist entry: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Program</th><th>Futtatásszám (nyers)</th><th>Utolsó futtatás</th></tr>", "<table><tr><th>Program</th><th>Run count (raw)</th><th>Last run</th></tr>"));
            foreach (var u in data.UserAssistEntries.OrderByDescending(u => u.LastExecutionUtc))
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(u.DecodedNameOrPath)}</td>");
                sb.Append($"<td>{(u.RunCountRaw is null ? "-" : u.RunCountRaw.Value.ToString(CultureInfo.InvariantCulture))}</td>");
                sb.Append($"<td>{Escape(u.LastExecutionUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>RecentDocs (nemrég megnyitott dokumentumok)</h3>", "<h3>RecentDocs (recently opened documents)</h3>"));
        sb.Append(Loc.T("<p><em>Csak a felső szintű RecentDocs kulcsból. Fontos: modern Windows-on ez a kulcs nem ", "<p><em>From the top-level RecentDocs key only. Note: on modern Windows this key does not ") +
                   Loc.T("kizárólag megnyitott dokumentumokat tartalmaz, hanem általánosabb shell-aktivitást is ", "contain only opened documents but also more general shell activity ") +
                   Loc.T("(pl. keresési lekérdezések, ablak-azonosítók) - emberi átvizsgálásra szánt lista, nem ", "(e.g. search queries, window identifiers) - a list for human review, not ") +
                   Loc.T("tekintendő tisztán \"megnyitott fájl\" listának.</em></p>", "to be treated as a pure list of opened files.</em></p>"));
        if (data.RecentDocEntries.Count == 0)
        {
            sb.Append(Loc.T("<p>RecentDocs bejegyzés: nem található.</p>", "<p>RecentDocs entry: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Bejegyzés</th></tr>", "<table><tr><th>Entry</th></tr>"));
            foreach (var r in data.RecentDocEntries)
            {
                sb.Append($"<tr><td>{Escape(r.FileName)}</td></tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Automatikusan induló szolgáltatások (registry)</h3>", "<h3>Automatically starting services (registry)</h3>"));
        sb.Append(Loc.T("<p><em>Csak Win32-szolgáltatások (driverek kiszűrve), Start=Automatic - kiegészíti a ", "<p><em>Win32 services only (drivers filtered out), Start=Automatic - complements the ") +
                   Loc.T("\"Folyamatok és szolgáltatások\" modult azzal, hogy leállított állapotú szolgáltatást is mutat.</em></p>", "\"Processes and services\" module by also showing stopped services.</em></p>"));
        if (data.AutoStartServices.Count == 0)
        {
            sb.Append(Loc.T("<p>Automatikusan induló szolgáltatás: nem található.</p>", "<p>Automatically starting service: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Szolgáltatásnév</th><th>Megjelenített név</th><th>Elérési út</th></tr>", "<table><tr><th>Service name</th><th>Display name</th><th>Path</th></tr>"));
            foreach (var s in data.AutoStartServices)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(s.ServiceName)}</td>");
                sb.Append($"<td>{Escape(s.DisplayName)}</td>");
                sb.Append($"<td><code>{Escape(s.ImagePath)}</code></td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>System eseménynapló</h3>", "<h3>System event log</h3>"));
        sb.Append(Loc.T("<p><em>7045 = új szolgáltatás telepítve; 6005/6006 = rendszer el-/leállt; 6008 = váratlan leállás.</em></p>", "<p><em>7045 = new service installed; 6005/6006 = system started/stopped; 6008 = unexpected shutdown.</em></p>"));
        if (data.SystemLogEvents.Count == 0)
        {
            sb.Append(Loc.T("<p>Célzott System eseménynapló-bejegyzés: nem található.</p>", "<p>Targeted System event log entry: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>ID</th><th>Esemény</th><th>Részlet</th><th>Időpont</th></tr>", "<table><tr><th>ID</th><th>Event</th><th>Detail</th><th>Time</th></tr>"));
            foreach (var e in data.SystemLogEvents)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{e.EventId}</td>");
                sb.Append($"<td>{Escape(e.EventTypeLabel)}</td>");
                sb.Append($"<td>{Escape(e.Detail ?? "-")}</td>");
                sb.Append($"<td>{Escape(e.TimeCreatedUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>Application eseménynapló - hibaesemények összesítve</h3>", "<h3>Application event log - error events summarised</h3>"));
        if (data.ApplicationErrorSummary.Count == 0)
        {
            sb.Append(Loc.T("<p>Application hibaesemény: nem található.</p>", "<p>Application error event: none found.</p>"));
        }
        else
        {
            sb.Append(Loc.T("<table><tr><th>Forrás</th><th>Darabszám</th><th>Utolsó előfordulás</th></tr>", "<table><tr><th>Source</th><th>Count</th><th>Last occurrence</th></tr>"));
            foreach (var a in data.ApplicationErrorSummary)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(a.ProviderName)}</td>");
                sb.Append($"<td>{a.Count}</td>");
                sb.Append($"<td>{Escape(a.LastOccurrenceUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append(Loc.T("<h3>PowerShell parancsblokk-napló (érzékeny)</h3>", "<h3>PowerShell script block log (sensitive)</h3>"));
        sb.Append(data.PowerShellScriptBlockCount > 0
            ? Loc.T($"<p>{data.PowerShellScriptBlockCount} db naplózott PowerShell-parancsblokk található " +
              $"(utolsó: {Escape(data.PowerShellScriptBlockLastSeenUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}). " +
              "A teljes szkript-szöveg KIZÁRÓLAG a jelszóval védett, titkosított PDF-ben található meg - " +
              "itt csak a jelenlét ténye és darabszáma szerepel.</p>",
              $"<p>{data.PowerShellScriptBlockCount} logged PowerShell script blocks found " +
              $"(latest: {Escape(data.PowerShellScriptBlockLastSeenUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}). " +
              "The full script text is ONLY in the password-protected, encrypted PDF - " +
              "only presence and count are shown here.</p>")
            : Loc.T("<p>PowerShell parancsblokk-napló bejegyzés: nem található (a \"Script Block Logging\" gyakran " +
              "alapból ki van kapcsolva - ez nem hiba).</p>",
              "<p>PowerShell script block log entry: none found (\"Script Block Logging\" is often " +
              "off by default - this is not an error).</p>"));

        return sb.ToString();
    }

    private static string FormatConfidence(ConfidenceLevel confidence) => confidence switch
    {
        ConfidenceLevel.Magas => Loc.T("Magas", "High"),
        ConfidenceLevel.Kozepes => Loc.T("Közepes", "Medium"),
        ConfidenceLevel.Alacsony => Loc.T("Alacsony", "Low"),
        _ => confidence.ToString(),
    };

    private static string BuildEvidenceTable(IReadOnlyList<EvidenceFile> evidenceFiles)
    {
        var sb = new StringBuilder();
        foreach (var file in evidenceFiles)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(file.RelativePath)}</td>");
            sb.Append($"<td>{file.SizeBytes}</td>");
            sb.Append($"<td><code>{Escape(file.Sha256Hex)}</code></td>");
            sb.Append("</tr>");
        }
        return sb.ToString();
    }

    private static string FormatBytes(long? bytes)
    {
        if (bytes is null)
        {
            return "-";
        }
        return $"{bytes.Value / 1024.0 / 1024.0 / 1024.0:0.0} GB";
    }

    public static string StatusLabel(ModuleStatus status) => status switch
    {
        ModuleStatus.SikerTalalattal => Loc.T("Siker (találattal)", "Success (with findings)"),
        ModuleStatus.SikerTalalatNelkul => Loc.T("Siker (találat nélkül)", "Success (no findings)"),
        ModuleStatus.Reszleges => Loc.T("Részleges", "Partial"),
        ModuleStatus.NincsHozzaferes => Loc.T("Nincs hozzáférés", "No access"),
        ModuleStatus.NemFutottLe => Loc.T("Nem futott le", "Not run"),
        ModuleStatus.Hiba => Loc.T("Hiba", "Error"),
        _ => status.ToString(),
    };

    private static string StatusCssClass(ModuleStatus status) => status switch
    {
        ModuleStatus.SikerTalalattal or ModuleStatus.SikerTalalatNelkul => "status-siker",
        ModuleStatus.Reszleges => "status-reszleges",
        ModuleStatus.NincsHozzaferes => "status-nincs",
        _ => "status-hiba",
    };

    private static string Escape(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
}
