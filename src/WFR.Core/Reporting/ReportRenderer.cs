using System.Globalization;
using System.Net;
using System.Text;
using WFR.Core.Case;
using WFR.Core.Collectors;
using WFR.Core.Evidence;
using WFR.Core.Rules;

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
            return "<div class=\"sensitive-notice none\"><h2>Mentett jelszavak / érzékeny találatok</h2>" +
                   "<p>Ebben a vizsgálatban nem történt érzékeny találat (pl. mentett jelszó, Wi-Fi kulcs, kripto seed-frázis vagy privát kulcs) - nem készült külön, titkosított PDF.</p></div>";
        }

        var byCategory = allSensitive
            .GroupBy(f => f.Category)
            .OrderByDescending(g => g.Count())
            .Select(g => $"{Escape(g.Key)}: {g.Count()} db");

        var pdfEvidence = evidenceFiles.FirstOrDefault(
            f => f.RelativePath.EndsWith("erzekeny-talalatok.pdf", StringComparison.OrdinalIgnoreCase));

        var sb = new StringBuilder();
        sb.Append("<div class=\"sensitive-notice\"><h2>&#9888; Mentett jelszavak / érzékeny találatok elérhetők</h2>");
        sb.Append($"<p><strong>{allSensitive.Count} db érzékeny találat</strong> (");
        sb.Append(string.Join("; ", byCategory));
        sb.Append(") található ebben a vizsgálatban. A teljes érték (jelszó, kulcs, seed-frázis stb.) " +
                  "<strong>ebben a nyílt riportban soha nem szerepel</strong> - kizárólag egy külön, jelszóval védett, " +
                  "AES-256 titkosítású PDF-ben érhető el.</p>");

        if (pdfEvidence is not null)
        {
            sb.Append("<p><strong>Felnyitási tájékoztató:</strong> nyisd meg a <code>");
            sb.Append(Escape(Path.GetFileName(pdfEvidence.RelativePath)));
            sb.Append("</code> fájlt (az ügykönyvtár <code>report</code> almappájában) bármelyik PDF-olvasóval, és add meg " +
                      "az ügy indításakor megadott titkosító jelszót. A fájl SHA-256 ellenőrzőösszege: <code>");
            sb.Append(Escape(pdfEvidence.Sha256Hex));
            sb.Append("</code>.</p><p><em>Fontos: a WFR nem tartalmaz \"elfelejtett jelszó\" helyreállítási lehetőséget - " +
                      "a jelszó nélkül a fájl nem nyitható meg.</em></p>");
        }
        else
        {
            sb.Append("<p><strong>Figyelem:</strong> érzékeny találat történt, de a titkosított PDF fájl nem szerepel " +
                      "az evidence-listában - ez váratlan állapot, mindenképp ellenőrizendő.</p>");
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
            return "<p>Nincs rendszeradat ebben a futásban.</p>";
        }

        var sb = new StringBuilder();
        sb.Append("<table>");
        sb.Append($"<tr><th>Operációs rendszer</th><td>{Escape(systemInfo.OperatingSystemCaption)} ({Escape(systemInfo.OperatingSystemVersion)}, build {Escape(systemInfo.OperatingSystemBuildNumber)})</td></tr>");
        sb.Append($"<tr><th>Gépnév</th><td>{Escape(systemInfo.ComputerName)}</td></tr>");
        sb.Append($"<tr><th>Időzóna</th><td>{Escape(systemInfo.TimeZoneDisplayName)}</td></tr>");
        sb.Append($"<tr><th>Alaplap sorozatszám</th><td>{Escape(systemInfo.MotherboardSerialNumber)}</td></tr>");
        sb.Append($"<tr><th>CPU</th><td>{Escape(string.Join("; ", systemInfo.CpuModels))}</td></tr>");
        sb.Append($"<tr><th>GPU</th><td>{Escape(string.Join("; ", systemInfo.GpuModels))}</td></tr>");
        sb.Append($"<tr><th>RAM</th><td>{FormatBytes(systemInfo.TotalPhysicalMemoryBytes)}</td></tr>");
        sb.Append($"<tr><th>Lemezek</th><td>{Escape(string.Join("; ", systemInfo.Disks.Select(d => $"{d.Model} (S/N: {d.SerialNumber}, {FormatBytes(d.SizeBytes)})")))}</td></tr>");
        sb.Append($"<tr><th>Kötetek</th><td>{Escape(string.Join("; ", systemInfo.Volumes.Select(v => $"{v.DriveLetter} {v.VolumeLabel} ({FormatBytes(v.SizeBytes)})")))}</td></tr>");
        sb.Append($"<tr><th>Hálózati adapter MAC-címek</th><td>{Escape(string.Join("; ", systemInfo.NetworkAdapterMacAddresses))}</td></tr>");
        sb.Append("</table>");

        if (systemInfo.FieldErrors.Count > 0)
        {
            sb.Append("<p><strong>Nem olvasható mezők:</strong> ");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();

        if (security.InterferenceDetections.Count > 0)
        {
            sb.Append("<p style=\"color:#a3262c;font-weight:600;\">⚠ AV-interferencia észlelve a WFR saját futása alatt:</p>");
            sb.Append("<table><tr><th>Észlelés ID</th><th>Folyamat</th><th>Érintett erőforrás</th><th>Időpont</th><th>Állapot</th></tr>");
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
            sb.Append("<p>AV-interferencia a WFR saját futása alatt: nem észlelhető (csak Windows Defender esetén vizsgálva, lásd megjegyzés lent).</p>");
        }

        sb.Append("<h3>Víruskereső termékek (SecurityCenter2)</h3>");
        if (security.AntiVirusProducts.Count == 0)
        {
            sb.Append("<p>Nincs adat (admin jog szükséges lehet).</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Termék</th><th>Engedélyezve</th><th>Naprakész</th></tr>");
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

        sb.Append("<h3>Tűzfal termékek (SecurityCenter2)</h3>");
        if (security.FirewallProducts.Count == 0)
        {
            sb.Append(security.AntiVirusProducts.Count > 0
                ? "<p>Nincs bejegyzett tűzfaltermék. Ez nem feltétlenül jelenti, hogy nincs tűzfal - a beépített Windows Tűzfal " +
                  "a SecurityCenter2\\FirewallProduct WMI-osztályban gyakran nem regisztrálja magát (ismert API-korlát), " +
                  "csak a harmadik féltől származó tűzfaltermékek jelennek meg itt megbízhatóan.</p>"
                : "<p>Nincs adat (admin jog szükséges lehet).</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Termék</th><th>Engedélyezve</th></tr>");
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
            sb.Append("<h3>Windows Defender állapot</h3>");
            sb.Append("<table>");
            sb.Append($"<tr><th>Vírusvédelem engedélyezve</th><td>{FormatTriState(ds.AntivirusEnabled)}</td></tr>");
            sb.Append($"<tr><th>Valós idejű védelem engedélyezve</th><td>{FormatTriState(ds.RealTimeProtectionEnabled)}</td></tr>");
            sb.Append($"<tr><th>Kémprogram-védelem engedélyezve</th><td>{FormatTriState(ds.AntispywareEnabled)}</td></tr>");
            sb.Append($"<tr><th>Vírusdefiníció frissítve</th><td>{Escape(ds.AntivirusSignatureLastUpdated?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "-")}</td></tr>");
            sb.Append("</table>");
        }

        if (security.FieldErrors.Count > 0)
        {
            sb.Append("<p><strong>Nem olvasható mezők/névterek:</strong> ");
            sb.Append(Escape(string.Join("; ", security.FieldErrors)));
            sb.Append("</p>");
        }

        return sb.ToString();
    }

    private static string FormatTriState(bool? value) => value switch
    {
        true => "igen",
        false => "nem",
        null => "?",
    };

    private static string BuildUsersSection(IReadOnlyList<CollectorOutput> outputs)
    {
        var users = outputs.Select(o => o.Data).OfType<UsersData>().FirstOrDefault();
        if (users is null)
        {
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        if (users.Accounts.Count == 0)
        {
            return "<p>Felhasználói fiók: nem található.</p>";
        }

        var sb = new StringBuilder();
        sb.Append("<table><tr><th>Fiók</th><th>Teljes név</th><th>SID</th><th>Letiltva</th><th>Profilútvonal</th><th>Profil hozzáférés</th></tr>");
        foreach (var account in users.Accounts)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{Escape(account.Name)}{(account.IsCurrentUser ? " (jelenlegi)" : "")}</td>");
            sb.Append($"<td>{Escape(account.FullName ?? "-")}</td>");
            sb.Append($"<td>{Escape(account.Sid)}</td>");
            sb.Append($"<td>{(account.Disabled == true ? "igen" : account.Disabled == false ? "nem" : "?")}</td>");
            sb.Append($"<td>{Escape(account.ProfilePath ?? "-")}</td>");
            sb.Append($"<td>{(account.ProfileAccessible == true ? "elérhető" : account.ProfileAccessible == false ? "nincs hozzáférés" : "?")}{(account.AccessNote is null ? "" : " (" + Escape(account.AccessNote) + ")")}</td>");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();
        sb.Append($"<h3>Folyamatok ({processesData.Processes.Count})</h3>");
        sb.Append("<table><tr><th>PID</th><th>Név</th><th>Elérési út</th></tr>");
        foreach (var p in processesData.Processes)
        {
            sb.Append("<tr>");
            sb.Append($"<td>{p.Pid}</td>");
            sb.Append($"<td>{Escape(p.Name)}</td>");
            sb.Append($"<td>{(p.PathAccessible ? Escape(p.ExecutablePath) : Escape(p.Note ?? "nincs hozzáférés"))}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</table>");

        sb.Append($"<h3>Szolgáltatások ({processesData.Services.Count})</h3>");
        sb.Append("<table><tr><th>Név</th><th>Megjelenített név</th><th>Állapot</th></tr>");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();
        sb.Append("<h3>Hálózati adapterek</h3>");
        sb.Append("<table><tr><th>Név</th><th>Leírás</th><th>MAC</th><th>Állapot</th><th>IP-címek</th><th>DNS</th><th>Alapértelmezett átjáró</th></tr>");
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

        sb.Append($"<h3>Aktív TCP kapcsolatok ({networkData.ActiveTcpConnections.Count})</h3>");
        sb.Append("<table><tr><th>Helyi cím</th><th>Távoli cím</th><th>Állapot</th></tr>");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        if (!wifi.HasWifiAdapter)
        {
            return "<p>Nincs Wi-Fi adapter a gépen.</p>";
        }

        if (wifi.Profiles.Count == 0)
        {
            return "<p>Ismert Wi-Fi hálózat: nem található.</p>";
        }

        var sb = new StringBuilder();
        var passwordCount = wifi.Profiles.Count(p => p.PasswordAvailable == true);

        // Projektterv 3. fejezet: "Az általános HTML riportba csak a jelenlét ténye,
        // típusa, forrása és darabszáma kerül" - a teljes jelszó SOSEM itt.
        sb.Append($"<p><strong>Mentett Wi-Fi jelszavak:</strong> {passwordCount} db " +
                   "(a teljes érték kizárólag a jelszóval védett, AES-256 titkosítású PDF-ben - lásd a kimenetfájlok listáját).</p>");

        sb.Append("<table><tr><th>SSID</th><th>Hitelesítés</th><th>Titkosítás</th><th>Jelszó hozzáférés</th></tr>");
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
            sb.Append($"<h3>Csatlakozási előzmény (legutóbbi {wifi.ConnectionHistory.Count} bejegyzés)</h3>");
            sb.Append("<table><tr><th>Időpont (UTC)</th><th>Hálózat</th></tr>");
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
            sb.Append("<p><strong>Hibák:</strong> ");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();

        sb.Append($"<h3>USB-eszközök ({usbData.UsbDevices.Count})</h3>");
        if (usbData.UsbDevices.Count == 0)
        {
            sb.Append("<p>Korábban csatlakoztatott USB-tárolóeszköz: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Gyártó</th><th>Termék</th><th>Sorozatszám</th><th>Megjelenített név</th><th>Utolsó registry-módosítás (közelítő, UTC)</th></tr>");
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
            sb.Append("<p><em>Az időpont a registry kulcs utolsó módosítása, ami közelítő jelzés a legutóbbi csatlakozásra - nem garantáltan pontos első/utolsó csatlakozási idő.</em></p>");
        }

        sb.Append($"<h3>Legutóbbi fájlok - Recent ({usbData.RecentItems.Count})</h3>");
        if (usbData.RecentItems.Count == 0)
        {
            sb.Append("<p>Legutóbbi fájl bejegyzés: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Név</th><th>Módosítva (UTC)</th><th>Létrehozva (UTC)</th><th>Méret</th></tr>");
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

        sb.Append($"<h3>Lomtár ({usbData.RecycleBinItems.Count})</h3>");
        if (usbData.RecycleBinItems.Count == 0)
        {
            sb.Append("<p>Lomtár-bejegyzés: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Eredeti útvonal</th><th>Törölve (UTC)</th><th>Méret</th></tr>");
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
            sb.Append("<p><strong>Hibák:</strong> ");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        if (browser.Profiles.Count == 0 && browser.OtherDetectedBrowsers.Count == 0)
        {
            return "<p>Telepített böngésző: nem található.</p>";
        }

        var sb = new StringBuilder();

        sb.Append("<h3>Telepítések és profilok - mély adatgyűjtéssel</h3>");
        if (browser.Profiles.Count == 0)
        {
            sb.Append("<p>Nincs ilyen (Chrome/Edge/Brave/Vivaldi/Opera/Opera GX/Firefox profil).</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Böngésző</th><th>Profil</th></tr>");
            foreach (var p in browser.Profiles)
            {
                sb.Append($"<tr><td>{Escape(p.BrowserName)}</td><td>{Escape(p.ProfileName)}</td></tr>");
            }
            sb.Append("</table>");
        }

        sb.Append("<h3>Egyéb, telepítésből felismert böngésző (jelenlét csak)</h3>");
        if (browser.OtherDetectedBrowsers.Count == 0)
        {
            sb.Append("<p>Nincs ilyen.</p>");
        }
        else
        {
            sb.Append("<p><em>A telepítési nyilvántartásból felismert, de profil-szintű adatgyűjtéssel nem támogatott böngészők - csak a jelenlét ténye.</em></p>");
            sb.Append("<ul>");
            foreach (var name in browser.OtherDetectedBrowsers)
            {
                sb.Append($"<li>{Escape(name)}</li>");
            }
            sb.Append("</ul>");
        }

        // Projektterv 3. fejezet: "Az általános HTML riportba csak a jelenlét ténye, típusa,
        // forrása és darabszáma kerül" - a teljes jelszó SOSEM itt.
        sb.Append("<h3>Mentett jelszavak jelenléte</h3>");
        if (browser.PasswordSummaries.Count == 0)
        {
            sb.Append("<p>Mentett böngésző-jelszó: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Böngésző</th><th>Profil</th><th>Mentett darabszám</th><th>Visszafejtve</th><th>Megjegyzés</th></tr>");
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
            sb.Append("<p><em>A teljes érték kizárólag a jelszóval védett, AES-256 titkosítású PDF-ben - lásd a kimenetfájlok listáját.</em></p>");
        }

        sb.Append($"<h3>Böngészési előzmény (legutóbbi {browser.History.Count}, összesen {browser.HistoryTotalCount})</h3>");
        if (browser.History.Count == 0)
        {
            sb.Append("<p>Böngészési előzmény: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Böngésző/Profil</th><th>URL</th><th>Cím</th><th>Utolsó látogatás (UTC)</th><th>Látogatásszám</th></tr>");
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

        sb.Append($"<h3>Letöltési előzmény (legutóbbi {browser.Downloads.Count}, összesen {browser.DownloadsTotalCount})</h3>");
        if (browser.Downloads.Count == 0)
        {
            sb.Append("<p>Letöltési előzmény: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Böngésző/Profil</th><th>Célútvonal</th><th>URL</th><th>Kezdve (UTC)</th><th>Méret</th></tr>");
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

        sb.Append($"<h3>Sütik - domain-összesítés ({browser.CookieDomains.Count})</h3>");
        if (browser.CookieDomains.Count == 0)
        {
            sb.Append("<p>Süti: nem található.</p>");
        }
        else
        {
            sb.Append("<p><em>Csak a domain és a darabszám - a süti tényleges értéke (gyakran munkamenet-token) nincs kiolvasva.</em></p>");
            sb.Append("<table><tr><th>Böngésző/Profil</th><th>Domain</th><th>Sütik száma</th></tr>");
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
            sb.Append("<p><strong>Hibák/megjegyzések:</strong> ");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();

        // Projektterv 8. fejezet, pont 8: a Kommunikáció kategóriához explicit "nem található"
        // jelölés kell, ha nincs találat - nem hallgatható el csendben.
        sb.Append("<h3>E-mail kliensek</h3>");
        if (comm.DetectedEmailClients.Count == 0)
        {
            sb.Append("<p>E-mail kliens: nem található.</p>");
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

        sb.Append("<h3>E-mail fiókok</h3>");
        if (comm.EmailAccounts.Count == 0)
        {
            sb.Append("<p>E-mail fiók: nem található (vagy a kliens nem támogatja a fiók-kinyerést ebben a verzióban).</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Kliens</th><th>E-mail cím</th><th>Forrás</th></tr>");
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

        sb.Append("<h3>Lehetséges webes levelezés (böngészési előzményből)</h3>");
        if (comm.PossibleWebmailUsage.Count == 0)
        {
            sb.Append("<p>Webes levelezés felkeresése: nem található.</p>");
        }
        else
        {
            sb.Append("<p><em>Ez csak azt jelzi, hogy a szolgáltatást felkeresték - NEM bizonyítja, hogy tényleges " +
                       "fiókja van ott a felhasználónak, sem az üzenettartalmat nem mutatja.</em></p>");
            sb.Append("<table><tr><th>Böngésző/Profil</th><th>Szolgáltatás</th><th>Látogatásszám</th><th>Utolsó látogatás (UTC)</th></tr>");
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

        sb.Append("<h3>Csevegő-/üzenetküldő alkalmazások</h3>");
        if (comm.DetectedChatApps.Count == 0)
        {
            sb.Append("<p>Csevegő-/üzenetküldő alkalmazás: nem található.</p>");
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
            sb.Append("<p><strong>Hibák:</strong> ");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();

        if (remote.RdpInboundEnabled == true)
        {
            sb.Append("<p style=\"color:#8a5a00;font-weight:600;\">⚠ A gépen a bejövő RDP (Távoli asztal) engedélyezve van.</p>");
        }

        sb.Append("<h3>RDP kliens-előzmény (saját felhasználó)</h3>");
        if (remote.RdpConnectionHistory.Count == 0)
        {
            sb.Append("<p>RDP kapcsolat-előzmény: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Szerver/cím</th><th>Felhasználónév (tipp)</th></tr>");
            foreach (var rdp in remote.RdpConnectionHistory)
            {
                sb.Append("<tr>");
                sb.Append($"<td>{Escape(rdp.ServerNameOrAddress)}</td>");
                sb.Append($"<td>{Escape(rdp.UsernameHint ?? "-")}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        sb.Append("<h3>Egyéb távoli hozzáférés szoftverek</h3>");
        if (remote.DetectedRemoteAccessTools.Count == 0)
        {
            sb.Append("<p>Távoli hozzáférés szoftver: nem található.</p>");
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
            sb.Append("<p><strong>Hibák:</strong> ");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();

        sb.Append("<h3>Mappázott hálózati meghajtók (NAS-nyom)</h3>");
        if (storage.MappedNetworkDrives.Count == 0)
        {
            sb.Append("<p>Mappázott hálózati meghajtó: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Meghajtó</th><th>Távoli útvonal</th><th>Felhasználónév</th></tr>");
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

        sb.Append("<h3>Korábban megadott hálózati útvonalak (előzmény)</h3>");
        if (storage.NetworkDriveMruHistory.Count == 0)
        {
            sb.Append("<p>Nincs ilyen előzmény.</p>");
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

        sb.Append("<h3>Felhőtárhely-fiókok (OneDrive/Dropbox)</h3>");
        if (storage.CloudStorageAccounts.Count == 0)
        {
            sb.Append("<p>Felhőtárhely-fiók: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Szolgáltatás</th><th>E-mail</th><th>Szinkronmappa</th></tr>");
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

        sb.Append("<h3>Egyéb felhőtárhely-kliensek (csak jelenlét)</h3>");
        if (storage.DetectedCloudStorageClients.Count == 0)
        {
            sb.Append("<p>Egyéb felhőtárhely-kliens: nem található.</p>");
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
            sb.Append("<p><strong>Hibák:</strong> ");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        if (appsData.Applications.Count == 0)
        {
            return "<p>Telepített alkalmazás: nem található.</p>";
        }

        var sb = new StringBuilder();
        sb.Append("<table><tr><th>Név</th><th>Verzió</th><th>Kiadó</th><th>Telepítés dátuma</th><th>Hatókör</th></tr>");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();
        sb.Append($"<p>Szabálykészlet verziója: <code>{Escape(triage.RuleSetVersion)}</code></p>");
        sb.Append("<p><em>A három tengely (alkalmazás-telepítés, böngésző-bővítmény, tárcafájl-felismerés) " +
                   "egymástól FÜGGETLEN; nem vonható össze egyetlen végkövetkeztetéssé (4.1/4.3 fejezet).</em></p>");

        sb.Append("<h3>1. tengely - Alkalmazás-telepítés bizonyítéka</h3>");
        sb.Append(BuildCryptoFindingsTable(triage.ApplicationFindings, "Kriptovaluta-nyom (alkalmazás-telepítés): nem található."));

        if (triage.RelatedRunningProcesses.Count > 0)
        {
            sb.Append("<p><strong>Kapcsolódó futó folyamatok:</strong> ");
            sb.Append(Escape(string.Join("; ", triage.RelatedRunningProcesses)));
            sb.Append("</p>");
        }

        sb.Append("<h3>2. tengely - Böngésző-bővítmény jelenléte</h3>");
        sb.Append("<p><em>Minden Chromium-alapú böngésző (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX) és a Firefox is vizsgálva (v4.11) - a Firefoxnál csak azoknál a wallet-eknél, amelyeknek ténylegesen van hivatalos Firefox-kiadása (jelenleg: MetaMask). Safari-nak nincs érdemi, aktuális Windows-kiadása, ezért mély kinyerést nem kap, csak a telepítés tényét jelzi a WFR (lásd Böngészők modul).</em></p>");
        sb.Append(BuildCryptoFindingsTable(triage.BrowserExtensionFindings, "Kriptovaluta-nyom (böngésző-bővítmény): nem található."));

        sb.Append("<h3>3. tengely - Tárcafájl-felismerés</h3>");
        sb.Append(BuildCryptoFindingsTable(triage.WalletFileFindings, "Kriptovaluta-nyom (tárcafájl): nem található."));

        sb.Append("<h3>4.2 bővítés - Kriptocímek kijelölt mappákban</h3>");
        sb.Append($"<p><em>Vizsgált mappák: Desktop/Documents/Downloads, kijelölt kiterjesztések. Átvizsgált fájlok: {triage.TextSearchScannedFileCount}.</em></p>");
        sb.Append(BuildCryptoAddressMatchesTable(triage.AddressMatches));

        if (triage.SkippedFiles.Count > 0)
        {
            sb.Append("<p><strong>Kihagyott fájlok:</strong> ");
            sb.Append(Escape(string.Join("; ", triage.SkippedFiles)));
            sb.Append("</p>");
        }

        sb.Append("<h3>4.2 bővítés - Lehetséges seed-frázis / privát kulcs (érzékeny)</h3>");
        sb.Append(triage.SensitiveSecretMatchCount > 0
            ? $"<p>{triage.SensitiveSecretMatchCount} db lehetséges BIP-39 mnemonic frázis és/vagy Bitcoin WIF privát kulcs észlelve a kijelölt mappákban. " +
              "A teljes érték KIZÁRÓLAG a jelszóval védett, titkosított PDF-ben található meg - itt csak a jelenlét ténye és darabszáma szerepel.</p>"
            : "<p>Lehetséges seed-frázis vagy privát kulcs: nem található.</p>");

        sb.Append("<h3>4.2 bővítés - Tőzsdéhez/blokklánc-szolgáltatáshoz köthető böngészési előzmény</h3>");
        sb.Append(BuildExchangeVisitsTable(triage.ExchangeVisits));

        if (triage.FieldErrors.Count > 0)
        {
            sb.Append("<p><strong>Hibák:</strong> ");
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
        sb.Append("<table><tr><th>Szabályazonosító</th><th>Megnevezés</th><th>Forrásútvonal</th><th>Méret</th>" +
                   "<th>Módosítva</th><th>Hozzáférés</th><th>Megbízhatóság</th><th>SHA-256</th></tr>");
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
            return "<p>Kriptocím (formátumegyezés) a kijelölt mappákban: nem található.</p>";
        }

        var sb = new StringBuilder();
        sb.Append("<table><tr><th>Típus</th><th>Cím</th><th>Fájl</th><th>Sor</th></tr>");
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
            return "<p>Tőzsdéhez/blokklánc-szolgáltatáshoz köthető böngészési előzmény: nem található.</p>";
        }

        var sb = new StringBuilder();
        sb.Append("<table><tr><th>Szolgáltatás</th><th>Böngésző</th><th>Profil</th><th>Látogatások</th><th>Utolsó látogatás</th></tr>");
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
            return "<p>Ez a modul nem futott le ebben a vizsgálatban.</p>";
        }

        var sb = new StringBuilder();
        sb.Append("<p><em>A kiválasztás elve: csak normál felhasználói joggal is olvasható artefaktumok - " +
                   "a Security eseménynapló (bejelentkezési események) admin-korlátos, ezért ebben a körben " +
                   "tudatosan nem célzott.</em></p>");

        sb.Append("<h3>Autóstart (Run/RunOnce)</h3>");
        if (data.AutostartEntries.Count == 0)
        {
            sb.Append("<p>Autóstart bejegyzés: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Hatókör</th><th>Érték neve</th><th>Parancs</th><th>Kulcs utolsó írása</th></tr>");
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

        sb.Append("<h3>UserAssist (program-végrehajtási előzmény)</h3>");
        sb.Append("<p><em>ROT13-dekódolt program-útvonal/azonosító; a futtatásszám nyers, tárolt érték.</em></p>");
        if (data.UserAssistEntries.Count == 0)
        {
            sb.Append("<p>UserAssist bejegyzés: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Program</th><th>Futtatásszám (nyers)</th><th>Utolsó futtatás</th></tr>");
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

        sb.Append("<h3>RecentDocs (nemrég megnyitott dokumentumok)</h3>");
        sb.Append("<p><em>Csak a felső szintű RecentDocs kulcsból. Fontos: modern Windows-on ez a kulcs nem " +
                   "kizárólag megnyitott dokumentumokat tartalmaz, hanem általánosabb shell-aktivitást is " +
                   "(pl. keresési lekérdezések, ablak-azonosítók) - emberi átvizsgálásra szánt lista, nem " +
                   "tekintendő tisztán \"megnyitott fájl\" listának.</em></p>");
        if (data.RecentDocEntries.Count == 0)
        {
            sb.Append("<p>RecentDocs bejegyzés: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Bejegyzés</th></tr>");
            foreach (var r in data.RecentDocEntries)
            {
                sb.Append($"<tr><td>{Escape(r.FileName)}</td></tr>");
            }
            sb.Append("</table>");
        }

        sb.Append("<h3>Automatikusan induló szolgáltatások (registry)</h3>");
        sb.Append("<p><em>Csak Win32-szolgáltatások (driverek kiszűrve), Start=Automatic - kiegészíti a " +
                   "\"Folyamatok és szolgáltatások\" modult azzal, hogy leállított állapotú szolgáltatást is mutat.</em></p>");
        if (data.AutoStartServices.Count == 0)
        {
            sb.Append("<p>Automatikusan induló szolgáltatás: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Szolgáltatásnév</th><th>Megjelenített név</th><th>Elérési út</th></tr>");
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

        sb.Append("<h3>System eseménynapló</h3>");
        sb.Append("<p><em>7045 = új szolgáltatás telepítve; 6005/6006 = rendszer el-/leállt; 6008 = váratlan leállás.</em></p>");
        if (data.SystemLogEvents.Count == 0)
        {
            sb.Append("<p>Célzott System eseménynapló-bejegyzés: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>ID</th><th>Esemény</th><th>Részlet</th><th>Időpont</th></tr>");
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

        sb.Append("<h3>Application eseménynapló - hibaesemények összesítve</h3>");
        if (data.ApplicationErrorSummary.Count == 0)
        {
            sb.Append("<p>Application hibaesemény: nem található.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Forrás</th><th>Darabszám</th><th>Utolsó előfordulás</th></tr>");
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

        sb.Append("<h3>PowerShell parancsblokk-napló (érzékeny)</h3>");
        sb.Append(data.PowerShellScriptBlockCount > 0
            ? $"<p>{data.PowerShellScriptBlockCount} db naplózott PowerShell-parancsblokk található " +
              $"(utolsó: {Escape(data.PowerShellScriptBlockLastSeenUtc?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "-")}). " +
              "A teljes szkript-szöveg KIZÁRÓLAG a jelszóval védett, titkosított PDF-ben található meg - " +
              "itt csak a jelenlét ténye és darabszáma szerepel.</p>"
            : "<p>PowerShell parancsblokk-napló bejegyzés: nem található (a \"Script Block Logging\" gyakran " +
              "alapból ki van kapcsolva - ez nem hiba).</p>");

        return sb.ToString();
    }

    private static string FormatConfidence(ConfidenceLevel confidence) => confidence switch
    {
        ConfidenceLevel.Magas => "Magas",
        ConfidenceLevel.Kozepes => "Közepes",
        ConfidenceLevel.Alacsony => "Alacsony",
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

    private static string StatusLabel(ModuleStatus status) => status switch
    {
        ModuleStatus.SikerTalalattal => "Siker (találattal)",
        ModuleStatus.SikerTalalatNelkul => "Siker (találat nélkül)",
        ModuleStatus.Reszleges => "Részleges",
        ModuleStatus.NincsHozzaferes => "Nincs hozzáférés",
        ModuleStatus.NemFutottLe => "Nem futott le",
        ModuleStatus.Hiba => "Hiba",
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
