using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Kommunikáció" sor. Az "összes változatot fel kell ismerni"
/// visszajelzés (2026.09.20) alapján ugyanazt a mintát követi, mint a böngésző-gyűjtő:
/// néhány jól dokumentált kliensre (Thunderbird) tényleges fiók-kinyerés, minden másra
/// (Outlook és bármi egyéb e-mail/csevegő kliens) tartalék felismerés a telepítési
/// nyilvántartásból, kizárólag a jelenlét tényével - sosem üzenettartalom. Kiegészítve
/// (2026.09.20, projektgazdai kérésre): ha nincs natív kliensben konfigurált fiók, a
/// böngészési előzményből felismert webes levelezés (gmail.com stb.) is jelzésre kerül,
/// mint LEHETSÉGES jel - a BrowserCollector-ral megosztott BrowserProfileLocator-t
/// újrahasználva.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CommunicationCollector : ICollector
{
    private static readonly string[] EmailClientKeywords =
    [
        "Outlook", "Thunderbird", "eM Client", "Mailbird", "The Bat!",
        "Windows Mail", "Claws Mail", "Postbox", "Zimbra Desktop", "Mailspring",
    ];

    private static readonly string[] ChatAppKeywords =
    [
        "Discord", "Slack", "Microsoft Teams", "WhatsApp", "Telegram", "Signal",
        "Skype", "Viber", "WeChat", "Line", "ICQ", "Element", "Zoom",
        "Messenger", "Threema", "Wire", "Session", "Google Chat",
    ];

    // Ismert webes levelező szolgáltatások gazdanevei - nemzetközi és magyar szolgáltatók is,
    // mert a WFR magyarországi helyszíni bevetésre készül.
    private static readonly string[] WebmailHosts =
    [
        "mail.google.com", "gmail.com",
        "outlook.live.com", "outlook.office.com", "outlook.office365.com", "mail.live.com", "hotmail.com",
        "mail.yahoo.com",
        "mail.proton.me", "protonmail.com",
        "gmx.com", "gmx.net",
        "mail.ru", "e.mail.ru",
        "web.de",
        "mail.icloud.com",
        "mail.aol.com",
        "mail.zoho.com", "mail.zoho.eu",
        "mailbox.org",
        "tutanota.com", "mail.tutanota.com", "tuta.com",
        "mail.yandex.com", "mail.yandex.ru",
        "fastmail.com",
        // Magyar webes levelezők
        "freemail.hu", "citromail.hu", "indamail.hu", "vipmail.hu",
    ];

    public string ModuleName => Loc.T("Kommunikáció", "Communication");

    public async Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        var detectedEmailClients = new List<string>();
        var emailAccounts = new List<EmailAccountInfo>();
        var detectedChatApps = new List<string>();

        List<InstalledAppInfo> installedApps;
        try
        {
            installedApps = InstalledAppsEnumerator.EnumerateAll(fieldErrors, cancellationToken);
        }
        catch (Exception ex)
        {
            var errorResult = new CollectorResult(
                ModuleName, ModuleStatus.Hiba, 0, "Registry (Uninstall)", ex.Message,
                DateTimeOffset.UtcNow, null, null, ex.GetType().Name);
            return new CollectorOutput(errorResult, null);
        }

        foreach (var app in installedApps)
        {
            if (EmailClientKeywords.Any(k => AppNameKeywordMatcher.LooksLikeActualApp(app.DisplayName, k)))
            {
                detectedEmailClients.Add(app.DisplayName);
            }
            else if (ChatAppKeywords.Any(k => AppNameKeywordMatcher.LooksLikeActualApp(app.DisplayName, k)))
            {
                detectedChatApps.Add(app.DisplayName);
            }
        }

        // Thunderbird esetén a projektterv szerinti "fiók jelenléte" ténylegesen kinyerhető
        // a helyi profil prefs.js fájljából - ez nem üzenettartalom, csak a beállított
        // e-mail cím(ek), amit a spec kifejezetten elvár ("e-mail kliensek ÉS FIÓKOK").
        CollectThunderbirdAccounts(emailAccounts, fieldErrors, cancellationToken);

        // Kiegészítés (2026.09.20): a böngészési előzményből felismert webes levelezés is
        // jelzésre kerül - LEHETSÉGES jelként, nem konfigurált fiókként.
        var webmailUsage = await CollectWebmailUsageAsync(fieldErrors, cancellationToken).ConfigureAwait(false);

        var findingCount = detectedEmailClients.Count + emailAccounts.Count + webmailUsage.Count + detectedChatApps.Count;
        var status = fieldErrors.Count > 0 && findingCount == 0
            ? ModuleStatus.Hiba
            : (findingCount > 0 ? ModuleStatus.SikerTalalattal : ModuleStatus.SikerTalalatNelkul);

        var data = new CommunicationData(detectedEmailClients, emailAccounts, webmailUsage, detectedChatApps, fieldErrors);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: Loc.T("Registry (telepítési nyilvántartás) + Thunderbird profil (prefs.js) + böngésző-előzmény (webes levelezés)", "Registry (installed programs) + Thunderbird profile (prefs.js) + browser history (webmail)"),
            Observation: fieldErrors.Count == 0 ? null : string.Join("; ", fieldErrors),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó fiók-/kliensadataihoz admin szükséges", "admin rights required for other users' account/client data"),
            ErrorType: null);

        return new CollectorOutput(result, data);
    }

    private static void CollectThunderbirdAccounts(List<EmailAccountInfo> emailAccounts, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        try
        {
            var roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var profilesIniPath = Path.Combine(roamingAppData, "Thunderbird", "profiles.ini");
            if (!File.Exists(profilesIniPath))
            {
                return;
            }

            var thunderbirdRoot = Path.Combine(roamingAppData, "Thunderbird");
            var iniText = File.ReadAllText(profilesIniPath);
            var pathMatches = Regex.Matches(iniText, @"^Path=(.+)$", RegexOptions.Multiline);

            foreach (Match match in pathMatches)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var relativeOrAbsolute = match.Groups[1].Value.Trim();
                var profileDir = Path.IsPathRooted(relativeOrAbsolute)
                    ? relativeOrAbsolute
                    : Path.Combine(thunderbirdRoot, relativeOrAbsolute);

                var prefsPath = Path.Combine(profileDir, "prefs.js");
                if (!File.Exists(prefsPath))
                {
                    continue;
                }

                var prefsText = File.ReadAllText(prefsPath);
                var emailMatches = Regex.Matches(prefsText, @"mail\.identity\.id\d+\.useremail""\s*,\s*""([^""]+)""");
                foreach (Match emailMatch in emailMatches)
                {
                    emailAccounts.Add(new EmailAccountInfo("Thunderbird", emailMatch.Groups[1].Value, Path.GetFileName(profileDir)));
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Thunderbird fiókok: {ex.Message}", $"Thunderbird accounts: {ex.Message}"));
        }
    }

    private static async Task<List<WebmailUsageInfo>> CollectWebmailUsageAsync(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var visits = await BrowserHistoryDomainScanner.ScanAsync(WebmailHosts, fieldErrors, cancellationToken).ConfigureAwait(false);
        return visits
            .Select(v => new WebmailUsageInfo(v.BrowserName, v.ProfileName, v.Domain, v.VisitCount, v.LastVisitUtc))
            .ToList();
    }
}
