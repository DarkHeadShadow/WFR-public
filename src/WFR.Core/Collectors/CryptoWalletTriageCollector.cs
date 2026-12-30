using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using WFR.Core.Rules;
using WFR.Core.Sensitive;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 4.1 fejezet, "Alap gyorskeresés (0.1)": három FÜGGETLEN megbízhatósági
/// tengelyen (alkalmazás-telepítés, böngésző-bővítmény, tárcafájl-felismerés) célzott,
/// szabályalapú keresés ismert helyeken. A tengelyek szándékosan NEM vonhatók össze
/// egyetlen végkövetkeztetéssé (4.3 fejezet, "Nem vállalt következtetések").
///
/// Jogosultsági mátrix (3. fejezet): csak a jelenlegi felhasználó profilját/böngésző-profiljait
/// vizsgálja - más felhasználóé admin nélkül nem elérhető, ezt a modul jelzi is.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CryptoWalletTriageCollector : ICollector
{
    private readonly string _rulesJsonPath;

    public CryptoWalletTriageCollector(string rulesJsonPath)
    {
        _rulesJsonPath = rulesJsonPath;
    }

    public string ModuleName => "Crypto & Wallet Triage";

    public async Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        CryptoRuleSet ruleSet;
        try
        {
            ruleSet = await CryptoRuleSetLoader.LoadAsync(_rulesJsonPath, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            var errorResult = new CollectorResult(
                ModuleName, ModuleStatus.Hiba, 0, "Config/rules.json", ex.Message,
                DateTimeOffset.UtcNow, null, null, ex.GetType().Name);
            return new CollectorOutput(errorResult, null);
        }

        var (applicationFindings, relatedProcesses) = CollectApplicationFindings(ruleSet, fieldErrors, cancellationToken);
        var extensionFindings = CollectBrowserExtensionFindings(ruleSet, fieldErrors, cancellationToken);
        var fileFindings = CollectWalletFileFindings(ruleSet, fieldErrors, cancellationToken);

        var (addressMatches, sensitiveFindings, scannedFileCount, skippedFiles) =
            CollectTextSearchFindings(ruleSet.TextSearch, fieldErrors, cancellationToken);

        var exchangeVisits = await CollectExchangeVisitsAsync(ruleSet, fieldErrors, cancellationToken).ConfigureAwait(false);

        var data = new CryptoTriageData(
            ruleSet.RuleSetVersion, applicationFindings, extensionFindings, fileFindings, relatedProcesses,
            addressMatches, sensitiveFindings.Count, scannedFileCount, skippedFiles, exchangeVisits, fieldErrors);

        var findingCount = applicationFindings.Count + extensionFindings.Count + fileFindings.Count
            + addressMatches.Count + sensitiveFindings.Count + exchangeVisits.Count;
        var status = fieldErrors.Count == 0
            ? (findingCount > 0 ? ModuleStatus.SikerTalalattal : ModuleStatus.SikerTalalatNelkul)
            : (findingCount > 0 ? ModuleStatus.Reszleges : ModuleStatus.Hiba);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: Loc.T("Registry (Uninstall), böngésző profilok (Extensions, előzmény), ismert %APPDATA% tárcahelyek, futó folyamatok, kijelölt mappák (Desktop/Documents/Downloads) szöveges fájljai", "Registry (Uninstall), browser profiles (Extensions, history), known %APPDATA% wallet locations, running processes, text files in selected folders (Desktop/Documents/Downloads)"),
            Observation: fieldErrors.Count == 0 ? null : string.Join("; ", fieldErrors),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: ruleSet.RuleSetVersion,
            PermissionConstraint: Loc.T("más felhasználó profilja/böngészője/mappái admin nélkül nem elérhetők", "other users' profiles/browsers/folders are not accessible without admin rights"),
            ErrorType: null);

        return new CollectorOutput(result, data, sensitiveFindings.Count > 0 ? sensitiveFindings : null);
    }

    // --- 1. tengely: alkalmazás-telepítés bizonyítéka -----------------------------------

    private static (List<CryptoFinding> Findings, List<string> RelatedProcesses) CollectApplicationFindings(
        CryptoRuleSet ruleSet, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var findings = new List<CryptoFinding>();
        var relatedProcesses = new List<string>();

        List<InstalledAppInfo> installedApps;
        try
        {
            installedApps = InstalledAppsEnumerator.EnumerateAll(fieldErrors, cancellationToken);
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Telepített alkalmazások beolvasása: {ex.Message}", $"Reading installed applications: {ex.Message}"));
            installedApps = [];
        }

        foreach (var rule in ruleSet.ApplicationRules)
        {
            var match = installedApps.FirstOrDefault(app =>
                rule.InstallNameContains.Any(needle => app.DisplayName.Contains(needle, StringComparison.OrdinalIgnoreCase)));

            if (match is not null)
            {
                findings.Add(new CryptoFinding(
                    CryptoAxis.AlkalmazasTelepites, rule.Id, rule.DisplayName, match.RegistryKeyPath,
                    SizeBytes: null, LastWriteTimeUtc: null, AccessStatus: Loc.T("olvasható", "readable"),
                    rule.Confidence, Sha256Hash: null, HashError: null));
            }

            if (rule.ProcessNames is { Count: > 0 })
            {
                foreach (var processName in rule.ProcessNames)
                {
                    if (IsProcessRunning(processName))
                    {
                        relatedProcesses.Add($"{rule.DisplayName} ({processName})");
                    }
                }
            }
        }

        return (findings, relatedProcesses);
    }

    private static bool IsProcessRunning(string processName)
    {
        var processes = Process.GetProcessesByName(processName);
        try
        {
            return processes.Length > 0;
        }
        finally
        {
            foreach (var p in processes)
            {
                p.Dispose();
            }
        }
    }

    // --- 2. tengely: böngésző-bővítmény jelenléte ----------------------------------------

    /// <summary>
    /// Projektgazdai kérésre (2026.09.21) kibővítve MINDEN Chromium-alapú böngészőre
    /// (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX - a meglévő, a Böngészők modullal
    /// megosztott <see cref="BrowserProfileLocator"/>-ra építve, hogy ne duplikálódjon a
    /// profilfelderítő logika) és a Firefoxra (saját, "name@domain" formátumú
    /// bővítményazonosító-séma, az extensions.json fájlból). A Firefox-szabály csak akkor
    /// szerepel egy adott wallet-hez, ha annak TÉNYLEGESEN van hivatalos Firefox-kiadása
    /// (lásd <see cref="BrowserExtensionRule"/> doksikommentje).
    /// </summary>
    private static List<CryptoFinding> CollectBrowserExtensionFindings(CryptoRuleSet ruleSet, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var findings = new List<CryptoFinding>();
        var profiles = BrowserProfileLocator.FindAllProfiles(fieldErrors, cancellationToken);

        foreach (var profile in profiles)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (profile.IsFirefox)
            {
                CollectFirefoxExtensionFindings(ruleSet, profile, findings, fieldErrors);
                continue;
            }

            var extensionsRoot = Path.Combine(profile.ProfileDir, "Extensions");
            if (!Directory.Exists(extensionsRoot))
            {
                continue;
            }

            foreach (var rule in ruleSet.BrowserExtensionRules)
            {
                var extensionDir = Path.Combine(extensionsRoot, rule.ExtensionId);
                if (!Directory.Exists(extensionDir))
                {
                    continue;
                }

                DateTimeOffset? lastWrite = null;
                try
                {
                    lastWrite = Directory.GetLastWriteTimeUtc(extensionDir);
                }
                catch
                {
                    // A módosítási idő hiánya nem akadályozza a találat rögzítését.
                }

                findings.Add(new CryptoFinding(
                    CryptoAxis.BongeszoBovitmeny, rule.Id, $"{rule.DisplayName} ({profile.BrowserName}, {profile.ProfileName})",
                    extensionDir, SizeBytes: null, LastWriteTimeUtc: lastWrite, AccessStatus: Loc.T("olvasható", "readable"),
                    rule.Confidence, Sha256Hash: null, HashError: null));
            }
        }

        return findings;
    }

    private static void CollectFirefoxExtensionFindings(
        CryptoRuleSet ruleSet, BrowserProfileLocator.BrowserProfileLocation profile, List<CryptoFinding> findings, List<string> fieldErrors)
    {
        var extensionsJsonPath = Path.Combine(profile.ProfileDir, "extensions.json");
        if (!File.Exists(extensionsJsonPath))
        {
            return;
        }

        var firefoxRules = ruleSet.BrowserExtensionRules.Where(r => r.FirefoxExtensionId is not null).ToList();
        if (firefoxRules.Count == 0)
        {
            return;
        }

        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(extensionsJsonPath));
            if (!doc.RootElement.TryGetProperty("addons", out var addons) || addons.ValueKind != System.Text.Json.JsonValueKind.Array)
            {
                return;
            }

            foreach (var addon in addons.EnumerateArray())
            {
                var id = addon.TryGetProperty("id", out var idEl) ? idEl.GetString() : null;
                if (id is null)
                {
                    continue;
                }

                var rule = firefoxRules.FirstOrDefault(r => string.Equals(r.FirefoxExtensionId, id, StringComparison.OrdinalIgnoreCase));
                if (rule is null)
                {
                    continue;
                }

                findings.Add(new CryptoFinding(
                    CryptoAxis.BongeszoBovitmeny, rule.Id, $"{rule.DisplayName} (Firefox, {profile.ProfileName})",
                    extensionsJsonPath, SizeBytes: null, LastWriteTimeUtc: null, AccessStatus: Loc.T("olvasható", "readable"),
                    rule.Confidence, Sha256Hash: null, HashError: null));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"Firefox/{profile.ProfileName} extensions.json: {ex.Message}");
        }
    }

    // --- 3. tengely: tárcafájl-felismerés -------------------------------------------------

    private static List<CryptoFinding> CollectWalletFileFindings(CryptoRuleSet ruleSet, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var findings = new List<CryptoFinding>();
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        foreach (var rule in ruleSet.WalletFileRules)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var fullPath = Path.Combine(appData, rule.RelativePath);

            try
            {
                if (rule.IsDirectory)
                {
                    if (!Directory.Exists(fullPath))
                    {
                        continue;
                    }

                    var lastWrite = Directory.GetLastWriteTimeUtc(fullPath);
                    findings.Add(new CryptoFinding(
                        CryptoAxis.Tarcafajl, rule.Id, rule.DisplayName, fullPath,
                        SizeBytes: null, LastWriteTimeUtc: lastWrite, AccessStatus: Loc.T("olvasható", "readable"),
                        rule.Confidence, Sha256Hash: null, HashError: null));
                }
                else
                {
                    if (!File.Exists(fullPath))
                    {
                        continue;
                    }

                    var fileInfo = new FileInfo(fullPath);
                    string? hash = null;
                    string? hashError = null;
                    try
                    {
                        using var stream = File.OpenRead(fullPath);
                        hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
                    }
                    catch (Exception ex)
                    {
                        hashError = ex.Message;
                    }

                    findings.Add(new CryptoFinding(
                        CryptoAxis.Tarcafajl, rule.Id, rule.DisplayName, fullPath,
                        fileInfo.Length, fileInfo.LastWriteTimeUtc, Loc.T("olvasható", "readable"),
                        rule.Confidence, hash, hashError));
                }
            }
            catch (UnauthorizedAccessException)
            {
                findings.Add(new CryptoFinding(
                    CryptoAxis.Tarcafajl, rule.Id, rule.DisplayName, fullPath,
                    SizeBytes: null, LastWriteTimeUtc: null, AccessStatus: Loc.T("nincs hozzáférés", "access denied"),
                    rule.Confidence, Sha256Hash: null, HashError: null));
            }
            catch (Exception ex)
            {
                fieldErrors.Add($"{rule.Id}: {ex.Message}");
            }
        }

        return findings;
    }

    // --- 4.2 kiegészítés: kijelölt mappák szöveges fájljainak átvizsgálása -----------------

    private static readonly int[] ValidSeedPhraseLengths = [12, 15, 18, 21, 24];

    private static (List<CryptoAddressMatch> AddressMatches, List<SensitiveFinding> SensitiveFindings, int ScannedFileCount, List<string> SkippedFiles)
        CollectTextSearchFindings(TextSearchSettings? settings, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var addressMatches = new List<CryptoAddressMatch>();
        var sensitiveFindings = new List<SensitiveFinding>();
        var skippedFiles = new List<string>();
        var scannedFileCount = 0;

        if (settings is null)
        {
            return (addressMatches, sensitiveFindings, scannedFileCount, skippedFiles);
        }

        var candidateFiles = ResolveTextSearchFiles(settings, fieldErrors, cancellationToken);
        var filesToScan = candidateFiles.Take(settings.MaxFilesScanned).ToList();
        if (candidateFiles.Count > filesToScan.Count)
        {
            skippedFiles.Add(Loc.T($"(korlát elérve: {candidateFiles.Count - filesToScan.Count} további fájl nem került vizsgálatra, maxFilesScanned={settings.MaxFilesScanned})", $"(limit reached: {candidateFiles.Count - filesToScan.Count} more files were not scanned, maxFilesScanned={settings.MaxFilesScanned})"));
        }

        foreach (var filePath in filesToScan)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var fileInfo = new FileInfo(filePath);
                if (fileInfo.Length > settings.MaxFileSizeBytes)
                {
                    skippedFiles.Add(Loc.T($"{filePath} (túl nagy: {fileInfo.Length} bájt > {settings.MaxFileSizeBytes})", $"{filePath} (too large: {fileInfo.Length} bytes > {settings.MaxFileSizeBytes})"));
                    continue;
                }

                scannedFileCount++;
                var lines = File.ReadAllLines(filePath);
                for (var lineIndex = 0; lineIndex < lines.Length; lineIndex++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var line = lines[lineIndex];

                    if (sensitiveFindings.Count < settings.MaxSecretMatches)
                    {
                        ScanLineForSeedPhrases(line, filePath, lineIndex + 1, sensitiveFindings, settings.MaxSecretMatches);
                    }

                    if (sensitiveFindings.Count < settings.MaxSecretMatches)
                    {
                        foreach (Match wifMatch in CryptoAddressPatterns.BitcoinWifPrivateKey.Matches(line))
                        {
                            if (sensitiveFindings.Count >= settings.MaxSecretMatches)
                            {
                                break;
                            }

                            sensitiveFindings.Add(new SensitiveFinding(
                                "Crypto & Wallet Triage", $"{filePath}:{lineIndex + 1}",
                                Loc.T("Bitcoin WIF privát kulcs (formátumegyezés)", "Bitcoin WIF private key (format match)"), wifMatch.Value));
                        }
                    }

                    if (addressMatches.Count < settings.MaxAddressMatches)
                    {
                        foreach (var (type, pattern) in CryptoAddressPatterns.AddressPatterns)
                        {
                            if (addressMatches.Count >= settings.MaxAddressMatches)
                            {
                                break;
                            }

                            foreach (Match addressMatch in pattern.Matches(line))
                            {
                                if (addressMatches.Count >= settings.MaxAddressMatches)
                                {
                                    break;
                                }

                                addressMatches.Add(new CryptoAddressMatch(type, addressMatch.Value, filePath, lineIndex + 1));
                            }
                        }
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                skippedFiles.Add(Loc.T($"{filePath} (nincs hozzáférés)", $"{filePath} (access denied)"));
            }
            catch (Exception ex)
            {
                fieldErrors.Add(Loc.T($"Szöveges keresés ({filePath}): {ex.Message}", $"Text search ({filePath}): {ex.Message}"));
            }
        }

        return (addressMatches, sensitiveFindings, scannedFileCount, skippedFiles);
    }

    private static void ScanLineForSeedPhrases(string line, string filePath, int lineNumber, List<SensitiveFinding> sensitiveFindings, int maxSecretMatches)
    {
        var words = Regex.Matches(line, @"[a-zA-Z]+").Select(m => m.Value).ToArray();
        var index = 0;
        while (index < words.Length)
        {
            if (!Bip39WordList.Contains(words[index]))
            {
                index++;
                continue;
            }

            var runStart = index;
            var runLength = 0;
            while (index < words.Length && Bip39WordList.Contains(words[index]))
            {
                runLength++;
                index++;
            }

            // Egy szomszédos, véletlenül szintén BIP-39-szónak minősülő "címke" szó
            // (pl. "seed:" - a "seed" maga is szerepel a listán) eltolhatja a valódi
            // frázis hosszát. Ezért a teljes futam mellett az elejéről/végéről egy szóval
            // rövidített ablakot is megvizsgáljuk - de csak +-1 szó tűréssel, hogy hosszú,
            // véletlenül egybefüggő köznyelvi szövegrészek ne generáljanak tömegesen hamis
            // találatot (4.2 fejezet, dokumentált scope-korlát).
            _ = TryReportSeedPhraseWindow(words, runStart, runLength, filePath, lineNumber, sensitiveFindings, maxSecretMatches) ||
                TryReportSeedPhraseWindow(words, runStart + 1, runLength - 1, filePath, lineNumber, sensitiveFindings, maxSecretMatches) ||
                TryReportSeedPhraseWindow(words, runStart, runLength - 1, filePath, lineNumber, sensitiveFindings, maxSecretMatches);

            if (sensitiveFindings.Count >= maxSecretMatches)
            {
                return;
            }
        }
    }

    private static bool TryReportSeedPhraseWindow(
        string[] words, int windowStart, int windowLength,
        string filePath, int lineNumber, List<SensitiveFinding> sensitiveFindings, int maxSecretMatches)
    {
        if (windowLength <= 0 || !ValidSeedPhraseLengths.Contains(windowLength))
        {
            return false;
        }

        if (sensitiveFindings.Count >= maxSecretMatches)
        {
            return true;
        }

        var phrase = string.Join(' ', words.Skip(windowStart).Take(windowLength));
        sensitiveFindings.Add(new SensitiveFinding(
            "Crypto & Wallet Triage", $"{filePath}:{lineNumber}",
            Loc.T($"Lehetséges BIP-39 mnemonic frázis ({windowLength} szó)", $"Possible BIP-39 mnemonic phrase ({windowLength} words)"), phrase));
        return true;
    }

    private static List<string> ResolveTextSearchFiles(TextSearchSettings settings, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var files = new List<string>();
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        foreach (var rootName in settings.Roots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? rootPath = rootName switch
            {
                "Desktop" => Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                "Documents" => Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                "Downloads" => Path.Combine(userProfile, "Downloads"),
                _ => null,
            };

            if (rootPath is null || !Directory.Exists(rootPath))
            {
                continue;
            }

            CollectFilesRecursive(rootPath, settings.Extensions, files, fieldErrors, cancellationToken);
        }

        return files;
    }

    /// <summary>
    /// Kézi rekurzív bejárás <see cref="SearchOption.AllDirectories"/> helyett: a lusta
    /// enumerátor EGYETLEN hozzáférés-megtagadott almappánál (pl. a Documents alatti
    /// örökölt "My Music"/"My Pictures" junction-öknél) megszakítja a TELJES gyökér
    /// bejárását a hibapont után - valós teszt során ez a hiba ténylegesen elő is fordult,
    /// és a Desktop/Downloads jelentős részét néma módon kihagyta. A hozzáférés-megtagadás
    /// itt várható, rutinszerű határeset (mint más gyűjtőknél is), ezért nem field error,
    /// csak kihagyott almappa - a keresés a testvér-/további almappákkal folytatódik.
    /// </summary>
    private static void CollectFilesRecursive(string directory, IReadOnlyList<string> extensions, List<string> files, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        string[] entries;
        try
        {
            entries = Directory.GetFiles(directory);
        }
        catch (UnauthorizedAccessException)
        {
            return;
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Szöveges keresés mappa ({directory}): {ex.Message}", $"Text search folder ({directory}): {ex.Message}"));
            return;
        }

        foreach (var file in entries)
        {
            if (extensions.Contains(Path.GetExtension(file), StringComparer.OrdinalIgnoreCase))
            {
                files.Add(file);
            }
        }

        string[] subDirs;
        try
        {
            subDirs = Directory.GetDirectories(directory);
        }
        catch (UnauthorizedAccessException)
        {
            return;
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Szöveges keresés mappa ({directory}): {ex.Message}", $"Text search folder ({directory}): {ex.Message}"));
            return;
        }

        foreach (var subDir in subDirs)
        {
            CollectFilesRecursive(subDir, extensions, files, fieldErrors, cancellationToken);
        }
    }

    // --- 4.2 kiegészítés: tőzsdéhez/blokklánc-szolgáltatáshoz köthető böngészési előzmény ---

    private static async Task<List<ExchangeVisit>> CollectExchangeVisitsAsync(CryptoRuleSet ruleSet, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var exchangeDomains = ruleSet.ExchangeDomains ?? [];
        if (exchangeDomains.Count == 0)
        {
            return [];
        }

        var hostToRule = exchangeDomains.ToDictionary(r => r.Host, r => r, StringComparer.OrdinalIgnoreCase);
        var visits = await BrowserHistoryDomainScanner.ScanAsync(exchangeDomains.Select(r => r.Host).ToList(), fieldErrors, cancellationToken).ConfigureAwait(false);

        return visits
            .Where(v => hostToRule.ContainsKey(v.Domain))
            .Select(v => new ExchangeVisit(hostToRule[v.Domain].DisplayName, v.BrowserName, v.ProfileName, v.VisitCount, v.LastVisitUtc))
            .ToList();
    }
}
