using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using WFR.Core.Sensitive;
using WFR.Core.Sqlite;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Böngészők" sor. Jogosultsági mátrix: saját profil normál joggal;
/// más felhasználóé admin nélkül nem elérhető. A mentett jelszavak DPAPI-val a bejelentkezett
/// felhasználóhoz kötöttek - "még admin joggal is jellemzően csak az éppen bejelentkezett
/// felhasználó" jelszavai fejthetők vissza (3. fejezet, "Külön technikai korlát").
/// A zárolt SQLite adatbázisokhoz az Online Backup API-t használja (5. fejezet,
/// <see cref="SqliteConsistentCopier"/>) - ez az első éles felhasználása a korábbi spike-nak.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class BrowserCollector : ICollector
{
    private const int HistoryLimitPerProfile = 200;
    private const int DownloadsLimitPerProfile = 50;

    public string ModuleName => Loc.T("Böngészők", "Browsers");

    public async Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var acc = new Accumulator();
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        var workDir = ScratchDirectory.Create("wfr-browser");

        try
        {
            var copier = new SqliteConsistentCopier();

            // Ismert Chromium-alapú böngészők - mély kinyeréssel (előzmény, letöltés, sütik,
            // jelszó-jelenlét). Kettő eltérő profilszerkezettel: a legtöbb Chromium fork
            // "User Data\Default"/"Profile N" mintát követ, az Opera viszont lapos szerkezetű
            // (a profilgyökér maga a profil, nincs "Default" almappa).
            (string Name, string UserDataRoot, bool FlatSingleProfile)[] chromiumBrowsers =
            [
                ("Chrome", Path.Combine(localAppData, "Google", "Chrome", "User Data"), false),
                ("Edge", Path.Combine(localAppData, "Microsoft", "Edge", "User Data"), false),
                ("Brave", Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data"), false),
                ("Vivaldi", Path.Combine(localAppData, "Vivaldi", "User Data"), false),
                ("Opera", Path.Combine(roamingAppData, "Opera Software", "Opera Stable"), true),
                ("Opera GX", Path.Combine(roamingAppData, "Opera Software", "Opera GX Stable"), true),
            ];

            foreach (var (name, userDataRoot, flatSingleProfile) in chromiumBrowsers)
            {
                await CollectChromiumAsync(acc, copier, name, userDataRoot, flatSingleProfile, workDir, cancellationToken).ConfigureAwait(false);
            }

            await CollectFirefoxAsync(acc, copier, roamingAppData, workDir, cancellationToken).ConfigureAwait(false);

            // Minimum elvárás (v3.6): MINDEN böngészőnek tűnő telepített alkalmazást jelezni
            // kell, még akkor is, ha a WFR nem végez rá profil-szintű mély kinyerést - a fenti
            // lista nem teljes (pl. Tor Browser, Yandex, UC Browser stb.).
            DetectOtherBrowsersFromInstalledApps(acc, cancellationToken);
        }
        finally
        {
            try { Directory.Delete(workDir, recursive: true); } catch { /* ideiglenes munkakönyvtár, nem kritikus */ }
        }

        var data = new BrowserData(
            acc.Profiles, acc.History, acc.HistoryTotalCount, acc.Downloads, acc.DownloadsTotalCount,
            acc.CookieDomains, acc.PasswordSummaries, acc.OtherDetectedBrowsers, acc.FieldErrors);

        var findingCount = acc.History.Count + acc.Downloads.Count + acc.CookieDomains.Count + acc.OtherDetectedBrowsers.Count
            + acc.PasswordSummaries.Sum(p => p.SavedPasswordCount);

        var status = acc.Profiles.Count == 0
            ? (acc.FieldErrors.Count > 0 ? ModuleStatus.Hiba : ModuleStatus.SikerTalalatNelkul)
            : (acc.FieldErrors.Count > 0 ? ModuleStatus.Reszleges : ModuleStatus.SikerTalalattal);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: Loc.T("SQLite (History/Cookies/Login Data - Online Backup API); Firefox places.sqlite/cookies.sqlite/key4.db/logins.json", "SQLite (History/Cookies/Login Data - Online Backup API); Firefox places.sqlite/cookies.sqlite/key4.db/logins.json"),
            Observation: BuildObservation(acc),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó böngésző-profiljához admin szükséges; mentett jelszó csak a bejelentkezett felhasználóhoz köthető (DPAPI)", "admin rights required for other users' browser profiles; saved passwords are only available for the signed-in user (DPAPI)"),
            ErrorType: null);

        return new CollectorOutput(result, data, acc.SensitiveFindings.Count > 0 ? acc.SensitiveFindings : null);
    }

    private static string? BuildObservation(Accumulator acc)
    {
        var parts = new List<string>();
        if (acc.HistoryTotalCount > acc.History.Count)
        {
            parts.Add(Loc.T($"Előzmény korlátozva: {acc.History.Count}/{acc.HistoryTotalCount} bejegyzés megjelenítve.", $"History truncated: showing {acc.History.Count}/{acc.HistoryTotalCount} entries."));
        }
        if (acc.DownloadsTotalCount > acc.Downloads.Count)
        {
            parts.Add(Loc.T($"Letöltések korlátozva: {acc.Downloads.Count}/{acc.DownloadsTotalCount} bejegyzés megjelenítve.", $"Downloads truncated: showing {acc.Downloads.Count}/{acc.DownloadsTotalCount} entries."));
        }
        if (acc.FieldErrors.Count > 0)
        {
            parts.Add(string.Join("; ", acc.FieldErrors));
        }
        return parts.Count == 0 ? null : string.Join(" ", parts);
    }

    // --- Chrome / Edge (Chromium) ---------------------------------------------------------

    private static async Task CollectChromiumAsync(
        Accumulator acc, SqliteConsistentCopier copier, string browserName, string userDataRoot, bool flatSingleProfile, string workDir, CancellationToken cancellationToken)
    {
        if (!Directory.Exists(userDataRoot))
        {
            return;
        }

        var masterKey = ChromiumPasswordDecryptor.TryGetMasterKey(userDataRoot);

        List<string> profileDirs;
        if (flatSingleProfile)
        {
            // Pl. Opera/Opera GX: a profilgyökér maga a profil, nincs "Default" almappa.
            profileDirs = [userDataRoot];
        }
        else
        {
            try
            {
                profileDirs = Directory.EnumerateDirectories(userDataRoot)
                    .Where(d => Path.GetFileName(d) == "Default" || Path.GetFileName(d).StartsWith("Profile ", StringComparison.Ordinal))
                    .ToList();
            }
            catch (Exception ex)
            {
                acc.FieldErrors.Add(Loc.T($"{browserName} profilok listázása: {ex.Message}", $"Listing {browserName} profiles: {ex.Message}"));
                return;
            }
        }

        foreach (var profileDir in profileDirs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var profileName = flatSingleProfile ? "(alap profil)" : Path.GetFileName(profileDir);
            acc.Profiles.Add(new BrowserProfileInfo(browserName, profileName, profileDir));

            await CollectChromiumHistoryAsync(acc, copier, browserName, profileName, profileDir, workDir, cancellationToken).ConfigureAwait(false);
            await CollectChromiumCookiesAsync(acc, copier, browserName, profileName, profileDir, workDir, cancellationToken).ConfigureAwait(false);
            await CollectChromiumPasswordsAsync(acc, copier, browserName, profileName, profileDir, workDir, masterKey, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task CollectChromiumHistoryAsync(
        Accumulator acc, SqliteConsistentCopier copier, string browserName, string profileName, string profileDir, string workDir, CancellationToken cancellationToken)
    {
        var sourcePath = Path.Combine(profileDir, "History");
        if (!File.Exists(sourcePath))
        {
            return;
        }

        var copyPath = Path.Combine(workDir, $"{browserName}-{profileName}-History");
        var label = $"{browserName}/{profileName} History";
        var connection = await CopyAndOpenAsync(copier, sourcePath, copyPath, label, acc, cancellationToken).ConfigureAwait(false);
        if (connection is null)
        {
            return;
        }

        try
        {
            try
            {
                await using var countCmd = connection.CreateCommand();
                countCmd.CommandText = "SELECT COUNT(*) FROM urls";
                acc.HistoryTotalCount += Convert.ToInt32(await countCmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false));

                await using var historyCmd = connection.CreateCommand();
                historyCmd.CommandText = $"SELECT url, title, last_visit_time, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT {HistoryLimitPerProfile}";
                await using var reader = await historyCmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    var url = reader.GetString(0);
                    var title = reader.IsDBNull(1) ? null : reader.GetString(1);
                    var lastVisit = reader.IsDBNull(2) ? 0 : reader.GetInt64(2);
                    var visitCount = reader.IsDBNull(3) ? 0 : reader.GetInt32(3);
                    acc.History.Add(new BrowserHistoryEntry(browserName, profileName, url, title, BrowserTimeConversion.ChromeTimeToDateTimeOffset(lastVisit), visitCount));
                }
            }
            catch (Exception ex)
            {
                acc.FieldErrors.Add($"{label} (urls): {ex.Message}");
            }

            try
            {
                await using var downloadsCountCmd = connection.CreateCommand();
                downloadsCountCmd.CommandText = "SELECT COUNT(*) FROM downloads";
                acc.DownloadsTotalCount += Convert.ToInt32(await downloadsCountCmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false));

                await using var downloadsCmd = connection.CreateCommand();
                downloadsCmd.CommandText = $"SELECT target_path, tab_url, start_time, received_bytes FROM downloads ORDER BY start_time DESC LIMIT {DownloadsLimitPerProfile}";
                await using var reader = await downloadsCmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    var targetPath = reader.IsDBNull(0) ? null : reader.GetString(0);
                    var url = reader.IsDBNull(1) ? null : reader.GetString(1);
                    var startTime = reader.IsDBNull(2) ? 0 : reader.GetInt64(2);
                    var receivedBytes = reader.IsDBNull(3) ? (long?)null : reader.GetInt64(3);
                    acc.Downloads.Add(new BrowserDownloadEntry(browserName, profileName, targetPath, url, BrowserTimeConversion.ChromeTimeToDateTimeOffset(startTime), receivedBytes));
                }
            }
            catch (Exception ex)
            {
                acc.FieldErrors.Add($"{label} (downloads): {ex.Message}");
            }
        }
        finally
        {
            await connection.CloseAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
            TryDeleteSqliteFiles(copyPath);
        }
    }

    private static async Task CollectChromiumCookiesAsync(
        Accumulator acc, SqliteConsistentCopier copier, string browserName, string profileName, string profileDir, string workDir, CancellationToken cancellationToken)
    {
        var sourcePath = new[] { Path.Combine(profileDir, "Network", "Cookies"), Path.Combine(profileDir, "Cookies") }
            .FirstOrDefault(File.Exists);
        if (sourcePath is null)
        {
            return;
        }

        var copyPath = Path.Combine(workDir, $"{browserName}-{profileName}-Cookies");
        var label = $"{browserName}/{profileName} Cookies";
        var connection = await CopyAndOpenAsync(copier, sourcePath, copyPath, label, acc, cancellationToken).ConfigureAwait(false);
        if (connection is null)
        {
            return;
        }

        try
        {
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "SELECT host_key, COUNT(*) FROM cookies GROUP BY host_key ORDER BY COUNT(*) DESC";
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                acc.CookieDomains.Add(new BrowserCookieDomainSummary(browserName, profileName, reader.GetString(0), reader.GetInt32(1)));
            }
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add($"{label}: {ex.Message}");
        }
        finally
        {
            await connection.CloseAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
            TryDeleteSqliteFiles(copyPath);
        }
    }

    private static async Task CollectChromiumPasswordsAsync(
        Accumulator acc, SqliteConsistentCopier copier, string browserName, string profileName, string profileDir, string workDir,
        byte[]? masterKey, CancellationToken cancellationToken)
    {
        var sourcePath = Path.Combine(profileDir, "Login Data");
        if (!File.Exists(sourcePath))
        {
            return;
        }

        var copyPath = Path.Combine(workDir, $"{browserName}-{profileName}-LoginData");
        var label = $"{browserName}/{profileName} Login Data";
        var connection = await CopyAndOpenAsync(copier, sourcePath, copyPath, label, acc, cancellationToken).ConfigureAwait(false);
        if (connection is null)
        {
            return;
        }

        var savedCount = 0;
        var decryptedCount = 0;
        var appBoundCount = 0;

        try
        {
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "SELECT origin_url, username_value, password_value FROM logins";
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                savedCount++;
                var originUrl = reader.IsDBNull(0) ? "" : reader.GetString(0);
                var username = reader.IsDBNull(1) ? "" : reader.GetString(1);

                if (reader.IsDBNull(2))
                {
                    continue;
                }

                var passwordBlob = (byte[])reader[2];
                if (ChromiumPasswordDecryptor.IsAppBoundEncryption(passwordBlob))
                {
                    // Tudatos, dokumentált scope-korlát (ChromiumPasswordDecryptor.cs) -
                    // nem hiba, csak nem támogatott séma ebben a WFR verzióban.
                    appBoundCount++;
                    continue;
                }

                var decrypted = ChromiumPasswordDecryptor.TryDecryptPassword(passwordBlob, masterKey);
                if (decrypted is not null)
                {
                    decryptedCount++;
                    acc.SensitiveFindings.Add(new SensitiveFinding(
                        Loc.T($"{browserName} mentett jelszó", $"{browserName} saved password"), $"URL: {originUrl}", Loc.T($"Felhasználónév: {username}", $"Username: {username}"), decrypted));
                }
            }
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add($"{label}: {ex.Message}");
        }
        finally
        {
            await connection.CloseAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
            TryDeleteSqliteFiles(copyPath);
        }

        if (savedCount > 0)
        {
            var otherFailedCount = savedCount - decryptedCount - appBoundCount;
            var noteParts = new List<string>();
            if (appBoundCount > 0)
            {
                noteParts.Add(Loc.T($"{appBoundCount} db újabb Chrome/Edge \"App-Bound Encryption\" (v20) sémával titkosítva - ez a WFR jelen verziójában nem támogatott visszafejtési mechanizmus.", $"{appBoundCount} encrypted with the newer Chrome/Edge \"App-Bound Encryption\" (v20) scheme - this WFR version does not support decrypting it."));
            }
            if (otherFailedCount > 0)
            {
                noteParts.Add(Loc.T($"{otherFailedCount} db egyéb ok miatt nem volt visszafejthető.", $"{otherFailedCount} could not be decrypted for other reasons."));
            }

            acc.PasswordSummaries.Add(new BrowserPasswordSummary(
                browserName, profileName, savedCount, decryptedCount,
                noteParts.Count == 0 ? null : string.Join(" ", noteParts)));
        }
    }

    // --- Firefox -----------------------------------------------------------------------------

    private static async Task CollectFirefoxAsync(
        Accumulator acc, SqliteConsistentCopier copier, string roamingAppData, string workDir, CancellationToken cancellationToken)
    {
        var profilesRoot = Path.Combine(roamingAppData, "Mozilla", "Firefox", "Profiles");
        if (!Directory.Exists(profilesRoot))
        {
            return;
        }

        IEnumerable<string> profileDirs;
        try
        {
            profileDirs = Directory.EnumerateDirectories(profilesRoot).ToList();
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add(Loc.T($"Firefox profilok listázása: {ex.Message}", $"Listing Firefox profiles: {ex.Message}"));
            return;
        }

        foreach (var profileDir in profileDirs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var profileName = Path.GetFileName(profileDir);
            acc.Profiles.Add(new BrowserProfileInfo("Firefox", profileName, profileDir));

            await CollectFirefoxHistoryAsync(acc, copier, profileName, profileDir, workDir, cancellationToken).ConfigureAwait(false);
            await CollectFirefoxCookiesAsync(acc, copier, profileName, profileDir, workDir, cancellationToken).ConfigureAwait(false);
            await CollectFirefoxPasswordsAsync(acc, copier, profileName, profileDir, workDir, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task CollectFirefoxHistoryAsync(
        Accumulator acc, SqliteConsistentCopier copier, string profileName, string profileDir, string workDir, CancellationToken cancellationToken)
    {
        var sourcePath = Path.Combine(profileDir, "places.sqlite");
        if (!File.Exists(sourcePath))
        {
            return;
        }

        var copyPath = Path.Combine(workDir, $"Firefox-{profileName}-places");
        var label = $"Firefox/{profileName} places.sqlite";
        var connection = await CopyAndOpenAsync(copier, sourcePath, copyPath, label, acc, cancellationToken).ConfigureAwait(false);
        if (connection is null)
        {
            return;
        }

        try
        {
            await using var countCmd = connection.CreateCommand();
            countCmd.CommandText = "SELECT COUNT(*) FROM moz_places WHERE visit_count > 0";
            acc.HistoryTotalCount += Convert.ToInt32(await countCmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false));

            await using var cmd = connection.CreateCommand();
            cmd.CommandText = $"SELECT url, title, last_visit_date, visit_count FROM moz_places WHERE visit_count > 0 ORDER BY last_visit_date DESC LIMIT {HistoryLimitPerProfile}";
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                var url = reader.GetString(0);
                var title = reader.IsDBNull(1) ? null : reader.GetString(1);
                var lastVisit = reader.IsDBNull(2) ? 0 : reader.GetInt64(2);
                var visitCount = reader.IsDBNull(3) ? 0 : reader.GetInt32(3);
                acc.History.Add(new BrowserHistoryEntry("Firefox", profileName, url, title, BrowserTimeConversion.FirefoxTimeToDateTimeOffset(lastVisit), visitCount));
            }
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add($"{label}: {ex.Message}");
        }
        finally
        {
            await connection.CloseAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
            TryDeleteSqliteFiles(copyPath);
        }
    }

    private static async Task CollectFirefoxCookiesAsync(
        Accumulator acc, SqliteConsistentCopier copier, string profileName, string profileDir, string workDir, CancellationToken cancellationToken)
    {
        var sourcePath = Path.Combine(profileDir, "cookies.sqlite");
        if (!File.Exists(sourcePath))
        {
            return;
        }

        var copyPath = Path.Combine(workDir, $"Firefox-{profileName}-cookies");
        var label = $"Firefox/{profileName} cookies.sqlite";
        var connection = await CopyAndOpenAsync(copier, sourcePath, copyPath, label, acc, cancellationToken).ConfigureAwait(false);
        if (connection is null)
        {
            return;
        }

        try
        {
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = "SELECT host, COUNT(*) FROM moz_cookies GROUP BY host ORDER BY COUNT(*) DESC";
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                acc.CookieDomains.Add(new BrowserCookieDomainSummary("Firefox", profileName, reader.GetString(0), reader.GetInt32(1)));
            }
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add($"{label}: {ex.Message}");
        }
        finally
        {
            await connection.CloseAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
            TryDeleteSqliteFiles(copyPath);
        }
    }

    /// <summary>
    /// Firefox mentett jelszavak valódi visszafejtése (v4.11, projektgazdai kérésre - a korábbi
    /// v3.5-ös "nem támogatott" scope-korlát feloldása). A Firefox NSS ("Software Security
    /// Device") formátuma eltér a Chrome/Edge DPAPI-jától - lásd <see cref="FirefoxPasswordDecryptor"/>
    /// a pontos algoritmusért és a validálási korlát dokumentálásáért (nem volt elérhető valódi
    /// Firefox-profil a teszteléshez, önellenőrző szintetikus fixture-rel validálva).
    /// </summary>
    private static async Task CollectFirefoxPasswordsAsync(
        Accumulator acc, SqliteConsistentCopier copier, string profileName, string profileDir, string workDir, CancellationToken cancellationToken)
    {
        var loginsPath = Path.Combine(profileDir, "logins.json");
        var key4Path = Path.Combine(profileDir, "key4.db");
        if (!File.Exists(loginsPath))
        {
            return;
        }

        List<(string EncryptedUsername, string EncryptedPassword, string Hostname)> logins;
        try
        {
            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(loginsPath, cancellationToken).ConfigureAwait(false));
            logins = doc.RootElement.TryGetProperty("logins", out var loginsArray) && loginsArray.ValueKind == JsonValueKind.Array
                ? loginsArray.EnumerateArray()
                    .Select(e => (
                        e.TryGetProperty("encryptedUsername", out var u) ? u.GetString() ?? "" : "",
                        e.TryGetProperty("encryptedPassword", out var p) ? p.GetString() ?? "" : "",
                        e.TryGetProperty("hostname", out var h) ? h.GetString() ?? "" : ""))
                    .ToList()
                : [];
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add($"Firefox/{profileName} logins.json: {ex.Message}");
            return;
        }

        if (logins.Count == 0)
        {
            return;
        }

        if (!File.Exists(key4Path))
        {
            acc.PasswordSummaries.Add(new BrowserPasswordSummary(
                "Firefox", profileName, logins.Count, 0, Loc.T("key4.db nem található - a jelszavak nem fejthetők vissza.", "key4.db not found - passwords cannot be decrypted.")));
            return;
        }

        var masterKey = await TryGetFirefoxMasterKeyAsync(acc, copier, profileName, key4Path, workDir, cancellationToken).ConfigureAwait(false);
        if (masterKey is null)
        {
            // Az ok (pl. primér jelszóval védett profil) már bekerült a FieldErrors-ba
            // a TryGetFirefoxMasterKeyAsync-ban - itt csak a darabszámot jelezzük.
            acc.PasswordSummaries.Add(new BrowserPasswordSummary(
                "Firefox", profileName, logins.Count, 0, Loc.T("A mesterkulcs kinyerése sikertelen - lásd a Megfigyelés mezőt.", "Extracting the master key failed - see the Observation field.")));
            return;
        }

        var decryptedCount = 0;
        foreach (var (encryptedUsername, encryptedPassword, hostname) in logins)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var username = FirefoxPasswordDecryptor.TryDecryptLoginField(masterKey, encryptedUsername);
            var password = FirefoxPasswordDecryptor.TryDecryptLoginField(masterKey, encryptedPassword);
            if (password is null)
            {
                continue;
            }

            decryptedCount++;
            acc.SensitiveFindings.Add(new SensitiveFinding(
                Loc.T("Firefox mentett jelszó", "Firefox saved password"), $"URL: {hostname}", Loc.T($"Felhasználónév: {username ?? "(ismeretlen)"}", $"Username: {username ?? Loc.T("(ismeretlen)", "(unknown)")}"), password));
        }

        var failedCount = logins.Count - decryptedCount;
        acc.PasswordSummaries.Add(new BrowserPasswordSummary(
            "Firefox", profileName, logins.Count, decryptedCount,
            failedCount > 0 ? Loc.T($"{failedCount} db bejegyzés nem volt visszafejthető.", $"{failedCount} entries could not be decrypted.") : null));
    }

    /// <summary>
    /// A key4.db SQLite adatbázisból kinyeri a globalSalt-ot és a két szükséges ASN.1 blobot
    /// (metadata.item2, nssPrivate.a11), majd a <see cref="FirefoxPasswordDecryptor"/>-ral
    /// levezeti a végleges kulcsot. A key4.db is lehet zárolt (futó Firefox mellett), ezért
    /// ugyanazt a konzisztens másolási technikát használja, mint a többi böngésző-adatbázis.
    /// </summary>
    private static async Task<byte[]?> TryGetFirefoxMasterKeyAsync(
        Accumulator acc, SqliteConsistentCopier copier, string profileName, string key4Path, string workDir, CancellationToken cancellationToken)
    {
        var copyPath = Path.Combine(workDir, $"Firefox-{profileName}-key4");
        var label = $"Firefox/{profileName} key4.db";
        var connection = await CopyAndOpenAsync(copier, key4Path, copyPath, label, acc, cancellationToken).ConfigureAwait(false);
        if (connection is null)
        {
            return null;
        }

        try
        {
            byte[]? globalSalt = null;
            byte[]? metadataItem2 = null;
            await using (var cmd = connection.CreateCommand())
            {
                cmd.CommandText = "SELECT item1, item2 FROM metadata WHERE id = 'password'";
                await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                if (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    globalSalt = (byte[])reader[0];
                    metadataItem2 = (byte[])reader[1];
                }
            }

            if (globalSalt is null || metadataItem2 is null)
            {
                acc.FieldErrors.Add(Loc.T($"{label}: nem található 'password' metaadat-bejegyzés.", $"{label}: no 'password' metadata entry found."));
                return null;
            }

            byte[]? nssPrivateA11 = null;
            await using (var cmd = connection.CreateCommand())
            {
                cmd.CommandText = "SELECT a11, a102 FROM nssPrivate";
                await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (reader.IsDBNull(0) || reader.IsDBNull(1))
                    {
                        continue;
                    }
                    var a11 = (byte[])reader[0];
                    var a102 = (byte[])reader[1];
                    if (FirefoxPasswordDecryptor.IsMasterKeyId(a102))
                    {
                        nssPrivateA11 = a11;
                        break;
                    }
                }
            }

            if (nssPrivateA11 is null)
            {
                acc.FieldErrors.Add(Loc.T($"{label}: nem található a mesterkulcs bejegyzés (nssPrivate) - lehet, hogy sosem lett jelszó mentve.", $"{label}: master key entry (nssPrivate) not found - possibly no password was ever saved."));
                return null;
            }

            var result = FirefoxPasswordDecryptor.TryGetMasterKey(globalSalt, metadataItem2, nssPrivateA11);
            if (result.Key is null)
            {
                acc.FieldErrors.Add($"{label}: {result.FailureReason}");
                return null;
            }

            return result.Key;
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add($"{label}: {ex.Message}");
            return null;
        }
        finally
        {
            await connection.CloseAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
            TryDeleteSqliteFiles(copyPath);
        }
    }

    // --- Tartalék felismerés a telepített alkalmazáslistából --------------------------------

    /// <summary>
    /// A fent felsorolt Chromium-forkokon és a Firefoxon kívül számos más böngésző is létezik
    /// (Tor Browser, Yandex, UC Browser stb.) - ezekhez nincs profil-szintű kinyerés, de a
    /// minimum elvárás, hogy a WFR legalább a telepítés tényét jelezze a nyilvántartásból.
    /// </summary>
    private static readonly string[] BrowserNameKeywords =
    [
        "Chrome", "Edge", "Firefox", "Brave", "Vivaldi", "Opera",
        "Chromium", "Tor Browser", "Yandex", "UC Browser", "Maxthon",
        "SeaMonkey", "Waterfox", "Pale Moon", "Safari", "Avast Secure Browser",
        "AVG Secure Browser", "Comodo Dragon", "Epic Privacy Browser", "Sleipnir",
        "Torch Browser", "Slimjet", "CocCoc", "360 Browser", "QQ Browser", "Baidu Browser",
    ];

    private static void DetectOtherBrowsersFromInstalledApps(Accumulator acc, CancellationToken cancellationToken)
    {
        List<InstalledAppInfo> installedApps;
        try
        {
            var installedAppsFieldErrors = new List<string>();
            installedApps = InstalledAppsEnumerator.EnumerateAll(installedAppsFieldErrors, cancellationToken);
            acc.FieldErrors.AddRange(installedAppsFieldErrors.Select(e => Loc.T($"Telepített böngészők keresése: {e}", $"Searching installed browsers: {e}")));
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add(Loc.T($"Telepített böngészők keresése: {ex.Message}", $"Searching installed browsers: {ex.Message}"));
            return;
        }

        var coveredBrowserNames = acc.Profiles.Select(p => p.BrowserName).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var app in installedApps)
        {
            var matchedKeyword = BrowserNameKeywords.FirstOrDefault(
                keyword => AppNameKeywordMatcher.LooksLikeActualApp(app.DisplayName, keyword));
            if (matchedKeyword is null || coveredBrowserNames.Contains(matchedKeyword))
            {
                continue;
            }

            acc.OtherDetectedBrowsers.Add(app.DisplayName);
        }
    }

    // --- Közös segédek ------------------------------------------------------------------------

    private static async Task<SqliteConnection?> CopyAndOpenAsync(
        SqliteConsistentCopier copier, string sourcePath, string copyPath, string label, Accumulator acc, CancellationToken cancellationToken)
    {
        var copyResult = await copier.CopyAsync(sourcePath, copyPath, cancellationToken).ConfigureAwait(false);
        if (copyResult.Method == SqliteCopyMethod.Sikertelen)
        {
            acc.FieldErrors.Add(Loc.T($"{label} másolása sikertelen: {copyResult.ErrorMessage}", $"Copying {label} failed: {copyResult.ErrorMessage}"));
            return null;
        }

        if (copyResult.IsPossiblyInconsistent)
        {
            acc.FieldErrors.Add(Loc.T($"{label}: lehetségesen inkonzisztens olvasat (tartalék fájlmásolás történt, nem az Online Backup API-val).", $"{label}: possibly inconsistent read (fallback file copy was used instead of the Online Backup API)."));
        }

        try
        {
            var connection = new SqliteConnection(SqliteConsistentCopier.BuildImmutableReadOnlyConnectionString(copyPath));
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch (Exception ex)
        {
            acc.FieldErrors.Add(Loc.T($"{label} megnyitása sikertelen: {ex.Message}", $"Opening {label} failed: {ex.Message}"));
            TryDeleteSqliteFiles(copyPath);
            return null;
        }
    }

    private static void TryDeleteSqliteFiles(string basePath)
    {
        foreach (var suffix in new[] { "", "-wal", "-shm", "-journal" })
        {
            try
            {
                var path = basePath + suffix;
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch
            {
                // Ideiglenes munkafájl - nem kritikus, ha az azonnali törlés nem sikerül.
            }
        }
    }


    private sealed class Accumulator
    {
        public List<BrowserProfileInfo> Profiles { get; } = [];
        public List<BrowserHistoryEntry> History { get; } = [];
        public int HistoryTotalCount;
        public List<BrowserDownloadEntry> Downloads { get; } = [];
        public int DownloadsTotalCount;
        public List<BrowserCookieDomainSummary> CookieDomains { get; } = [];
        public List<BrowserPasswordSummary> PasswordSummaries { get; } = [];
        public List<string> OtherDetectedBrowsers { get; } = [];
        public List<SensitiveFinding> SensitiveFindings { get; } = [];
        public List<string> FieldErrors { get; } = [];
    }
}

