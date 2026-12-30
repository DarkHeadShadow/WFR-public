using System.Runtime.Versioning;
using Microsoft.Data.Sqlite;
using WFR.Core.Sqlite;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Megosztott böngésző-előzmény domain-keresés. Először a <see cref="CommunicationCollector"/>
/// webes levelezés felismeréséhez készült (2026.09.20), majd a Crypto &amp; Wallet Triage
/// tőzsde-/blokklánc-előzmény keresése (4.2 fejezet) is erre épül - mindkettő ugyanazt a
/// technikát igényli: adott gazdanevek látogatásának összesítése az összes böngésző-profil
/// előzményéből, az Online Backup API-val konzisztensen másolva (5. fejezet).
/// </summary>
[SupportedOSPlatform("windows")]
internal static class BrowserHistoryDomainScanner
{
    internal sealed record DomainVisit(string BrowserName, string ProfileName, string Domain, int VisitCount, DateTimeOffset? LastVisitUtc);

    internal static async Task<List<DomainVisit>> ScanAsync(
        IReadOnlyList<string> targetHosts, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var result = new List<DomainVisit>();
        if (targetHosts.Count == 0)
        {
            return result;
        }

        var profiles = BrowserProfileLocator.FindAllProfiles(fieldErrors, cancellationToken);
        if (profiles.Count == 0)
        {
            return result;
        }

        var workDir = ScratchDirectory.Create("wfr-domainscan");
        var copier = new SqliteConsistentCopier();

        try
        {
            foreach (var profile in profiles)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var historyFileName = profile.IsFirefox ? "places.sqlite" : "History";
                var sourcePath = Path.Combine(profile.ProfileDir, historyFileName);
                if (!File.Exists(sourcePath))
                {
                    continue;
                }

                var copyPath = Path.Combine(workDir, $"{profile.BrowserName}-{profile.ProfileName}-{historyFileName}");
                var copyResult = await copier.CopyAsync(sourcePath, copyPath, cancellationToken).ConfigureAwait(false);
                if (copyResult.Method == SqliteCopyMethod.Sikertelen)
                {
                    // Nem kritikus - a Böngészők modul (5. fejezet) már jelezte ugyanezt a
                    // zárolási/hozzáférési problémát a saját szekciójában, itt nem duplikáljuk.
                    continue;
                }

                try
                {
                    var connectionString = SqliteConsistentCopier.BuildImmutableReadOnlyConnectionString(copyPath);
                    await using var connection = new SqliteConnection(connectionString);
                    await connection.OpenAsync(cancellationToken).ConfigureAwait(false);

                    await using var cmd = connection.CreateCommand();
                    cmd.CommandText = profile.IsFirefox
                        ? "SELECT url, last_visit_date, visit_count FROM moz_places WHERE visit_count > 0"
                        : "SELECT url, last_visit_time, visit_count FROM urls";
                    await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);

                    var perDomain = new Dictionary<string, (int VisitCount, DateTimeOffset? LastVisit)>(StringComparer.OrdinalIgnoreCase);
                    while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        var url = reader.GetString(0);
                        var rawTime = reader.IsDBNull(1) ? 0 : reader.GetInt64(1);
                        var visitCount = reader.IsDBNull(2) ? 0 : reader.GetInt32(2);

                        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
                        {
                            continue;
                        }

                        var matchedHost = targetHosts.FirstOrDefault(h =>
                            uri.Host.Equals(h, StringComparison.OrdinalIgnoreCase) ||
                            uri.Host.EndsWith("." + h, StringComparison.OrdinalIgnoreCase));
                        if (matchedHost is null)
                        {
                            continue;
                        }

                        var lastVisit = profile.IsFirefox
                            ? BrowserTimeConversion.FirefoxTimeToDateTimeOffset(rawTime)
                            : BrowserTimeConversion.ChromeTimeToDateTimeOffset(rawTime);

                        if (perDomain.TryGetValue(matchedHost, out var existing))
                        {
                            var newLastVisit = existing.LastVisit is null || (lastVisit is not null && lastVisit > existing.LastVisit)
                                ? lastVisit : existing.LastVisit;
                            perDomain[matchedHost] = (existing.VisitCount + visitCount, newLastVisit);
                        }
                        else
                        {
                            perDomain[matchedHost] = (visitCount, lastVisit);
                        }
                    }

                    foreach (var (domain, agg) in perDomain)
                    {
                        result.Add(new DomainVisit(profile.BrowserName, profile.ProfileName, domain, agg.VisitCount, agg.LastVisit));
                    }
                }
                catch (Exception ex)
                {
                    fieldErrors.Add(Loc.T($"{profile.BrowserName}/{profile.ProfileName} {historyFileName} (domain-kereséshez): {ex.Message}", $"{profile.BrowserName}/{profile.ProfileName} {historyFileName} (domain search): {ex.Message}"));
                }
                finally
                {
                    foreach (var suffix in new[] { "", "-wal", "-shm", "-journal" })
                    {
                        try
                        {
                            var p = copyPath + suffix;
                            if (File.Exists(p))
                            {
                                File.Delete(p);
                            }
                        }
                        catch
                        {
                            // Ideiglenes munkafájl - nem kritikus.
                        }
                    }
                }
            }
        }
        finally
        {
            try { Directory.Delete(workDir, recursive: true); } catch { /* ideiglenes munkakönyvtár, nem kritikus */ }
        }

        return result;
    }
}
