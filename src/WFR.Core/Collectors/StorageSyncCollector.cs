using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Win32;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Tárolás/szinkron" sor. A böngésző-/kommunikáció-gyűjtőknél
/// bevált mintát követi: néhány jól dokumentált forrásra (mappázott hálózati meghajtók,
/// "Map Network Drive" előzmény, OneDrive/Dropbox saját fiók-nyilvántartása) tényleges
/// kinyerés, minden más felhőtárhely-kliensre (Google Drive, Box, MEGA stb.) tartalék
/// felismerés a telepítési nyilvántartásból.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class StorageSyncCollector : ICollector
{
    // "OneDrive"/"Dropbox" is szerepel itt - ha a saját, mélyebb kinyerésük (regisztrys fiók/
    // info.json) nem talál aktív fiókot (pl. telepítve van, de nincs bejelentkezve), legalább
    // a telepítés ténye így nem vész el, ugyanazt az elvet követve, mint a többi 0.2-es modul.
    private static readonly string[] CloudStorageClientKeywords =
    [
        "OneDrive", "Dropbox", "Google Drive", "Box", "MEGA", "pCloud", "Sync.com", "Nextcloud",
        "ownCloud", "Yandex.Disk", "Mail.ru Cloud", "iCloud", "Amazon Drive", "IDrive",
        "Resilio Sync", "SugarSync", "Backblaze", "Carbonite", "Egnyte", "Citrix Files", "Icedrive",
    ];

    public string ModuleName => Loc.T("Tárolás/szinkron", "Storage/sync");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();

        var mappedDrives = CollectMappedNetworkDrives(fieldErrors);
        var mruHistory = CollectNetworkDriveMruHistory(fieldErrors);
        var cloudAccounts = new List<CloudStorageAccountInfo>();
        CollectOneDriveAccounts(cloudAccounts, fieldErrors);
        CollectDropboxAccounts(cloudAccounts, fieldErrors);

        // Csak azokra a szolgáltatásokra fusson a tartalék jelenlét-felismerés, amikhez a fenti
        // mély kinyerés nem adott találatot - elkerülve a duplikált megjelenítést.
        var coveredServicePrefixes = cloudAccounts
            .Select(a => a.ServiceName.Split(' ')[0])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var detectedClients = DetectOtherCloudStorageClients(coveredServicePrefixes, fieldErrors, cancellationToken);

        var data = new StorageSyncData(mappedDrives, mruHistory, cloudAccounts, detectedClients, fieldErrors);
        var findingCount = mappedDrives.Count + mruHistory.Count + cloudAccounts.Count + detectedClients.Count;

        var status = fieldErrors.Count > 0 && findingCount == 0
            ? ModuleStatus.Hiba
            : (findingCount > 0 ? ModuleStatus.SikerTalalattal : ModuleStatus.SikerTalalatNelkul);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: Loc.T("Registry (Network, Map Network Drive MRU, OneDrive Accounts) + Dropbox info.json + telepítési nyilvántartás", "Registry (Network, Map Network Drive MRU, OneDrive Accounts) + Dropbox info.json + installed programs"),
            Observation: fieldErrors.Count == 0 ? null : string.Join("; ", fieldErrors),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó hálózati/felhő fiókadataihoz admin szükséges", "admin rights required for other users' network/cloud account data"),
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }

    /// <summary>Jelenleg ténylegesen mappázott hálózati meghajtók - ez a legerősebb, "élő" NAS-nyom.</summary>
    private static List<MappedNetworkDriveInfo> CollectMappedNetworkDrives(List<string> fieldErrors)
    {
        var result = new List<MappedNetworkDriveInfo>();
        try
        {
            using var networkKey = Registry.CurrentUser.OpenSubKey("Network");
            if (networkKey is null)
            {
                return result;
            }

            foreach (var driveLetter in networkKey.GetSubKeyNames())
            {
                using var driveKey = networkKey.OpenSubKey(driveLetter);
                var remotePath = driveKey?.GetValue("RemotePath") as string;
                if (string.IsNullOrEmpty(remotePath))
                {
                    continue;
                }

                var userName = driveKey?.GetValue("UserName") as string;
                result.Add(new MappedNetworkDriveInfo(driveLetter, remotePath, userName));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Mappázott hálózati meghajtók: {ex.Message}", $"Mapped network drives: {ex.Message}"));
        }

        return result;
    }

    /// <summary>
    /// A "Hálózati meghajtó csatlakoztatása" párbeszédablakba korábban kézzel beírt UNC
    /// útvonalak előzménye - ez akkor is NAS-nyom, ha a meghajtó már nincs csatlakoztatva.
    /// </summary>
    private static List<string> CollectNetworkDriveMruHistory(List<string> fieldErrors)
    {
        var result = new List<string>();
        try
        {
            using var mruKey = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Explorer\Map Network Drive MRU");
            if (mruKey is null)
            {
                return result;
            }

            foreach (var valueName in mruKey.GetValueNames())
            {
                if (valueName.Equals("MRUList", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (mruKey.GetValue(valueName) is string path && !string.IsNullOrWhiteSpace(path))
                {
                    result.Add(path);
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"Map Network Drive MRU: {ex.Message}");
        }

        return result;
    }

    private static void CollectOneDriveAccounts(List<CloudStorageAccountInfo> accounts, List<string> fieldErrors)
    {
        try
        {
            using var accountsKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\OneDrive\Accounts");
            if (accountsKey is null)
            {
                return;
            }

            foreach (var accountName in accountsKey.GetSubKeyNames())
            {
                using var accountKey = accountsKey.OpenSubKey(accountName);
                var email = accountKey?.GetValue("UserEmail") as string;
                var folder = accountKey?.GetValue("UserFolder") as string;
                if (email is null && folder is null)
                {
                    continue;
                }

                accounts.Add(new CloudStorageAccountInfo($"OneDrive ({accountName})", email, folder));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"OneDrive fiókok: {ex.Message}", $"OneDrive accounts: {ex.Message}"));
        }
    }

    private static void CollectDropboxAccounts(List<CloudStorageAccountInfo> accounts, List<string> fieldErrors)
    {
        try
        {
            var infoPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Dropbox", "info.json");
            if (!File.Exists(infoPath))
            {
                return;
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(infoPath));
            foreach (var property in doc.RootElement.EnumerateObject())
            {
                var syncFolder = property.Value.TryGetProperty("path", out var pathEl) ? pathEl.GetString() : null;
                accounts.Add(new CloudStorageAccountInfo($"Dropbox ({property.Name})", null, syncFolder));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Dropbox fiókok: {ex.Message}", $"Dropbox accounts: {ex.Message}"));
        }
    }

    private static List<string> DetectOtherCloudStorageClients(
        HashSet<string> coveredServicePrefixes, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var result = new List<string>();
        try
        {
            var installedApps = InstalledAppsEnumerator.EnumerateAll(fieldErrors, cancellationToken);
            foreach (var app in installedApps)
            {
                var matchedKeyword = CloudStorageClientKeywords.FirstOrDefault(
                    k => AppNameKeywordMatcher.LooksLikeActualApp(app.DisplayName, k));
                if (matchedKeyword is not null && !coveredServicePrefixes.Contains(matchedKeyword))
                {
                    result.Add(app.DisplayName);
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add(Loc.T($"Felhőtárhely-kliensek keresése: {ex.Message}", $"Searching cloud storage clients: {ex.Message}"));
        }

        return result;
    }
}
