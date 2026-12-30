using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "USB és friss használat" sor. Jogosultsági mátrix: saját profil
/// Recent/lomtár normál joggal olvasható; más felhasználóé admin nélkül nem érhető el - ezt a
/// 0.1/0.2 nem is kísérli meg (csak a jelenlegi felhasználó profilját nézi, ezt jelzi is).
/// Az USB-eszköz registry bejegyzések gépszintűek, nem felhasználóhoz kötöttek.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class UsbAndRecentUseCollector : ICollector
{
    public string ModuleName => Loc.T("USB és friss használat", "USB and recent activity");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();

        var usbDevices = CollectUsbDevices(fieldErrors, cancellationToken);
        var recentItems = CollectRecentItems(fieldErrors, cancellationToken);
        var recycleBinItems = CollectRecycleBinItems(fieldErrors, cancellationToken);

        var data = new UsbAndRecentUseData(usbDevices, recentItems, recycleBinItems, fieldErrors);
        var findingCount = usbDevices.Count + recentItems.Count + recycleBinItems.Count;

        var status = fieldErrors.Count > 0 && findingCount == 0
            ? ModuleStatus.Hiba
            : findingCount == 0
                ? ModuleStatus.SikerTalalatNelkul
                : (fieldErrors.Count > 0 ? ModuleStatus.Reszleges : ModuleStatus.SikerTalalattal);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: "Registry (SYSTEM\\CurrentControlSet\\Enum\\USBSTOR), %APPDATA%\\...\\Recent, $Recycle.Bin",
            Observation: Loc.T("Csak a jelenlegi felhasználó Recent/lomtár adatai; más felhasználóé admin nélkül nem elérhető.", "Only the current user's Recent/Recycle Bin data; other users' data is not accessible without admin rights.")
                + (fieldErrors.Count > 0 ? " " + string.Join("; ", fieldErrors) : ""),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó Recent/lomtár adataihoz admin szükséges", "admin rights required for other users' Recent/Recycle Bin data"),
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }

    // --- USB-eszköz előzmények ------------------------------------------------------------

    private static List<UsbDeviceInfo> CollectUsbDevices(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var devices = new List<UsbDeviceInfo>();
        try
        {
            using var usbStorKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if (usbStorKey is null)
            {
                return devices;
            }

            foreach (var deviceTypeName in usbStorKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var deviceTypeKey = usbStorKey.OpenSubKey(deviceTypeName);
                if (deviceTypeKey is null)
                {
                    continue;
                }

                var (vendor, product) = ParseVendorProduct(deviceTypeName);

                foreach (var instanceId in deviceTypeKey.GetSubKeyNames())
                {
                    using var instanceKey = deviceTypeKey.OpenSubKey(instanceId);
                    if (instanceKey is null)
                    {
                        continue;
                    }

                    var friendlyName = instanceKey.GetValue("FriendlyName") as string;
                    var serial = instanceId.Contains('&') ? instanceId[..instanceId.IndexOf('&')] : instanceId;
                    var lastWrite = RegistryKeyTimeHelper.TryGetLastWriteTimeUtc(instanceKey);

                    devices.Add(new UsbDeviceInfo(instanceId, friendlyName, vendor, product, serial, lastWrite));
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"USBSTOR registry: {ex.Message}");
        }

        return devices;
    }

    private static (string? Vendor, string? Product) ParseVendorProduct(string deviceTypeName)
    {
        // Séma: "Disk&Ven_<gyártó>&Prod_<termék>&Rev_<verzió>" - nem lokalizált, fix mezőnevek.
        string? vendor = null;
        string? product = null;
        foreach (var part in deviceTypeName.Split('&'))
        {
            if (part.StartsWith("Ven_", StringComparison.OrdinalIgnoreCase))
            {
                vendor = part["Ven_".Length..];
            }
            else if (part.StartsWith("Prod_", StringComparison.OrdinalIgnoreCase))
            {
                product = part["Prod_".Length..];
            }
        }
        return (vendor, product);
    }

    // --- Recent/LNK alapadatok --------------------------------------------------------------

    private static List<RecentItemInfo> CollectRecentItems(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var items = new List<RecentItemInfo>();
        try
        {
            var recentFolder = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Microsoft", "Windows", "Recent");

            if (!Directory.Exists(recentFolder))
            {
                return items;
            }

            foreach (var lnkPath in Directory.EnumerateFiles(recentFolder, "*.lnk"))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var info = new FileInfo(lnkPath);
                items.Add(new RecentItemInfo(
                    Path.GetFileNameWithoutExtension(lnkPath),
                    info.LastWriteTimeUtc,
                    info.CreationTimeUtc,
                    info.Length));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"Recent mappa: {ex.Message}");
        }

        return items;
    }

    // --- Lomtár metaadatai ------------------------------------------------------------------

    private static List<RecycleBinItemInfo> CollectRecycleBinItems(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var items = new List<RecycleBinItemInfo>();
        var currentUserSid = WindowsIdentity.GetCurrent().User?.Value;
        if (currentUserSid is null)
        {
            return items;
        }

        foreach (var drive in DriveInfo.GetDrives())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (drive.DriveType != DriveType.Fixed || !drive.IsReady)
            {
                continue;
            }

            var recycleBinPath = Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin", currentUserSid);
            if (!Directory.Exists(recycleBinPath))
            {
                continue;
            }

            try
            {
                foreach (var metadataPath in Directory.EnumerateFiles(recycleBinPath, "$I*"))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var parsed = TryParseRecycleBinMetadata(metadataPath);
                    if (parsed is not null)
                    {
                        items.Add(parsed);
                    }
                }
            }
            catch (Exception ex)
            {
                fieldErrors.Add(Loc.T($"Lomtár ({drive.Name}): {ex.Message}", $"Recycle Bin ({drive.Name}): {ex.Message}"));
            }
        }

        return items;
    }

    /// <summary>
    /// A $I metaadat-fájlok Windows 10+ (2-es verziójú) formátuma: 8 byte verzió,
    /// 8 byte eredeti fájlméret, 8 byte törlési FILETIME, 4 byte útvonalhossz (UTF-16
    /// karakterben), majd az eredeti útvonal UTF-16LE kódolással. Nem hivatalosan
    /// dokumentált, de széles körben ismert, stabil formátum.
    /// </summary>
    private static RecycleBinItemInfo? TryParseRecycleBinMetadata(string metadataFilePath)
    {
        try
        {
            var bytes = File.ReadAllBytes(metadataFilePath);
            if (bytes.Length < 24)
            {
                return null;
            }

            var version = BitConverter.ToInt64(bytes, 0);
            var originalSize = BitConverter.ToInt64(bytes, 8);
            var deletedFileTime = BitConverter.ToInt64(bytes, 16);
            var deletedUtc = DateTimeOffset.FromFileTime(deletedFileTime).ToUniversalTime();

            string originalPath;
            if (version == 2 && bytes.Length >= 28)
            {
                var pathLengthChars = BitConverter.ToInt32(bytes, 24);
                var pathByteLength = Math.Max(0, Math.Min(pathLengthChars * 2, bytes.Length - 28));
                originalPath = Encoding.Unicode.GetString(bytes, 28, pathByteLength).TrimEnd('\0');
            }
            else
            {
                originalPath = Encoding.Unicode.GetString(bytes, 24, bytes.Length - 24).TrimEnd('\0');
            }

            return new RecycleBinItemInfo(originalPath, deletedUtc, originalSize, Path.GetFileName(metadataFilePath));
        }
        catch
        {
            return null;
        }
    }
}
