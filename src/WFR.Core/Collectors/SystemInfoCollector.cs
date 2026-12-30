using System.Management;
using System.Runtime.Versioning;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Rendszer és hardver" gyűjtő, WMI alapon.
/// Jogosultsági mátrix (3. fejezet): normál felhasználói jogból olvasható (WMI alapból),
/// erősen zárolt gépen egyes mezők hiányozhatnak -> ilyenkor a modulállapot "részleges".
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SystemInfoCollector : ICollector
{
    public string ModuleName => Loc.T("Rendszer és hardver", "System and hardware");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();

        string? osCaption = null, osVersion = null, osBuild = null;
        TryRun(fieldErrors, "Win32_OperatingSystem", () =>
        {
            using var searcher = new ManagementObjectSearcher("SELECT Caption, Version, BuildNumber FROM Win32_OperatingSystem");
            foreach (var mo in searcher.Get())
            {
                osCaption = mo["Caption"]?.ToString();
                osVersion = mo["Version"]?.ToString();
                osBuild = mo["BuildNumber"]?.ToString();
                break;
            }
        });

        string? motherboardSerial = null;
        TryRun(fieldErrors, "Win32_BaseBoard", () =>
        {
            using var searcher = new ManagementObjectSearcher("SELECT SerialNumber FROM Win32_BaseBoard");
            foreach (var mo in searcher.Get())
            {
                motherboardSerial = mo["SerialNumber"]?.ToString();
                break;
            }
        });

        var cpuModels = new List<string>();
        TryRun(fieldErrors, "Win32_Processor", () =>
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name FROM Win32_Processor");
            foreach (var mo in searcher.Get())
            {
                var name = mo["Name"]?.ToString();
                if (!string.IsNullOrWhiteSpace(name))
                {
                    cpuModels.Add(name.Trim());
                }
            }
        });

        var gpuModels = new List<string>();
        TryRun(fieldErrors, "Win32_VideoController", () =>
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name FROM Win32_VideoController");
            foreach (var mo in searcher.Get())
            {
                var name = mo["Name"]?.ToString();
                if (!string.IsNullOrWhiteSpace(name))
                {
                    gpuModels.Add(name.Trim());
                }
            }
        });

        long? totalPhysicalMemoryBytes = null;
        TryRun(fieldErrors, "Win32_ComputerSystem.TotalPhysicalMemory", () =>
        {
            using var searcher = new ManagementObjectSearcher("SELECT TotalPhysicalMemory FROM Win32_ComputerSystem");
            foreach (var mo in searcher.Get())
            {
                if (mo["TotalPhysicalMemory"] is not null && ulong.TryParse(mo["TotalPhysicalMemory"].ToString(), out var bytes))
                {
                    totalPhysicalMemoryBytes = (long)bytes;
                }
                break;
            }
        });

        var disks = new List<DiskDriveInfo>();
        TryRun(fieldErrors, "Win32_DiskDrive", () =>
        {
            using var searcher = new ManagementObjectSearcher("SELECT Model, SerialNumber, Size FROM Win32_DiskDrive");
            foreach (var mo in searcher.Get())
            {
                long? size = ulong.TryParse(mo["Size"]?.ToString(), out var s) ? (long)s : null;
                disks.Add(new DiskDriveInfo(mo["Model"]?.ToString(), mo["SerialNumber"]?.ToString()?.Trim(), size));
            }
        });

        var volumes = new List<VolumeInfo>();
        TryRun(fieldErrors, "Win32_LogicalDisk", () =>
        {
            // DriveType 3 = helyi fix lemez.
            using var searcher = new ManagementObjectSearcher("SELECT DeviceID, VolumeName, Size FROM Win32_LogicalDisk WHERE DriveType = 3");
            foreach (var mo in searcher.Get())
            {
                long? size = ulong.TryParse(mo["Size"]?.ToString(), out var s) ? (long)s : null;
                volumes.Add(new VolumeInfo(mo["DeviceID"]?.ToString(), mo["VolumeName"]?.ToString(), size));
            }
        });

        var macAddresses = new List<string>();
        TryRun(fieldErrors, "Win32_NetworkAdapterConfiguration", () =>
        {
            using var searcher = new ManagementObjectSearcher("SELECT MACAddress FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE");
            foreach (var mo in searcher.Get())
            {
                var mac = mo["MACAddress"]?.ToString();
                if (!string.IsNullOrWhiteSpace(mac))
                {
                    macAddresses.Add(mac);
                }
            }
        });

        var data = new SystemInfoData(
            OperatingSystemCaption: osCaption,
            OperatingSystemVersion: osVersion,
            OperatingSystemBuildNumber: osBuild,
            ComputerName: Environment.MachineName,
            TimeZoneDisplayName: TimeZoneInfo.Local.DisplayName,
            MotherboardSerialNumber: motherboardSerial,
            CpuModels: cpuModels,
            GpuModels: gpuModels,
            TotalPhysicalMemoryBytes: totalPhysicalMemoryBytes,
            Disks: disks,
            Volumes: volumes,
            NetworkAdapterMacAddresses: macAddresses,
            FieldErrors: fieldErrors
        );

        var findingCount = cpuModels.Count + gpuModels.Count + disks.Count + volumes.Count + macAddresses.Count
            + (osCaption is null ? 0 : 1) + (motherboardSerial is null ? 0 : 1);

        var status = fieldErrors.Count == 0
            ? ModuleStatus.SikerTalalattal
            : findingCount > 0
                ? ModuleStatus.Reszleges
                : ModuleStatus.Hiba;

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: "WMI (Win32_OperatingSystem, Win32_ComputerSystem, Win32_Processor, Win32_VideoController, Win32_DiskDrive, Win32_LogicalDisk, Win32_BaseBoard, Win32_NetworkAdapterConfiguration)",
            Observation: fieldErrors.Count == 0 ? null : Loc.T($"{fieldErrors.Count} mező nem volt olvasható: {string.Join(", ", fieldErrors)}", $"{fieldErrors.Count} fields could not be read: {string.Join(", ", fieldErrors)}"),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: fieldErrors.Count == 0 ? null : Loc.T("normál felhasználó / erősen zárolt gép", "standard user / heavily locked-down machine"),
            ErrorType: null
        );

        return Task.FromResult(new CollectorOutput(result, data));
    }

    private static void TryRun(List<string> fieldErrors, string fieldName, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"{fieldName}: {ex.Message}");
        }
    }
}
