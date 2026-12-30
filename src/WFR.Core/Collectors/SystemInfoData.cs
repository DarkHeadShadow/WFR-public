namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Rendszer és hardver" sor: Windows-verzió/build, gépnév,
/// időzóna, CPU/GPU/RAM, lemezek/kötetek, alaplap- és lemez-sorozatszám, MAC-címek.
/// </summary>
public sealed record SystemInfoData(
    string? OperatingSystemCaption,
    string? OperatingSystemVersion,
    string? OperatingSystemBuildNumber,
    string ComputerName,
    string TimeZoneDisplayName,
    string? MotherboardSerialNumber,
    IReadOnlyList<string> CpuModels,
    IReadOnlyList<string> GpuModels,
    long? TotalPhysicalMemoryBytes,
    IReadOnlyList<DiskDriveInfo> Disks,
    IReadOnlyList<VolumeInfo> Volumes,
    IReadOnlyList<string> NetworkAdapterMacAddresses,
    IReadOnlyList<string> FieldErrors
);

public sealed record DiskDriveInfo(string? Model, string? SerialNumber, long? SizeBytes);

public sealed record VolumeInfo(string? DriveLetter, string? VolumeLabel, long? SizeBytes);
