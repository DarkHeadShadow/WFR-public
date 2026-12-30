namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "USB és friss használat" sor: korábban csatlakozott eszközök,
/// Recent/LNK alapadatok, lomtár metaadatai.
/// </summary>
public sealed record UsbDeviceInfo(
    string InstanceId,
    string? FriendlyName,
    string? Vendor,
    string? Product,
    string? SerialNumber,
    DateTimeOffset? LastRegistryChangeUtc
);

public sealed record RecentItemInfo(
    string DisplayName,
    DateTimeOffset LastWriteTimeUtc,
    DateTimeOffset? CreationTimeUtc,
    long SizeBytes
);

public sealed record RecycleBinItemInfo(
    string OriginalPath,
    DateTimeOffset DeletedUtc,
    long OriginalSizeBytes,
    string MetadataFileName
);

public sealed record UsbAndRecentUseData(
    IReadOnlyList<UsbDeviceInfo> UsbDevices,
    IReadOnlyList<RecentItemInfo> RecentItems,
    IReadOnlyList<RecycleBinItemInfo> RecycleBinItems,
    IReadOnlyList<string> FieldErrors
);
