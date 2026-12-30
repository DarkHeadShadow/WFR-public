namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Tárolás/szinkron" sor: NAS-kapcsolat nyomai, felhőtárhely-kliensek
/// (pl. OneDrive, Google Drive, Dropbox).
/// </summary>
public sealed record MappedNetworkDriveInfo(string DriveLetter, string RemotePath, string? UserName);

public sealed record CloudStorageAccountInfo(string ServiceName, string? AccountEmail, string? SyncFolderPath);

public sealed record StorageSyncData(
    IReadOnlyList<MappedNetworkDriveInfo> MappedNetworkDrives,
    IReadOnlyList<string> NetworkDriveMruHistory,
    IReadOnlyList<CloudStorageAccountInfo> CloudStorageAccounts,
    IReadOnlyList<string> DetectedCloudStorageClients,
    IReadOnlyList<string> FieldErrors
);
