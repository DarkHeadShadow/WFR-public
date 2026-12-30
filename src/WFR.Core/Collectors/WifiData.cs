namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Wi-Fi előzmények" sor: ismert/mentett Wi-Fi hálózatok listája,
/// csatlakozási előzmény. A tényleges jelszó ITT SOSEM jelenik meg - csak a jelenlét ténye
/// (<see cref="PasswordAvailable"/>); a teljes érték a jelszóval védett AES-256 PDF-be kerül
/// (lásd <see cref="WFR.Core.Sensitive.SensitiveFinding"/>).
/// </summary>
public sealed record WifiProfileInfo(
    string ProfileName,
    string? Authentication,
    string? Encryption,
    bool? PasswordAvailable,
    string PasswordAccessStatus
);

public sealed record WifiConnectionHistoryEntry(string? ProfileName, DateTimeOffset TimestampUtc);

public sealed record WifiData(
    bool HasWifiAdapter,
    IReadOnlyList<WifiProfileInfo> Profiles,
    IReadOnlyList<WifiConnectionHistoryEntry> ConnectionHistory,
    IReadOnlyList<string> FieldErrors
);
