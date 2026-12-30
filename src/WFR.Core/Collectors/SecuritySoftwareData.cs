namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Biztonsági szoftverek" sor: telepített víruskereső/tűzfal és
/// állapotuk, valamint a WFR saját futása alatt észlelt AV-interferencia.
/// </summary>
public sealed record AntiVirusProductInfo(string DisplayName, bool? Enabled, bool? UpToDate, string Source);

public sealed record FirewallProductInfo(string DisplayName, bool? Enabled, string Source);

public sealed record DefenderStatusInfo(
    bool? AntivirusEnabled,
    bool? RealTimeProtectionEnabled,
    bool? AntispywareEnabled,
    DateTimeOffset? AntivirusSignatureLastUpdated
);

/// <summary>
/// Egy Windows Defender észlelés, aminek érintett erőforrása a WFR saját futtatható
/// könyvtárára vagy a futó ügy kimeneti könyvtárára esik, és a futás kezdete óta történt -
/// ez a konkrét, ellenőrizhető jele annak, hogy egy AV a WFR saját működését érintette.
/// </summary>
public sealed record AvInterferenceDetection(
    string DetectionId,
    string? ProcessName,
    IReadOnlyList<string> Resources,
    DateTimeOffset? DetectionTimeUtc,
    string ThreatStatus
);

public sealed record SecuritySoftwareData(
    IReadOnlyList<AntiVirusProductInfo> AntiVirusProducts,
    IReadOnlyList<FirewallProductInfo> FirewallProducts,
    DefenderStatusInfo? DefenderStatus,
    IReadOnlyList<AvInterferenceDetection> InterferenceDetections,
    IReadOnlyList<string> FieldErrors
);
