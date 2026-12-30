namespace WFR.Core;

/// <summary>
/// Projektterv 5. fejezet: "A gyűjtők közös eredményszerkezetet használnak:
/// modulállapot, találatszám, forrás, megfigyelés, idő, szabályverzió,
/// jogosultsági korlát, hiba típusa."
/// </summary>
public sealed record CollectorResult(
    string ModuleName,
    ModuleStatus Status,
    int FindingCount,
    string Source,
    string? Observation,
    DateTimeOffset Timestamp,
    string? RuleSetVersion,
    string? PermissionConstraint,
    string? ErrorType
);
