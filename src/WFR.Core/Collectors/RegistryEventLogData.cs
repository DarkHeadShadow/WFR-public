namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Registry/Event Logs" sor (0.3): célzott, jól dokumentált
/// Windows-artefaktumok. A kiválasztás elve (2026.09.21, projektgazdai döntés): csak olyan
/// elemek, amelyeket NORMÁL felhasználói joggal is el lehet érni - a Security eseménynapló
/// (bejelentkezési események, 4624/4625) admin-korlátos, ezért tudatosan KIMARADT ebből a
/// körből (lásd a gyűjtő doksikommentjét).
/// </summary>
public sealed record AutostartEntryInfo(
    string Scope,
    string ValueName,
    string Command,
    DateTimeOffset? KeyLastWriteUtc
);

/// <summary>UserAssist bejegyzés: a ROT13-dekódolt program-útvonal/azonosító, futtatásszám és
/// utolsó futtatás ideje - nem üzenettartalom, csak program-végrehajtási előzmény.</summary>
public sealed record UserAssistEntryInfo(
    string DecodedNameOrPath,
    uint? RunCountRaw,
    DateTimeOffset? LastExecutionUtc
);

/// <summary>RecentDocs bejegyzés - csak a felső szintű RecentDocs kulcsból (a kiterjesztés
/// szerinti almappák redundánsak vele, lásd a gyűjtő doksikommentjét).</summary>
public sealed record RecentDocEntryInfo(
    string? FileName
);

public sealed record ServiceRegistryEntryInfo(
    string ServiceName,
    string? DisplayName,
    string? ImagePath,
    string StartType
);

public sealed record SystemLogEventInfo(
    int EventId,
    string EventTypeLabel,
    string? Detail,
    DateTimeOffset? TimeCreatedUtc
);

/// <summary>Application eseménynapló hibaesemények ÖSSZESÍTVE (nem részletes dump) - a nyers
/// napló túl zajos/alacsony jelértékű lenne célzott triázs célra.</summary>
public sealed record ApplicationErrorSummaryInfo(
    string ProviderName,
    int Count,
    DateTimeOffset? LastOccurrenceUtc
);

public sealed record RegistryEventLogData(
    IReadOnlyList<AutostartEntryInfo> AutostartEntries,
    IReadOnlyList<UserAssistEntryInfo> UserAssistEntries,
    IReadOnlyList<RecentDocEntryInfo> RecentDocEntries,
    IReadOnlyList<ServiceRegistryEntryInfo> AutoStartServices,
    IReadOnlyList<SystemLogEventInfo> SystemLogEvents,
    IReadOnlyList<ApplicationErrorSummaryInfo> ApplicationErrorSummary,
    int PowerShellScriptBlockCount,
    DateTimeOffset? PowerShellScriptBlockLastSeenUtc,
    IReadOnlyList<string> FieldErrors
);
