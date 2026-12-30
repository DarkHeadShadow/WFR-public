namespace WFR.Core.Audit;

/// <summary>
/// Projektterv 5. fejezet: "a naplóformátum append-only, soronként lánc-hash-elt."
/// Fontos: ez csak a véletlen sérülést és a naiv, pontszerű utólagos módosítást mutatja ki,
/// nem kriptográfiai hitelesítés (lásd 5. fejezet, "Végleges döntés a külső hitelesítésről").
/// </summary>
public sealed record AuditLogEntry(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string EventType,
    string? Data,
    string PreviousHash,
    string Hash
);
