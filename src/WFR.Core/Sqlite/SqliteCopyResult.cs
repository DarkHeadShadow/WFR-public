namespace WFR.Core.Sqlite;

/// <summary>
/// Projektterv 5. fejezet: "Zárolt/változó böngésző-adatbázisok kezelése."
/// </summary>
public sealed record SqliteCopyResult(
    string SourcePath,
    string DestinationPath,
    SqliteCopyMethod Method,
    bool IsPossiblyInconsistent,
    string? ErrorMessage
);
