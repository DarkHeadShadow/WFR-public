using WFR.Core.Rules;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 4.1 fejezet: a három FÜGGETLEN megbízhatósági tengely. Egy találat mindig
/// pontosan egy tengelyhez tartozik; a tengelyek nem vonhatók össze egyetlen
/// végkövetkeztetéssé (4.3 fejezet).
/// </summary>
public enum CryptoAxis
{
    AlkalmazasTelepites,
    BongeszoBovitmeny,
    Tarcafajl,
}

/// <summary>
/// Egy Crypto &amp; Wallet Triage találat. "Találatonként: típus, szabályazonosító,
/// forrásútvonal, méret/időadat ahol elérhető, hozzáférési állapot és megbízhatósági szint.
/// SHA-256 csak az elolvasott, hash-elhető fájlokhoz; hash-hiba külön jelzés." (4.1 fejezet)
/// </summary>
public sealed record CryptoFinding(
    CryptoAxis Axis,
    string RuleId,
    string DisplayName,
    string SourcePath,
    long? SizeBytes,
    DateTimeOffset? LastWriteTimeUtc,
    string AccessStatus,
    ConfidenceLevel Confidence,
    string? Sha256Hash,
    string? HashError
);

/// <summary>
/// Projektterv 4.2 fejezet: kijelölt mappákban (Desktop/Documents/Downloads) talált,
/// formátumellenőrzésen átment kriptocím. A cím MAGA nyilvános adat - nyílt riportba kerül.
/// </summary>
public sealed record CryptoAddressMatch(
    string AddressType,
    string Address,
    string SourceFilePath,
    int LineNumber
);

/// <summary>
/// Projektterv 4.2 fejezet: tőzsdéhez/blokklánc-szolgáltatáshoz köthető böngészési előzmény -
/// ugyanaz a mintázat, mint a Kommunikáció modul webes levelezés felismerése.
/// </summary>
public sealed record ExchangeVisit(
    string ExchangeDisplayName,
    string BrowserName,
    string ProfileName,
    int VisitCount,
    DateTimeOffset? LastVisitUtc
);

public sealed record CryptoTriageData(
    string RuleSetVersion,
    IReadOnlyList<CryptoFinding> ApplicationFindings,
    IReadOnlyList<CryptoFinding> BrowserExtensionFindings,
    IReadOnlyList<CryptoFinding> WalletFileFindings,
    IReadOnlyList<string> RelatedRunningProcesses,
    IReadOnlyList<CryptoAddressMatch> AddressMatches,
    int SensitiveSecretMatchCount,
    int TextSearchScannedFileCount,
    IReadOnlyList<string> SkippedFiles,
    IReadOnlyList<ExchangeVisit> ExchangeVisits,
    IReadOnlyList<string> FieldErrors
);
