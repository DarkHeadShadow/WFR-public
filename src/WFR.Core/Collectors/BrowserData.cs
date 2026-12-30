namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Böngészők" sor: Edge/Chrome/Firefox telepítések és profilok;
/// böngészési előzmény, letöltési előzmény, gyorsítótár és sütik kigyűjtése; mentett
/// jelszavak jelenléte. A tényleges jelszó SOSEM kerül ide - csak a darabszám
/// (<see cref="BrowserPasswordSummary"/>); a teljes érték a jelszóval védett AES-256
/// PDF-be kerül (<see cref="WFR.Core.Sensitive.SensitiveFinding"/>).
/// </summary>
public sealed record BrowserProfileInfo(string BrowserName, string ProfileName, string ProfilePath);

public sealed record BrowserHistoryEntry(
    string BrowserName, string ProfileName, string Url, string? Title, DateTimeOffset? LastVisitTimeUtc, int VisitCount);

public sealed record BrowserDownloadEntry(
    string BrowserName, string ProfileName, string? TargetPath, string? Url, DateTimeOffset? StartTimeUtc, long? ReceivedBytes);

/// <summary>
/// Sütik: kizárólag domain-szintű összesítés (host, darabszám) - a süti ÉRTÉKE (ami gyakran
/// munkamenet-token, tehát önmagában is érzékeny) 0.2-ben szándékosan nincs kiolvasva/tárolva,
/// ez meghaladná a gyors elővizsgálati célt.
/// </summary>
public sealed record BrowserCookieDomainSummary(string BrowserName, string ProfileName, string HostKey, int CookieCount);

public sealed record BrowserPasswordSummary(
    string BrowserName, string ProfileName, int SavedPasswordCount, int DecryptedCount, string? AccessNote);

public sealed record BrowserData(
    IReadOnlyList<BrowserProfileInfo> Profiles,
    IReadOnlyList<BrowserHistoryEntry> History,
    int HistoryTotalCount,
    IReadOnlyList<BrowserDownloadEntry> Downloads,
    int DownloadsTotalCount,
    IReadOnlyList<BrowserCookieDomainSummary> CookieDomains,
    IReadOnlyList<BrowserPasswordSummary> PasswordSummaries,
    /// <summary>
    /// Olyan böngészőnek tűnő telepített alkalmazások, amikhez a WFR nem végez profil-szintű
    /// adatgyűjtést (csak a jelenlétüket jelzi a telepítési nyilvántartásból) - ez a minimum
    /// elvárás minden böngészőre, még akkor is, ha a mély kinyerés nem támogatott rá.
    /// </summary>
    IReadOnlyList<string> OtherDetectedBrowsers,
    IReadOnlyList<string> FieldErrors
);
