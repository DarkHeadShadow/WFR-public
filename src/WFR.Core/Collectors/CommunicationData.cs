namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Kommunikáció" sor: telepített/beállított e-mail kliensek és
/// fiókok, telepített csevegő-/üzenetküldő alkalmazások - KIZÁRÓLAG a fiók/alkalmazás
/// jelenléte, nem az üzenettartalom.
/// </summary>
public sealed record EmailAccountInfo(string ClientName, string? EmailAddress, string Source);

/// <summary>
/// Projektterv 3. fejezet pontosítása (2026.09.20): ha nincs konkrét, natív kliensben
/// beállított e-mail fiók, a böngészési előzményből felismerhető webes levelezés
/// (gmail.com, outlook.com stb. látogatása) is jelezhető - ez csak egy LEHETSÉGES jel,
/// nem bizonyítja tényleges fiók meglétét, csak azt, hogy a szolgáltatást felkeresték.
/// </summary>
public sealed record WebmailUsageInfo(string BrowserName, string ProfileName, string Domain, int VisitCount, DateTimeOffset? LastVisitUtc);

public sealed record CommunicationData(
    IReadOnlyList<string> DetectedEmailClients,
    IReadOnlyList<EmailAccountInfo> EmailAccounts,
    IReadOnlyList<WebmailUsageInfo> PossibleWebmailUsage,
    IReadOnlyList<string> DetectedChatApps,
    IReadOnlyList<string> FieldErrors
);
