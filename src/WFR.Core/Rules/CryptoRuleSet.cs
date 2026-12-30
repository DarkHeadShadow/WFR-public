namespace WFR.Core.Rules;

/// <summary>
/// Projektterv 4.1 fejezet: "Az azonosítás szabályokból történik; a szabálykészlet verziója
/// szerepel a riportban." Ez a Config/rules.json séma C# modellje.
/// </summary>
public sealed record ApplicationRule(
    string Id,
    string DisplayName,
    ConfidenceLevel Confidence,
    IReadOnlyList<string> InstallNameContains,
    IReadOnlyList<string>? ProcessNames
);

/// <summary>
/// A <see cref="ExtensionId"/> a Chromium-alapú böngészők (Chrome, Edge, Brave, Vivaldi,
/// Opera, Opera GX - mind ugyanazt a Chrome Web Store azonosító-sémát használja) közös
/// bővítményazonosítója. A <see cref="FirefoxExtensionId"/> (v4.11) a Firefox saját,
/// eltérő sémájú (jellemzően "name@domain" formátumú) azonosítója - CSAK akkor szerepel,
/// ha az adott bővítménynek TÉNYLEGESEN van hivatalos Firefox-verziója (a projektgazdai
/// kérésre végzett kutatás szerint pl. a Phantom/Coinbase Wallet/Trust Wallet-nek NINCS
/// hivatalos Firefox-kiadása - ezekhez tudatosan null marad, nem feltételezünk/találgatunk
/// egy esetleg nem hivatalos/csalás-gyanús AMO-bejegyzést).
/// </summary>
public sealed record BrowserExtensionRule(
    string Id,
    string DisplayName,
    ConfidenceLevel Confidence,
    string ExtensionId,
    string? FirefoxExtensionId = null
);

public sealed record WalletFileRule(
    string Id,
    string DisplayName,
    ConfidenceLevel Confidence,
    string RelativePath,
    bool IsDirectory,
    string? DisplayNameEn = null
);

/// <summary>Projektterv 4.2 fejezet: "Tőzsdékhez és blokklánc-szolgáltatásokhoz kapcsolódó
/// böngészési előzmények" - ugyanaz a domain-összesítő technika, mint a Kommunikáció
/// webes levelezés felismerésénél.</summary>
public sealed record ExchangeDomainRule(string Id, string DisplayName, string Host, string? DisplayNameEn = null);

/// <summary>Projektterv 4.2 fejezet: "Alapértelmezett limit: kijelölt gyökerek, maximális
/// fájlméret, időkeret és találatszám." A <see cref="Roots"/> speciális mappaneveket
/// ("Desktop", "Documents", "Downloads") tartalmaz, amit a gyűjtő old fel futáskor.</summary>
public sealed record TextSearchSettings(
    IReadOnlyList<string> Roots,
    IReadOnlyList<string> Extensions,
    long MaxFileSizeBytes,
    int MaxFilesScanned,
    int MaxAddressMatches,
    int MaxSecretMatches
);

public sealed record CryptoRuleSet(
    string RuleSetVersion,
    IReadOnlyList<ApplicationRule> ApplicationRules,
    IReadOnlyList<BrowserExtensionRule> BrowserExtensionRules,
    IReadOnlyList<WalletFileRule> WalletFileRules,
    IReadOnlyList<ExchangeDomainRule>? ExchangeDomains = null,
    TextSearchSettings? TextSearch = null
);
