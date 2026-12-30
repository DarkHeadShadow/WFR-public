using WFR.Core.Sensitive;

namespace WFR.Core.Collectors;

/// <summary>
/// Egy gyűjtő futásának teljes kimenete: a riportba/manifestbe kerülő metaadat
/// (<see cref="Result"/>), a bizonyítékként elmentendő nyílt adat (<see cref="Data"/>),
/// és - csak akkor, ha van ilyen - az érzékeny találatok teljes értéke
/// (<see cref="SensitiveFindings"/>), ami KIZÁRÓLAG a jelszóval védett, AES-256 PDF-be
/// kerül, sosem a nyílt riportba/naplóba (3. fejezet).
/// </summary>
public sealed record CollectorOutput(CollectorResult Result, object? Data, IReadOnlyList<SensitiveFinding>? SensitiveFindings = null);
