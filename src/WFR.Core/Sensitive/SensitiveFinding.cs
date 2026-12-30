namespace WFR.Core.Sensitive;

/// <summary>
/// Projektterv 3. fejezet, "Érzékeny adatkezelés": egy kinyert jelszó/Wi-Fi kulcs teljes értéke.
/// Ez KIZÁRÓLAG a jelszóval védett, AES-256 titkosítású PDF-be kerül - az általános HTML
/// riportba csak a jelenlét ténye, típusa, forrása és darabszáma kerül, a teljes érték soha.
/// </summary>
public sealed record SensitiveFinding(string Category, string Source, string Label, string Value);
