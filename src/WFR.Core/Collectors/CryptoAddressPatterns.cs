using System.Text.RegularExpressions;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 4.2 fejezet: "kriptocímek formátumellenőrzéssel". A cím MAGA nyilvános adat
/// (a formátum egyezése jelzés, nem tulajdonlás/érvényesség bizonyítéka - 4.1/4.2 fejezet),
/// ezért ezek a találatok a nyílt riportba kerülnek, NEM a titkosított PDF-be.
///
/// Tudatosan kimaradt (dokumentált scope-korlát): Solana-cím (generikus 32-44 karakteres
/// base58 minta túl sok hamis pozitívot adna kontextus nélkül) és a generikus 64 hex karakteres
/// "nyers" privát kulcs minta (megegyezik pl. egy SHA-256 hash formátumával, kontextus nélkül
/// megbízhatatlan lenne).
/// </summary>
internal static class CryptoAddressPatterns
{
    internal static readonly (string Type, Regex Pattern)[] AddressPatterns =
    [
        ("Bitcoin (Legacy/P2SH)", new Regex(@"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b", RegexOptions.Compiled)),
        ("Bitcoin (Bech32/SegWit)", new Regex(@"\bbc1[a-z0-9]{25,90}\b", RegexOptions.Compiled)),
        ("Ethereum / EVM-kompatibilis", new Regex(@"\b0x[a-fA-F0-9]{40}\b", RegexOptions.Compiled)),
        ("Litecoin", new Regex(@"\b[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}\b", RegexOptions.Compiled)),
        ("Monero", new Regex(@"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b", RegexOptions.Compiled)),
        ("Tron", new Regex(@"\bT[A-Za-z1-9]{33}\b", RegexOptions.Compiled)),
    ];

    /// <summary>Bitcoin WIF (Wallet Import Format) privát kulcs - ÉRZÉKENY, a hívónak a
    /// titkosított PDF-be kell irányítania, sosem a nyílt riportba.</summary>
    internal static readonly Regex BitcoinWifPrivateKey = new(@"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b", RegexOptions.Compiled);
}
