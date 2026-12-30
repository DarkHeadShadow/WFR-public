using System.Formats.Asn1;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Firefox mentett jelszavainak visszafejtése (NSS "Software Security Device" formátum,
/// key4.db + logins.json) - projektgazdai kérésre (2026.09.21), a korábban (v3.5) tudatosan
/// ki nem fejtett "Firefox jelszó-visszafejtés nem támogatott" korlát feloldása.
///
/// Az algoritmus NEM saját fejlesztés/találgatás - a nyilvánosan dokumentált, széles körben
/// ismert NSS formátumot követi (lásd pl. a publikus "firepwd" eszköz forráskódját), két
/// keresztellenőrzött forrásból hitelesítve, mert egy forenzikus eszközben egy hibás
/// kriptográfiai implementáció rosszabb, mint egy be nem vállalt funkció.
///
/// A formátum (két generáció, mindkettő implementálva):
/// 1. Modern (Firefox 58+): a kulcsot PBES2 (PKCS#5) csomagolja - PBKDF2-HMAC-SHA256 a
///    SHA1(globalSalt + primérjelszó) "előhash"-ből, majd AES-256-CBC dekódolás.
/// 2. Régi (Firefox &lt;58): pbeWithSha1AndTripleDES-CBC (PKCS#12 PBE) csomagolás.
/// A logins.json egyes mezői (encryptedUsername/encryptedPassword) egy egyszerűbb
/// ASN.1 SEQUENCE-ben tárolják a kulcsazonosítót, az IV-t és a titkosított tartalmat -
/// ugyanazzal a (fentebb kicsomagolt) kulccsal, 3DES-CBC vagy AES-256-CBC móddal,
/// a kulcs hosszától függően.
///
/// Jogosultsági/scope-korlát (3. fejezet mintája): ha a Firefox-profilon primér jelszó
/// (Primary Password) van beállítva, a WFR ezt NEM próbálja feltörni vagy bekérni - csak
/// az ÜRES jelszós (alapértelmezett, messze leggyakoribb) esetet kezeli, és a sikertelen
/// "password-check" validációt explicit, becsületes hibaként jelzi, nem hallgatja el.
///
/// Validálási korlát (dokumentált, őszinte scope-megjegyzés): a fejlesztői gépen nem volt
/// elérhető valódi Firefox-profil, és a VM-en végzett automatizált böngésző-vezérlés
/// (geckodriver, GUI-munkamenet nélküli PowerShell Direct környezetben) megbízhatatlannak
/// bizonyult, egy biztonsági-gyengítést igénylő alternatív út (autoconfig sandbox
/// kikapcsolása) pedig tudatosan elutasításra került. Emiatt ez a kód ÖNELLENŐRZŐ
/// (encrypt-then-decrypt round-trip) szintetikus teszttel lett validálva, VALÓDI,
/// élesben generált Firefox-adattal még nem - ez nyitott, dokumentált követő tétel.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class FirefoxPasswordDecryptor
{
    private static readonly byte[] CkaId = Convert.FromHexString("f8000000000000000000000000000001");
    private const string OidPbeWithSha1AndTripleDesCbc = "1.2.840.113549.1.12.5.1.3";
    private const string OidPbes2 = "1.2.840.113549.1.5.13";
    private const string OidPbkdf2 = "1.2.840.113549.1.5.12";
    private const string OidHmacWithSha256 = "1.2.840.113549.2.9";
    private const string OidAes256Cbc = "2.16.840.1.101.3.4.1.42";
    private static readonly byte[] PasswordCheckPlainText = "password-check\x02\x02"u8.ToArray();

    internal sealed record FirefoxMasterKeyResult(byte[]? Key, string? FailureReason);

    /// <summary>A key4.db "nssPrivate" táblájában a mesterkulcsot azonosító, fix CKA_ID érték ellenőrzése.</summary>
    internal static bool IsMasterKeyId(byte[] a102) => a102.AsSpan().SequenceEqual(CkaId);

    /// <summary>
    /// A key4.db-ből kinyeri a logins.json mezők dekódolásához szükséges végleges kulcsot,
    /// az üres (nincs beállítva) primér jelszó feltételezésével.
    /// </summary>
    internal static FirefoxMasterKeyResult TryGetMasterKey(byte[] globalSalt, byte[] metadataItem2Der, byte[] nssPrivateA11Der)
    {
        try
        {
            var masterPasswordBytes = Array.Empty<byte>();

            var (checkPlain, _) = DecryptPbe(metadataItem2Der, globalSalt, masterPasswordBytes);
            if (checkPlain is null || !checkPlain.AsSpan().SequenceEqual(PasswordCheckPlainText))
            {
                return new FirefoxMasterKeyResult(null, Loc.T("elsődleges jelszóval (Primary Password) védett profil - a WFR csak az üres/nincs-beállítva esetet kezeli", "profile is protected with a Primary Password - WFR only handles the empty/unset case"));
            }

            var (key, _) = DecryptPbe(nssPrivateA11Der, globalSalt, masterPasswordBytes);
            if (key is null || (key.Length != 24 && key.Length != 32))
            {
                return new FirefoxMasterKeyResult(null, Loc.T("váratlan kulcshossz a kicsomagolás után - ismeretlen/nem támogatott key4.db formátum", "unexpected key length after unwrapping - unknown/unsupported key4.db format"));
            }

            return new FirefoxMasterKeyResult(key, null);
        }
        catch (Exception ex)
        {
            return new FirefoxMasterKeyResult(null, Loc.T($"key4.db feldolgozási hiba: {ex.Message}", $"key4.db processing error: {ex.Message}"));
        }
    }

    /// <summary>Egy logins.json bejegyzés (encryptedUsername vagy encryptedPassword) base64-kódolt mezőjének visszafejtése.</summary>
    internal static string? TryDecryptLoginField(byte[] masterKey, string base64Value)
    {
        try
        {
            var der = Convert.FromBase64String(base64Value);
            var reader = new AsnReader(der, AsnEncodingRules.BER);
            var outer = reader.ReadSequence();

            var keyId = outer.ReadOctetString();
            if (!keyId.AsSpan().SequenceEqual(CkaId))
            {
                return null;
            }

            var algoSeq = outer.ReadSequence();
            var cipherOid = algoSeq.ReadObjectIdentifier();
            var iv = algoSeq.ReadOctetString();
            var ciphertext = outer.ReadOctetString();

            byte[] plain = cipherOid switch
            {
                "1.2.840.113549.3.7" => DecryptTripleDesCbc(masterKey[..24], iv, ciphertext),
                OidAes256Cbc => DecryptAes256Cbc(masterKey[..32], iv, ciphertext),
                _ => throw new NotSupportedException(Loc.T($"ismeretlen login-mező titkosítási OID: {cipherOid}", $"unknown login field encryption OID: {cipherOid}")),
            };

            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// A key4.db "metadata"/"nssPrivate" tábláiban tárolt, PBES2 (modern) vagy
    /// pbeWithSha1AndTripleDES-CBC (régi) sémával csomagolt ASN.1 blob kicsomagolása.
    /// A visszaadott byte[] a .NET beépített PKCS7-unpadding-jével MÁR a tényleges,
    /// pontos hosszúságú (24 vagy 32 bájtos) kulcsot/tartalmat adja vissza - nem kell
    /// külön levágni, ellentétben a kézi unpad()-ot használó referencia-implementációkkal.
    /// </summary>
    private static (byte[]? PlainText, string Algo) DecryptPbe(byte[] der, byte[] globalSalt, byte[] masterPasswordBytes)
    {
        var reader = new AsnReader(der, AsnEncodingRules.BER);
        var outer = reader.ReadSequence();
        var algoSeq = outer.ReadSequence();
        var algOid = algoSeq.ReadObjectIdentifier();

        if (algOid == OidPbeWithSha1AndTripleDesCbc)
        {
            var pbeParams = algoSeq.ReadSequence();
            var entrySalt = pbeParams.ReadOctetString();
            // Az iterációszám mezőt (pbeParams.ReadInteger()) a legacy sémánál a
            // referencia-implementáció sem használja - a kulcslevezetés fix, HMAC-alapú.
            var cipherText = outer.ReadOctetString();
            var plain = DecryptMoz3Des(globalSalt, masterPasswordBytes, entrySalt, cipherText);
            return (plain, algOid);
        }

        if (algOid == OidPbes2)
        {
            var paramsSeq = algoSeq.ReadSequence();

            var kdfSeq = paramsSeq.ReadSequence();
            var kdfOid = kdfSeq.ReadObjectIdentifier();
            if (kdfOid != OidPbkdf2)
            {
                throw new NotSupportedException(Loc.T($"nem támogatott kulcslevezetés: {kdfOid}", $"unsupported key derivation: {kdfOid}"));
            }
            var kdfParams = kdfSeq.ReadSequence();
            var entrySalt = kdfParams.ReadOctetString();
            var iterationCount = (int)kdfParams.ReadInteger();
            var keyLength = (int)kdfParams.ReadInteger();
            var prfSeq = kdfParams.ReadSequence();
            var prfOid = prfSeq.ReadObjectIdentifier();
            if (prfOid != OidHmacWithSha256)
            {
                throw new NotSupportedException(Loc.T($"nem támogatott PRF: {prfOid}", $"unsupported PRF: {prfOid}"));
            }

            var encSchemeSeq = paramsSeq.ReadSequence();
            var encOid = encSchemeSeq.ReadObjectIdentifier();
            if (encOid != OidAes256Cbc)
            {
                throw new NotSupportedException(Loc.T($"nem támogatott titkosítási séma: {encOid}", $"unsupported encryption scheme: {encOid}"));
            }
            // NSS-specifikus, dokumentált furcsaság: az ASN.1 OCTET STRING mező 14 nyers
            // bájtot tartalmaz, a tényleges 16 bájtos AES-IV pedig ennek a mezőnek a
            // DER-fejlécével (0x04 0x0E) kiegészítve áll elő - ez NEM hiba, a referencia-
            // implementáció is pontosan így, szó szerint replikálja ezt a viselkedést.
            var ivOctets = encSchemeSeq.ReadOctetString();
            var iv = new byte[2 + ivOctets.Length];
            iv[0] = 0x04;
            iv[1] = 0x0E;
            ivOctets.CopyTo(iv.AsSpan(2));

            var cipherText = outer.ReadOctetString();

            var k = SHA1.HashData([.. globalSalt, .. masterPasswordBytes]);
            var derivedKey = Rfc2898DeriveBytes.Pbkdf2(k, entrySalt, iterationCount, HashAlgorithmName.SHA256, keyLength);

            var plain = DecryptAes256Cbc(derivedKey, iv, cipherText);
            return (plain, algOid);
        }

        throw new NotSupportedException(Loc.T($"ismeretlen key4.db PBE algoritmus: {algOid}", $"unknown key4.db PBE algorithm: {algOid}"));
    }

    /// <summary>
    /// A régi (Firefox &lt;58) NSS kulcslevezetés: nem PBKDF2, hanem egy SHA1/HMAC-SHA1
    /// alapú, NSS-specifikus konstrukció ("decryptMoz3DES" a firepwd referenciában) - ez
    /// a levezetett kulccsal/IV-vel egyúttal el is végzi magát a 3DES-CBC dekódolást is.
    /// </summary>
    private static byte[] DecryptMoz3Des(byte[] globalSalt, byte[] masterPasswordBytes, byte[] entrySalt, byte[] cipherText)
    {
        var hp = SHA1.HashData([.. globalSalt, .. masterPasswordBytes]);
        var pes = new byte[20];
        entrySalt.CopyTo(pes, 0); // a fennmaradó bájtok nullák maradnak, ha entrySalt rövidebb 20-nál

        var chp = SHA1.HashData([.. hp, .. entrySalt]);
        using var hmac = new HMACSHA1(chp);
        var k1 = hmac.ComputeHash([.. pes, .. entrySalt]);
        var tk = hmac.ComputeHash(pes);
        var k2 = hmac.ComputeHash([.. tk, .. entrySalt]);
        var k = new byte[k1.Length + k2.Length];
        k1.CopyTo(k, 0);
        k2.CopyTo(k, k1.Length);

        var iv = k[^8..];
        var key = k[..24];

        return DecryptTripleDesCbc(key, iv, cipherText);
    }

    private static byte[] DecryptTripleDesCbc(byte[] key, byte[] iv, byte[] cipherText)
    {
        using var des3 = TripleDES.Create();
        des3.Key = key;
        des3.IV = iv;
        des3.Mode = CipherMode.CBC;
        des3.Padding = PaddingMode.PKCS7;
        using var decryptor = des3.CreateDecryptor();
        return decryptor.TransformFinalBlock(cipherText, 0, cipherText.Length);
    }

    private static byte[] DecryptAes256Cbc(byte[] key, byte[] iv, byte[] cipherText)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        using var decryptor = aes.CreateDecryptor();
        return decryptor.TransformFinalBlock(cipherText, 0, cipherText.Length);
    }
}
