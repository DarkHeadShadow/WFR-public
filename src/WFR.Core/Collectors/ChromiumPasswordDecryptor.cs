using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WFR.Core.Collectors;

/// <summary>
/// Chrome/Edge mentett jelszavainak visszafejtése. A "Login Data" SQLite adatbázis
/// password_value oszlopa a megfigyelt gyakorlatban HÁROM sémát használ:
/// - Chrome &lt; 80: közvetlen DPAPI (CryptProtectData a jelenlegi felhasználóhoz kötve).
/// - Chrome 80+: a "Local State" JSON os_crypt.encrypted_key mezője (DPAPI alatt egy
///   AES-256 kulcsot rejt), a password_value pedig "v10"/"v11" prefix + AES-256-GCM.
/// - Chrome ~127+ / újabb Edge (2024+, "App-Bound Encryption", "v20" prefix): a kulcs
///   NEM egyszerű DPAPI-val, hanem a böngésző saját elevation service-éhez (COM,
///   a böngésző futtatható fájljának aláírásához kötve) van rendelve - ez tudatos,
///   anti-infostealer célú védelem. A WFR jelen verziója ezt a sémát ÉSZLELI és
///   explicit jelzi, de NEM fejti vissza (lásd <see cref="IsAppBoundEncryption"/>) -
///   ez dokumentált, tudatos scope-korlát, nem hiba.
/// A DPAPI-alapú (v10/v11 és régebbi) sémáknál a jelenlegi (bejelentkezett) felhasználóhoz
/// kötött DPAPI a gyökér - ez pontosan a 3. fejezet "külön technikai korlátja": más, nem
/// bejelentkezett felhasználó jelszavai admin joggal sem fejthetők vissza.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class ChromiumPasswordDecryptor
{
    private static readonly byte[] DpapiPrefix = "DPAPI"u8.ToArray();
    private static readonly byte[] V10Prefix = "v10"u8.ToArray();
    private static readonly byte[] V11Prefix = "v11"u8.ToArray();
    private static readonly byte[] V20Prefix = "v20"u8.ToArray();

    internal static bool IsAppBoundEncryption(byte[] passwordValueBlob) =>
        passwordValueBlob.Length >= 3 && passwordValueBlob.AsSpan(0, 3).SequenceEqual(V20Prefix);

    internal static byte[]? TryGetMasterKey(string userDataRootPath)
    {
        try
        {
            var localStatePath = Path.Combine(userDataRootPath, "Local State");
            if (!File.Exists(localStatePath))
            {
                return null;
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(localStatePath));
            if (!doc.RootElement.TryGetProperty("os_crypt", out var osCrypt) ||
                !osCrypt.TryGetProperty("encrypted_key", out var encryptedKeyEl))
            {
                return null;
            }

            var encryptedKeyBytes = Convert.FromBase64String(encryptedKeyEl.GetString() ?? "");
            if (encryptedKeyBytes.Length <= DpapiPrefix.Length ||
                !encryptedKeyBytes.AsSpan(0, DpapiPrefix.Length).SequenceEqual(DpapiPrefix))
            {
                return null;
            }

            var dpapiBlob = encryptedKeyBytes[DpapiPrefix.Length..];
            return ProtectedData.Unprotect(dpapiBlob, null, DataProtectionScope.CurrentUser);
        }
        catch
        {
            return null;
        }
    }

    internal static string? TryDecryptPassword(byte[] passwordValueBlob, byte[]? masterKey)
    {
        try
        {
            var isNewScheme = passwordValueBlob.Length >= 3 &&
                (passwordValueBlob.AsSpan(0, 3).SequenceEqual(V10Prefix) || passwordValueBlob.AsSpan(0, 3).SequenceEqual(V11Prefix));

            if (isNewScheme)
            {
                if (masterKey is null)
                {
                    return null;
                }

                const int nonceSize = 12;
                const int tagSize = 16;
                if (passwordValueBlob.Length < 3 + nonceSize + tagSize)
                {
                    return null;
                }

                var nonce = passwordValueBlob.AsSpan(3, nonceSize);
                var cipherAndTag = passwordValueBlob.AsSpan(3 + nonceSize);
                var ciphertext = cipherAndTag[..^tagSize];
                var tag = cipherAndTag[^tagSize..];

                var plaintext = new byte[ciphertext.Length];
                using var aesGcm = new AesGcm(masterKey, tagSize);
                aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);
                return Encoding.UTF8.GetString(plaintext);
            }

            if (passwordValueBlob.Length == 0)
            {
                return null;
            }

            var decrypted = ProtectedData.Unprotect(passwordValueBlob, null, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(decrypted);
        }
        catch
        {
            return null;
        }
    }
}
