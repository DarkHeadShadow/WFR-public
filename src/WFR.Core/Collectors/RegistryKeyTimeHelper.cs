using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;

namespace WFR.Core.Collectors;

/// <summary>
/// A .NET <see cref="RegistryKey"/> API nem ad vissza kulcs-szintű utolsó módosítási időt -
/// ehhez a natív <c>RegQueryInfoKey</c>-t kell hívni. Ezt használjuk az USB-eszköz registry
/// kulcsok utolsó módosítási idejének (a legutóbbi csatlakozás közelítő jelzésének) lekérésére.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class RegistryKeyTimeHelper
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegQueryInfoKey(
        SafeHandle hKey, StringBuilder? lpClass, ref uint lpcchClass, IntPtr lpReserved,
        out uint lpcSubKeys, IntPtr lpcbMaxSubKeyLen, IntPtr lpcbMaxClassLen,
        out uint lpcValues, IntPtr lpcbMaxValueNameLen, IntPtr lpcbMaxValueLen,
        IntPtr lpcbSecurityDescriptor, out long lpftLastWriteTime);

    internal static DateTimeOffset? TryGetLastWriteTimeUtc(RegistryKey key)
    {
        try
        {
            uint classLength = 0;
            var result = RegQueryInfoKey(
                key.Handle, null, ref classLength, IntPtr.Zero,
                out _, IntPtr.Zero, IntPtr.Zero,
                out _, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, out var lastWriteFileTime);

            if (result != 0)
            {
                return null;
            }

            return DateTimeOffset.FromFileTime(lastWriteFileTime).ToUniversalTime();
        }
        catch
        {
            return null;
        }
    }
}
