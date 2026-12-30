using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Minimális P/Invoke réteg a natív Windows WLAN API-hoz (wlanapi.dll).
/// Tudatos döntés a `netsh wlan show profile` szöveges kimenetének parse-olása helyett:
/// a netsh konzolos kimenete a Windows kijelzési nyelvétől függően lokalizált
/// (pl. "Security key" vs. "Biztonsági kulcs"), ami törékeny elemzést jelentene -
/// a projektterv 7. fejezete kifejezetten megköveteli a nem magyar nyelvű
/// Windows-telepítésen való működést. A WLAN profil XML sémája (elem-/attribútumnevek)
/// viszont NEM lokalizált, ezért a WlanGetProfile natív hívás és annak XML-kimenete a
/// megbízható, nyelvfüggetlen út.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WlanNativeInterop
{
    private const uint WlanProfileGetPlaintextKey = 0x00000004;
    private const int ErrorSuccess = 0;
    private const int ErrorAccessDenied = 5;

    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanGetProfileList(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pReserved, out IntPtr ppProfileList);

    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint WlanGetProfile(
        IntPtr hClientHandle, ref Guid pInterfaceGuid, string strProfileName,
        IntPtr pReserved, out IntPtr pstrProfileXml, ref uint pdwFlags, out uint pdwGrantedAccess);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanInterfaceInfoNative
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strInterfaceDescription;
        public int isState;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanProfileInfoNative
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strProfileName;
        public uint dwFlags;
    }

    internal sealed record WlanInterface(Guid Guid, string Description);

    internal sealed record WlanProfileRaw(string ProfileName, string BasicXml, string? PlaintextXml, bool KeyAccessDenied, string? KeyErrorMessage);

    internal static List<WlanInterface> EnumerateInterfaces()
    {
        var result = new List<WlanInterface>();
        CheckResult(WlanOpenHandle(2, IntPtr.Zero, out _, out var clientHandle), "WlanOpenHandle");

        try
        {
            CheckResult(WlanEnumInterfaces(clientHandle, IntPtr.Zero, out var interfaceListPtr), "WlanEnumInterfaces");
            try
            {
                var count = Marshal.ReadInt32(interfaceListPtr, 0);
                var itemSize = Marshal.SizeOf<WlanInterfaceInfoNative>();
                for (var i = 0; i < count; i++)
                {
                    var itemPtr = IntPtr.Add(interfaceListPtr, 8 + (i * itemSize));
                    var info = Marshal.PtrToStructure<WlanInterfaceInfoNative>(itemPtr);
                    result.Add(new WlanInterface(info.InterfaceGuid, info.strInterfaceDescription));
                }
            }
            finally
            {
                WlanFreeMemory(interfaceListPtr);
            }
        }
        finally
        {
            WlanCloseHandle(clientHandle, IntPtr.Zero);
        }

        return result;
    }

    internal static List<WlanProfileRaw> GetProfiles(Guid interfaceGuid)
    {
        var result = new List<WlanProfileRaw>();
        CheckResult(WlanOpenHandle(2, IntPtr.Zero, out _, out var clientHandle), "WlanOpenHandle");

        try
        {
            CheckResult(WlanGetProfileList(clientHandle, ref interfaceGuid, IntPtr.Zero, out var profileListPtr), "WlanGetProfileList");

            var profileNames = new List<string>();
            try
            {
                var count = Marshal.ReadInt32(profileListPtr, 0);
                var itemSize = Marshal.SizeOf<WlanProfileInfoNative>();
                for (var i = 0; i < count; i++)
                {
                    var itemPtr = IntPtr.Add(profileListPtr, 8 + (i * itemSize));
                    var info = Marshal.PtrToStructure<WlanProfileInfoNative>(itemPtr);
                    profileNames.Add(info.strProfileName);
                }
            }
            finally
            {
                WlanFreeMemory(profileListPtr);
            }

            foreach (var profileName in profileNames)
            {
                uint basicFlags = 0;
                var basicResult = WlanGetProfile(clientHandle, ref interfaceGuid, profileName, IntPtr.Zero, out var basicXmlPtr, ref basicFlags, out _);
                if (basicResult != ErrorSuccess)
                {
                    continue;
                }

                string basicXml;
                try
                {
                    basicXml = Marshal.PtrToStringUni(basicXmlPtr) ?? string.Empty;
                }
                finally
                {
                    WlanFreeMemory(basicXmlPtr);
                }

                string? plaintextXml = null;
                var keyAccessDenied = false;
                string? keyErrorMessage = null;

                uint plaintextFlags = WlanProfileGetPlaintextKey;
                var plaintextResult = WlanGetProfile(clientHandle, ref interfaceGuid, profileName, IntPtr.Zero, out var plaintextXmlPtr, ref plaintextFlags, out _);
                if (plaintextResult == ErrorSuccess)
                {
                    try
                    {
                        plaintextXml = Marshal.PtrToStringUni(plaintextXmlPtr) ?? string.Empty;
                    }
                    finally
                    {
                        WlanFreeMemory(plaintextXmlPtr);
                    }
                }
                else if (plaintextResult == ErrorAccessDenied)
                {
                    // A jogosultsági mátrix (3. fejezet) szerinti kemény OS-szintű korlát:
                    // a nyílt szöveges kulcs csak admin joggal kérhető le.
                    keyAccessDenied = true;
                }
                else
                {
                    keyErrorMessage = Loc.T($"WlanGetProfile (plaintext) hiba: {plaintextResult}", $"WlanGetProfile (plaintext) error: {plaintextResult}");
                }

                result.Add(new WlanProfileRaw(profileName, basicXml, plaintextXml, keyAccessDenied, keyErrorMessage));
            }
        }
        finally
        {
            WlanCloseHandle(clientHandle, IntPtr.Zero);
        }

        return result;
    }

    private static void CheckResult(uint win32ErrorCode, string apiName)
    {
        if (win32ErrorCode != ErrorSuccess)
        {
            throw new InvalidOperationException(Loc.T($"{apiName} hiba: Win32 {win32ErrorCode}", $"{apiName} error: Win32 {win32ErrorCode}"));
        }
    }
}
