using System.Runtime.Versioning;
using Microsoft.Win32;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Megosztott logika a telepítési nyilvántartás (Uninstall registry kulcsok) beolvasásához.
/// Az <see cref="InstalledAppsCollector"/> és a Crypto &amp; Wallet Triage (4.1 fejezet,
/// "alkalmazás-telepítés bizonyítéka" tengely) egyaránt erre épül, hogy ne duplikálódjon
/// a registry-bejárás.
/// </summary>
[SupportedOSPlatform("windows")]
public static class InstalledAppsEnumerator
{
    private const string UninstallSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string UninstallSubKeyWow6432 = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    public static List<InstalledAppInfo> EnumerateAll(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var apps = new List<InstalledAppInfo>();
        ReadUninstallKeys(Registry.LocalMachine, UninstallSubKey, Loc.T("Gépszintű (HKLM)", "Machine-wide (HKLM)"), apps, fieldErrors, cancellationToken);
        ReadUninstallKeys(Registry.LocalMachine, UninstallSubKeyWow6432, Loc.T("Gépszintű, 32-bit (HKLM\\WOW6432Node)", "Machine-wide, 32-bit (HKLM\\WOW6432Node)"), apps, fieldErrors, cancellationToken);
        ReadUninstallKeys(Registry.CurrentUser, UninstallSubKey, Loc.T("Felhasználói, jelenlegi munkamenet (HKCU)", "Per-user, current session (HKCU)"), apps, fieldErrors, cancellationToken);
        return apps;
    }

    private static void ReadUninstallKeys(
        RegistryKey root, string subKeyPath, string scopeLabel,
        List<InstalledAppInfo> apps, List<string> fieldErrors, CancellationToken cancellationToken)
    {
        try
        {
            using var uninstallKey = root.OpenSubKey(subKeyPath);
            if (uninstallKey is null)
            {
                return;
            }

            foreach (var subKeyName in uninstallKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();

                using var appKey = uninstallKey.OpenSubKey(subKeyName);
                if (appKey is null)
                {
                    continue;
                }

                var displayName = appKey.GetValue("DisplayName") as string;
                if (string.IsNullOrWhiteSpace(displayName))
                {
                    continue;
                }

                // A rejtett rendszerösszetevőket/frissítéseket (SystemComponent=1) kihagyjuk,
                // mert nem a vizsgáló számára releváns, felhasználó által telepített programok.
                if (appKey.GetValue("SystemComponent") is int systemComponent && systemComponent == 1)
                {
                    continue;
                }

                apps.Add(new InstalledAppInfo(
                    displayName,
                    appKey.GetValue("DisplayVersion") as string,
                    appKey.GetValue("Publisher") as string,
                    appKey.GetValue("InstallDate") as string,
                    scopeLabel,
                    $"{root.Name}\\{subKeyPath}\\{subKeyName}"));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"{root.Name}\\{subKeyPath}: {ex.Message}");
        }
    }
}
