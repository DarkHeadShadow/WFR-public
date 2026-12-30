using System.Runtime.Versioning;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Megosztott böngésző-profil felderítés. A <see cref="BrowserCollector"/> mély kinyerése
/// mellett a <see cref="CommunicationCollector"/> is erre épül a webes levelezés
/// (böngészési előzményből felismert gmail.com/outlook.com stb.) kereséséhez - így a
/// böngésző-lista és a profilszerkezet-kezelés (Opera lapos elrendezése) egy helyen él.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class BrowserProfileLocator
{
    internal sealed record BrowserProfileLocation(string BrowserName, string ProfileName, string ProfileDir, bool IsFirefox);

    internal static List<BrowserProfileLocation> FindAllProfiles(List<string> fieldErrors, CancellationToken cancellationToken)
    {
        var result = new List<BrowserProfileLocation>();
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        (string Name, string UserDataRoot, bool FlatSingleProfile)[] chromiumBrowsers =
        [
            ("Chrome", Path.Combine(localAppData, "Google", "Chrome", "User Data"), false),
            ("Edge", Path.Combine(localAppData, "Microsoft", "Edge", "User Data"), false),
            ("Brave", Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data"), false),
            ("Vivaldi", Path.Combine(localAppData, "Vivaldi", "User Data"), false),
            ("Opera", Path.Combine(roamingAppData, "Opera Software", "Opera Stable"), true),
            ("Opera GX", Path.Combine(roamingAppData, "Opera Software", "Opera GX Stable"), true),
        ];

        foreach (var (name, userDataRoot, flatSingleProfile) in chromiumBrowsers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Directory.Exists(userDataRoot))
            {
                continue;
            }

            if (flatSingleProfile)
            {
                result.Add(new BrowserProfileLocation(name, "(alap profil)", userDataRoot, false));
                continue;
            }

            try
            {
                foreach (var profileDir in Directory.EnumerateDirectories(userDataRoot)
                    .Where(d => Path.GetFileName(d) == "Default" || Path.GetFileName(d).StartsWith("Profile ", StringComparison.Ordinal)))
                {
                    result.Add(new BrowserProfileLocation(name, Path.GetFileName(profileDir), profileDir, false));
                }
            }
            catch (Exception ex)
            {
                fieldErrors.Add(Loc.T($"{name} profilok listázása: {ex.Message}", $"Listing {name} profiles: {ex.Message}"));
            }
        }

        var firefoxProfilesRoot = Path.Combine(roamingAppData, "Mozilla", "Firefox", "Profiles");
        if (Directory.Exists(firefoxProfilesRoot))
        {
            try
            {
                foreach (var profileDir in Directory.EnumerateDirectories(firefoxProfilesRoot))
                {
                    result.Add(new BrowserProfileLocation("Firefox", Path.GetFileName(profileDir), profileDir, true));
                }
            }
            catch (Exception ex)
            {
                fieldErrors.Add(Loc.T($"Firefox profilok listázása: {ex.Message}", $"Listing Firefox profiles: {ex.Message}"));
            }
        }

        return result;
    }
}
