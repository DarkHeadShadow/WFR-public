using System.Management;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Felhasználók" sor és jogosultsági mátrix: helyi fiókok listája
/// normál felhasználói joggal olvasható; a profil TARTALMÁHOZ (nem a puszta útvonalhoz)
/// más felhasználó esetén admin kell - a WFR ezt fiókonként ellenőrzi és jelöli.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class UsersCollector : ICollector
{
    public string ModuleName => Loc.T("Felhasználók", "Users");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        var accounts = new List<UserAccountInfo>();
        var currentUserSid = WindowsIdentity.GetCurrent().User?.Value;
        var profilePaths = ReadProfilePaths(fieldErrors);

        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name, FullName, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount = TRUE");
            foreach (var mo in searcher.Get())
            {
                cancellationToken.ThrowIfCancellationRequested();

                var name = mo["Name"]?.ToString() ?? "?";
                var fullName = mo["FullName"]?.ToString();
                var sid = mo["SID"]?.ToString() ?? "";
                var disabled = mo["Disabled"] as bool?;
                var isCurrentUser = sid.Equals(currentUserSid, StringComparison.OrdinalIgnoreCase);

                profilePaths.TryGetValue(sid, out var profilePath);
                var (accessible, note) = CheckProfileAccess(profilePath, isCurrentUser);

                accounts.Add(new UserAccountInfo(name, fullName, sid, disabled, isCurrentUser, profilePath, accessible, note));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"Win32_UserAccount: {ex.Message}");
        }

        var data = new UsersData(accounts, fieldErrors);
        var inaccessibleProfileCount = accounts.Count(a => a.ProfileAccessible == false);

        // Jogosultsági mátrix (3. fejezet): más felhasználó profiltartalmához admin kell -
        // ha ez korlátozott, az eredmény "részleges", nem hallgatható el sikerként.
        var status = fieldErrors.Count > 0 && accounts.Count == 0
            ? ModuleStatus.Hiba
            : accounts.Count == 0
                ? ModuleStatus.SikerTalalatNelkul
                : (fieldErrors.Count > 0 || inaccessibleProfileCount > 0)
                    ? ModuleStatus.Reszleges
                    : ModuleStatus.SikerTalalattal;

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: accounts.Count,
            Source: "WMI (Win32_UserAccount) + Registry (ProfileList)",
            Observation: fieldErrors.Count == 0 ? null : string.Join("; ", fieldErrors),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó profiltartalmához admin szükséges", "admin rights required for other users' profile contents"),
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }

    private static Dictionary<string, string> ReadProfilePaths(List<string> fieldErrors)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var profileListKey = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            if (profileListKey is null)
            {
                fieldErrors.Add(Loc.T("ProfileList registry kulcs nem érhető el.", "ProfileList registry key is not accessible."));
                return result;
            }

            foreach (var sidName in profileListKey.GetSubKeyNames())
            {
                using var sidKey = profileListKey.OpenSubKey(sidName);
                var path = sidKey?.GetValue("ProfileImagePath") as string;
                if (!string.IsNullOrEmpty(path))
                {
                    result[sidName] = path;
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"ProfileList: {ex.Message}");
        }

        return result;
    }

    private static (bool? Accessible, string? Note) CheckProfileAccess(string? profilePath, bool isCurrentUser)
    {
        if (string.IsNullOrEmpty(profilePath))
        {
            return (null, Loc.T("nincs regisztrált profilútvonal", "no registered profile path"));
        }

        if (isCurrentUser)
        {
            return (true, Loc.T("saját profil", "own profile"));
        }

        try
        {
            using var enumerator = Directory.EnumerateFileSystemEntries(profilePath).GetEnumerator();
            enumerator.MoveNext();
            return (true, null);
        }
        catch (UnauthorizedAccessException)
        {
            return (false, Loc.T("nincs hozzáférés (admin szükséges)", "access denied (admin rights required)"));
        }
        catch (DirectoryNotFoundException)
        {
            return (false, Loc.T("profilkönyvtár nem található", "profile folder not found"));
        }
        catch (Exception ex)
        {
            return (null, ex.Message);
        }
    }
}
