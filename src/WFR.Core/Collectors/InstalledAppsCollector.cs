using System.Runtime.Versioning;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Telepített alkalmazások" sor. Jogosultsági mátrix:
/// gépszintű (HKLM) lista normál joggal olvasható; más felhasználó per-user (HKCU)
/// telepítéseihez admin (a másik felhasználó hivjának betöltése) kellene - ezt a 0.1
/// nem vállalja, csak a jelenlegi munkamenet HKCU-ját olvassa, és ezt jelzi is.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class InstalledAppsCollector : ICollector
{
    public string ModuleName => Loc.T("Telepített alkalmazások", "Installed applications");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        var apps = InstalledAppsEnumerator.EnumerateAll(fieldErrors, cancellationToken);
        var data = new InstalledAppsData(apps, fieldErrors);

        var status = fieldErrors.Count == 0
            ? (apps.Count > 0 ? ModuleStatus.SikerTalalattal : ModuleStatus.SikerTalalatNelkul)
            : (apps.Count > 0 ? ModuleStatus.Reszleges : ModuleStatus.Hiba);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: apps.Count,
            Source: "Registry (Uninstall kulcsok: HKLM + HKLM\\WOW6432Node + HKCU)",
            Observation: Loc.T("Más felhasználó per-user (HKCU) telepítései nem szerepelnek (admin + hivbetöltés kellene, 0.1 nem vállalja).", "Other users' per-user (HKCU) installations are not listed (would require admin rights and hive loading; out of scope for 0.1).")
                + (fieldErrors.Count > 0 ? " " + string.Join("; ", fieldErrors) : ""),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: Loc.T("más felhasználó per-user telepítéseihez admin + hivbetöltés szükséges", "admin rights and hive loading required for other users' per-user installations"),
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }
}
