using System.Runtime.Versioning;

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
    public string ModuleName => "Telepített alkalmazások";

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
            Observation: "Más felhasználó per-user (HKCU) telepítései nem szerepelnek (admin + hivbetöltés kellene, 0.1 nem vállalja)."
                + (fieldErrors.Count > 0 ? " " + string.Join("; ", fieldErrors) : ""),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: "más felhasználó per-user telepítéseihez admin + hivbetöltés szükséges",
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }
}
