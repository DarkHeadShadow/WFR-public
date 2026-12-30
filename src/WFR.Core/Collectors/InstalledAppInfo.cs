namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Telepített alkalmazások" sor: teljes programlista a
/// telepítési nyilvántartásból (Uninstall registry kulcsok).
/// </summary>
public sealed record InstalledAppInfo(string DisplayName, string? DisplayVersion, string? Publisher, string? InstallDate, string Scope, string RegistryKeyPath);

public sealed record InstalledAppsData(IReadOnlyList<InstalledAppInfo> Applications, IReadOnlyList<string> FieldErrors);
