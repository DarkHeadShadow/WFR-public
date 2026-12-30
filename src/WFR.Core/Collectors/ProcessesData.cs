namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Folyamatok és szolgáltatások" sor: PID, név, futtatható
/// elérési út ha elérhető, állapot; részleges hozzáférés jelzése.
/// </summary>
public sealed record ProcessInfo(int Pid, string Name, string? ExecutablePath, bool PathAccessible, string? Note);

public sealed record ServiceInfo(string Name, string DisplayName, string Status);

public sealed record ProcessesData(
    IReadOnlyList<ProcessInfo> Processes,
    IReadOnlyList<ServiceInfo> Services,
    IReadOnlyList<string> FieldErrors
);
