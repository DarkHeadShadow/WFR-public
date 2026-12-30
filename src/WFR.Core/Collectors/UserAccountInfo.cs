namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Felhasználók" sor: helyi fiókok és profilútvonalak,
/// a láthatóság és jogosultság jelölésével.
/// </summary>
public sealed record UserAccountInfo(
    string Name,
    string? FullName,
    string Sid,
    bool? Disabled,
    bool IsCurrentUser,
    string? ProfilePath,
    bool? ProfileAccessible,
    string? AccessNote
);

public sealed record UsersData(IReadOnlyList<UserAccountInfo> Accounts, IReadOnlyList<string> FieldErrors);
