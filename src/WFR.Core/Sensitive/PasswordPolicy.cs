using WFR.Core.Localization;

namespace WFR.Core.Sensitive;

/// <summary>
/// Projektterv 3. fejezet, "Jelszókezelés (pontosítva, v1.8)": a titkosító jelszót a vizsgáló
/// adja meg kötelezően; minimum 8 karakter, kis- és nagybetű, valamint szám egyaránt szükséges.
/// </summary>
public static class PasswordPolicy
{
    public const int MinimumLength = 8;

    public static IReadOnlyList<string> Validate(string password)
    {
        var problems = new List<string>();

        if (password.Length < MinimumLength)
        {
            problems.Add(Loc.T($"Legalább {MinimumLength} karakter szükséges.", $"At least {MinimumLength} characters are required."));
        }
        if (!password.Any(char.IsLower))
        {
            problems.Add(Loc.T("Legalább egy kisbetű szükséges.", "At least one lowercase letter is required."));
        }
        if (!password.Any(char.IsUpper))
        {
            problems.Add(Loc.T("Legalább egy nagybetű szükséges.", "At least one uppercase letter is required."));
        }
        if (!password.Any(char.IsDigit))
        {
            problems.Add(Loc.T("Legalább egy szám szükséges.", "At least one digit is required."));
        }

        return problems;
    }

    public static bool IsValid(string password) => Validate(password).Count == 0;
}
