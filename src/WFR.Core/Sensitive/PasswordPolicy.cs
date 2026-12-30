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
            problems.Add($"Legalább {MinimumLength} karakter szükséges.");
        }
        if (!password.Any(char.IsLower))
        {
            problems.Add("Legalább egy kisbetű szükséges.");
        }
        if (!password.Any(char.IsUpper))
        {
            problems.Add("Legalább egy nagybetű szükséges.");
        }
        if (!password.Any(char.IsDigit))
        {
            problems.Add("Legalább egy szám szükséges.");
        }

        return problems;
    }

    public static bool IsValid(string password) => Validate(password).Count == 0;
}
