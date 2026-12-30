namespace WFR.Core.Collectors;

/// <summary>
/// Kulcsszó-illesztés telepítettalkalmazás-neveken (böngésző-/kommunikációs-app felismerés
/// tartalék útja). Puszta `Contains` hamis pozitívot ad olyan nevekre, mint "HP Collaboration
/// Keyboard for Skype for Business" (egy HP periféria-illesztőprogram, nem a Skype maga) -
/// ez valós hiba volt, amit a Kommunikáció gyűjtő tesztje tárt fel (2026.09.20). A "for "/"with "
/// előtag kiszűri az ilyen kompatibilitási/kiegészítő neveket.
/// </summary>
internal static class AppNameKeywordMatcher
{
    internal static bool LooksLikeActualApp(string displayName, string keyword)
    {
        var index = displayName.IndexOf(keyword, StringComparison.OrdinalIgnoreCase);
        if (index < 0)
        {
            return false;
        }

        if (index == 0)
        {
            return true;
        }

        var before = displayName[..index].TrimEnd();
        return !before.EndsWith("for", StringComparison.OrdinalIgnoreCase)
            && !before.EndsWith("with", StringComparison.OrdinalIgnoreCase);
    }
}
