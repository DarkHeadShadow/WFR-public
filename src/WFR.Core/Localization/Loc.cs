namespace WFR.Core.Localization;

/// <summary>
/// Kétnyelvű (magyar/angol) szövegek. A két változat a használat helyén, egymás mellett áll,
/// így egyik sem maradhat le. A nyelvet a felület állítja be; vizsgálat közben nem változik.
/// </summary>
public static class Loc
{
    public static bool English { get; set; }

    public static string T(string hungarian, string english) => English ? english : hungarian;
}
