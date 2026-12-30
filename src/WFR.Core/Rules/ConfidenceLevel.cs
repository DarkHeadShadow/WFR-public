namespace WFR.Core.Rules;

/// <summary>
/// Projektterv 4.1 fejezet: "Megbízhatósági pontozás - három FÜGGETLEN tengelyre bontva."
/// Ez az egyes tengelyeken belüli, önálló megbízhatósági szint.
/// </summary>
public enum ConfidenceLevel
{
    Alacsony,
    Kozepes,
    Magas,
}
