namespace WFR.Core;

/// <summary>
/// Projektterv 2. fejezet, "Futási állapotok": minden modulhoz külön rögzítendő állapot.
/// </summary>
public enum ModuleStatus
{
    SikerTalalattal,
    SikerTalalatNelkul,
    Reszleges,
    NincsHozzaferes,
    NemFutottLe,
    Hiba,
}
