using WFR.Core.Localization;

namespace WFR.Core.Sqlite;

/// <summary>
/// A gyűjtők ideiglenes munkakönyvtára (pl. zárolt böngésző-adatbázisok konzisztens másolatai).
/// Projektterv 5. fejezet: ideiglenes másolat CSAK a választott kimeneti meghajtóra kerülhet,
/// soha nem a vizsgált gép rendszerlemezére (%TEMP%). Ezért a gyökeret a <c>CaseRunner</c>
/// állítja be az ügykönyvtáron belülre, és ha nincs beállítva, a létrehozás hibával leáll -
/// nincs csendes visszaesés a rendszer Temp mappájára.
/// </summary>
internal static class ScratchDirectory
{
    private static string? _root;

    internal static void SetRoot(string root)
    {
        _root = root;
    }

    /// <summary>Törli a (már üres) gyökérmappát, és kikapcsolja a munkakönyvtárak létrehozását.</summary>
    internal static void Reset()
    {
        var root = _root;
        _root = null;
        if (root is null)
        {
            return;
        }

        try
        {
            if (Directory.Exists(root) && !Directory.EnumerateFileSystemEntries(root).Any())
            {
                Directory.Delete(root);
            }
        }
        catch
        {
            // Nem kritikus: legfeljebb egy üres mappa marad az ügykönyvtárban.
        }
    }

    internal static string Create(string prefix)
    {
        if (_root is null)
        {
            throw new InvalidOperationException(
                Loc.T("Az ideiglenes munkakönyvtár gyökere nincs beállítva (a CaseRunner állítja be az ügykönyvtáron belülre). ", "The root of the temporary working directory is not set (CaseRunner sets it inside the case folder). ") +
                Loc.T("A WFR szándékosan nem ír a vizsgált gép Temp mappájába.", "WFR deliberately never writes to the Temp folder of the examined machine."));
        }

        var path = Path.Combine(_root, prefix + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
