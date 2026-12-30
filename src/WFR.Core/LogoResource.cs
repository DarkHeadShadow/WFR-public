using WFR.Core.Localization;

namespace WFR.Core;

/// <summary>
/// A WFR logó (a `szimat_icon.ico` 256x256-os rétege) beágyazott erőforrásként - a HTML
/// riport fejléce és az érzékeny-adat PDF egyaránt ezt használja, hogy a kimeneti fájlok
/// önmagukban hordozhatók maradjanak (nincs külső fájlfüggőség).
/// </summary>
public static class LogoResource
{
    private static readonly Lazy<byte[]> PngBytes = new(LoadPngBytes);

    public static byte[] GetPngBytes() => PngBytes.Value;

    public static string GetBase64() => Convert.ToBase64String(PngBytes.Value);

    private static byte[] LoadPngBytes()
    {
        var assembly = typeof(LogoResource).Assembly;
        var resourceName = assembly.GetManifestResourceNames()
            .First(n => n.EndsWith("szimat_logo.png", StringComparison.OrdinalIgnoreCase));
        using var stream = assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException(Loc.T($"Beágyazott erőforrás nem található: {resourceName}", $"Embedded resource not found: {resourceName}"));
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }
}
