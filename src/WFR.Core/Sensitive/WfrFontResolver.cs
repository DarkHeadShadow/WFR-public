using PdfSharp.Fonts;

namespace WFR.Core.Sensitive;

/// <summary>
/// Projektterv 1. fejezet: a WFR kizárólag Windows x64-en fut, ezért a jelszóval védett PDF
/// (3./11. fejezet) renderelésekor a rendszer saját Segoe UI betűtípusait használjuk,
/// külön betűtípus-fájl csomagolása nélkül.
/// PDFsharp .NET-en (nem GDI/WPF build) nem old fel automatikusan rendszer-betűtípust,
/// explicit <see cref="IFontResolver"/> szükséges - lásd https://docs.pdfsharp.net/link/font-resolving.html.
/// </summary>
internal sealed class WfrFontResolver : IFontResolver
{
    private const string RegularFaceName = "SegoeUI#Regular";
    private const string BoldFaceName = "SegoeUI#Bold";

    private readonly Dictionary<string, byte[]> _fontCache = new();

    public FontResolverInfo ResolveTypeface(string familyName, bool bold, bool italic)
    {
        return new FontResolverInfo(bold ? BoldFaceName : RegularFaceName);
    }

    public byte[] GetFont(string faceName)
    {
        if (_fontCache.TryGetValue(faceName, out var cached))
        {
            return cached;
        }

        var fontsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Fonts);
        var fileName = faceName == BoldFaceName ? "segoeuib.ttf" : "segoeui.ttf";
        var bytes = File.ReadAllBytes(Path.Combine(fontsDirectory, fileName));
        _fontCache[faceName] = bytes;
        return bytes;
    }
}
