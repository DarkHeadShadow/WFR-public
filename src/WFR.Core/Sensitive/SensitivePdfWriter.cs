using PdfSharp.Drawing;
using PdfSharp.Fonts;
using PdfSharp.Pdf;
using WFR.Core.Localization;

namespace WFR.Core.Sensitive;

/// <summary>
/// Projektterv 3. fejezet és 11. fejezet 4. pont: jelszóval védett, AES-256 titkosítású PDF
/// az érzékeny találatok (böngésző jelszavak, Wi-Fi kulcsok) teljes értékéhez.
/// Az AES-256-ot a PdfSharp (MIT licenc, 6.2.4) natívan támogatja a szabványos biztonsági
/// kezelő V5 módjával (PDF 2.0) - ez az elsődleges jelölt, régebbi (40/128-bites RC4)
/// titkosítás nem használható.
/// </summary>
public sealed class SensitivePdfWriter
{
    private const double MarginLeft = 40;
    private const double MarginTop = 40;
    private const double MarginRight = 40;
    private const double MarginBottom = 40;
    private const double LineHeight = 16;

    static SensitivePdfWriter()
    {
        GlobalFontSettings.FontResolver = new WfrFontResolver();
    }

    public void Write(string outputPath, string caseId, string investigator, IReadOnlyList<SensitiveFinding> findings, string password)
    {
        var problems = PasswordPolicy.Validate(password);
        if (problems.Count > 0)
        {
            throw new ArgumentException(
                Loc.T($"A jelszó nem felel meg a komplexitási követelménynek: {string.Join(" ", problems)}", $"The password does not meet the complexity requirement: {string.Join(" ", problems)}"),
                nameof(password));
        }

        using var document = new PdfDocument();
        document.Info.Title = Loc.T($"WFR érzékeny találatok - {caseId}", $"WFR sensitive findings - {caseId}");

        var titleFont = new XFont("Segoe UI", 14, XFontStyleEx.Bold);
        var headerFont = new XFont("Segoe UI", 10, XFontStyleEx.Bold);
        var bodyFont = new XFont("Segoe UI", 9, XFontStyleEx.Regular);

        var page = document.AddPage();
        var gfx = XGraphics.FromPdfPage(page);
        double y = MarginTop;

        const double logoSize = 28;
        using (var logoStream = new MemoryStream(LogoResource.GetPngBytes()))
        using (var logo = XImage.FromStream(logoStream))
        {
            gfx.DrawImage(logo, MarginLeft, y, logoSize, logoSize);
        }
        gfx.DrawString(Loc.T("WinForensicReporter - Érzékeny találatok", "WinForensicReporter - Sensitive findings"), titleFont, XBrushes.Black, MarginLeft + logoSize + 10, y + logoSize / 2 - 8);
        y += logoSize + LineHeight * 0.5;
        gfx.DrawString(Loc.T($"Ügyazonosító: {caseId}    Vizsgáló: {investigator}", $"Case ID: {caseId}    Examiner: {investigator}"), bodyFont, XBrushes.Black, MarginLeft, y);
        y += LineHeight * 2;

        void StartNewPage()
        {
            page = document.AddPage();
            gfx = XGraphics.FromPdfPage(page);
            y = MarginTop;
        }

        // Minden találat egy blokk: egy (szükség esetén tördelt) fejlécsor, alatta az ÉRTÉK
        // teljes szélességben, sortöréssel és oldaltöréssel - semmi nem csonkolódik és nem lóg ki
        // az oldalról (a hosszú, többsoros értékek, pl. PowerShell parancsblokkok is teljesek).
        var contentWidth = page.Width.Point - MarginLeft - MarginRight;
        var index = 0;
        foreach (var finding in findings)
        {
            index++;
            var headerLines = WrapText(gfx, $"{index}. {finding.Category} | {finding.Source} | {finding.Label}", headerFont, contentWidth).ToList();
            var valueLines = WrapText(gfx, finding.Value ?? string.Empty, bodyFont, contentWidth - 10).ToList();

            // A fejléc és az érték első sora együtt maradjon.
            if (y + LineHeight * (headerLines.Count + 1) > page.Height.Point - MarginBottom)
            {
                StartNewPage();
            }

            foreach (var line in headerLines)
            {
                gfx.DrawString(line, headerFont, XBrushes.Black, MarginLeft, y);
                y += LineHeight;
            }

            foreach (var line in valueLines)
            {
                if (y > page.Height.Point - MarginBottom)
                {
                    StartNewPage();
                }

                gfx.DrawString(line, bodyFont, XBrushes.Black, MarginLeft + 10, y);
                y += LineHeight;
            }

            y += 6;
        }

        // Kizárólag AES-256 (V5, PDF 2.0) fogadható el - lásd 3. fejezet.
        // Megjegyzés (spike, 11. fejezet 4. pont): a V5 csak a PdfDocument.SecurityHandler
        // (PdfStandardSecurityHandler) API-ján érhető el - a SecuritySettings wrapper
        // (PdfSecuritySettings) nem tartalmazza a SetEncryptionToV5 metódust.
        document.SecurityHandler.UserPassword = password;
        document.SecurityHandler.OwnerPassword = password;
        document.SecurityHandler.SetEncryptionToV5();

        var directory = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        document.Save(outputPath);
    }

    /// <summary>
    /// Szöveg tördelése adott szélességre: a meglévő sortöréseket megtartja, a hosszú sorokat
    /// lehetőleg szóköznél, egyébként karakterhatáron töri. Semmit nem csonkol.
    /// </summary>
    internal static IEnumerable<string> WrapText(XGraphics gfx, string text, XFont font, double maxWidth)
    {
        var normalized = text.Replace("\r\n", "\n").Replace('\r', '\n').Replace("\t", "    ");
        foreach (var rawLine in normalized.Split('\n'))
        {
            // A vezérlőkarakterek (a sortörésen kívül) nem megjeleníthetők a PDF-ben.
            var line = new string(rawLine.Select(ch => char.IsControl(ch) ? ' ' : ch).ToArray());
            if (line.Length == 0)
            {
                yield return string.Empty;
                continue;
            }

            var start = 0;
            while (start < line.Length)
            {
                // A leghosszabb, még elférő darab bináris kereséssel (legalább 1 karakter).
                var low = 1;
                var high = line.Length - start;
                var best = 1;
                while (low <= high)
                {
                    var mid = (low + high) / 2;
                    if (gfx.MeasureString(line.Substring(start, mid), font).Width <= maxWidth)
                    {
                        best = mid;
                        low = mid + 1;
                    }
                    else
                    {
                        high = mid - 1;
                    }
                }

                var take = best;
                if (start + take < line.Length)
                {
                    var space = line.LastIndexOf(' ', start + take - 1, take);
                    if (space > start)
                    {
                        take = space - start + 1;
                    }
                }

                yield return line.Substring(start, take).TrimEnd();
                start += take;
            }
        }
    }
}
