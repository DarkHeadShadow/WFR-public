using System.Runtime.CompilerServices;
using PdfSharp.Drawing;
using PdfSharp.Pdf;
using PdfSharp.Pdf.IO;
using WFR.Core.Sensitive;

namespace WFR.Core.Tests;

public class SensitivePdfWriterTests : IDisposable
{
    private const double MaxWidth = 400;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "wfr-test-" + Guid.NewGuid().ToString("N"));
    private readonly XGraphics _gfx;
    private readonly XFont _font;

    public SensitivePdfWriterTests()
    {
        Directory.CreateDirectory(_dir);
        // A statikus konstruktor regisztrálja a WfrFontResolver-t.
        RuntimeHelpers.RunClassConstructor(typeof(SensitivePdfWriter).TypeHandle);
        _gfx = XGraphics.CreateMeasureContext(new XSize(595, 842), XGraphicsUnit.Point, XPageDirection.Downwards);
        _font = new XFont("Segoe UI", 9, XFontStyleEx.Regular);
    }

    public void Dispose()
    {
        _gfx.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private List<string> Wrap(string text, double width = MaxWidth) =>
        SensitivePdfWriter.WrapText(_gfx, text, _font, width).ToList();

    [Fact]
    public void ShortText_StaysOnOneLine() =>
        Assert.Equal(new[] { "hello world" }, Wrap("hello world"));

    [Fact]
    public void ExistingLineBreaks_ArePreserved_IncludingEmptyLines() =>
        Assert.Equal(new[] { "a", "", "b", "c" }, Wrap("a\r\n\nb\rc"));

    [Fact]
    public void LongText_IsWrapped_NothingLost_NothingOverflows()
    {
        var text = string.Join(" ", Enumerable.Repeat("szó", 200));
        var lines = Wrap(text);

        Assert.True(lines.Count > 1);
        Assert.All(lines, l => Assert.True(_gfx.MeasureString(l, _font).Width <= MaxWidth, l));
        Assert.Equal(text, string.Join(" ", lines));
    }

    [Fact]
    public void LongUnbrokenToken_IsSplitAtCharacterBoundary_WithoutTruncation()
    {
        var token = new string('X', 500);
        var lines = Wrap(token);

        Assert.True(lines.Count > 1);
        Assert.All(lines, l => Assert.True(_gfx.MeasureString(l, _font).Width <= MaxWidth));
        Assert.Equal(token, string.Concat(lines));
    }

    [Fact]
    public void ControlCharacters_AreReplacedAndTabsExpanded()
    {
        var lines = Wrap("a\u0007b\tc");
        Assert.Single(lines);
        Assert.Equal("a b    c", lines[0]);
    }

    [Fact]
    public void Write_WeakPassword_Throws()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            new SensitivePdfWriter().Write(Path.Combine(_dir, "x.pdf"), "C1", "Vizsgáló", Findings(1), "gyenge"));
        Assert.Equal("password", ex.ParamName);
        Assert.False(File.Exists(Path.Combine(_dir, "x.pdf")));
    }

    [Fact]
    public void Write_ManyFindings_PaginatesAndEncrypts()
    {
        var path = Path.Combine(_dir, "sub", "s.pdf");
        const string password = "Titok1234";
        new SensitivePdfWriter().Write(path, "CASE-1", "Vizsgáló", Findings(120), password);

        Assert.True(File.Exists(path));
        Assert.ThrowsAny<Exception>(() => PdfReader.Open(path, PdfDocumentOpenMode.Import));
        Assert.ThrowsAny<Exception>(() => PdfReader.Open(path, "rossz", PdfDocumentOpenMode.Import));

        using var doc = PdfReader.Open(path, password, PdfDocumentOpenMode.Import);
        Assert.True(doc.PageCount > 1, $"Oldalszám: {doc.PageCount}");
    }

    [Fact]
    public void Write_HugeMultilineValue_SpansMultiplePages()
    {
        var path = Path.Combine(_dir, "big.pdf");
        var value = string.Join("\n", Enumerable.Range(0, 200).Select(i => $"sor {i}"));
        new SensitivePdfWriter().Write(path, "C", "V",
            new[] { new SensitiveFinding("Jelszó", "Chrome", "teszt", value) }, "Titok1234");

        using var doc = PdfReader.Open(path, "Titok1234", PdfDocumentOpenMode.Import);
        Assert.True(doc.PageCount >= 4, $"Oldalszám: {doc.PageCount}");
    }

    [Fact]
    public void Write_NoFindings_ProducesSinglePage()
    {
        var path = Path.Combine(_dir, "empty.pdf");
        new SensitivePdfWriter().Write(path, "C", "V", Array.Empty<SensitiveFinding>(), "Titok1234");

        using var doc = PdfReader.Open(path, "Titok1234", PdfDocumentOpenMode.Import);
        Assert.Equal(1, doc.PageCount);
    }

    private static List<SensitiveFinding> Findings(int count) =>
        Enumerable.Range(1, count)
            .Select(i => new SensitiveFinding("Jelszó", "Chrome", $"site{i}.example", $"érték-{i}"))
            .ToList();
}
