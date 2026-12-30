namespace WFR.Core.Rules;

/// <summary>
/// A hivatalos BIP-39 angol szólista (2048 szó, a bitcoin/bips GitHub repóból,
/// bip-0039/english.txt) - a seed phrase felismeréshez (4.2 fejezet). A lista NEM
/// tartalmazza a leggyakoribb angol funkciószavakat (pl. "the", "a", "is"), ezért egy
/// átlagos angol szövegben ritkán fordul elő 12+ egymást követő, kizárólag ebből a
/// listából álló szó - ez a felismerés alacsony hamis pozitív arányának technikai oka.
/// </summary>
internal static class Bip39WordList
{
    private static readonly Lazy<HashSet<string>> Words = new(LoadWords);

    internal static bool Contains(string word) => Words.Value.Contains(word);

    private static HashSet<string> LoadWords()
    {
        var assembly = typeof(Bip39WordList).Assembly;
        var resourceName = assembly.GetManifestResourceNames()
            .First(n => n.EndsWith("bip39-english.txt", StringComparison.OrdinalIgnoreCase));

        using var stream = assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Beágyazott erőforrás nem található: {resourceName}");
        using var reader = new StreamReader(stream);

        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.Trim();
            if (trimmed.Length > 0)
            {
                set.Add(trimmed);
            }
        }

        return set;
    }
}
