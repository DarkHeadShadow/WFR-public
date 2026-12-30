using System.Text.Json;
using System.Text.Json.Serialization;

namespace WFR.Core.Rules;

public static class CryptoRuleSetLoader
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static async Task<CryptoRuleSet> LoadAsync(string rulesJsonPath, CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(rulesJsonPath);
        var ruleSet = await JsonSerializer.DeserializeAsync<CryptoRuleSet>(stream, JsonOptions, cancellationToken)
            .ConfigureAwait(false);
        return ruleSet ?? throw new InvalidDataException($"A szabálykészlet nem tölthető be: {rulesJsonPath}");
    }
}
