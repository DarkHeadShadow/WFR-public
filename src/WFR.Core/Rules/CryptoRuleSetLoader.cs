using System.Text.Json;
using System.Text.Json.Serialization;
using WFR.Core.Localization;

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
        return Localize(ruleSet ?? throw new InvalidDataException(Loc.T($"A szabálykészlet nem tölthető be: {rulesJsonPath}", $"The rule set could not be loaded: {rulesJsonPath}")));
    }

    /// <summary>Angol felületnél a szabály angol megnevezése kerül a riportba, ha van.</summary>
    private static CryptoRuleSet Localize(CryptoRuleSet rules) => !Loc.English ? rules : rules with
    {
        WalletFileRules = rules.WalletFileRules.Select(r => r with { DisplayName = r.DisplayNameEn ?? r.DisplayName }).ToList(),
        ExchangeDomains = rules.ExchangeDomains?.Select(r => r with { DisplayName = r.DisplayNameEn ?? r.DisplayName }).ToList(),
    };
}
