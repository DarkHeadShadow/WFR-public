using System.Security.Cryptography;
using System.Text.Json;

namespace WFR.Core.Evidence;

/// <summary>
/// Bizonyítékfájlok (gyűjtött nyers adatok, riport) lemezre írása és SHA-256 hash számítása.
/// </summary>
public sealed class EvidenceWriter
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _caseDirectory;

    public EvidenceWriter(string caseDirectory)
    {
        _caseDirectory = caseDirectory;
    }

    public async Task<EvidenceFile> WriteJsonAsync(string absolutePath, object data, CancellationToken cancellationToken)
    {
        var json = JsonSerializer.Serialize(data, JsonOptions);
        await File.WriteAllTextAsync(absolutePath, json, cancellationToken).ConfigureAwait(false);
        return await HashExistingFileAsync(absolutePath, cancellationToken).ConfigureAwait(false);
    }

    public async Task<EvidenceFile> HashExistingFileAsync(string absolutePath, CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(absolutePath);
        var hashBytes = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        var hashHex = Convert.ToHexString(hashBytes).ToLowerInvariant();
        var relativePath = Path.GetRelativePath(_caseDirectory, absolutePath).Replace('\\', '/');
        var sizeBytes = new FileInfo(absolutePath).Length;
        return new EvidenceFile(relativePath, hashHex, sizeBytes);
    }
}
