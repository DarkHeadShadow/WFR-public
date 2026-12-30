using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WFR.Core.Audit;

namespace WFR.Core.Tests;

public class AuditLoggerTests : IDisposable
{
    private static readonly string Genesis = new('0', 64);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "wfr-test-" + Guid.NewGuid().ToString("N"));

    public AuditLoggerTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string Hash(AuditLogEntry e)
    {
        var payload = $"{e.PreviousHash}|{e.Sequence}|{e.TimestampUtc:O}|{e.EventType}|{e.Data}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
    }

    private static List<AuditLogEntry> Read(string path) =>
        File.ReadAllLines(path).Select(l => JsonSerializer.Deserialize<AuditLogEntry>(l)!).ToList();

    private async Task<string> WriteLogAsync(int events)
    {
        var path = Path.Combine(_dir, "audit.jsonl");
        await using (var logger = await AuditLogger.CreateAsync(path))
        {
            for (var i = 0; i < events; i++)
            {
                await logger.LogAsync("ESEMENY", new { Index = i });
            }
        }
        return path;
    }

    [Fact]
    public async Task Log_StartsWithGenesis_AndEndsWithClose()
    {
        var entries = Read(await WriteLogAsync(3));

        Assert.Equal(5, entries.Count); // indítás + 3 + lezárás
        Assert.Equal("NAPLO_INDITAS", entries[0].EventType);
        Assert.Equal(Genesis, entries[0].PreviousHash);
        Assert.Equal("NAPLO_LEZARAS", entries[^1].EventType);
    }

    [Fact]
    public async Task Log_HasContiguousSequence_AndLinkedHashes()
    {
        var entries = Read(await WriteLogAsync(5));

        for (var i = 0; i < entries.Count; i++)
        {
            Assert.Equal(i + 1, entries[i].Sequence);
            Assert.Equal(Hash(entries[i]), entries[i].Hash);
            if (i > 0)
            {
                Assert.Equal(entries[i - 1].Hash, entries[i].PreviousHash);
            }
        }
    }

    [Fact]
    public async Task TamperedEntry_BreaksTheChain()
    {
        var path = await WriteLogAsync(3);
        var entries = Read(path);
        var tampered = entries[2] with { Data = "{\"Index\":999}" };

        Assert.NotEqual(tampered.Hash, Hash(tampered));
        // A következő bejegyzés PreviousHash-e még az eredeti hash-re mutat.
        Assert.Equal(entries[2].Hash, entries[3].PreviousHash);
    }

    [Fact]
    public async Task ConcurrentLogging_KeepsChainIntact()
    {
        var path = Path.Combine(_dir, "concurrent.jsonl");
        await using (var logger = await AuditLogger.CreateAsync(path))
        {
            await Task.WhenAll(Enumerable.Range(0, 50).Select(i => logger.LogAsync("PAR", new { i })));
        }

        var entries = Read(path);
        Assert.Equal(52, entries.Count);
        for (var i = 1; i < entries.Count; i++)
        {
            Assert.Equal(entries[i - 1].Hash, entries[i].PreviousHash);
            Assert.Equal(Hash(entries[i]), entries[i].Hash);
        }
    }

    [Fact]
    public async Task CreateAsync_RefusesToOverwriteExistingLog()
    {
        var path = await WriteLogAsync(0);
        await Assert.ThrowsAsync<IOException>(() => AuditLogger.CreateAsync(path));
    }
}
