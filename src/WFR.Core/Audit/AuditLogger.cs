using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WFR.Core.Audit;

/// <summary>
/// Append-only, lánc-hash-elt auditnapló (5. fejezet). Egy WFR-futáshoz egy példány tartozik.
/// </summary>
public sealed class AuditLogger : IAsyncDisposable
{
    private static readonly string GenesisHash = new('0', 64);

    private readonly StreamWriter _writer;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private long _sequence;
    private string _previousHash = GenesisHash;

    private AuditLogger(StreamWriter writer)
    {
        _writer = writer;
    }

    public static async Task<AuditLogger> CreateAsync(string auditLogPath, CancellationToken cancellationToken = default)
    {
        var stream = new FileStream(auditLogPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        var writer = new StreamWriter(stream, Encoding.UTF8) { AutoFlush = true };
        var logger = new AuditLogger(writer);
        await logger.LogAsync("NAPLO_INDITAS", null, cancellationToken).ConfigureAwait(false);
        return logger;
    }

    public async Task<AuditLogEntry> LogAsync(string eventType, object? data, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var sequence = ++_sequence;
            var timestampUtc = DateTimeOffset.UtcNow;
            var serializedData = data is null ? null : JsonSerializer.Serialize(data);

            var hash = ComputeHash(_previousHash, sequence, timestampUtc, eventType, serializedData);
            var entry = new AuditLogEntry(sequence, timestampUtc, eventType, serializedData, _previousHash, hash);

            var line = JsonSerializer.Serialize(entry);
            await _writer.WriteLineAsync(line.AsMemory(), cancellationToken).ConfigureAwait(false);

            _previousHash = hash;
            return entry;
        }
        finally
        {
            _lock.Release();
        }
    }

    private static string ComputeHash(string previousHash, long sequence, DateTimeOffset timestampUtc, string eventType, string? data)
    {
        var payload = $"{previousHash}|{sequence}|{timestampUtc:O}|{eventType}|{data}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public async ValueTask DisposeAsync()
    {
        await LogAsync("NAPLO_LEZARAS", null).ConfigureAwait(false);
        await _writer.DisposeAsync().ConfigureAwait(false);
        _lock.Dispose();
    }
}
