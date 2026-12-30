using Microsoft.Data.Sqlite;
using WFR.Core.Sqlite;

namespace WFR.Core.Tests;

/// <summary>
/// A gyűjtők a böngésző-adatbázisok ideiglenes másolatait a futás végén törlik. Ha a
/// Microsoft.Data.Sqlite connection pool a bezárás után is nyitva tartja a fájlt, a törlés
/// elhasal, és a másolat (pl. a böngészési előzmény) az ügykönyvtár tmp mappájában marad.
/// </summary>
public class SqliteConsistentCopierTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "wfr-test-" + Guid.NewGuid().ToString("N"));
    private readonly string _source;
    private readonly string _workDir;

    public SqliteConsistentCopierTests()
    {
        Directory.CreateDirectory(_dir);
        _source = Path.Combine(_dir, "History");
        _workDir = Path.Combine(_dir, "tmp");

        using var connection = new SqliteConnection($"Data Source={_source};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "CREATE TABLE urls (url TEXT); INSERT INTO urls VALUES ('https://example.com/');";
        command.ExecuteNonQuery();
    }

    public void Dispose()
    {
        // Ha a teszt elbukik, a poolban ragadt kapcsolatok miatt a takarítás is elhasalna.
        SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private async Task<string> CopyAsync()
    {
        var copy = Path.Combine(_workDir, "History");
        var result = await new SqliteConsistentCopier().CopyAsync(_source, copy, CancellationToken.None);
        Assert.Equal(SqliteCopyMethod.OnlineBackupApi, result.Method);
        return copy;
    }

    [Fact]
    public async Task CopyAsync_ReleasesBothFiles()
    {
        await CopyAsync();

        Directory.Delete(_workDir, recursive: true);
        File.Delete(_source);

        Assert.False(Directory.Exists(_workDir));
        Assert.False(File.Exists(_source));
    }

    [Fact]
    public async Task ReadingTheCopy_ReleasesItOnDispose()
    {
        var copy = await CopyAsync();

        await using (var connection = new SqliteConnection(SqliteConsistentCopier.BuildImmutableReadOnlyConnectionString(copy)))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT url FROM urls";
            Assert.Equal("https://example.com/", await command.ExecuteScalarAsync());
        }

        Directory.Delete(_workDir, recursive: true);

        Assert.False(Directory.Exists(_workDir));
    }
}
