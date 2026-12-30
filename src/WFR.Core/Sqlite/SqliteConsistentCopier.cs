using Microsoft.Data.Sqlite;
using WFR.Core.Localization;

namespace WFR.Core.Sqlite;

/// <summary>
/// Projektterv 5. fejezet, "Zárolt/változó böngésző-adatbázisok kezelése" és
/// 11. fejezet 1. pont: élő, esetleg épp író folyamat által használt SQLite-adatbázisokról
/// (pl. Chrome/Edge History, Cookies) konzisztens másolat készítése.
///
/// Elsődleges módszer: SQLite Online Backup API (<see cref="SqliteConnection.BackupDatabase"/>),
/// ez a hivatalos, konzisztenciát biztosító megoldás egy éppen változó adatbázisról készítendő
/// másolathoz. Tartalék: nyers fájlmásolás (fő fájl + -wal/-shm), csak akkor, ha a Backup API
/// technikailag nem elérhető - ilyenkor a találat mellett explicit "lehetségesen inkonzisztens
/// olvasat" jelölés szükséges (<see cref="SqliteCopyResult.IsPossiblyInconsistent"/>).
/// </summary>
public sealed class SqliteConsistentCopier
{
    public async Task<SqliteCopyResult> CopyAsync(string sourceDbPath, string destinationDbPath, CancellationToken cancellationToken)
    {
        if (!File.Exists(sourceDbPath))
        {
            return new SqliteCopyResult(sourceDbPath, destinationDbPath, SqliteCopyMethod.Sikertelen, true,
                Loc.T("A forrás adatbázis fájl nem található.", "Source database file not found."));
        }

        var destinationDirectory = Path.GetDirectoryName(destinationDbPath);
        if (!string.IsNullOrEmpty(destinationDirectory))
        {
            Directory.CreateDirectory(destinationDirectory);
        }

        if (File.Exists(destinationDbPath))
        {
            File.Delete(destinationDbPath);
        }

        try
        {
            return await CopyWithOnlineBackupApiAsync(sourceDbPath, destinationDbPath, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return CopyWithRawFileFallback(sourceDbPath, destinationDbPath, ex.Message);
        }
    }

    private static async Task<SqliteCopyResult> CopyWithOnlineBackupApiAsync(string sourceDbPath, string destinationDbPath, CancellationToken cancellationToken)
    {
        // Pooling=false (itt és a másolat olvasásánál is): a pool a Dispose után is nyitva tartaná
        // a fájlt, így az ideiglenes másolat törlése csendben elhasalna.
        // mode=ReadOnly: a forrást kizárólag olvassuk, semmit nem módosítunk/hozunk létre rajta
        // (pl. nem generálunk -wal/-shm fájlt egy addig tiszta adatbázis mellé).
        var sourceConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = sourceDbPath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString();

        var destinationConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = destinationDbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString();

        await using var source = new SqliteConnection(sourceConnectionString);
        await using var destination = new SqliteConnection(destinationConnectionString);

        await source.OpenAsync(cancellationToken).ConfigureAwait(false);
        await destination.OpenAsync(cancellationToken).ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();
        source.BackupDatabase(destination);

        return new SqliteCopyResult(sourceDbPath, destinationDbPath, SqliteCopyMethod.OnlineBackupApi, IsPossiblyInconsistent: false, ErrorMessage: null);
    }

    private static SqliteCopyResult CopyWithRawFileFallback(string sourceDbPath, string destinationDbPath, string backupApiError)
    {
        try
        {
            File.Copy(sourceDbPath, destinationDbPath, overwrite: true);
            foreach (var suffix in new[] { "-wal", "-shm" })
            {
                var sidecarSource = sourceDbPath + suffix;
                if (File.Exists(sidecarSource))
                {
                    File.Copy(sidecarSource, destinationDbPath + suffix, overwrite: true);
                }
            }

            return new SqliteCopyResult(sourceDbPath, destinationDbPath, SqliteCopyMethod.RawFileCopyFallback, IsPossiblyInconsistent: true,
                Loc.T($"Online Backup API nem volt elérhető ({backupApiError}); nyers fájlmásolás történt, lehetségesen inkonzisztens olvasat.", $"Online Backup API was not available ({backupApiError}); a raw file copy was made, the read may be inconsistent."));
        }
        catch (Exception ex)
        {
            return new SqliteCopyResult(sourceDbPath, destinationDbPath, SqliteCopyMethod.Sikertelen, IsPossiblyInconsistent: true,
                Loc.T($"Sem az Online Backup API ({backupApiError}), sem a nyers fájlmásolás nem sikerült: {ex.Message}", $"Neither the Online Backup API ({backupApiError}) nor the raw file copy succeeded: {ex.Message}"));
        }
    }

    /// <summary>
    /// Projektterv 5. fejezet: "Az immutable URI-kapcsolat CSAK egy már bizonyítottan statikus
    /// (pl. a Backup API-val előállított) másolaton alkalmazható - élő, változó fájlra alkalmazva
    /// a zárolás és változásfigyelés kikapcsolása hibás eredményhez vezethet."
    /// Ezért ez a metódus szándékosan csak egy már elkészült, statikus másolat elérési útját fogadja.
    /// </summary>
    public static string BuildImmutableReadOnlyConnectionString(string staticCopyAbsolutePath)
    {
        var uri = new Uri(Path.GetFullPath(staticCopyAbsolutePath)).AbsoluteUri;
        return $"Data Source={uri}?mode=ro&immutable=1;Pooling=False";
    }
}
