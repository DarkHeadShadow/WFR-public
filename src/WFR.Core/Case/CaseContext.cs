namespace WFR.Core.Case;

/// <summary>
/// Projektterv 2. fejezet, munkamenet 2. lépés és 8. fejezet 1. pont:
/// egy adott vizsgálati futás azonosító adatai.
/// </summary>
public sealed record CaseContext(
    string CaseId,
    string Investigator,
    string TargetMachine,
    string RunId,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset StartedAtLocal,
    string WfrVersion,
    string OutputRootDirectory
)
{
    public string CaseDirectory => Path.Combine(OutputRootDirectory, "Cases", CaseId, RunId);

    public string DataDirectory => Path.Combine(CaseDirectory, "data");

    public string LogsDirectory => Path.Combine(CaseDirectory, "logs");

    public string ReportDirectory => Path.Combine(CaseDirectory, "report");

    public static CaseContext Create(string caseId, string investigator, string outputRootDirectory)
    {
        var now = DateTimeOffset.Now;
        return new CaseContext(
            CaseId: caseId,
            Investigator: investigator,
            TargetMachine: Environment.MachineName,
            RunId: now.ToString("yyyyMMdd-HHmmss"),
            StartedAtUtc: now.ToUniversalTime(),
            StartedAtLocal: now,
            WfrVersion: typeof(CaseContext).Assembly.GetName().Version?.ToString() ?? "0.0.0",
            OutputRootDirectory: outputRootDirectory
        );
    }

    public void EnsureDirectories()
    {
        Directory.CreateDirectory(DataDirectory);
        Directory.CreateDirectory(LogsDirectory);
        Directory.CreateDirectory(ReportDirectory);
    }
}
