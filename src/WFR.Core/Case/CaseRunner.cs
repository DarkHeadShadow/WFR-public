using System.Globalization;
using System.Text;
using System.Text.Json;
using WFR.Core.Audit;
using WFR.Core.Collectors;
using WFR.Core.Evidence;
using WFR.Core.Reporting;
using WFR.Core.Sensitive;
using WFR.Core.Sqlite;

namespace WFR.Core.Case;

/// <summary>
/// Az első vertikális szelet vezénylője (6. fejezet):
/// ügyadat → gyűjtő(k) → audit (lánc-hash) → HTML riport → lezárás.
/// </summary>
public sealed class CaseRunner
{
    private static readonly JsonSerializerOptions ManifestJsonOptions = new() { WriteIndented = true };

    /// <summary>Tudatosan eltérő névvel a végleges "manifest.json"-tól - lásd <see cref="TryWritePartialSummary"/>.</summary>
    private const string PartialSummaryFileName = "RESZLEGES-NEM-VEGLEGES-osszesito.json";

    private readonly IReadOnlyList<ICollector> _collectors;
    private readonly string _reportTemplatePath;

    public CaseRunner(IReadOnlyList<ICollector> collectors, string reportTemplatePath)
    {
        _collectors = collectors;
        _reportTemplatePath = reportTemplatePath;
    }

    /// <summary>
    /// Projektterv 3. fejezet: <paramref name="sensitiveDataEncryptionPassword"/> csak akkor
    /// kerül ténylegesen felhasználásra, ha valamelyik gyűjtő érzékeny találatot (pl. Wi-Fi
    /// jelszót) termel - egyébként a paraméter egyszerűen figyelmen kívül marad, sehova nem
    /// kerül be (nem a case könyvtárba, nem a naplóba).
    /// </summary>
    public async Task<CaseRunResult> RunAsync(CaseContext context, string sensitiveDataEncryptionPassword, CancellationToken cancellationToken)
    {
        context.EnsureDirectories();

        // Ideiglenes másolatok (pl. böngésző-adatbázisok) kizárólag az ügykönyvtáron belülre kerülhetnek (5. fejezet).
        ScratchDirectory.SetRoot(Path.Combine(context.CaseDirectory, "tmp"));

        var evidenceWriter = new EvidenceWriter(context.CaseDirectory);
        var dataEvidenceFiles = new List<EvidenceFile>();
        var outputs = new List<CollectorOutput>();

        var auditLogPath = Path.Combine(context.LogsDirectory, "audit.log");
        var auditLogger = await AuditLogger.CreateAsync(auditLogPath, cancellationToken).ConfigureAwait(false);
        var auditLoggerDisposed = false;
        try
        {
            await auditLogger.LogAsync("UGY_INDITAS", new
            {
                context.CaseId,
                context.Investigator,
                context.TargetMachine,
                context.RunId,
                context.WfrVersion,
            }, cancellationToken).ConfigureAwait(false);

            foreach (var collector in _collectors)
            {
                await auditLogger.LogAsync("MODUL_INDITAS", new { Module = collector.ModuleName }, cancellationToken).ConfigureAwait(false);

                CollectorOutput output;
                try
                {
                    output = await collector.CollectAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    var errorResult = new CollectorResult(
                        ModuleName: collector.ModuleName,
                        Status: ModuleStatus.Hiba,
                        FindingCount: 0,
                        Source: "-",
                        Observation: ex.Message,
                        Timestamp: DateTimeOffset.UtcNow,
                        RuleSetVersion: null,
                        PermissionConstraint: null,
                        ErrorType: ex.GetType().Name);
                    output = new CollectorOutput(errorResult, null);
                }

                outputs.Add(output);

                if (output.Data is not null)
                {
                    var fileName = $"{Slugify(collector.ModuleName)}.json";
                    var path = Path.Combine(context.DataDirectory, fileName);
                    var evidence = await evidenceWriter.WriteJsonAsync(path, output.Data, cancellationToken).ConfigureAwait(false);
                    dataEvidenceFiles.Add(evidence);
                }

                await auditLogger.LogAsync("MODUL_LEZARAS", new
                {
                    Module = collector.ModuleName,
                    output.Result.Status,
                    output.Result.FindingCount,
                }, cancellationToken).ConfigureAwait(false);
            }

            // Érzékeny találatok (pl. Wi-Fi jelszavak) összegyűjtése és - ha van ilyen -
            // jelszóval védett, AES-256 titkosítású PDF-be írása (3. fejezet). A riport
            // ELŐTT történik, hogy a PDF hash-e is bekerülhessen a nyílt evidence-listába.
            var allSensitiveFindings = outputs.SelectMany(o => o.SensitiveFindings ?? []).ToList();
            if (allSensitiveFindings.Count > 0)
            {
                var sensitivePdfPath = Path.Combine(context.ReportDirectory, "erzekeny-talalatok.pdf");
                new SensitivePdfWriter().Write(
                    sensitivePdfPath, context.CaseId, context.Investigator, allSensitiveFindings, sensitiveDataEncryptionPassword);

                var sensitivePdfEvidence = await evidenceWriter.HashExistingFileAsync(sensitivePdfPath, cancellationToken).ConfigureAwait(false);
                dataEvidenceFiles.Add(sensitivePdfEvidence);

                await auditLogger.LogAsync("ERZEKENY_PDF_KESZ", new
                {
                    FindingCount = allSensitiveFindings.Count,
                    sensitivePdfEvidence.RelativePath,
                    sensitivePdfEvidence.Sha256Hex,
                }, cancellationToken).ConfigureAwait(false);
            }

            var reportHtmlPath = Path.Combine(context.ReportDirectory, "report.html");
            var renderer = new ReportRenderer();
            await renderer.RenderAsync(context, outputs, dataEvidenceFiles, _reportTemplatePath, reportHtmlPath, cancellationToken).ConfigureAwait(false);

            var reportEvidence = await evidenceWriter.HashExistingFileAsync(reportHtmlPath, cancellationToken).ConfigureAwait(false);
            await auditLogger.LogAsync("RIPORT_KESZ", new { reportEvidence.RelativePath, reportEvidence.Sha256Hex }, cancellationToken).ConfigureAwait(false);

            // Az auditnaplót itt zárjuk le (ez írja a NAPLO_LEZARAS bejegyzést) - utána hash-elhető a végleges tartalma.
            await auditLogger.DisposeAsync().ConfigureAwait(false);
            auditLoggerDisposed = true;
            var auditLogEvidence = await evidenceWriter.HashExistingFileAsync(auditLogPath, cancellationToken).ConfigureAwait(false);

            var allEvidenceFiles = dataEvidenceFiles
                .Append(reportEvidence)
                .Append(auditLogEvidence)
                .ToList();

            var manifest = new CaseManifest(
                CaseId: context.CaseId,
                Investigator: context.Investigator,
                TargetMachine: context.TargetMachine,
                RunId: context.RunId,
                StartedAtUtc: context.StartedAtUtc,
                ClosedAtUtc: DateTimeOffset.UtcNow,
                WfrVersion: context.WfrVersion,
                IsFinal: true,
                ModuleResults: outputs.Select(o => o.Result).ToList(),
                Files: allEvidenceFiles);

            var manifestPath = Path.Combine(context.CaseDirectory, "manifest.json");
            var manifestJson = JsonSerializer.Serialize(manifest, ManifestJsonOptions);
            await File.WriteAllTextAsync(manifestPath, manifestJson, cancellationToken).ConfigureAwait(false);

            return new CaseRunResult(context, reportHtmlPath, manifestPath, outputs);
        }
        catch
        {
            if (!auditLoggerDisposed)
            {
                try
                {
                    await auditLogger.DisposeAsync().ConfigureAwait(false);
                }
                catch
                {
                    // A napló lezárása is sikertelen lehet (pl. az eszköz teljesen eltűnt) -
                    // ettől még a részösszesítő-kísérlet (lent) megkísérlendő marad.
                }
            }

            TryWritePartialSummary(context, outputs, dataEvidenceFiles, cancellationToken);
            throw;
        }
        finally
        {
            ScratchDirectory.Reset();
        }
    }

    /// <summary>
    /// Projektterv 2. fejezet: "Ha a futás félbeszakad (pl. USB kihúzása), de a kimenet még
    /// írható, a WFR egy explicit, RÉSZLEGES - NEM VÉGLEGES jelöléssel ellátott részösszesítőt
    /// ír ki - ez különbözik a sikeres lezáráskor készülő végleges manifesttől, és nem
    /// tévesztendő össze vele." Ezért KÜLÖN fájlnévvel készül, nem a manifest.json-nal.
    /// Legjobb erőfeszítés alapú, tudatosan elnyelt kivétellel: ha a kimenet TÉNYLEGESEN nem
    /// írható (pl. a <see cref="CaseContext.EnsureDirectories"/> már elbukott, vagy az
    /// eszköz teljesen eltűnt), nincs mit tenni - ez elfogadott, dokumentált határeset.
    /// </summary>
    private static void TryWritePartialSummary(
        CaseContext context, List<CollectorOutput> outputs, List<EvidenceFile> dataEvidenceFiles, CancellationToken cancellationToken)
    {
        try
        {
            if (!Directory.Exists(context.CaseDirectory))
            {
                return;
            }

            var partialManifest = new CaseManifest(
                CaseId: context.CaseId,
                Investigator: context.Investigator,
                TargetMachine: context.TargetMachine,
                RunId: context.RunId,
                StartedAtUtc: context.StartedAtUtc,
                ClosedAtUtc: DateTimeOffset.UtcNow,
                WfrVersion: context.WfrVersion,
                IsFinal: false,
                ModuleResults: outputs.Select(o => o.Result).ToList(),
                Files: dataEvidenceFiles);

            var partialJson = JsonSerializer.Serialize(partialManifest, ManifestJsonOptions);
            var partialPath = Path.Combine(context.CaseDirectory, PartialSummaryFileName);
            File.WriteAllText(partialPath, partialJson);
        }
        catch
        {
            // A kimenet ténylegesen nem írható - elfogadott, dokumentált határeset (lásd fent).
        }
    }

    private static string Slugify(string value)
    {
        var normalized = value.Normalize(NormalizationForm.FormD);
        var sb = new StringBuilder();
        foreach (var c in normalized)
        {
            var category = CharUnicodeInfo.GetUnicodeCategory(c);
            if (category == UnicodeCategory.NonSpacingMark)
            {
                continue;
            }
            sb.Append(char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : '-');
        }

        var slug = sb.ToString();
        while (slug.Contains("--", StringComparison.Ordinal))
        {
            slug = slug.Replace("--", "-");
        }
        return slug.Trim('-');
    }
}
