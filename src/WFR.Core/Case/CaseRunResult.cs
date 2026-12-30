using WFR.Core.Collectors;

namespace WFR.Core.Case;

public sealed record CaseRunResult(
    CaseContext Context,
    string ReportHtmlPath,
    string ManifestJsonPath,
    IReadOnlyList<CollectorOutput> ModuleOutputs
);
