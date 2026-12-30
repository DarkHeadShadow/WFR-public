using WFR.Core.Collectors;
using WFR.Core.Evidence;

namespace WFR.Core.Case;

/// <summary>
/// Projektterv 2. fejezet: sikeres lezáráskor készülő végleges összesítő
/// (a futás közbeni megszakadás esetén készülő "RÉSZLEGES - NEM VÉGLEGES"
/// összesítőtől eltérő, azzal nem összetévesztendő artefaktum).
/// </summary>
public sealed record CaseManifest(
    string CaseId,
    string Investigator,
    string TargetMachine,
    string RunId,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset ClosedAtUtc,
    string WfrVersion,
    bool IsFinal,
    IReadOnlyList<CollectorResult> ModuleResults,
    IReadOnlyList<EvidenceFile> Files
);
