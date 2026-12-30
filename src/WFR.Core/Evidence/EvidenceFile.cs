namespace WFR.Core.Evidence;

/// <summary>
/// Projektterv 5./8. fejezet: minden kimeneti fájlhoz SHA-256 hash tartozik.
/// </summary>
public sealed record EvidenceFile(string RelativePath, string Sha256Hex, long SizeBytes);
