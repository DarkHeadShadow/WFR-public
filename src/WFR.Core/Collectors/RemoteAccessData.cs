namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Távoli hozzáférés" sor: távoli asztali szoftverek/kapcsolatok
/// nyomai (pl. RDP, AnyDesk, TeamViewer).
/// </summary>
public sealed record RdpConnectionInfo(string ServerNameOrAddress, string? UsernameHint);

public sealed record RemoteAccessData(
    IReadOnlyList<RdpConnectionInfo> RdpConnectionHistory,
    bool? RdpInboundEnabled,
    IReadOnlyList<string> DetectedRemoteAccessTools,
    IReadOnlyList<string> FieldErrors
);
