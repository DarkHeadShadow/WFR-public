namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Hálózat" sor: adapterek, IP/DNS/gateway, aktív kapcsolatokból
/// elérhető adatok.
/// </summary>
public sealed record NetworkAdapterInfo(
    string Name,
    string Description,
    string? MacAddress,
    string Status,
    IReadOnlyList<string> IpAddresses,
    IReadOnlyList<string> DnsAddresses,
    IReadOnlyList<string> GatewayAddresses
);

public sealed record ActiveTcpConnectionInfo(string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort, string State);

public sealed record NetworkData(
    IReadOnlyList<NetworkAdapterInfo> Adapters,
    IReadOnlyList<ActiveTcpConnectionInfo> ActiveTcpConnections,
    IReadOnlyList<string> FieldErrors
);
