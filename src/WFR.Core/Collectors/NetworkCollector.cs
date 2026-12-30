using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Hálózat" sor - normál felhasználói joggal teljesen olvasható.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class NetworkCollector : ICollector
{
    public string ModuleName => Loc.T("Hálózat", "Network");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        var adapters = new List<NetworkAdapterInfo>();
        var connections = new List<ActiveTcpConnectionInfo>();

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var props = nic.GetIPProperties();
                    var mac = nic.GetPhysicalAddress()?.ToString();

                    adapters.Add(new NetworkAdapterInfo(
                        Name: nic.Name,
                        Description: nic.Description,
                        MacAddress: string.IsNullOrEmpty(mac) ? null : string.Join(":", Chunk(mac, 2)),
                        Status: nic.OperationalStatus.ToString(),
                        IpAddresses: props.UnicastAddresses.Select(a => a.Address.ToString()).ToList(),
                        DnsAddresses: props.DnsAddresses.Select(a => a.ToString()).ToList(),
                        GatewayAddresses: props.GatewayAddresses.Select(a => a.Address.ToString()).ToList()));
                }
                catch (Exception ex)
                {
                    fieldErrors.Add($"{nic.Name}: {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"NetworkInterface.GetAllNetworkInterfaces: {ex.Message}");
        }

        try
        {
            var tcpConnections = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
            foreach (var c in tcpConnections)
            {
                connections.Add(new ActiveTcpConnectionInfo(
                    c.LocalEndPoint.Address.ToString(), c.LocalEndPoint.Port,
                    c.RemoteEndPoint.Address.ToString(), c.RemoteEndPoint.Port,
                    c.State.ToString()));
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"GetActiveTcpConnections: {ex.Message}");
        }

        var data = new NetworkData(adapters, connections, fieldErrors);
        var findingCount = adapters.Count + connections.Count;

        var status = fieldErrors.Count == 0
            ? (findingCount > 0 ? ModuleStatus.SikerTalalattal : ModuleStatus.SikerTalalatNelkul)
            : (findingCount > 0 ? ModuleStatus.Reszleges : ModuleStatus.Hiba);

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: "System.Net.NetworkInformation (NetworkInterface, IPGlobalProperties)",
            Observation: fieldErrors.Count == 0 ? null : string.Join("; ", fieldErrors),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: null,
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }

    private static IEnumerable<string> Chunk(string value, int size)
    {
        for (var i = 0; i < value.Length; i += size)
        {
            yield return value.Substring(i, Math.Min(size, value.Length - i));
        }
    }
}
