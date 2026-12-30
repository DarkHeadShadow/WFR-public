using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.ServiceProcess;
using WFR.Core.Localization;

namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet, "Folyamatok és szolgáltatások" sor. Jogosultsági mátrix:
/// saját folyamatok elérési útja normál joggal olvasható; más felhasználó folyamatának
/// teljes útvonala admin nélkül gyakran rejtett - ilyenkor a WFR jelzi, nem hallgatja el.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ProcessesCollector : ICollector
{
    public string ModuleName => Loc.T("Folyamatok és szolgáltatások", "Processes and services");

    public Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken)
    {
        var fieldErrors = new List<string>();
        var processes = CollectProcesses(cancellationToken);
        var services = CollectServices(fieldErrors);

        var data = new ProcessesData(processes, services, fieldErrors);
        var findingCount = processes.Count + services.Count;
        var inaccessibleCount = processes.Count(p => !p.PathAccessible);

        // Jogosultsági mátrix (3. fejezet): más felhasználó folyamatának teljes útvonala
        // admin nélkül gyakran rejtett -> ez "részleges" eredmény, nem hallgatható el sikerként.
        var status = fieldErrors.Count > 0 && findingCount == 0
            ? ModuleStatus.Hiba
            : (fieldErrors.Count > 0 || inaccessibleCount > 0)
                ? ModuleStatus.Reszleges
                : ModuleStatus.SikerTalalattal;

        var result = new CollectorResult(
            ModuleName: ModuleName,
            Status: status,
            FindingCount: findingCount,
            Source: "System.Diagnostics.Process + System.ServiceProcess.ServiceController",
            Observation: inaccessibleCount == 0 && fieldErrors.Count == 0
                ? null
                : Loc.T($"{inaccessibleCount} folyamat elérési útja nem volt olvasható", $"the executable path of {inaccessibleCount} processes could not be read") + (fieldErrors.Count > 0 ? $"; {string.Join("; ", fieldErrors)}" : ""),
            Timestamp: DateTimeOffset.UtcNow,
            RuleSetVersion: null,
            PermissionConstraint: inaccessibleCount > 0 ? Loc.T("más felhasználó folyamatához admin szükséges", "admin rights required for other users' processes") : null,
            ErrorType: null);

        return Task.FromResult(new CollectorOutput(result, data));
    }

    private static List<ProcessInfo> CollectProcesses(CancellationToken cancellationToken)
    {
        var result = new List<ProcessInfo>();
        foreach (var process in Process.GetProcesses())
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                string? path = null;
                bool accessible = false;
                string? note = null;

                try
                {
                    path = process.MainModule?.FileName;
                    accessible = path is not null;
                }
                catch (Win32Exception)
                {
                    note = Loc.T("hozzáférés megtagadva (más felhasználó/rendszerfolyamat)", "access denied (other user/system process)");
                }
                catch (InvalidOperationException)
                {
                    note = Loc.T("a folyamat időközben leállt", "the process exited in the meantime");
                }

                result.Add(new ProcessInfo(process.Id, process.ProcessName, path, accessible, note));
            }
            finally
            {
                process.Dispose();
            }
        }

        return result;
    }

    private static List<ServiceInfo> CollectServices(List<string> fieldErrors)
    {
        var result = new List<ServiceInfo>();
        try
        {
            foreach (var service in ServiceController.GetServices())
            {
                using (service)
                {
                    result.Add(new ServiceInfo(service.ServiceName, service.DisplayName, service.Status.ToString()));
                }
            }
        }
        catch (Exception ex)
        {
            fieldErrors.Add($"ServiceController.GetServices: {ex.Message}");
        }

        return result;
    }
}
