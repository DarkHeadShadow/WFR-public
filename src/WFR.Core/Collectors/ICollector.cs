namespace WFR.Core.Collectors;

/// <summary>
/// Projektterv 3. fejezet: minden vizsgálati terület (rendszer, felhasználók,
/// folyamatok, hálózat, crypto triage, ...) egy-egy gyűjtő modulként épül fel.
/// </summary>
public interface ICollector
{
    string ModuleName { get; }

    Task<CollectorOutput> CollectAsync(CancellationToken cancellationToken);
}
