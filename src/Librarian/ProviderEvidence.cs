namespace Augur.Librarian;

public sealed record ProviderEvidence(
    int SchemaVersion,
    string Kind,
    string Id,
    string Provider,
    string ResourceType,
    FactualSignal[] Signals,
    string Provenance,
    string SourceReference,
    string[] Limitations,
    string CollectedAt,
    string ExpiresAt,
    string ContentHash);

public sealed record FactualSignal(
    string Name,
    string Namespace,
    string Unit,
    FactualDimension[] Dimensions);

public sealed record FactualDimension(
    string Name,
    string[] Values);
