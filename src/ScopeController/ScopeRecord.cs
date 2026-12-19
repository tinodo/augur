namespace Augur.ScopeController;

public sealed record ScopeRecord(
    int SchemaVersion,
    string Kind,
    string Id,
    long Generation,
    string ScopeClass,
    bool Enabled,
    ScopeTarget Target,
    string AlertResourceGroupId,
    string AlertLocation,
    string[] AllowedOperations,
    string ExpiresAt);

public sealed record ScopeTarget(
    string ResourceId,
    string Incarnation,
    string AzureResourceId);
