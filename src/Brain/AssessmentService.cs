using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace Augur.Brain;

public sealed record AssessmentMessage(
    int SchemaVersion,
    string Kind,
    string Operation,
    string AzureResourceId,
    string Reason,
    string? SourceEventId,
    bool Force)
{
    public static AssessmentMessage For(
        string operation,
        string azureResourceId,
        string reason,
        string? sourceEventId = null,
        bool force = false)
    {
        return new AssessmentMessage(
            1,
            "assessment",
            operation,
            azureResourceId,
            reason,
            sourceEventId,
            force);
    }

    public string ToJson()
    {
        return JsonSerializer.Serialize(this, RuntimeJsonOptions.Web);
    }
}

public static class AssessmentMessageParser
{
    public const int MaximumBytes = 4 * 1024;

    private static readonly string[] Keys =
    [
        "schemaVersion", "kind", "operation", "azureResourceId", "reason",
        "sourceEventId", "force",
    ];

    private static readonly Regex EventId =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$",
            RegexOptions.CultureInvariant);

    public static AssessmentMessage? Parse(string message)
    {
        if (string.IsNullOrWhiteSpace(message)
            || System.Text.Encoding.UTF8.GetByteCount(message) > MaximumBytes)
        {
            return null;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                message,
                new JsonDocumentOptions { MaxDepth = 8 });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || root.EnumerateObject().Count() != Keys.Length
                || Keys.Any(key => !root.TryGetProperty(key, out _))
                || !root.GetProperty("schemaVersion").TryGetInt32(out int schema)
                || schema != 1
                || Text(root, "kind") != "assessment"
                || Text(root, "operation") is not ("upsert" or "cleanup")
                || Text(root, "azureResourceId") is not { } resource
                || !ArmIdentifiers.IsResourceId(resource)
                || Text(root, "reason")
                    is not ("event" or "reconcile" or "owner_requested")
                || !Force(root, out bool force)
                || !Source(root, out string? source))
            {
                return null;
            }

            return new AssessmentMessage(
                1,
                "assessment",
                Text(root, "operation")!,
                resource,
                Text(root, "reason")!,
                source,
                force);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool Force(JsonElement root, out bool force)
    {
        force = false;
        JsonElement value = root.GetProperty("force");
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return false;
        }

        force = value.GetBoolean();
        return true;
    }

    private static bool Source(JsonElement root, out string? source)
    {
        source = null;
        JsonElement value = root.GetProperty("sourceEventId");
        if (value.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (value.ValueKind != JsonValueKind.String
            || value.GetString() is not { } text
            || !EventId.IsMatch(text))
        {
            return false;
        }

        source = text;
        return true;
    }

    private static string? Text(JsonElement root, string name)
    {
        return root.GetProperty(name).ValueKind == JsonValueKind.String
            ? root.GetProperty(name).GetString()
            : null;
    }
}

public enum AssessmentOutcome
{
    Proposed,
    RuleActive,
    ProposalOpen,
    NotEnrolled,
    NoMetrics,
    NoViableSignal,
    ModelRefused,
    ModelBudget,
    NothingToRemove,
    ResourceStillExists,
    Recent,
    Invalid,
}

public sealed record AssessmentResult(
    AssessmentOutcome Outcome,
    string? ProposalId = null);

// Looks at one resource and, only when it is worth it, writes a proposal for
// the owner to approve. It never creates or changes anything in Azure.
public sealed class AssessmentService(
    IArmReader arm,
    IRuleLedger ledger,
    IProposalStore proposals,
    ClassService classes,
    KnowledgeService knowledge,
    Backtester backtester,
    ProposalFactory factory,
    BrainOptions options,
    TimeProvider timeProvider,
    ILogger<AssessmentService> logger)
{
    private static readonly TimeSpan Day = TimeSpan.FromHours(24);
    private static readonly TimeSpan RetryHistory = TimeSpan.FromHours(2);
    private static readonly TimeSpan RetryNoMetrics = TimeSpan.FromHours(6);
    private static readonly TimeSpan RetryModel = TimeSpan.FromHours(6);

    public async Task<AssessmentResult> AssessAsync(
        AssessmentMessage message,
        CancellationToken cancellationToken)
    {
        if (!options.IsEnrolled(message.AzureResourceId))
        {
            return new AssessmentResult(AssessmentOutcome.NotEnrolled);
        }

        ProposalTarget target = ProposalTarget.Identify(
            message.AzureResourceId);
        DateTimeOffset now = timeProvider.GetUtcNow();
        ActiveRule? active = await ledger.GetActiveAsync(
            target.TargetKey,
            cancellationToken);
        return message.Operation == "cleanup"
            ? await CleanupAsync(
                message,
                target,
                active,
                now,
                cancellationToken)
            : await UpsertAsync(
                message,
                target,
                active,
                now,
                cancellationToken);
    }

    private async Task<AssessmentResult> UpsertAsync(
        AssessmentMessage message,
        ProposalTarget target,
        ActiveRule? active,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (active is not null)
        {
            return new AssessmentResult(AssessmentOutcome.RuleActive);
        }

        if (await IsOpenAsync(
            target,
            "upsert",
            now,
            cancellationToken))
        {
            return new AssessmentResult(AssessmentOutcome.ProposalOpen);
        }

        if (!message.Force)
        {
            AssessmentRecord? earlier = await proposals.GetAssessmentAsync(
                target.TargetKey,
                cancellationToken);
            if (earlier is not null
                && TryTime(earlier.Until, out DateTimeOffset until)
                && until > now)
            {
                return new AssessmentResult(AssessmentOutcome.Recent);
            }
        }

        IReadOnlyList<MetricDefinition> definitions =
            await arm.GetMetricDefinitionsAsync(
                message.AzureResourceId,
                cancellationToken);
        SignalCatalog catalog = SignalCatalog.Build(
            target.ResourceType,
            definitions);
        if (catalog.IsEmpty)
        {
            await RememberAsync(
                target,
                "no_metrics",
                now + RetryNoMetrics,
                now,
                cancellationToken);
            return new AssessmentResult(AssessmentOutcome.NoMetrics);
        }

        ResourceClass resourceClass;
        KnowledgeRecord learned;
        try
        {
            resourceClass = await classes.ReadAsync(
                message.AzureResourceId,
                target.ResourceType,
                cancellationToken);
            learned = await knowledge.GetAsync(
                catalog,
                resourceClass,
                cancellationToken);
        }
        catch (ModelBudgetExhaustedException)
        {
            logger.LogWarning(
                "The daily model allowance is used up; assessment deferred.");
            return new AssessmentResult(AssessmentOutcome.ModelBudget);
        }
        catch (ModelRefusedException exception)
        {
            logger.LogWarning(
                "The model could not answer for {Type}: {Reason}",
                target.ResourceType,
                exception.Message);
            await RememberAsync(
                target,
                "model_refused",
                now + RetryModel,
                now,
                cancellationToken);
            return new AssessmentResult(AssessmentOutcome.ModelRefused);
        }

        // Past the cap on classes a resource is answered as its type as a
        // whole, and the proposal must name the class the answer was written
        // for, not the one the resource has.
        ResourceClass answeredFor = learned.Facts is { Count: > 0 } facts
            && learned.ClassKey != ResourceClass.Unknown.Key
                ? new ResourceClass(learned.ClassKey, facts)
                : ResourceClass.Unknown;
        bool holdsForADay = false;
        SignalAnalysis? untested = null;
        foreach (KnowledgeSignal signal in learned.Signals)
        {
            CatalogEntry? entry = catalog.Find(signal.Metric);
            if (entry is null)
            {
                continue;
            }

            SignalAnalysis analysis = await backtester.AnalyzeAsync(
                message.AzureResourceId,
                signal,
                entry,
                catalog.GrainOf(entry),
                cancellationToken);
            BacktestResult test = analysis.Test;
            if (!test.Passed)
            {
                // A rule that would fire too often, or a level that cannot
                // be used, does not get better within hours.
                holdsForADay |= test.Reason is "would_fire_too_often"
                    or "no_usable_level";
                // Only a level that has a meaning of its own can be offered
                // without a replay. A measured level that could not be
                // measured has no number to offer.
                if (test.Reason == "not_enough_history"
                    && signal.Form == ThresholdForms.Fixed)
                {
                    untested ??= analysis;
                }

                continue;
            }

            BuiltProposal built = factory.CreateUpsert(
                target,
                learned,
                answeredFor,
                analysis,
                message.SourceEventId,
                now);
            return await PublishAsync(built, target, now, cancellationToken);
        }

        // A resource that has been idle has no history to test against. The
        // best-ranked rule is still offered, labelled as untested, so the
        // owner decides instead of the resource silently never being watched.
        if (untested is { } fallback)
        {
            BuiltProposal offered = factory.CreateUpsert(
                target,
                learned,
                answeredFor,
                fallback,
                message.SourceEventId,
                now);
            return await PublishAsync(offered, target, now, cancellationToken);
        }

        await RememberAsync(
            target,
            "no_viable_signal",
            now + (learned.Signals.Count == 0 || holdsForADay
                ? Day
                : RetryHistory),
            now,
            cancellationToken);
        return new AssessmentResult(AssessmentOutcome.NoViableSignal);
    }

    private async Task<AssessmentResult> CleanupAsync(
        AssessmentMessage message,
        ProposalTarget target,
        ActiveRule? active,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (active is null)
        {
            return new AssessmentResult(AssessmentOutcome.NothingToRemove);
        }

        if (await IsOpenAsync(
            target,
            "cleanup",
            now,
            cancellationToken))
        {
            return new AssessmentResult(AssessmentOutcome.ProposalOpen);
        }

        // An event is only a hint; the listing is what says it is gone, and
        // the executor asks Azure again before it deletes anything.
        IReadOnlyList<ArmResource> present = await arm.ListResourcesAsync(
            ArmIdentifiers.GroupOf(message.AzureResourceId),
            cancellationToken);
        if (present.Any(
            resource => ArmIdentifiers.Same(
                resource.Id,
                message.AzureResourceId)))
        {
            return new AssessmentResult(AssessmentOutcome.ResourceStillExists);
        }

        BuiltProposal built = factory.CreateCleanup(
            target,
            active.EvidenceHash,
            message.SourceEventId,
            now);
        return await PublishAsync(built, target, now, cancellationToken);
    }

    // The proposal is written first and the slot claimed second, so a crash
    // between them leaves an extra proposal and never a claim without one.
    private async Task<AssessmentResult> PublishAsync(
        BuiltProposal built,
        ProposalTarget target,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await proposals.CreateAsync(
            built.Id,
            built.Bytes,
            cancellationToken);
        bool claimed = await proposals.TryClaimAsync(
            target.TargetKey,
            built.Kind,
            new ProposalPointer(
                built.Id,
                Format(built.ExpiresAt),
                built.ContentHash),
            now,
            cancellationToken);
        if (!claimed)
        {
            await proposals.DeleteAsync(built.Id, cancellationToken);
            return new AssessmentResult(AssessmentOutcome.ProposalOpen);
        }

        logger.LogInformation(
            "Proposal {ProposalId} was written for a {Type} resource.",
            built.Id,
            target.ResourceType);
        return new AssessmentResult(AssessmentOutcome.Proposed, built.Id);
    }

    private async Task<bool> IsOpenAsync(
        ProposalTarget target,
        string kind,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ProposalPointer? pointer = await proposals.GetPointerAsync(
            target.TargetKey,
            kind,
            cancellationToken);
        return pointer is not null
            && TryTime(pointer.ExpiresAt, out DateTimeOffset expires)
            && expires > now;
    }

    private Task RememberAsync(
        ProposalTarget target,
        string outcome,
        DateTimeOffset until,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        return proposals.PutAssessmentAsync(
            target.TargetKey,
            new AssessmentRecord(outcome, Format(now), Format(until)),
            cancellationToken);
    }

    internal static bool TryTime(string value, out DateTimeOffset result)
    {
        return DateTimeOffset.TryParseExact(
            value,
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
                | DateTimeStyles.AdjustToUniversal,
            out result);
    }

    private static string Format(DateTimeOffset value)
    {
        return value.UtcDateTime.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
    }
}

// Decides which resources are worth a fresh look: those without a rule or an
// open proposal, and rules whose resource has gone. When more resources need
// a look than one pass may queue, the ones never assessed go first and then
// the ones assessed longest ago, so no resource type is starved by its name.
public sealed class ReconcileService(
    IArmReader arm,
    IRuleLedger ledger,
    IProposalStore proposals,
    BrainOptions options,
    TimeProvider timeProvider)
{
    public const int MaximumMessages = 100;

    public async Task<IReadOnlyList<AssessmentMessage>> PlanAsync(
        string reason,
        bool force,
        CancellationToken cancellationToken)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        IReadOnlyList<ActiveRule> active = await ledger.ListActiveAsync(
            cancellationToken);
        var activeKeys = new HashSet<string>(
            active.Select(rule => rule.TargetKey),
            StringComparer.Ordinal);
        var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var candidates = new List<(string Id, DateTimeOffset Last)>();

        foreach (string group in options.EnrolledResourceGroupIds)
        {
            IReadOnlyList<ArmResource> resources = await arm.ListResourcesAsync(
                group,
                cancellationToken);
            foreach (ArmResource resource in resources)
            {
                present.Add(resource.Id);
                ProposalTarget target = ProposalTarget.Identify(resource.Id);
                if (activeKeys.Contains(target.TargetKey)
                    || await IsOpenAsync(
                        target,
                        "upsert",
                        now,
                        cancellationToken))
                {
                    continue;
                }

                AssessmentRecord? record = await proposals.GetAssessmentAsync(
                    target.TargetKey,
                    cancellationToken);
                bool quiet = record is not null
                    && AssessmentService.TryTime(
                        record.Until,
                        out DateTimeOffset until)
                    && until > now;
                if (quiet && !force)
                {
                    continue;
                }

                candidates.Add(
                    (
                        resource.Id,
                        record is not null
                            && AssessmentService.TryTime(
                                record.At,
                                out DateTimeOffset at)
                                ? at
                                : DateTimeOffset.MinValue
                    ));
            }
        }

        var messages = new List<AssessmentMessage>();
        foreach ((string id, _) in candidates
            .OrderBy(candidate => candidate.Last)
            .ThenBy(candidate => candidate.Id, StringComparer.OrdinalIgnoreCase)
            .Take(MaximumMessages))
        {
            messages.Add(
                AssessmentMessage.For("upsert", id, reason, null, force));
        }

        foreach (ActiveRule rule in active)
        {
            if (!options.IsEnrolled(rule.AzureResourceId)
                || present.Contains(rule.AzureResourceId)
                || messages.Count >= MaximumMessages * 2)
            {
                continue;
            }

            ProposalTarget target = ProposalTarget.Identify(
                rule.AzureResourceId);
            if (!await IsOpenAsync(target, "cleanup", now, cancellationToken))
            {
                messages.Add(
                    AssessmentMessage.For(
                        "cleanup",
                        rule.AzureResourceId,
                        reason,
                        null,
                        force));
            }
        }

        return messages;
    }

    private async Task<bool> IsOpenAsync(
        ProposalTarget target,
        string kind,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ProposalPointer? pointer = await proposals.GetPointerAsync(
            target.TargetKey,
            kind,
            cancellationToken);
        return pointer is not null
            && AssessmentService.TryTime(
                pointer.ExpiresAt,
                out DateTimeOffset expires)
            && expires > now;
    }
}
