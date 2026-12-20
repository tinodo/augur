using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Microsoft.Extensions.Logging;

namespace Augur.OperatorConsole;

public sealed record Approver(string ObjectId, string? Name);

public sealed record ProposalItem(
    string Id,
    string Hash,
    string Kind,
    string Headline,
    string Resource,
    string ResourceType,
    string ResourceGroup,
    string? ResourceLink,
    string Condition,
    string Severity,
    long CostMicrosUsd,
    string Rationale,
    string Evidence,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    string Model,
    string ResourceId);

public sealed record RuleItem(
    string Resource,
    string ResourceType,
    string ResourceGroup,
    string? ResourceLink,
    string RuleName,
    string? RuleLink,
    string Condition,
    long CostMicrosUsd,
    DateTimeOffset Since,
    string ResourceId);

public sealed record DecisionItem(
    string OperationId,
    string ProposalId,
    string Kind,
    string Headline,
    string State,
    string Message,
    DateTimeOffset At,
    bool CanRetry,
    string ResourceId);

public sealed record AutopilotBudget(
    long AllowanceMicrosUsd,
    long CommittedMicrosUsd);

public sealed record AutopilotLinks(
    string? RulesGroup,
    string Alerts);

public sealed record AutopilotSnapshot(
    DateTimeOffset GeneratedAt,
    bool Enabled,
    bool Ok,
    AutopilotBudget Budget,
    IReadOnlyList<ProposalItem> Proposals,
    IReadOnlyList<RuleItem> Rules,
    IReadOnlyList<DecisionItem> Decisions,
    int Expired,
    int Unreadable,
    AutopilotLinks Links);

public sealed record ProposalDetail(
    ProposalItem Proposal,
    JsonElement Request,
    JsonElement Scope);

public sealed record DecisionResult(
    string Status,
    string Message,
    string? OperationId = null)
{
    public bool Accepted =>
        Status is "approved" or "already_approved" or "retried";
}

public sealed record ApprovalItem(string Id, string? Hash);

public sealed record RouteSaveResult(
    string Status,
    string Message,
    RouteDocument? Document);

// What the console tells a person about one proposal: which team declared
// the resource and whether this person may approve it.
public sealed record ProposalRouting(
    string Id,
    string? Team,
    string? Route,
    bool MayApprove,
    string? Why);

public sealed record ApprovalStart(
    IReadOnlyList<DecisionResult> Results,
    string? SignInUrl,
    string? State,
    string? Binding);

// What the approval record says about how access was proven.
public sealed record ApprovalEvidence(
    string Action,
    string Policy,
    string? RouteKey,
    string Via,
    int RouteVersion);

public sealed record ReturnRequest(
    string? State,
    string? Code,
    string? Error,
    string PrincipalId,
    string? Name,
    string? Binding);

public sealed record AssessmentRequestResult(
    bool Accepted,
    int RetryAfterSeconds,
    bool Forbidden = false);

public interface IAssessmentThrottle
{
    Task<ThrottleDecision> TryAcquireAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken);
}

public sealed class AssessmentThrottle(IThrottleStore store)
    : IAssessmentThrottle
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    private readonly SmokeThrottle inner = new(store, Interval);

    public Task<ThrottleDecision> TryAcquireAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        return inner.TryAcquireAsync(now, cancellationToken);
    }
}

// The owner's side of the apply path: shows what Augur proposes, records the
// owner's decision where only this console can write, and tells the executor
// to carry out exactly what was approved.
public sealed class AutopilotService(
    IProposalReader proposals,
    IDecisionStore decisions,
    IOutcomeReader outcomes,
    IOperationDispatcher dispatcher,
    IAssessmentThrottle assessmentThrottle,
    ProposalValidator validator,
    AutopilotOptions options,
    PortalLinks portal,
    TimeProvider timeProvider,
    ILogger<AutopilotService> logger,
    IRouteStore? routes = null,
    IApprovalSignIn? signIn = null,
    EntitlementChecker? entitlement = null)
{
    public const int ProposalLimit = 100;
    public const int BulkLimit = 25;
    public const int RecentDecisions = 25;

    private static readonly TimeSpan CacheLifetime =
        TimeSpan.FromSeconds(10);

    private static readonly TimeSpan StaleApproval =
        TimeSpan.FromMinutes(2);

    private static readonly Regex OperationId =
        new("^operation-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    private static readonly Regex ProposalId =
        new("^proposal-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    private static readonly IReadOnlyDictionary<string, string> Reasons =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["operation is not current"] =
                "The approval window ended before the change could be applied.",
            ["exact scope and approval records are required"] =
                "The approval could not be found.",
            ["scope or owner approval binding does not match"] =
                "The approval no longer matches what was proposed.",
            ["target or rules group is not enrolled"] =
                "The resource or the rules group is not enrolled for Augur.",
            ["approved card and metric plan are not exact"] =
                "The approved change and the alert plan do not match.",
            ["a rule with this name exists and is not managed by Augur"] =
                "A rule with this name already exists and Augur did not " +
                "create it, so it was left alone.",
            ["the target still exists"] =
                "The resource still exists, so its rule was kept.",
            ["absence of the target cannot be verified"] =
                "Augur could not confirm that the resource is gone.",
            ["the rule is not managed by Augur"] =
                "The rule was not created by Augur, so it was left alone.",
        };

    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly ConcurrentDictionary<string, string> conditions =
        new(StringComparer.Ordinal);

    private (DateTimeOffset At, AutopilotSnapshot Snapshot)? cache;

    private readonly ApprovalNominations nominations = new(options);

    public bool Enabled => options.Configured;

    // Whether approvals can run at all: they need the person's own Azure
    // sign-in, and there is no weaker way to approve.
    public bool SignInReady =>
        signIn?.Configured == true && entitlement is not null;

    public bool CanApprove(string? objectId)
    {
        return options.Configured && options.IsApprover(objectId);
    }

    public async Task<RouteDocument> GetRoutesAsync(
        CancellationToken cancellationToken)
    {
        return routes is null
            ? RouteDocument.Empty
            : await routes.GetAsync(cancellationToken);
    }

    // For a decision: who may approve is read from storage now and never from
    // the short-lived copy that keeps the pages fast.
    public async Task<RouteDocument> GetFreshRoutesAsync(
        CancellationToken cancellationToken)
    {
        return routes is null
            ? RouteDocument.Empty
            : await routes.GetFreshAsync(cancellationToken);
    }

    public async Task<RouteSaveResult> SaveRoutesAsync(
        RouteDocument? candidate,
        int expectedVersion,
        Approver by,
        CancellationToken cancellationToken)
    {
        if (!options.Configured || routes is null)
        {
            return new RouteSaveResult(
                "unavailable",
                "Routes are not set up for this console.",
                null);
        }

        if (!nominations.IsOperator(by.ObjectId))
        {
            return new RouteSaveResult(
                "forbidden",
                "Only an operator can change who is told and who " +
                "approves.",
                null);
        }

        RouteValidation check = RouteValidator.Validate(
            candidate,
            options.Destinations ?? new DestinationRules([], []));
        if (!check.IsValid)
        {
            return new RouteSaveResult("invalid", check.Message, null);
        }

        RouteWriteResult written = await routes.PutAsync(
            check.Document!,
            expectedVersion,
            by.ObjectId,
            timeProvider.GetUtcNow(),
            cancellationToken);
        return written.Written
            ? new RouteSaveResult(
                "saved",
                "Saved.",
                written.Document)
            : new RouteSaveResult(
                "conflict",
                "Someone else changed the routes while you were editing. " +
                "Review the current routes and try again.",
                written.Document);
    }

    // What this person may see: operators everything, a person named on a
    // route what that route covers, and anyone else nothing. The pages are
    // built from one shared copy, so the filter runs for every request.
    public async Task<AutopilotSnapshot> VisibleAsync(
        AutopilotSnapshot snapshot,
        ApproverIdentity? who,
        CancellationToken cancellationToken)
    {
        if (!snapshot.Enabled
            || (who is not null && nominations.IsOperator(who.ObjectId)))
        {
            return snapshot;
        }

        RouteDocument document = await ReadableRoutesAsync(cancellationToken);
        return snapshot with
        {
            Proposals = snapshot.Proposals
                .Where(item => nominations.Sees(document, item.ResourceId, who))
                .ToArray(),
            Rules = snapshot.Rules
                .Where(item => nominations.Sees(document, item.ResourceId, who))
                .ToArray(),
            Decisions = snapshot.Decisions
                .Where(item => nominations.Sees(document, item.ResourceId, who))
                .ToArray(),
        };
    }

    // A route that cannot be read shows nothing to anyone who is not an
    // operator, because who is named cannot be known.
    private async Task<RouteDocument> ReadableRoutesAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            return await GetRoutesAsync(cancellationToken);
        }
        catch (Exception exception)
            when (exception is RequestFailedException
                or InvalidOperationException)
        {
            logger.LogWarning(exception, "The routes could not be read.");
            return RouteDocument.Empty;
        }
    }

    public async Task<IReadOnlyList<ProposalRouting>> RoutingAsync(
        IReadOnlyList<ProposalItem> items,
        ApproverIdentity who,
        CancellationToken cancellationToken)
    {
        RouteDocument document = await GetRoutesAsync(cancellationToken);
        return items
            .Select(item =>
            {
                Nomination nomination = nominations.Nominate(
                    document,
                    item.ResourceId,
                    who);
                return new ProposalRouting(
                    item.Id,
                    nomination.Team,
                    nomination.RouteKey,
                    nomination.Allowed && SignInReady,
                    nomination.Allowed
                        ? SignInReady
                            ? null
                            : "Approving needs the sign-in for Azure to " +
                                "be set up."
                        : nomination.Message);
            })
            .ToArray();
    }

    // Approving is two steps. This is the first: it checks what can be
    // checked without the person's Azure token, remembers the request for
    // ten minutes and says where to send the person to sign in. Nothing is
    // approved yet.
    public async Task<ApprovalStart> StartApprovalAsync(
        IReadOnlyList<ApprovalItem> items,
        ApproverIdentity who,
        CancellationToken cancellationToken)
    {
        if (!options.Configured)
        {
            return Refused(Unavailable());
        }

        if (!SignInReady)
        {
            return Refused(
                new DecisionResult(
                    "unavailable",
                    "Approving needs the sign-in for Azure to be set up. " +
                    "Nothing was approved."));
        }

        if (items.Count is 0 or > BulkLimit)
        {
            return Refused(
                new DecisionResult(
                    "invalid",
                    $"Approve between 1 and {BulkLimit} changes at a time."));
        }

        RouteDocument document = await GetRoutesAsync(cancellationToken);
        var refused = new List<DecisionResult>();
        var accepted = new List<SignInItem>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (ApprovalItem item in items)
        {
            if (!seen.Add(item.Id))
            {
                refused.Add(
                    new DecisionResult(
                        "invalid",
                        "The same change was listed twice."));
                continue;
            }

            (ValidProposal? proposal, DecisionResult? failure) =
                await PrepareAsync(item, cancellationToken);
            if (proposal is null)
            {
                refused.Add(failure!);
                continue;
            }

            Nomination nomination = nominations.Nominate(
                document,
                proposal.View.AzureResourceId,
                who);
            if (!nomination.Allowed)
            {
                refused.Add(new DecisionResult("forbidden", nomination.Message));
                continue;
            }

            accepted.Add(new SignInItem(item.Id, item.Hash!));
        }

        if (accepted.Count == 0)
        {
            return new ApprovalStart(refused, null, null, null);
        }

        SignInStart start = await signIn!.StartAsync(
            new SignInRequest(who.ToApprover(), accepted, refused),
            cancellationToken);
        return new ApprovalStart(
            [],
            start.AuthorizeUrl,
            start.State,
            start.Binding);
    }

    // The second step, when Microsoft Entra sends the person back. It
    // answers with the id of a stored result that the console page then
    // reads once.
    public async Task<string> CompleteApprovalAsync(
        ReturnRequest returned,
        CancellationToken cancellationToken)
    {
        string resultId = Convert.ToHexString(
            System.Security.Cryptography.RandomNumberGenerator.GetBytes(16))
            .ToLowerInvariant();
        IReadOnlyList<DecisionResult> results;
        try
        {
            results = await CompleteAsync(returned, cancellationToken);
        }
        catch (SignInException exception)
        {
            results =
            [
                new DecisionResult(
                    "unavailable",
                    exception.Message + " Nothing was approved."),
            ];
        }
        catch (RequestFailedException)
        {
            results =
            [
                new DecisionResult(
                    "unavailable",
                    "The decision store could not be reached. Nothing was " +
                    "approved."),
            ];
        }

        await signIn!.PutResultAsync(
            new SignInResult(
                resultId,
                returned.PrincipalId,
                results,
                timeProvider.GetUtcNow()),
            cancellationToken);
        cache = null;
        return resultId;
    }

    public async Task<SignInResult?> TakeResultAsync(
        string resultId,
        string principalId,
        CancellationToken cancellationToken)
    {
        return signIn is null
            ? null
            : await signIn.TakeResultAsync(
                resultId,
                principalId,
                cancellationToken);
    }

    private async Task<IReadOnlyList<DecisionResult>> CompleteAsync(
        ReturnRequest returned,
        CancellationToken cancellationToken)
    {
        if (!SignInReady || string.IsNullOrEmpty(returned.State))
        {
            return [Expired()];
        }

        SignInTake taken = await signIn!.TakeAsync(
            returned.State,
            returned.PrincipalId,
            returned.Binding,
            cancellationToken);
        switch (taken.Status)
        {
            case SignInTakeStatus.WrongPerson:
                return
                [
                    new DecisionResult(
                        "forbidden",
                        "That sign-in was started by someone else. " +
                        "Nothing was approved."),
                ];
            case SignInTakeStatus.WrongBrowser:
                return
                [
                    new DecisionResult(
                        "forbidden",
                        "That sign-in was not started in this browser. " +
                        "Nothing was approved."),
                ];
            case SignInTakeStatus.Missing:
                return [Expired()];
        }

        SignInRecord record = taken.Record!;
        if (!string.IsNullOrEmpty(returned.Error) || string.IsNullOrEmpty(returned.Code))
        {
            return
            [
                .. record.Refused,
                new DecisionResult(
                    "unavailable",
                    ReasonForError(returned.Error) + " Nothing was approved."),
            ];
        }

        SignInGrant grant = await signIn.RedeemAsync(
            record,
            returned.Code,
            cancellationToken);
        var who = new ApproverIdentity(
            grant.ObjectId,
            record.Name,
            grant.Groups,
            grant.GroupsOverflow);

        // Authorization never uses the cached routes, and the version that
        // was used is checked again just before anything is written.
        RouteDocument document = await GetFreshRoutesAsync(cancellationToken);

        // Every change is checked with the one token before any record is
        // written, and the token is dropped before the first write.
        var results = new List<DecisionResult>(record.Refused);
        var entitled = new List<EntitledChange>();
        var verdicts = new Dictionary<string, AccessResult>(
            StringComparer.OrdinalIgnoreCase);
        foreach (SignInItem item in record.Items)
        {
            var approval = new ApprovalItem(item.Id, item.Hash);
            (ValidProposal? proposal, DecisionResult? failure) =
                await PrepareAsync(approval, cancellationToken);
            if (proposal is null)
            {
                results.Add(failure!);
                continue;
            }

            ProposalView view = proposal.View;
            Nomination nomination = nominations.Nominate(
                document,
                view.AzureResourceId,
                who);
            if (!nomination.Allowed)
            {
                results.Add(new DecisionResult("forbidden", nomination.Message));
                continue;
            }

            string action = EntitlementChecker.ActionFor(view.Kind);
            string key = $"{view.AzureResourceId}|{action}";
            if (!verdicts.TryGetValue(key, out AccessResult? verdict))
            {
                verdict = await entitlement!.CheckAsync(
                    grant.AccessToken,
                    grant.ObjectId,
                    grant.Groups,
                    view.AzureResourceId,
                    view.Kind,
                    cancellationToken);
                verdicts[key] = verdict;
            }

            if (!verdict.IsAllowed)
            {
                results.Add(
                    new DecisionResult(
                        "forbidden",
                        verdict.Verdict == AccessVerdict.Unknown
                            ? $"Azure could not confirm your access: {verdict.Reason} Nothing was approved."
                            : $"Azure does not let you approve this: {verdict.Reason}"));
                continue;
            }

            entitled.Add(new EntitledChange(approval, view.AzureResourceId, action));
        }

        RouteDocument latest = await GetFreshRoutesAsync(cancellationToken);
        Dictionary<string, long> committed = await LoadCommittedAsync(
            cancellationToken);
        foreach (EntitledChange change in entitled)
        {
            Nomination nomination = nominations.Nominate(
                latest,
                change.ResourceId,
                who);
            if (!nomination.Allowed)
            {
                results.Add(
                    new DecisionResult(
                        "forbidden",
                        "The routes were changed while you were signing " +
                        "in and no longer name you for this change. " +
                        "Nothing was approved for it."));
                continue;
            }

            // A failure on one change must not hide the ones already
            // recorded, so each is reported for itself.
            try
            {
                results.Add(
                    await ApproveOneAsync(
                        change.Item,
                        who.ToApprover(),
                        committed,
                        new ApprovalEvidence(
                            change.Action,
                            nomination.Policy,
                            nomination.RouteKey,
                            "delegated",
                            latest.Version),
                        cancellationToken));
            }
            catch (RequestFailedException exception)
            {
                logger.LogWarning(
                    exception,
                    "Approval for {ProposalId} could not be recorded.",
                    change.Item.Id);
                results.Add(
                    new DecisionResult(
                        "unavailable",
                        "The decision store could not be reached for this " +
                        "change. It was not approved."));
            }
        }

        return results;
    }

    private sealed record EntitledChange(
        ApprovalItem Item,
        string ResourceId,
        string Action);

    private static string ReasonForError(string? error)
    {
        return error switch
        {
            "access_denied" =>
                "The sign-in for Azure was cancelled or refused.",
            "consent_required" or "interaction_required" =>
                "Azure needs an administrator to allow Augur to check your " +
                "access first. Ask an administrator to run the console " +
                "setup again.",
            null or "" => "Microsoft Entra did not return a sign-in.",
            _ => "Microsoft Entra could not complete the sign-in.",
        };
    }

    private static ApprovalStart Refused(DecisionResult result)
    {
        return new ApprovalStart([result], null, null, null);
    }

    private static DecisionResult Expired()
    {
        return new DecisionResult(
            "expired",
            "The sign-in expired or was already used. Approve again. " +
            "Nothing was approved.");
    }

    // The checks that need no token: the proposal exists, is valid, is the
    // exact one that was shown and is still open.
    private async Task<(ValidProposal?, DecisionResult?)> PrepareAsync(
        ApprovalItem item,
        CancellationToken cancellationToken)
    {
        if (!ProposalId.IsMatch(item.Id))
        {
            return (null, new DecisionResult(
                "invalid",
                "That is not a proposal."));
        }

        byte[]? raw = await proposals.GetRawAsync(
            item.Id,
            cancellationToken);
        if (raw is null)
        {
            return (null, new DecisionResult(
                "not_found",
                "That proposal no longer exists."));
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        ProposalCheck check = validator.Check(raw, now);
        if (check.Proposal is not { } proposal)
        {
            logger.LogWarning(
                "Proposal {ProposalId} failed validation: {Reason}.",
                item.Id,
                check.Reason);
            return (null, new DecisionResult(
                "invalid",
                "That proposal is not valid and cannot be approved."));
        }

        ProposalView view = proposal.View;
        if (string.IsNullOrEmpty(item.Hash))
        {
            return (null, new DecisionResult(
                "invalid",
                "An approval must name the exact proposal that was shown."));
        }

        if (!string.Equals(
            item.Hash,
            view.Hash,
            StringComparison.Ordinal))
        {
            return (null, new DecisionResult(
                "changed",
                "The proposal changed after it was shown. Review it again."));
        }

        return now >= view.ExpiresAt
            ? (null, new DecisionResult(
                "expired",
                "This proposal has expired. Augur will propose it again."))
            : (proposal, null);
    }

    public async Task<AutopilotSnapshot> GetSnapshotAsync(
        CancellationToken cancellationToken)
    {
        if (!options.Configured)
        {
            return Empty(timeProvider.GetUtcNow(), false, false);
        }

        if (TryGetCached(out AutopilotSnapshot? hit))
        {
            return hit!;
        }

        await gate.WaitAsync(cancellationToken);
        try
        {
            if (TryGetCached(out hit))
            {
                return hit!;
            }

            DateTimeOffset now = timeProvider.GetUtcNow();
            AutopilotSnapshot snapshot;
            try
            {
                snapshot = await BuildAsync(now, cancellationToken);
            }
            catch (Exception exception)
                when (exception is RequestFailedException
                    or InvalidOperationException)
            {
                logger.LogWarning(exception, "Autopilot read failed.");
                snapshot = Empty(now, true, false);
            }

            cache = (now, snapshot);
            return snapshot;
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<ProposalDetail?> GetProposalAsync(
        string proposalId,
        ApproverIdentity? who,
        CancellationToken cancellationToken)
    {
        if (!options.Configured || !ProposalId.IsMatch(proposalId))
        {
            return null;
        }

        byte[]? raw = await proposals.GetRawAsync(
            proposalId,
            cancellationToken);
        if (raw is null)
        {
            return null;
        }

        ProposalCheck check = validator.Check(
            raw,
            timeProvider.GetUtcNow());
        if (check.Proposal is not { } proposal)
        {
            return null;
        }

        if (!nominations.IsOperator(who?.ObjectId)
            && !nominations.Sees(
                await ReadableRoutesAsync(cancellationToken),
                proposal.View.AzureResourceId,
                who))
        {
            return null;
        }

        using JsonDocument request = JsonDocument.Parse(
            proposal.RequestBytes);
        using JsonDocument scope = JsonDocument.Parse(proposal.ScopeBytes);
        return new ProposalDetail(
            ToItem(proposal.View),
            request.RootElement.Clone(),
            scope.RootElement.Clone());
    }

    // Records approvals once access has been proven elsewhere. The console's
    // HTTP routes never call it directly: approving goes through
    // StartApprovalAsync and CompleteApprovalAsync.
    internal async Task<IReadOnlyList<DecisionResult>> ApproveAsync(
        IReadOnlyList<ApprovalItem> items,
        Approver approver,
        CancellationToken cancellationToken)
    {
        if (!options.Configured)
        {
            return [Unavailable()];
        }

        if (!options.IsApprover(approver.ObjectId))
        {
            return [NotApprover()];
        }

        if (items.Count is 0 or > BulkLimit)
        {
            return
            [
                new DecisionResult(
                    "invalid",
                    $"Approve between 1 and {BulkLimit} changes at a time."),
            ];
        }

        Dictionary<string, long> committed = await LoadCommittedAsync(
            cancellationToken);
        var results = new List<DecisionResult>(items.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (ApprovalItem item in items)
        {
            results.Add(
                seen.Add(item.Id)
                    ? await ApproveOneAsync(
                        item,
                        approver,
                        committed,
                        null,
                        cancellationToken)
                    : new DecisionResult(
                        "invalid",
                        "The same change was listed twice."));
        }

        cache = null;
        return results;
    }

    public async Task<DecisionResult> RetryAsync(
        string operationId,
        Approver approver,
        CancellationToken cancellationToken)
    {
        if (!options.Configured)
        {
            return Unavailable();
        }

        if (!options.IsApprover(approver.ObjectId))
        {
            return NotApprover();
        }

        if (!OperationId.IsMatch(operationId))
        {
            return new DecisionResult(
                "invalid",
                "That is not an operation.");
        }

        byte[]? request = await decisions.GetRequestAsync(
            operationId,
            cancellationToken);
        if (request is null)
        {
            return new DecisionResult(
                "not_found",
                "No approved change was found for that operation.");
        }

        if (!TryReadExpiry(request, out DateTimeOffset expires)
            || timeProvider.GetUtcNow() >= expires)
        {
            return new DecisionResult(
                "expired",
                "The approval window has ended. Augur will propose the " +
                "change again.");
        }

        OutcomeEntry? outcome = await outcomes.GetOutcomeAsync(
            operationId,
            cancellationToken);
        if (outcome is not null)
        {
            if (outcome.Status != "failed")
            {
                return new DecisionResult(
                    "conflict",
                    "That change has already finished.");
            }

            await decisions.DeleteOutcomeAsync(
                operationId,
                cancellationToken);
        }

        await dispatcher.EnqueueOperationAsync(
            operationId,
            cancellationToken);
        cache = null;
        logger.LogInformation(
            "Operation {OperationId} was sent again.",
            operationId);
        return new DecisionResult(
            "retried",
            "Sent again. It should finish within a minute.",
            operationId);
    }

    public async Task<AssessmentRequestResult> RequestAssessmentAsync(
        Approver approver,
        CancellationToken cancellationToken)
    {
        if (!options.Configured)
        {
            throw new InvalidOperationException(
                "Autopilot is not configured.");
        }

        if (!options.IsApprover(approver.ObjectId))
        {
            return new AssessmentRequestResult(false, 0, true);
        }

        ThrottleDecision decision = await assessmentThrottle
            .TryAcquireAsync(
                timeProvider.GetUtcNow(),
                cancellationToken);
        if (!decision.Allowed)
        {
            return new AssessmentRequestResult(false, decision.RetryAfterSeconds);
        }

        await dispatcher.EnqueueAssessmentAsync(cancellationToken);
        cache = null;
        return new AssessmentRequestResult(true, 0);
    }

    private async Task<DecisionResult> ApproveOneAsync(
        ApprovalItem item,
        Approver approver,
        Dictionary<string, long> committed,
        ApprovalEvidence? evidence,
        CancellationToken cancellationToken)
    {
        (ValidProposal? proposal, DecisionResult? failure) =
            await PrepareAsync(item, cancellationToken);
        if (proposal is null)
        {
            return failure!;
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        ProposalView view = proposal.View;
        string? recordedHash = await decisions.GetApprovalOperationHashAsync(
            view.ApprovalId,
            cancellationToken);
        bool recorded = recordedHash is not null;
        if (recorded)
        {
            if (!string.Equals(
                recordedHash,
                proposal.OperationHash,
                StringComparison.Ordinal))
            {
                return new DecisionResult(
                    "conflict",
                    "A different decision is already recorded for this " +
                    "change.");
            }

            OutcomeEntry? finished = await outcomes.GetOutcomeAsync(
                view.OperationId,
                cancellationToken);
            if (finished is not null)
            {
                return new DecisionResult(
                    "already_approved",
                    "This change was already approved and has finished.",
                    view.OperationId);
            }
        }
        else
        {
            long before = committed.GetValueOrDefault(proposal.TargetKey);
            long after = view.Kind == "upsert" ? view.CostMicrosUsd : 0;
            long total = committed.Values.Sum() - before + after;
            if (view.Kind == "upsert"
                && total > options.RuleAllowanceMicrosUsd)
            {
                return new DecisionResult(
                    "over_budget",
                    "Approving this would go over the monthly allowance " +
                    "for monitoring rules.");
            }

            try
            {
                await WriteDecisionAsync(
                    proposal,
                    approver,
                    evidence,
                    now,
                    cancellationToken);
            }
            catch (DecisionConflictException exception)
            {
                logger.LogWarning(
                    exception,
                    "Approval for {ProposalId} conflicts with a record.",
                    item.Id);
                return new DecisionResult(
                    "conflict",
                    "A different decision is already recorded for this " +
                    "change.");
            }

            if (view.Kind == "upsert")
            {
                committed[proposal.TargetKey] = view.CostMicrosUsd;
            }
        }

        await dispatcher.EnqueueOperationAsync(
            view.OperationId,
            cancellationToken);
        logger.LogInformation(
            "Proposal {ProposalId} was approved for operation {OperationId}.",
            item.Id,
            view.OperationId);
        return new DecisionResult(
            recorded ? "already_approved" : "approved",
            recorded
                ? "Already approved. It was sent again."
                : "Approved. Augur will apply it within a minute.",
            view.OperationId);
    }

    // The request is stored first, then the scope, then the approval, so an
    // approval never exists without the request and scope it refers to.
    private async Task WriteDecisionAsync(
        ValidProposal proposal,
        Approver approver,
        ApprovalEvidence? evidence,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ProposalView view = proposal.View;
        string approvedAt = Format(Floor(now));
        string expiresAt = Format(view.ExpiresAt);
        byte[] approval = JsonSerializer.SerializeToUtf8Bytes(
            new
            {
                schemaVersion = 1,
                kind = "approval",
                id = view.ApprovalId,
                generation = proposal.Generation,
                scopeId = proposal.ScopeId,
                artifactKind = proposal.ArtifactKind,
                artifactHash = proposal.ArtifactHash,
                operationHash = proposal.OperationHash,
                operation = view.Kind,
                reviewer = "owner",
                approvedAt,
                expiresAt,
                revokedAt = (string?)null,
            });
        byte[] audit = JsonSerializer.SerializeToUtf8Bytes(
            new
            {
                schemaVersion = 1,
                kind = "approval_audit",
                approvalId = view.ApprovalId,
                proposalId = view.Id,
                proposalHash = view.Hash,
                operationId = view.OperationId,
                operation = view.Kind,
                resource = view.AzureResourceId,
                approvedBy = approver.ObjectId,
                approvedByName = approver.Name,
                approvedAt,
                entitlement = evidence is null
                    ? null
                    : new
                    {
                        action = evidence.Action,
                        policy = evidence.Policy,
                        routeKey = evidence.RouteKey,
                        routeVersion = evidence.RouteVersion,
                        via = evidence.Via,
                    },
            });
        await decisions.PutRequestAsync(
            view.OperationId,
            proposal.RequestBytes,
            cancellationToken);
        await decisions.PutScopeAsync(
            proposal.ScopeId,
            proposal.ScopeBytes,
            cancellationToken);

        // The evidence is durable before the approval exists, so nothing is
        // ever dispatched without it. An audit left by an attempt that did
        // not finish is replaced by the next attempt.
        await decisions.PutAuditAsync(
            view.ApprovalId,
            audit,
            cancellationToken);
        await decisions.PutApprovalAsync(
            view.ApprovalId,
            approval,
            proposal.OperationHash,
            cancellationToken);
    }

    private async Task<Dictionary<string, long>> LoadCommittedAsync(
        CancellationToken cancellationToken)
    {
        Model model = await LoadAsync(
            timeProvider.GetUtcNow(),
            cancellationToken);
        return model.Committed;
    }

    private async Task<AutopilotSnapshot> BuildAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        Model model = await LoadAsync(now, cancellationToken);
        ProposalItem[] pending = model.Proposals
            .Where(item => item.State == "pending")
            .OrderByDescending(item => item.Proposal.View.CreatedAt)
            .Select(item => ToItem(item.Proposal.View))
            .ToArray();
        DecisionItem[] recent = model.Proposals
            .Where(item => item.State is not ("pending" or "expired"))
            .Select(item => ToDecision(item, now))
            .OrderByDescending(item => item.At)
            .Take(RecentDecisions)
            .ToArray();
        RuleItem[] rules = await ReadRulesAsync(
            model.Targets,
            cancellationToken);
        return new AutopilotSnapshot(
            now,
            true,
            true,
            new AutopilotBudget(
                options.RuleAllowanceMicrosUsd,
                model.Committed.Values.Sum()),
            pending,
            rules,
            recent,
            model.Expired,
            model.Unreadable,
            new AutopilotLinks(
                portal.ForResourceGroup(options.RulesResourceGroupId),
                PortalLinks.AlertsBlade));
    }

    private async Task<Model> LoadAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        Task<IReadOnlyList<ProposalBlob>> proposalTask =
            proposals.ListAsync(ProposalLimit, cancellationToken);
        Task<ISet<string>> approvalTask =
            decisions.ListApprovalIdsAsync(cancellationToken);
        Task<IReadOnlyList<OutcomeEntry>> outcomeTask =
            outcomes.ListOutcomesAsync(cancellationToken);
        Task<IReadOnlyList<TargetEntry>> targetTask =
            outcomes.ListTargetsAsync(cancellationToken);
        await Task.WhenAll(
            proposalTask,
            approvalTask,
            outcomeTask,
            targetTask);

        ISet<string> approvals = approvalTask.Result;
        Dictionary<string, OutcomeEntry> byOperation = outcomeTask.Result
            .GroupBy(entry => entry.OperationId, StringComparer.Ordinal)
            .ToDictionary(
                group => group.Key,
                group => group
                    .OrderByDescending(entry => entry.Completed)
                    .First(),
                StringComparer.Ordinal);
        TargetEntry[] targets = targetTask.Result
            .Where(target => target.State == "active")
            .ToArray();

        var states = new List<ProposalState>();
        int expired = 0;
        int unreadable = 0;
        foreach (ProposalBlob blob in proposalTask.Result)
        {
            ProposalCheck check = validator.Check(blob.Content, now);
            if (check.Proposal is not { } proposal)
            {
                unreadable++;
                continue;
            }

            bool approved = approvals.Contains(proposal.View.ApprovalId);
            byOperation.TryGetValue(
                proposal.View.OperationId,
                out OutcomeEntry? outcome);
            string state = StateOf(
                proposal.View,
                approved,
                outcome,
                now);
            if (state == "expired")
            {
                expired++;
            }

            states.Add(new ProposalState(proposal, state, outcome));
        }

        var committed = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (TargetEntry target in targets)
        {
            committed[target.TargetKey] = target.CostMicrosUsd;
        }

        foreach (ProposalState item in states.Where(
            item => item.State == "waiting"
                && item.Proposal.View.Kind == "upsert"))
        {
            committed[item.Proposal.TargetKey] =
                item.Proposal.View.CostMicrosUsd;
        }

        return new Model(states, targets, expired, unreadable, committed);
    }

    private async Task<RuleItem[]> ReadRulesAsync(
        IReadOnlyList<TargetEntry> targets,
        CancellationToken cancellationToken)
    {
        var rules = new RuleItem?[targets.Count];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, targets.Count),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 6,
                CancellationToken = cancellationToken,
            },
            async (index, token) =>
            {
                TargetEntry target = targets[index];
                string condition = await ConditionOfAsync(
                    target.OperationId,
                    token);
                rules[index] = new RuleItem(
                    ArmIds.NameOf(target.AzureResourceId),
                    ArmIds.TypeOf(target.AzureResourceId),
                    ArmIds.GroupNameOf(target.AzureResourceId),
                    portal.ForResource(target.AzureResourceId),
                    target.AlertRuleName,
                    portal.ForResource(target.AlertRuleId),
                    condition,
                    target.CostMicrosUsd,
                    target.UpdatedAt,
                    target.AzureResourceId);
            });
        return rules
            .OfType<RuleItem>()
            .OrderBy(rule => rule.Resource, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private async Task<string> ConditionOfAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        if (conditions.TryGetValue(operationId, out string? known))
        {
            return known;
        }

        byte[]? request = await decisions.GetRequestAsync(
            operationId,
            cancellationToken);
        string text = request is null
            ? string.Empty
            : ProposalValidator.DescribeRequest(request);
        conditions[operationId] = text;
        return text;
    }

    private static string StateOf(
        ProposalView view,
        bool approved,
        OutcomeEntry? outcome,
        DateTimeOffset now)
    {
        if (outcome is not null)
        {
            return outcome.Status switch
            {
                "applied" => "applied",
                "failed" => "failed",
                "invalid" => "invalid",
                _ => "denied",
            };
        }

        if (approved)
        {
            return "waiting";
        }

        return now >= view.ExpiresAt ? "expired" : "pending";
    }

    private static DecisionItem ToDecision(
        ProposalState item,
        DateTimeOffset now)
    {
        ProposalView view = item.Proposal.View;
        DateTimeOffset at = item.Outcome?.Completed ?? view.CreatedAt;
        bool open = now < view.ExpiresAt;
        bool canRetry = item.State == "failed" && open
            || item.State == "waiting"
                && open
                && now - view.CreatedAt > StaleApproval;
        return new DecisionItem(
            view.OperationId,
            view.Id,
            view.Kind,
            view.Headline,
            item.State,
            MessageFor(item),
            at,
            canRetry,
            view.AzureResourceId);
    }

    private static string MessageFor(ProposalState item)
    {
        switch (item.State)
        {
            case "applied":
                return item.Proposal.View.Kind == "cleanup"
                    ? "Done. The alert rule was removed."
                    : "Done. The alert rule is in Azure.";
            case "waiting":
                return "Approved. Waiting for Augur to apply it.";
            case "failed":
                return "Azure did not accept the change"
                    + Detail(item.Outcome?.Reason)
                    + ". You can try again.";
            default:
                string reason = item.Outcome?.Reason ?? string.Empty;
                return Reasons.TryGetValue(reason, out string? friendly)
                    ? friendly
                    : "Not applied" + Detail(reason) + ".";
        }
    }

    private static string Detail(string? reason)
    {
        return string.IsNullOrWhiteSpace(reason)
            ? string.Empty
            : $" ({reason})";
    }

    private ProposalItem ToItem(ProposalView view)
    {
        return new ProposalItem(
            view.Id,
            view.Hash,
            view.Kind,
            view.Headline,
            view.ResourceName,
            view.ResourceType,
            view.ResourceGroup,
            portal.ForResource(view.AzureResourceId),
            view.Condition,
            view.Severity,
            view.CostMicrosUsd,
            view.Rationale,
            view.Evidence,
            view.CreatedAt,
            view.ExpiresAt,
            view.Model,
            view.AzureResourceId);
    }

    private AutopilotSnapshot Empty(
        DateTimeOffset now,
        bool enabled,
        bool ok)
    {
        return new AutopilotSnapshot(
            now,
            enabled,
            ok,
            new AutopilotBudget(options.RuleAllowanceMicrosUsd, 0),
            [],
            [],
            [],
            0,
            0,
            new AutopilotLinks(
                portal.ForResourceGroup(options.RulesResourceGroupId),
                PortalLinks.AlertsBlade));
    }

    private bool TryGetCached(out AutopilotSnapshot? snapshot)
    {
        (DateTimeOffset At, AutopilotSnapshot Snapshot)? current = cache;
        if (current is { } value
            && timeProvider.GetUtcNow() - value.At < CacheLifetime)
        {
            snapshot = value.Snapshot;
            return true;
        }

        snapshot = null;
        return false;
    }

    private static DecisionResult NotApprover()
    {
        return new DecisionResult(
            "forbidden",
            "Only an approver can approve changes in this console.");
    }

    private static DecisionResult Unavailable()
    {
        return new DecisionResult(
            "unavailable",
            "Monitoring changes are not set up for this console.");
    }

    private static bool TryReadExpiry(
        byte[] request,
        out DateTimeOffset expires)
    {
        expires = default;
        try
        {
            using JsonDocument json = JsonDocument.Parse(request);
            return json.RootElement.TryGetProperty(
                    "operation",
                    out JsonElement operation)
                && operation.TryGetProperty(
                    "expiresAt",
                    out JsonElement value)
                && value.ValueKind == JsonValueKind.String
                && DateTimeOffset.TryParseExact(
                    value.GetString(),
                    "yyyy-MM-dd'T'HH:mm:ss'Z'",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal
                        | DateTimeStyles.AdjustToUniversal,
                    out expires);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static DateTimeOffset Floor(DateTimeOffset value)
    {
        return new DateTimeOffset(
            value.Year,
            value.Month,
            value.Day,
            value.Hour,
            value.Minute,
            value.Second,
            TimeSpan.Zero);
    }

    private static string Format(DateTimeOffset value)
    {
        return value.UtcDateTime.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
    }

    private sealed record ProposalState(
        ValidProposal Proposal,
        string State,
        OutcomeEntry? Outcome);

    private sealed record Model(
        IReadOnlyList<ProposalState> Proposals,
        IReadOnlyList<TargetEntry> Targets,
        int Expired,
        int Unreadable,
        Dictionary<string, long> Committed);
}
