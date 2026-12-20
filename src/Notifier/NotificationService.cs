using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace Augur.Notifier;

public sealed class ChannelSet(IEnumerable<IChannel> channels)
{
    private readonly Dictionary<string, IChannel> byKind =
        channels.ToDictionary(item => item.Kind, StringComparer.Ordinal);

    public IChannel? For(string kind)
    {
        return byKind.GetValueOrDefault(kind);
    }
}

public sealed record SweepSummary(
    int Routes,
    int Pending,
    int Unowned,
    int Accepted,
    int Problems);

internal sealed record Failure(
    string RouteKey,
    string RouteName,
    string DestinationId,
    string Detail);

internal sealed class Tally
{
    public int Accepted { get; private set; }

    public int Problems { get; private set; }

    public void Add(string status)
    {
        if (status is DeliveryStatus.Accepted or DeliveryStatus.Unknown)
        {
            Accepted++;
        }
        else
        {
            Problems++;
        }
    }
}

// Turns what Augur has proposed, decided and done into messages for the teams
// that declared the resources, sends them through the channels a route names,
// and keeps a record of every attempt. A message is a digest per period with
// a first message when work appears, a reminder to the backup when nobody
// answers, and a notice when a proposal expires or its approved change was
// carried out. Every occurrence is reserved in storage before it is sent, so
// two runs never send the same thing and an uncertain send is never repeated.
public sealed partial class NotificationService(
    NotifierOptions options,
    IRouteSource routes,
    IWorkSource work,
    IDeliveryStore store,
    ChannelSet channels,
    TimeProvider timeProvider,
    ILogger<NotificationService> logger,
    IdentityPublisher? publisher = null)
{
    private static readonly TimeSpan MessageGap = TimeSpan.FromSeconds(30);

    private static readonly JsonSerializerOptions Json =
        new(JsonSerializerDefaults.Web);

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,39}$")]
    private static partial Regex Slug();

    public async Task<SweepSummary> SweepAsync(
        CancellationToken cancellationToken)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        if (!options.Configured)
        {
            return new SweepSummary(0, 0, 0, 0, 0);
        }

        RouteDocument document = await routes.GetAsync(cancellationToken);
        IReadOnlyList<WorkItem> items = await work.LoadAsync(
            now,
            cancellationToken);
        IReadOnlyList<RouteRecord> all = document.Routes ?? [];
        var owned = new Dictionary<string, List<WorkItem>>(
            StringComparer.Ordinal);
        var unowned = new List<WorkItem>();
        foreach (WorkItem item in items)
        {
            RouteRecord? route = RouteResolver.Resolve(
                document,
                item.ResourceId);
            if (route is null)
            {
                unowned.Add(item);
                continue;
            }

            if (!owned.TryGetValue(route.Key, out List<WorkItem>? list))
            {
                owned[route.Key] = list = [];
            }

            list.Add(item);
        }

        var tally = new Tally();
        var failures = new List<Failure>();
        foreach (RouteRecord route in all)
        {
            owned.TryGetValue(route.Key, out List<WorkItem>? mine);
            await SweepRouteAsync(
                route,
                mine ?? [],
                now,
                tally,
                failures,
                cancellationToken);
        }

        // The platform team's own route hears about work nobody owns and
        // about messages that could not be delivered.
        RouteRecord? operators = all.FirstOrDefault(
            route => route.Key == NotifierLimits.OperatorsRoute);
        int open = unowned.Count(item => item.State == WorkState.Pending);
        if (operators is not null)
        {
            await PeriodicAsync(
                operators,
                operators.Destinations,
                MessageKinds.Unowned,
                open,
                TimeSpan.FromMinutes(operators.DigestMinutes),
                () => Messages.Unowned(options, open),
                now,
                tally,
                failures,
                cancellationToken);
            await NotifyFailuresAsync(
                operators,
                failures,
                now,
                tally,
                cancellationToken);
        }

        await store.PruneAsync(now, cancellationToken);
        if (publisher is not null)
        {
            await publisher.PublishAsync(now, cancellationToken);
        }

        return new SweepSummary(
            all.Count,
            items.Count(item => item.State == WorkState.Pending),
            open,
            tally.Accepted,
            tally.Problems);
    }

    private async Task SweepRouteAsync(
        RouteRecord route,
        IReadOnlyList<WorkItem> items,
        DateTimeOffset now,
        Tally tally,
        List<Failure> failures,
        CancellationToken cancellationToken)
    {
        List<WorkItem> pending = items
            .Where(item => item.State == WorkState.Pending)
            .ToList();
        TimeSpan escalation = TimeSpan.FromMinutes(route.EscalationMinutes);
        List<WorkItem> overdue = pending
            .Where(item => now - item.CreatedAt >= escalation)
            .ToList();
        List<WorkItem> expired = items
            .Where(
                item => item.State == WorkState.Expired
                    && now - item.ExpiresAt <= NotifierLimits.Lookback)
            .ToList();
        List<WorkItem> finished = items
            .Where(
                item => item.State is WorkState.Applied
                        or WorkState.Failed
                        or WorkState.Denied
                    && item.FinishedAt is { } at
                    && now - at <= NotifierLimits.Lookback)
            .ToList();

        if (pending.Count > 0)
        {
            TimeSpan oldest = now - pending.Min(item => item.CreatedAt);
            await PeriodicAsync(
                route,
                route.Destinations,
                MessageKinds.Digest,
                pending.Count,
                TimeSpan.FromMinutes(route.DigestMinutes),
                () => Messages.Digest(
                    options,
                    route.Name,
                    pending.Count,
                    oldest),
                now,
                tally,
                failures,
                cancellationToken);
        }

        await OnceAsync(
            route,
            route.BackupDestinations,
            MessageKinds.Escalation,
            overdue,
            fresh => Messages.Escalation(
                options,
                route.Name,
                fresh.Count,
                now - fresh.Min(item => item.CreatedAt)),
            now,
            tally,
            failures,
            cancellationToken);
        await OnceAsync(
            route,
            route.Destinations,
            MessageKinds.Expiry,
            expired,
            fresh => Messages.Expiry(options, route.Name, fresh.Count),
            now,
            tally,
            failures,
            cancellationToken);
        await OnceAsync(
            route,
            route.Destinations,
            MessageKinds.Outcome,
            finished,
            fresh => Messages.Outcome(
                options,
                route.Name,
                fresh.Count(item => item.State == WorkState.Applied),
                fresh.Count(item => item.State == WorkState.Failed),
                fresh.Count(item => item.State == WorkState.Denied)),
            now,
            tally,
            failures,
            cancellationToken);
    }

    // A message that repeats while the work stays open: the first one when
    // work appears, then one per period.
    private async Task PeriodicAsync(
        RouteRecord route,
        IReadOnlyList<RouteDestination>? destinations,
        string kind,
        int count,
        TimeSpan period,
        Func<NotificationMessage> build,
        DateTimeOffset now,
        Tally tally,
        List<Failure> failures,
        CancellationToken cancellationToken)
    {
        if (count == 0)
        {
            return;
        }

        foreach (RouteDestination destination in destinations ?? [])
        {
            StoredState? stored = await store.ReadStateAsync(
                route.Key,
                destination.Id,
                kind,
                cancellationToken);
            ChannelState state = stored?.State ?? ChannelState.Empty;
            if ((state.LastSentAt is null || now - state.LastSentAt >= period)
                && AttemptAllowed(state, now))
            {
                await DeliverAsync(
                    route,
                    destination,
                    kind,
                    count,
                    build(),
                    stored?.Version,
                    state,
                    state.Covered,
                    now,
                    tally,
                    failures,
                    cancellationToken);
            }
        }
    }

    // A message about each thing once: it goes only when there is something
    // the destination has not been told about yet.
    private async Task OnceAsync(
        RouteRecord route,
        IReadOnlyList<RouteDestination>? destinations,
        string kind,
        IReadOnlyList<WorkItem> items,
        Func<IReadOnlyList<WorkItem>, NotificationMessage> build,
        DateTimeOffset now,
        Tally tally,
        List<Failure> failures,
        CancellationToken cancellationToken)
    {
        if (items.Count == 0)
        {
            return;
        }

        foreach (RouteDestination destination in destinations ?? [])
        {
            StoredState? stored = await store.ReadStateAsync(
                route.Key,
                destination.Id,
                kind,
                cancellationToken);
            ChannelState state = stored?.State ?? ChannelState.Empty;
            var told = new HashSet<string>(state.Covered, StringComparer.Ordinal);
            List<WorkItem> fresh = items
                .Where(item => !told.Contains(item.Id))
                .ToList();
            if (fresh.Count == 0 || !AttemptAllowed(state, now))
            {
                continue;
            }

            await DeliverAsync(
                route,
                destination,
                kind,
                fresh.Count,
                build(fresh),
                stored?.Version,
                state,
                state.Covered
                    .Concat(fresh.Select(item => item.Id))
                    .TakeLast(200)
                    .ToArray(),
                now,
                tally,
                failures,
                cancellationToken);
        }
    }

    private async Task NotifyFailuresAsync(
        RouteRecord operators,
        List<Failure> failures,
        DateTimeOffset now,
        Tally tally,
        CancellationToken cancellationToken)
    {
        // Failures of the platform team's own destinations are not told to
        // itself, and one notice per destination per hour is enough.
        List<Failure> mine = failures
            .Where(item => item.RouteKey != operators.Key)
            .DistinctBy(item => (item.RouteKey, item.DestinationId))
            .ToList();
        var further = new List<Failure>();
        foreach (Failure failure in mine)
        {
            string id = string.Create(
                CultureInfo.InvariantCulture,
                $"{failure.RouteKey}-{failure.DestinationId}-{now:yyyyMMddHH}");
            foreach (RouteDestination destination in operators.Destinations ?? [])
            {
                StoredState? stored = await store.ReadStateAsync(
                    operators.Key,
                    destination.Id,
                    MessageKinds.Failure,
                    cancellationToken);
                ChannelState state = stored?.State ?? ChannelState.Empty;
                if (state.Covered.Contains(id)
                    || !AttemptAllowed(state, now))
                {
                    continue;
                }

                await DeliverAsync(
                    operators,
                    destination,
                    MessageKinds.Failure,
                    1,
                    Messages.Failure(
                        options,
                        failure.RouteName,
                        failure.DestinationId,
                        failure.Detail),
                    stored?.Version,
                    state,
                    state.Covered.Append(id).TakeLast(200).ToArray(),
                    now,
                    tally,
                    further,
                    cancellationToken);
            }
        }
    }

    private static bool AttemptAllowed(ChannelState state, DateTimeOffset now)
    {
        if (state.LastAttemptAt is not { } last)
        {
            return true;
        }

        TimeSpan wait = state.LastStatus switch
        {
            DeliveryStatus.Failed or DeliveryStatus.Sending =>
                NotifierLimits.RetryAfterFailure,
            DeliveryStatus.Refused => TimeSpan.FromHours(6),
            _ => TimeSpan.Zero,
        };
        return now - last >= wait;
    }

    private async Task DeliverAsync(
        RouteRecord route,
        RouteDestination destination,
        string kind,
        int count,
        NotificationMessage message,
        string? version,
        ChannelState state,
        IReadOnlyList<string> covered,
        DateTimeOffset now,
        Tally tally,
        List<Failure> failures,
        CancellationToken cancellationToken)
    {
        IChannel? channel = channels.For(destination.Kind);
        if (channel?.Fingerprint(destination) is { } fingerprint
            && !await IsVerifiedAsync(
                route,
                destination,
                fingerprint,
                cancellationToken))
        {
            await HoldBackAsync(
                route,
                destination,
                kind,
                count,
                version,
                state,
                now,
                tally,
                failures,
                cancellationToken);
            return;
        }

        ChannelState window = now - state.WindowStart >= TimeSpan.FromHours(24)
            ? state with { WindowStart = now, WindowCount = 0 }
            : state;
        if (window.WindowCount >= NotifierLimits.DailyLimit)
        {
            logger.LogWarning(
                "The daily limit for destination {Destination} of route {Route} was reached.",
                destination.Id,
                route.Key);
            return;
        }

        (bool taken, bool first) = await TakeBudgetAsync(
            route,
            destination,
            now,
            cancellationToken);
        if (!taken)
        {
            if (first)
            {
                await Record(
                    route,
                    destination,
                    kind,
                    count,
                    new SendResult(
                        DeliveryStatus.Skipped,
                        BudgetText),
                    now,
                    cancellationToken);
                tally.Add(DeliveryStatus.Skipped);
            }

            return;
        }

        // The attempt is written before the message is sent, and only if the
        // state is still the one that was read, so of two runs one sends.
        ChannelState attempting = window with
        {
            LastAttemptAt = now,
            LastStatus = DeliveryStatus.Sending,
            WindowCount = window.WindowCount + 1,
        };
        string? reserved = await store.WriteStateAsync(
            route.Key,
            destination.Id,
            kind,
            attempting,
            version,
            cancellationToken);
        if (reserved is null)
        {
            return;
        }

        SendResult result;
        if (channel is null)
        {
            result = SendResult.Refused(
                "There is no channel for this kind of destination.");
        }
        else
        {
            try
            {
                result = await channel.SendAsync(
                    destination,
                    message,
                    cancellationToken);
            }
            catch (Exception exception)
                when (exception is not OperationCanceledException)
            {
                logger.LogWarning(
                    exception,
                    "Sending to destination {Destination} ended in an error.",
                    destination.Id);
                result = new SendResult(
                    DeliveryStatus.Unknown,
                    "The send ended in an error, so it is not known " +
                    "whether it went.");
            }
        }

        bool sent = result.Status is DeliveryStatus.Accepted
            or DeliveryStatus.Unknown;
        await store.WriteStateAsync(
            route.Key,
            destination.Id,
            kind,
            attempting with
            {
                LastStatus = result.Status,
                LastSentAt = sent ? now : state.LastSentAt,
                Covered = sent ? covered : state.Covered,
            },
            reserved,
            cancellationToken);
        await Record(route, destination, kind, count, result, now, cancellationToken);
        tally.Add(result.Status);
        if (!sent)
        {
            failures.Add(
                new Failure(
                    route.Key,
                    route.Name,
                    destination.Id,
                    result.Detail));
        }
    }

    private const string BudgetText =
        "The limit of messages a day to this destination was reached, so " +
        "nothing more goes to it until tomorrow.";

    private const string UnverifiedText =
        "This address has not passed a test since it was set, so nothing was " +
        "sent to it and no token went with it. Open Who is told in the " +
        "console and press Test on it.";

    private async Task<bool> IsVerifiedAsync(
        RouteRecord route,
        RouteDestination destination,
        string fingerprint,
        CancellationToken cancellationToken)
    {
        StoredState? test = await store.ReadStateAsync(
            route.Key,
            destination.Id,
            MessageKinds.Test,
            cancellationToken);
        return test is not null
            && test.State.LastStatus == DeliveryStatus.Accepted
            && test.State.Covered.Contains(fingerprint, StringComparer.Ordinal);
    }

    // Says once, and then only to the operators once an hour, that a
    // destination that must be tested has not been.
    private async Task HoldBackAsync(
        RouteRecord route,
        RouteDestination destination,
        string kind,
        int count,
        string? version,
        ChannelState state,
        DateTimeOffset now,
        Tally tally,
        List<Failure> failures,
        CancellationToken cancellationToken)
    {
        if (state.LastStatus != DeliveryStatus.Unverified)
        {
            string? held = await store.WriteStateAsync(
                route.Key,
                destination.Id,
                kind,
                state with
                {
                    LastAttemptAt = now,
                    LastStatus = DeliveryStatus.Unverified,
                },
                version,
                cancellationToken);
            if (held is null)
            {
                return;
            }

            await Record(
                route,
                destination,
                kind,
                count,
                SendResult.Refused(UnverifiedText),
                now,
                cancellationToken);
            tally.Add(DeliveryStatus.Refused);
        }

        failures.Add(
            new Failure(
                route.Key,
                route.Name,
                destination.Id,
                UnverifiedText));
    }

    // One count of everything a destination is sent in a day, tests included,
    // taken before the send and only if nobody else changed it first. The
    // second value says that this refusal is the first of the window, so it
    // is written down once and not every sweep.
    private async Task<(bool Taken, bool First)> TakeBudgetAsync(
        RouteRecord route,
        RouteDestination destination,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            StoredState? stored = await store.ReadStateAsync(
                route.Key,
                destination.Id,
                MessageKinds.Budget,
                cancellationToken);
            ChannelState current = stored?.State ?? ChannelState.Empty;
            ChannelState window = now - current.WindowStart
                >= TimeSpan.FromHours(24)
                ? current with
                {
                    WindowStart = now,
                    WindowCount = 0,
                    LastStatus = string.Empty,
                }
                : current;
            if (window.WindowCount >= NotifierLimits.DestinationDailyLimit)
            {
                if (window.LastStatus == DeliveryStatus.Skipped)
                {
                    return (false, false);
                }

                string? marked = await store.WriteStateAsync(
                    route.Key,
                    destination.Id,
                    MessageKinds.Budget,
                    window with { LastStatus = DeliveryStatus.Skipped },
                    stored?.Version,
                    cancellationToken);
                if (marked is null)
                {
                    continue;
                }

                logger.LogWarning(
                    "The daily limit for destination {Destination} of route {Route} was reached.",
                    destination.Id,
                    route.Key);
                return (false, true);
            }

            string? taken = await store.WriteStateAsync(
                route.Key,
                destination.Id,
                MessageKinds.Budget,
                window with { WindowCount = window.WindowCount + 1 },
                stored?.Version,
                cancellationToken);
            if (taken is not null)
            {
                return (true, false);
            }
        }

        return (false, false);
    }

    private Task Record(
        RouteRecord route,
        RouteDestination destination,
        string kind,
        int count,
        SendResult result,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        return store.AppendAsync(
            new DeliveryRecord(
                Guid.NewGuid().ToString("N")[..12],
                now,
                route.Key,
                route.Name,
                destination.Id,
                destination.Kind,
                kind,
                count,
                result.Status,
                result.Detail),
            cancellationToken);
    }

    // An operator asked for a test message. The request names a route and a
    // destination and nothing else: the address is read from the route.
    public async Task HandleRequestAsync(
        string message,
        CancellationToken cancellationToken)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        TestRequest? request = ReadRequest(message);
        if (request is null || !options.Configured)
        {
            logger.LogWarning("A request to the Notifier was not understood.");
            return;
        }

        RouteDocument document = await routes.GetAsync(cancellationToken);
        RouteRecord? route = (document.Routes ?? []).FirstOrDefault(
            item => item.Key == request.Route);
        RouteDestination? destination = route is null
            ? null
            : (route.Destinations ?? [])
                .Concat(route.BackupDestinations ?? [])
                .FirstOrDefault(item => item.Id == request.Destination);
        if (route is null || destination is null)
        {
            await store.AppendAsync(
                new DeliveryRecord(
                    Guid.NewGuid().ToString("N")[..12],
                    now,
                    request.Route,
                    request.Route,
                    request.Destination,
                    string.Empty,
                    MessageKinds.Test,
                    1,
                    DeliveryStatus.Refused,
                    "That destination is not in the current routes."),
                cancellationToken);
            return;
        }

        // One test at a time per destination.
        StoredState? stored = await store.ReadStateAsync(
            route.Key,
            destination.Id,
            MessageKinds.Test,
            cancellationToken);
        ChannelState state = stored?.State ?? ChannelState.Empty;
        if (state.LastAttemptAt is { } last && now - last < MessageGap)
        {
            return;
        }

        (bool taken, _) = await TakeBudgetAsync(
            route,
            destination,
            now,
            cancellationToken);
        if (!taken)
        {
            await Record(
                route,
                destination,
                MessageKinds.Test,
                1,
                SendResult.Refused(BudgetText),
                now,
                cancellationToken);
            return;
        }

        string? reserved = await store.WriteStateAsync(
            route.Key,
            destination.Id,
            MessageKinds.Test,
            state with
            {
                LastAttemptAt = now,
                LastStatus = DeliveryStatus.Sending,
            },
            stored?.Version,
            cancellationToken);
        if (reserved is null)
        {
            return;
        }

        IChannel? channel = channels.For(destination.Kind);
        SendResult result;
        if (channel is null)
        {
            result = SendResult.Refused(
                "There is no channel for this kind of destination.");
        }
        else
        {
            try
            {
                result = await channel.TestAsync(
                    destination,
                    Messages.Test(options, route.Name),
                    cancellationToken);
            }
            catch (Exception exception)
                when (exception is not OperationCanceledException)
            {
                logger.LogWarning(
                    exception,
                    "The test of destination {Destination} ended in an error.",
                    destination.Id);
                result = new SendResult(
                    DeliveryStatus.Unknown,
                    "The test ended in an error, so it is not known " +
                    "whether it went.");
            }
        }

        // A pass is bound to the address that was tested. Any other result,
        // or a change of address, means routine messages wait for a new test.
        string? fingerprint = channel?.Fingerprint(destination);
        await store.WriteStateAsync(
            route.Key,
            destination.Id,
            MessageKinds.Test,
            state with
            {
                LastAttemptAt = now,
                LastStatus = result.Status,
                LastSentAt = result.Status == DeliveryStatus.Accepted
                    ? now
                    : state.LastSentAt,
                Covered = fingerprint is not null
                    && result.Status == DeliveryStatus.Accepted
                        ? [fingerprint]
                        : [],
            },
            reserved,
            cancellationToken);
        await Record(route, destination, MessageKinds.Test, 1, result, now, cancellationToken);
    }

    internal static TestRequest? ReadRequest(string message)
    {
        if (string.IsNullOrWhiteSpace(message) || message.Length > 512)
        {
            return null;
        }

        try
        {
            TestRequest? request = JsonSerializer.Deserialize<TestRequest>(
                message,
                Json);
            return request is not null
                && request.Kind == MessageKinds.Test
                && request.Route is not null
                && request.Destination is not null
                && Slug().IsMatch(request.Route)
                && Slug().IsMatch(request.Destination)
                    ? request
                    : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

public sealed record TestRequest(
    string Kind,
    string Route,
    string Destination);
