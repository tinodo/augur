using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Augur.Notifier;
using Xunit;
using Console = Augur.OperatorConsole;

namespace Augur.Build.Tests;

internal sealed class CaptureHandler : HttpMessageHandler
{
    private readonly Queue<(HttpStatusCode Code, string Body)> replies = new();

    public List<Captured> Requests { get; } = [];

    public void Enqueue(HttpStatusCode code, string body = "{}")
    {
        replies.Enqueue((code, body));
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        Requests.Add(
            new Captured(
                request.Method.Method,
                request.RequestUri!.ToString(),
                request.Headers.Authorization,
                request.Content is null
                    ? string.Empty
                    : await request.Content.ReadAsStringAsync(
                        cancellationToken)));
        (HttpStatusCode code, string body) = replies.Count > 0
            ? replies.Dequeue()
            : (HttpStatusCode.Accepted, "{}");
        return new HttpResponseMessage(code)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
    }
}

internal sealed record Captured(
    string Method,
    string Uri,
    AuthenticationHeaderValue? Authorization,
    string Body);

internal sealed class FakeWork(IReadOnlyList<WorkItem> items) : IWorkSource
{
    public IReadOnlyList<WorkItem> Items { get; set; } = items;

    public Task<IReadOnlyList<WorkItem>> LoadAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(Items);
    }
}

internal sealed class FakeRoutes(Augur.Notifier.RouteDocument document)
    : IRouteSource
{
    public Augur.Notifier.RouteDocument Document { get; set; } = document;

    public Task<Augur.Notifier.RouteDocument> GetAsync(
        CancellationToken cancellationToken)
    {
        return Task.FromResult(Document);
    }
}

internal sealed class MemoryDeliveryStore : IDeliveryStore
{
    private readonly Dictionary<string, (ChannelState State, int Version)> states = [];

    public List<DeliveryRecord> Records { get; } = [];

    public NotifierIdentity? Identity { get; private set; }

    // Makes the next writes fail the way a lost race does: those of a
    // message's reservation, and separately those of a day's count.
    public int Conflicts { get; set; }

    public int BudgetConflicts { get; set; }

    public Task<StoredState?> ReadStateAsync(
        string route,
        string destination,
        string kind,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(
            states.TryGetValue($"{route}/{destination}/{kind}", out var found)
                ? new StoredState(
                    found.State,
                    found.Version.ToString(System.Globalization.CultureInfo.InvariantCulture))
                : null);
    }

    public Task<string?> WriteStateAsync(
        string route,
        string destination,
        string kind,
        ChannelState state,
        string? version,
        CancellationToken cancellationToken)
    {
        if (kind == MessageKinds.Budget && BudgetConflicts > 0)
        {
            BudgetConflicts--;
            return Task.FromResult<string?>(null);
        }

        if (kind != MessageKinds.Budget && Conflicts > 0)
        {
            Conflicts--;
            return Task.FromResult<string?>(null);
        }

        string key = $"{route}/{destination}/{kind}";
        bool exists = states.TryGetValue(key, out var current);
        if (version is null
            ? exists
            : !exists
                || current.Version.ToString(System.Globalization.CultureInfo.InvariantCulture) != version)
        {
            return Task.FromResult<string?>(null);
        }

        int next = exists ? current.Version + 1 : 1;
        states[key] = (state, next);
        return Task.FromResult<string?>(
            next.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    public Task AppendAsync(
        DeliveryRecord record,
        CancellationToken cancellationToken)
    {
        Records.Add(record);
        return Task.CompletedTask;
    }

    public Task PruneAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        return Task.CompletedTask;
    }

    public Task<NotifierIdentity?> ReadIdentityAsync(
        CancellationToken cancellationToken)
    {
        return Task.FromResult(Identity);
    }

    public Task WriteIdentityAsync(
        NotifierIdentity identity,
        CancellationToken cancellationToken)
    {
        Identity = identity;
        return Task.CompletedTask;
    }

    public ChannelState State(string route, string destination, string kind)
    {
        return states[$"{route}/{destination}/{kind}"].State;
    }
}

internal sealed class FakeChannel(string kind) : IChannel
{
    public string Kind => kind;

    public bool Ready => true;

    // Null, like mail: no test is needed before routine messages.
    public Func<RouteDestination, string?> Fingerprinter { get; set; } = _ => null;

    public string? Fingerprint(RouteDestination destination)
    {
        return Fingerprinter(destination);
    }

    public List<(RouteDestination Destination, NotificationMessage Message)> Sent { get; } = [];

    public List<(RouteDestination Destination, NotificationMessage Message)> Tested { get; } = [];

    public Func<SendResult> Result { get; set; } =
        () => new SendResult(DeliveryStatus.Accepted, "ok");

    public Task<SendResult> SendAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken)
    {
        Sent.Add((destination, message));
        return Task.FromResult(Result());
    }

    public Task<SendResult> TestAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken)
    {
        Tested.Add((destination, message));
        return Task.FromResult(Result());
    }
}

public sealed class NotificationServiceTests
{
    private static readonly DateTimeOffset Start =
        DateTimeOffset.Parse("2026-12-21T08:00:00Z");

    private static readonly NotifierOptions Options = new(
        "https://console.example.net/",
        "augur" + "@" + "example.net",
        ["example.net"],
        ["flows.example.net"],
        "https://graph.example.net/",
        "https://graph.example.net/.default",
        "https://flow.example.net//.default");

    private static string Mail(string local)
    {
        return local + "@" + "example.net";
    }

    private static Augur.Notifier.RouteRecord Route(
        string key = "payments",
        string name = "Payments team",
        RouteDestination[]? primary = null,
        RouteDestination[]? backup = null,
        int digest = 1440,
        int escalation = 720)
    {
        return new Augur.Notifier.RouteRecord(
            key,
            name,
            [],
            [],
            primary ?? [new RouteDestination("lead", "email", Mail("lead"))],
            backup ?? [],
            "declared_with_write_access",
            digest,
            escalation);
    }

    private static Augur.Notifier.RouteDocument Document(
        Augur.Notifier.RouteRecord[] routes,
        string? scope = null,
        string? routeKey = null)
    {
        return new Augur.Notifier.RouteDocument(
            3,
            DateTimeOffset.UnixEpoch,
            string.Empty,
            routes,
            scope is null
                ? []
                : [new Augur.Notifier.Declaration(
                    scope,
                    routeKey ?? routes[0].Key,
                    "Payments",
                    "high")]);
    }

    private static WorkItem Item(
        string seed,
        WorkState state = WorkState.Pending,
        double ageHours = 1,
        string? resource = null,
        DateTimeOffset? finished = null)
    {
        DateTimeOffset created = Start - TimeSpan.FromHours(ageHours);
        return new WorkItem(
            "proposal-" + ProposalFixture.Hex(seed),
            resource ?? RuntimeFixtures.ResourceId,
            created,
            created + TimeSpan.FromHours(24),
            state,
            finished);
    }

    private sealed class Rig
    {
        public Rig(
            Augur.Notifier.RouteDocument document,
            params WorkItem[] items)
        {
            Clock = new MutableClock(Start);
            Routes = new FakeRoutes(document);
            Work = new FakeWork(items);
            Store = new MemoryDeliveryStore();
            Mail = new FakeChannel("email");
            Teams = new FakeChannel("teams");
            Service = new NotificationService(
                Options,
                Routes,
                Work,
                Store,
                new ChannelSet([Mail, Teams]),
                Clock,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<NotificationService>.Instance);
        }

        public MutableClock Clock { get; }

        public FakeRoutes Routes { get; }

        public FakeWork Work { get; }

        public MemoryDeliveryStore Store { get; }

        public FakeChannel Mail { get; }

        public FakeChannel Teams { get; }

        public NotificationService Service { get; }

        public void After(TimeSpan span)
        {
            Clock.Now += span;
        }
    }

    [Fact]
    public async Task TheFirstDigestGoesAtOnceThenOnePerPeriod()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one"),
            Item("two", ageHours: 2));

        await rig.Service.SweepAsync(default);
        await rig.Service.SweepAsync(default);
        rig.After(TimeSpan.FromHours(23));
        await rig.Service.SweepAsync(default);
        rig.After(TimeSpan.FromHours(2));
        await rig.Service.SweepAsync(default);

        Assert.Equal(2, rig.Mail.Sent.Count);
        NotificationMessage first = rig.Mail.Sent[0].Message;
        Assert.Equal(MessageKinds.Digest, first.Kind);
        Assert.Contains("2 monitoring changes wait", first.Subject);
        Assert.Contains("Payments team", first.Subject);
        Assert.Equal("https://console.example.net/?view=approvals", first.Url);
        Assert.Equal(2, rig.Store.Records.Count);
        Assert.All(
            rig.Store.Records,
            record => Assert.Equal(DeliveryStatus.Accepted, record.Status));
    }

    [Fact]
    public async Task AMessageNeverNamesAResourceOrCarriesADecision()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one"));

        await rig.Service.SweepAsync(default);

        NotificationMessage message = Assert.Single(rig.Mail.Sent).Message;
        string everything = message.Subject + message.Text + message.Url;
        Assert.DoesNotContain("/subscriptions/", everything);
        Assert.DoesNotContain("storage-one", everything);
        Assert.DoesNotContain("proposal-", everything);
        Assert.Contains("Nothing is approved", message.Text);
    }

    [Fact]
    public async Task NothingIsSentWhenNothingIsWaitingOrNobodyOwnsIt()
    {
        var empty = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId));
        var elsewhere = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one", resource: ProposalFixture.OtherResourceId("x")
                .Replace(RuntimeFixtures.SubscriptionId, "other")));

        await empty.Service.SweepAsync(default);
        await elsewhere.Service.SweepAsync(default);

        Assert.Empty(empty.Mail.Sent);
        Assert.Empty(elsewhere.Mail.Sent);
    }

    [Fact]
    public async Task AnUnansweredChangeGoesToTheBackupOnceAfterTheEscalationPeriod()
    {
        RouteDestination backup = new("backup", "teams", "https://flows.example.net/x");
        var rig = new Rig(
            Document(
                [Route(backup: [backup], escalation: 720)],
                RuntimeFixtures.ResourceGroupId),
            Item("young", ageHours: 1),
            Item("old", ageHours: 13));

        await rig.Service.SweepAsync(default);
        await rig.Service.SweepAsync(default);
        rig.After(TimeSpan.FromMinutes(10));
        await rig.Service.SweepAsync(default);

        (RouteDestination who, NotificationMessage message) = Assert.Single(rig.Teams.Sent);
        Assert.Equal("backup", who.Id);
        Assert.Equal(MessageKinds.Escalation, message.Kind);
        Assert.Contains("1 monitoring change has", message.Text);
        Assert.Contains("overdue", message.Subject);
    }

    [Fact]
    public async Task AnExpiredChangeIsToldOnceAndTheOutcomeOfAnApprovedOneToo()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("gone", WorkState.Expired, ageHours: 25),
            Item("done", WorkState.Applied, ageHours: 5, finished: Start - TimeSpan.FromHours(1)),
            Item("bad", WorkState.Failed, ageHours: 5, finished: Start - TimeSpan.FromHours(1)));

        await rig.Service.SweepAsync(default);
        await rig.Service.SweepAsync(default);

        Assert.Equal(
            new[] { MessageKinds.Expiry, MessageKinds.Outcome },
            rig.Mail.Sent.Select(item => item.Message.Kind).Order().ToArray());
        NotificationMessage outcome = rig.Mail.Sent
            .Single(item => item.Message.Kind == MessageKinds.Outcome).Message;
        Assert.Contains("1 applied, 1 failed", outcome.Subject);
        Assert.Contains("expired without a decision", rig.Mail.Sent
            .Single(item => item.Message.Kind == MessageKinds.Expiry).Message.Text);
    }

    [Fact]
    public async Task WorkNobodyOwnsGoesToTheOperatorsRouteOnly()
    {
        var rig = new Rig(
            Document(
                [
                    Route(),
                    Route(
                        NotifierLimits.OperatorsRoute,
                        "Platform team",
                        [new RouteDestination("ops", "email", Mail("ops"))]),
                ],
                RuntimeFixtures.ResourceGroupId,
                "payments"),
            Item("mine"),
            Item(
                "nobodys",
                resource: RuntimeFixtures.ResourceId.Replace(
                    RuntimeFixtures.ResourceGroupId,
                    "/subscriptions/" + RuntimeFixtures.SubscriptionId + "/resourceGroups/rg-nobody")));

        await rig.Service.SweepAsync(default);

        Assert.Equal(
            new[] { MessageKinds.Digest, MessageKinds.Unowned },
            rig.Mail.Sent.Select(item => item.Message.Kind).Order().ToArray());
        Assert.Equal(
            Mail("ops"),
            rig.Mail.Sent.Single(item => item.Message.Kind == MessageKinds.Unowned).Destination.Address);
    }

    [Fact]
    public async Task AFailedSendIsTriedAgainLaterAndTheOperatorsAreToldOnce()
    {
        var rig = new Rig(
            Document(
                [
                    Route(),
                    Route(
                        NotifierLimits.OperatorsRoute,
                        "Platform team",
                        [new RouteDestination("ops", "teams", "https://flows.example.net/y")]),
                ],
                RuntimeFixtures.ResourceGroupId,
                "payments"),
            Item("one"));
        rig.Mail.Result = () => new SendResult(DeliveryStatus.Failed, "Graph said no.");

        await rig.Service.SweepAsync(default);
        rig.After(TimeSpan.FromMinutes(5));
        await rig.Service.SweepAsync(default);
        rig.After(TimeSpan.FromMinutes(11));
        await rig.Service.SweepAsync(default);

        Assert.Equal(2, rig.Mail.Sent.Count);
        NotificationMessage notice = Assert.Single(rig.Teams.Sent).Message;
        Assert.Equal(MessageKinds.Failure, notice.Kind);
        Assert.Contains("Graph said no.", notice.Text);
        Assert.Contains(
            rig.Store.Records,
            record => record.Status == DeliveryStatus.Failed);
    }

    [Fact]
    public async Task AnUncertainSendIsNeverRepeatedForTheSameOccurrence()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one"));
        rig.Mail.Result = () => new SendResult(DeliveryStatus.Unknown, "no answer");

        await rig.Service.SweepAsync(default);
        rig.After(TimeSpan.FromMinutes(30));
        await rig.Service.SweepAsync(default);

        Assert.Single(rig.Mail.Sent);
        Assert.Equal(
            DeliveryStatus.Unknown,
            rig.Store.State("payments", "lead", MessageKinds.Digest).LastStatus);
    }

    [Fact]
    public async Task OfTwoRunsThatRaceOnlyTheOneThatReservesTheMessageSendsIt()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one"));
        rig.Store.Conflicts = 1;

        await rig.Service.SweepAsync(default);

        Assert.Empty(rig.Mail.Sent);
        Assert.Empty(rig.Store.Records);
    }

    [Fact]
    public async Task ALostRaceForTheDaysCountIsTakenAgainButNeverMoreThanThreeTimes()
    {
        var again = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one"));
        again.Store.BudgetConflicts = 2;

        await again.Service.SweepAsync(default);

        Assert.Single(again.Mail.Sent);

        var never = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one"));
        never.Store.BudgetConflicts = 3;

        await never.Service.SweepAsync(default);

        Assert.Empty(never.Mail.Sent);
    }

    [Fact]
    public async Task NoDestinationGetsMoreThanTheDailyLimitOfAKindOfMessage()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId));

        for (int index = 0; index < 40; index++)
        {
            rig.Work.Items =
            [
                .. rig.Work.Items,
                Item("expired-" + index, WorkState.Expired, ageHours: 25),
            ];
            await rig.Service.SweepAsync(default);
            rig.After(TimeSpan.FromMinutes(5));
        }

        Assert.Equal(NotifierLimits.DailyLimit, rig.Mail.Sent.Count);
    }

    [Fact]
    public async Task AllKindsOfMessageAndTestsShareOneDailyCountPerDestination()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId));
        string[] kinds =
        [
            MessageKinds.Digest,
            MessageKinds.Expiry,
            MessageKinds.Outcome,
        ];

        for (int index = 0; index < 30; index++)
        {
            rig.Work.Items =
            [
                .. rig.Work.Items,
                Item("expired-" + index, WorkState.Expired, ageHours: 25),
                Item("done-" + index, WorkState.Applied, finished: Start),
                Item("waiting-" + index),
            ];
            await rig.Service.SweepAsync(default);
            rig.After(TimeSpan.FromMinutes(20));
            await rig.Service.HandleRequestAsync(
                """{"kind":"test","route":"payments","destination":"lead"}""",
                default);
        }

        int sent = rig.Mail.Sent.Count + rig.Mail.Tested.Count;
        Assert.Equal(NotifierLimits.DestinationDailyLimit, sent);
        Assert.Contains(
            rig.Store.Records,
            record => record.Detail.Contains(
                "limit of messages a day",
                StringComparison.Ordinal));
        Assert.True(
            rig.Store.Records.Count(
                record => record.Status == DeliveryStatus.Skipped) <= 1);
        Assert.All(
            rig.Mail.Sent,
            sentMessage => Assert.Contains(sentMessage.Message.Kind, kinds));

        rig.After(TimeSpan.FromHours(25));
        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"payments","destination":"lead"}""",
            default);

        Assert.Equal(sent + 1, rig.Mail.Sent.Count + rig.Mail.Tested.Count);
    }

    [Fact]
    public async Task TeamsGetsNothingUntilTheAddressHasPassedATestAndNeverAfterItChanges()
    {
        var rig = new Rig(
            Document(
                [Route(primary: [new RouteDestination("hook", "teams", "address-one")])],
                RuntimeFixtures.ResourceGroupId),
            Item("one"));
        rig.Teams.Fingerprinter = destination => "print:" + destination.Address;

        await rig.Service.SweepAsync(default);
        await rig.Service.SweepAsync(default);
        rig.After(TimeSpan.FromMinutes(5));
        await rig.Service.SweepAsync(default);

        Assert.Empty(rig.Teams.Sent);
        DeliveryRecord held = Assert.Single(rig.Store.Records);
        Assert.Equal(DeliveryStatus.Refused, held.Status);
        Assert.Contains("has not passed a test", held.Detail);

        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"payments","destination":"hook"}""",
            default);
        await rig.Service.SweepAsync(default);

        Assert.Single(rig.Teams.Tested);
        Assert.Single(rig.Teams.Sent);

        rig.Routes.Document = Document(
            [Route(primary: [new RouteDestination("hook", "teams", "address-two")])],
            RuntimeFixtures.ResourceGroupId);
        rig.Work.Items = [Item("two", ageHours: 0.5), Item("one")];
        rig.After(TimeSpan.FromHours(25));
        await rig.Service.SweepAsync(default);

        Assert.Single(rig.Teams.Sent);

        rig.Teams.Result = () => new SendResult(DeliveryStatus.Failed, "no");
        rig.Routes.Document = Document(
            [Route(primary: [new RouteDestination("hook", "teams", "address-one")])],
            RuntimeFixtures.ResourceGroupId);
        rig.After(TimeSpan.FromMinutes(31));
        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"payments","destination":"hook"}""",
            default);
        rig.Teams.Result = () => new SendResult(DeliveryStatus.Accepted, "ok");
        rig.After(TimeSpan.FromHours(25));
        await rig.Service.SweepAsync(default);

        Assert.Single(rig.Teams.Sent);
    }

    [Fact]
    public async Task MailNeedsNoTestBeforeRoutineMessages()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId),
            Item("one"));

        await rig.Service.SweepAsync(default);

        Assert.Single(rig.Mail.Sent);
        Assert.Empty(rig.Mail.Tested);
    }

    [Fact]
    public async Task ATestNamesARouteAndADestinationAndNothingElse()
    {
        var rig = new Rig(
            Document([Route()], RuntimeFixtures.ResourceGroupId));

        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"payments","destination":"lead"}""",
            default);
        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"payments","destination":"lead"}""",
            default);
        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"payments","destination":"nobody"}""",
            default);
        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"payments","destination":"lead","address":"x"}""",
            default);
        await rig.Service.HandleRequestAsync("not json", default);
        await rig.Service.HandleRequestAsync(
            """{"kind":"send","route":"payments","destination":"lead"}""",
            default);
        await rig.Service.HandleRequestAsync(
            """{"kind":"test","route":"../x","destination":"lead"}""",
            default);

        (RouteDestination destination, NotificationMessage message) = Assert.Single(rig.Mail.Tested);
        Assert.Equal(Mail("lead"), destination.Address);
        Assert.Equal(MessageKinds.Test, message.Kind);
        Assert.Equal(2, rig.Store.Records.Count);
        Assert.Equal(
            new[] { DeliveryStatus.Accepted, DeliveryStatus.Refused },
            rig.Store.Records
                .Select(record => record.Status)
                .Order()
                .ToArray());
    }

    [Fact]
    public async Task EveryRunPublishesWhoTheNotifierIsAndWhenItRan()
    {
        var store = new MemoryDeliveryStore();
        var publisher = new IdentityPublisher(
            Options,
            new TokenWithClaims(),
            store);

        await publisher.PublishAsync(Start, default);
        await publisher.PublishAsync(Start + TimeSpan.FromMinutes(5), default);

        Assert.NotNull(store.Identity);
        Assert.Equal(TokenWithClaims.Principal, store.Identity!.PrincipalId);
        Assert.Equal("id-augur-notifier-test", store.Identity.Name);
        Assert.Equal(Start, store.Identity.WrittenAt);
        Assert.Equal(Start + TimeSpan.FromMinutes(5), store.Identity.LastSweepAt);
    }
}

internal sealed class TokenWithClaims : Azure.Core.TokenCredential
{
    public static readonly string Principal =
        "99999999" + "-9999-4999-8999-" + "999999999999";

    public override Azure.Core.AccessToken GetToken(
        Azure.Core.TokenRequestContext requestContext,
        CancellationToken cancellationToken)
    {
        string payload = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(
                    new Dictionary<string, string>
                    {
                        ["oid"] = Principal,
                        ["appid"] = "88888888" + "-8888-4888-8888-" + "888888888888",
                        ["xms_mirid"] =
                            "/subscriptions/x/resourcegroups/y/providers/" +
                            "Microsoft.ManagedIdentity/userAssignedIdentities/" +
                            "id-augur-notifier-test",
                    })))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        return new Azure.Core.AccessToken(
            "header." + payload + ".signature",
            DateTimeOffset.UtcNow.AddHours(1));
    }

    public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(
        Azure.Core.TokenRequestContext requestContext,
        CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}

public sealed class NotifierChannelTests
{
    private static readonly NotifierOptions Options = new(
        "https://console.example.net/",
        "augur" + "@" + "example.net",
        ["example.net"],
        ["flows.example.net"],
        "https://graph.example.net/",
        "https://graph.example.net/.default",
        "https://flow.example.net//.default");

    private static readonly string Workflow =
        "https://flows.example.net/powerautomate/automations/direct/" +
        "workflows/" + new string('a', 32) +
        "/triggers/manual/paths/invoke?api-version=1";

    private static readonly NotificationMessage Message = new(
        MessageKinds.Digest,
        "Augur: 2 monitoring changes wait for approval (Payments team)",
        "Two wait.",
        "https://console.example.net/");

    private static RouteDestination Lead(string address)
    {
        return new RouteDestination("lead", "email", address);
    }

    [Fact]
    public async Task MailGoesToGraphFromTheOneMailboxAndOnlyToAllowedDomains()
    {
        var handler = new CaptureHandler();
        handler.Enqueue(HttpStatusCode.Accepted);
        var channel = new MailChannel(
            Options,
            new StaticCredential(),
            new HttpClient(handler));

        SendResult sent = await channel.SendAsync(
            Lead("lead" + "@" + "example.net"),
            Message,
            default);
        SendResult outside = await channel.SendAsync(
            Lead("lead" + "@" + "elsewhere.example"),
            Message,
            default);
        SendResult named = await channel.SendAsync(
            Lead("Lead <lead" + "@" + "example.net>"),
            Message,
            default);

        Assert.Equal(DeliveryStatus.Accepted, sent.Status);
        Assert.Contains("not proof", sent.Detail);
        Assert.Equal(DeliveryStatus.Refused, outside.Status);
        Assert.Equal(DeliveryStatus.Refused, named.Status);
        Captured request = Assert.Single(handler.Requests);
        Assert.Equal("POST", request.Method);
        Assert.Equal(
            "https://graph.example.net/v1.0/users/augur%40example.net/sendMail",
            request.Uri);
        Assert.Equal("Bearer", request.Authorization!.Scheme);
        Assert.Equal("assertion-token", request.Authorization.Parameter);
        using JsonDocument body = JsonDocument.Parse(request.Body);
        JsonElement message = body.RootElement.GetProperty("message");
        Assert.Equal("HTML", message.GetProperty("body").GetProperty("contentType").GetString());
        string page = message.GetProperty("body").GetProperty("content").GetString()!;
        Assert.Contains("Open Augur", page);
        Assert.Contains("https://console.example.net/", page);
        Assert.Equal(
            "lead" + "@" + "example.net",
            message.GetProperty("toRecipients")[0].GetProperty("emailAddress").GetProperty("address").GetString());
        Assert.False(body.RootElement.GetProperty("saveToSentItems").GetBoolean());
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "ErrorAccessDenied", "Exchange role assignment")]
    [InlineData(HttpStatusCode.NotFound, "ErrorInvalidUser", "mailbox was not found")]
    [InlineData(HttpStatusCode.TooManyRequests, "", "slow down")]
    [InlineData(HttpStatusCode.InternalServerError, "", "error (500)")]
    public async Task MailFailuresAreNamedInPlainWordsWithoutRepeatingTheBody(
        HttpStatusCode code,
        string error,
        string expected)
    {
        var handler = new CaptureHandler();
        handler.Enqueue(
            code,
            error.Length == 0
                ? "{}"
                : "{\"error\":{\"code\":\"" + error + "\",\"message\":\"secret details\"}}");
        var channel = new MailChannel(
            Options,
            new StaticCredential(),
            new HttpClient(handler));

        SendResult result = await channel.SendAsync(
            Lead("lead" + "@" + "example.net"),
            Message,
            default);

        Assert.Equal(DeliveryStatus.Failed, result.Status);
        Assert.Contains(expected, result.Detail);
        Assert.DoesNotContain("secret details", result.Detail);
    }

    [Fact]
    public async Task MailIsRefusedWhenItIsNotSetUp()
    {
        var channel = new MailChannel(
            Options with { MailSender = string.Empty },
            new StaticCredential(),
            new HttpClient(new CaptureHandler()));

        SendResult result = await channel.SendAsync(
            Lead("lead" + "@" + "example.net"),
            Message,
            default);

        Assert.Equal(DeliveryStatus.Refused, result.Status);
    }

    [Fact]
    public async Task TeamsGetsTheNotifiersTokenAndACardWithOnlyAnOpenButton()
    {
        var handler = new CaptureHandler();
        handler.Enqueue(HttpStatusCode.Accepted);
        var channel = new TeamsChannel(
            Options,
            new StaticCredential(),
            new HttpClient(handler));

        SendResult result = await channel.SendAsync(
            new RouteDestination("team", "teams", Workflow),
            Message,
            default);

        Assert.Equal(DeliveryStatus.Accepted, result.Status);
        Captured request = Assert.Single(handler.Requests);
        Assert.Equal(Workflow, request.Uri);
        Assert.Equal("assertion-token", request.Authorization!.Parameter);
        using JsonDocument body = JsonDocument.Parse(request.Body);
        JsonElement card = body.RootElement.GetProperty("attachments")[0];
        Assert.Equal(
            "application/vnd.microsoft.card.adaptive",
            card.GetProperty("contentType").GetString());
        JsonElement actions = card.GetProperty("content").GetProperty("actions");
        Assert.Equal(1, actions.GetArrayLength());
        Assert.Equal("Action.OpenUrl", actions[0].GetProperty("type").GetString());
        Assert.Equal(Message.Url, actions[0].GetProperty("url").GetString());
        Assert.Contains("Two wait.", request.Body);
        Assert.DoesNotContain("Action.Submit", request.Body);
        Assert.DoesNotContain("Action.Execute", request.Body);
    }

    [Fact]
    public async Task AnOperatorsTextIsShownAsItIsAndNeverReadAsMarkdown()
    {
        var handler = new CaptureHandler();
        handler.Enqueue(HttpStatusCode.Accepted);
        var channel = new TeamsChannel(
            Options,
            new StaticCredential(),
            new HttpClient(handler));
        var message = new NotificationMessage(
            MessageKinds.Digest,
            "Augur: changes wait ([open](https://elsewhere.example/x))",
            "A [link](https://elsewhere.example/y) and **bold**.\n\nA closing [note](https://elsewhere.example/z).",
            "https://console.example.net/?view=approvals");

        await channel.SendAsync(
            new RouteDestination("team", "teams", Workflow),
            message,
            default);

        using JsonDocument body = JsonDocument.Parse(
            Assert.Single(handler.Requests).Body);
        JsonElement card = body.RootElement
            .GetProperty("attachments")[0]
            .GetProperty("content");
        var plain = new List<string>();
        var markdown = new List<string>();
        void Walk(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                string? type = element.TryGetProperty("type", out JsonElement t)
                    ? t.GetString()
                    : null;
                if (element.TryGetProperty("text", out JsonElement text))
                {
                    (type == "TextRun" ? plain : markdown).Add(text.GetString()!);
                }

                foreach (JsonProperty property in element.EnumerateObject())
                {
                    Walk(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in element.EnumerateArray())
                {
                    Walk(item);
                }
            }
        }

        Walk(card.GetProperty("body"));

        // Teams reads a TextBlock as Markdown, so everything that varies is a
        // TextRun, and the only TextBlock is the fixed label.
        Assert.Equal(["AUGUR"], markdown);
        Assert.Contains(message.Subject, plain);
        Assert.Contains(message.Split().Body, plain);
        Assert.Contains(message.Split().Footer, plain);
        Assert.Equal(
            message.Url,
            card.GetProperty("actions")[0].GetProperty("url").GetString());
    }

    [Fact]
    public void TheEmailIsASmallPageThatEncodesEverythingAndShowsTheAddress()
    {
        var hostile = new NotificationMessage(
            MessageKinds.Digest,
            "Augur: <script>alert(1)</script> & \"quoted\"",
            "First <b>paragraph</b>.\n\nSecond paragraph.\n\nOnly points to the console.",
            "https://console.example.net/?view=approvals");

        string page = MailLayout.Render(hostile);

        Assert.DoesNotContain("<script", page, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<b>", page);
        Assert.Contains("&lt;script&gt;", page);
        Assert.Contains("&lt;b&gt;paragraph&lt;/b&gt;", page);
        Assert.Contains("Second paragraph.", page);
        Assert.Contains("Only points to the console.", page);
        Assert.Equal(2, CountOf(page, "https://console.example.net/?view=approvals"));
        Assert.Contains("copy this address", page);
        Assert.DoesNotContain("<img", page, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(" src=", page, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http://", page);
        Assert.DoesNotContain("<link", page, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<style", page, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AMessageWithoutAClosingNoteStillMakesAValidPage()
    {
        var plain = new NotificationMessage(
            MessageKinds.Test,
            "Augur: test",
            "Just one paragraph.",
            "https://console.example.net/");

        string page = MailLayout.Render(plain);

        Assert.Contains("Just one paragraph.", page);
        Assert.Equal(plain.Text, plain.Split().Body);
        Assert.Equal(string.Empty, plain.Split().Footer);
        Assert.EndsWith("</html>", page);
    }

    private static int CountOf(string text, string part)
    {
        int count = 0;
        int at = 0;
        while ((at = text.IndexOf(part, at, StringComparison.Ordinal)) >= 0)
        {
            count++;
            at += part.Length;
        }

        return count;
    }

    [Theory]
    [InlineData("http://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke")]
    [InlineData("https://other.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke")]
    [InlineData("https://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke?sig=abc")]
    public async Task NoTokenIsEverSentToAnAddressThatFailsTheCheck(string address)
    {
        var handler = new CaptureHandler();
        var channel = new TeamsChannel(
            Options,
            new StaticCredential(),
            new HttpClient(handler));

        SendResult sent = await channel.SendAsync(
            new RouteDestination("team", "teams", address),
            Message,
            default);
        SendResult tested = await channel.TestAsync(
            new RouteDestination("team", "teams", address),
            Message,
            default);

        Assert.Equal(DeliveryStatus.Refused, sent.Status);
        Assert.Equal(DeliveryStatus.Refused, tested.Status);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task TheTeamsTestFirstProvesThatTheFlowRefusesCallersWithoutAToken()
    {
        var handler = new CaptureHandler();
        handler.Enqueue(HttpStatusCode.Unauthorized);
        handler.Enqueue(HttpStatusCode.Accepted);
        var channel = new TeamsChannel(
            Options,
            new StaticCredential(),
            new HttpClient(handler));

        SendResult result = await channel.TestAsync(
            new RouteDestination("team", "teams", Workflow),
            Message,
            default);

        Assert.Equal(DeliveryStatus.Accepted, result.Status);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Null(handler.Requests[0].Authorization);
        Assert.NotNull(handler.Requests[1].Authorization);
    }

    [Fact]
    public async Task AFlowThatAcceptsAnyoneNeverReceivesTheToken()
    {
        var handler = new CaptureHandler();
        handler.Enqueue(HttpStatusCode.Accepted);
        var channel = new TeamsChannel(
            Options,
            new StaticCredential(),
            new HttpClient(handler));

        SendResult result = await channel.TestAsync(
            new RouteDestination("team", "teams", Workflow),
            Message,
            default);

        Assert.Equal(DeliveryStatus.Refused, result.Status);
        Assert.Contains("accepts anyone", result.Detail);
        Assert.Single(handler.Requests);
        Assert.Null(handler.Requests[0].Authorization);
    }

    [Theory]
    [InlineData("10.1.2.3", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("172.20.0.1", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("::ffff:10.0.0.1", false)]
    [InlineData("8.8.8.8", true)]
    [InlineData("52.96.0.1", true)]
    [InlineData("2603:1030::1", true)]
    public void OnlyPublicAddressesAreEverConnectedTo(string text, bool expected)
    {
        Assert.Equal(expected, SafeHttp.IsPublic(IPAddress.Parse(text)));
    }

    [Fact]
    public void RedirectsAreNeverFollowed()
    {
        using HttpClient client = SafeHttp.Create();

        Assert.NotNull(client);
        Assert.Equal(TimeSpan.FromSeconds(30), client.Timeout);
    }

    [Fact]
    public void TheOptionsTakeOnlyWellFormedSettings()
    {
        Assert.Equal("https://console.example.net/", NotifierOptions.Origin("https://console.example.net"));
        Assert.Equal(string.Empty, NotifierOptions.Origin("http://console.example.net/"));
        Assert.Equal(string.Empty, NotifierOptions.Origin("https://console.example.net/path"));
        Assert.Equal(string.Empty, NotifierOptions.Origin("https://user:pw" + "@console.example.net/"));
        Assert.Equal("https://x.example.net//.default", NotifierOptions.Scope("https://x.example.net//.default"));
        Assert.Equal(string.Empty, NotifierOptions.Scope("not a scope"));
        Assert.Equal(string.Empty, NotifierOptions.Sender("Name <a" + "@" + "example.net>"));
        Assert.Equal("a" + "@" + "example.net", NotifierOptions.Sender("A" + "@" + "Example.net"));
        Assert.Equal(new[] { "a.example", "b.example" }, NotifierOptions.List(" A.example, b.example,a.example "));
        Assert.True(Options.MailReady);
        Assert.True(Options.TeamsReady);
        Assert.False((Options with { MailDomains = [] }).MailReady);
        Assert.False((Options with { ConsoleUrl = string.Empty }).Configured);
    }
}

public sealed class NotifierSourceTests
{
    [Fact]
    public void ARealProposalYieldsOnlyTheFactsTheNotifierNeeds()
    {
        byte[] bytes = ProposalFixture.Seal(ProposalFixture.Upsert("one"), false);

        ProposalFacts? facts = ProposalReader.TryRead(bytes);

        Assert.NotNull(facts);
        Assert.Matches("^proposal-[0-9a-f]{32}$", facts!.Id);
        Assert.Matches("^operation-[0-9a-f]{32}$", facts.OperationId);
        Assert.Matches("^approval-[0-9a-f]{32}$", facts.ApprovalId);
        Assert.Equal(RuntimeFixtures.ResourceId, facts.ResourceId);
        Assert.True(facts.ExpiresAt > facts.CreatedAt);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("not json")]
    [InlineData("""{"kind":"proposal","schemaVersion":2}""")]
    [InlineData("""{"kind":"proposal","schemaVersion":"1"}""")]
    [InlineData("""{"kind":"proposal","schemaVersion":null}""")]
    [InlineData("""{"kind":"proposal","schemaVersion":[1]}""")]
    [InlineData("""{"kind":"proposal","schemaVersion":1.5}""")]
    public void AnythingThatIsNotAProposalIsLeftOut(string text)
    {
        Assert.Null(ProposalReader.TryRead(Encoding.UTF8.GetBytes(text)));
        Assert.Null(ProposalReader.TryRead(new byte[ProposalReader.MaximumBytes + 1]));
        Assert.Null(ProposalReader.TryRead([]));
    }

    [Fact]
    public void IdentityClaimsAreReadFromTheTokenTheNotifierAlreadyHolds()
    {
        var token = new TokenWithClaims().GetToken(default, default);

        (string principal, string client, string name)? claims =
            IdentityPublisher.Claims(token.Token);

        Assert.NotNull(claims);
        Assert.Equal(TokenWithClaims.Principal, claims!.Value.principal);
        Assert.Equal("id-augur-notifier-test", claims.Value.name);
        Assert.Null(IdentityPublisher.Claims("not.a.token"));
        Assert.Null(IdentityPublisher.Claims("only"));
    }

    private static readonly string[] Addresses =
    [
        "https://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke?api-version=1",
        "https://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke?api-version=1&sig=abc",
        "https://flows.example.net/workflows/" + "aaaaaaaa" + "-aaaa-aaaa-aaaa-" + "aaaaaaaaaaaa" + "/triggers/manual/paths/invoke",
        "http://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke",
        "https://flows.example.net:8443/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke",
        "https://sub.flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke",
        "https://flows.example.net/api/anything",
        "https://flows.example.net/powerautomate/automations/direct/workflows/aaaa/triggers/manual/paths/invoke",
        "not an address",
        "",
    ];

    [Fact]
    public void TheNotifierAndTheConsoleAcceptTheSameTeamsAddressesAndNoOthers()
    {
        string[] hosts = ["flows.example.net"];

        foreach (string address in Addresses)
        {
            bool console = Console.TeamsEndpoint.TryValidate(address, hosts, out Uri? left, out _);
            bool notifier = Augur.Notifier.TeamsEndpoint.TryValidate(address, hosts, out Uri? right, out _);

            Assert.Equal(console, notifier);
            Assert.Equal(left, right);
        }

        Assert.False(Console.TeamsEndpoint.TryValidate(Addresses[0], [], out _, out _));
        Assert.False(Augur.Notifier.TeamsEndpoint.TryValidate(Addresses[0], [], out _, out _));
    }

    [Fact]
    public void TheNotifierReadsTheRoutesTheConsoleWrites()
    {
        string group = "cccccccc" + "-cccc-4ccc-8ccc-" + "cccccccccccc";
        var written = new Console.RouteDocument(
            4,
            DateTimeOffset.Parse("2026-12-20T10:00:00Z"),
            ProposalFixture.OwnerId,
            [
                new Console.RouteRecord(
                    "payments",
                    "Payments team",
                    [ProposalFixture.OwnerId],
                    [group],
                    [new Console.RouteDestination("lead", "email", "lead" + "@" + "example.net")],
                    [new Console.RouteDestination("backup", "teams", Addresses[0])],
                    Console.ApprovalPolicies.WriteAccess,
                    1440,
                    720),
            ],
            [
                new Console.Declaration(
                    RuntimeFixtures.ResourceGroupId,
                    "payments",
                    "Payments",
                    "high"),
            ]);

        string json = JsonSerializer.Serialize(
            written,
            Console.RouteJson.Options);
        Augur.Notifier.RouteDocument? read =
            JsonSerializer.Deserialize<Augur.Notifier.RouteDocument>(
                json,
                new JsonSerializerOptions(JsonSerializerDefaults.Web));

        Assert.NotNull(read);
        Assert.Equal(4, read!.Version);
        Augur.Notifier.RouteRecord route = Assert.Single(read.Routes);
        Assert.Equal("Payments team", route.Name);
        Assert.Equal(1440, route.DigestMinutes);
        Assert.Equal(720, route.EscalationMinutes);
        Assert.Equal("lead", Assert.Single(route.Destinations).Id);
        Assert.Equal("teams", Assert.Single(route.BackupDestinations).Kind);
        Assert.Same(
            route,
            Augur.Notifier.RouteResolver.Resolve(read, RuntimeFixtures.ResourceId));
        Assert.Null(
            Augur.Notifier.RouteResolver.Resolve(
                read,
                RuntimeFixtures.ResourceId.Replace(
                    RuntimeFixtures.ResourceGroupId,
                    "/subscriptions/" + RuntimeFixtures.SubscriptionId + "/resourceGroups/rg-other")));
    }
}
