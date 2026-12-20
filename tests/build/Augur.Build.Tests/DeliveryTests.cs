using System.Text.Json;
using Augur.OperatorConsole;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using Notifier = Augur.Notifier;

namespace Augur.Build.Tests;

internal sealed class FakeDeliveryReader(
    IReadOnlyList<DeliveryItem> items,
    NotifierInfo? info) : IDeliveryReader
{
    public Task<IReadOnlyList<DeliveryItem>> ListAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        return Task.FromResult<IReadOnlyList<DeliveryItem>>(
            items.Take(limit).ToArray());
    }

    public Task<NotifierInfo?> ReadNotifierAsync(
        CancellationToken cancellationToken)
    {
        return Task.FromResult(info);
    }
}

internal sealed class FakeNotifierRequests : INotifierRequests
{
    public List<(string Route, string Destination)> Asked { get; } = [];

    public Task RequestTestAsync(
        string route,
        string destination,
        CancellationToken cancellationToken)
    {
        Asked.Add((route, destination));
        return Task.CompletedTask;
    }
}

public sealed class DeliveryServiceTests
{
    private static readonly DateTimeOffset Now =
        DateTimeOffset.Parse("2026-12-21T09:00:00Z");

    private static RouteDocument Routes()
    {
        return new RouteDocument(
            2,
            DateTimeOffset.UnixEpoch,
            string.Empty,
            [
                new RouteRecord(
                    "payments",
                    "Payments team",
                    [],
                    [],
                    [new RouteDestination("lead", "email", "lead" + "@" + "example.net")],
                    [new RouteDestination("backup", "teams", "https://flows.example.net/x")],
                    ApprovalPolicies.WriteAccess,
                    1440,
                    720),
            ],
            []);
    }

    private sealed class Rig
    {
        public Rig(bool configured = true)
        {
            Clock = new MutableClock(Now);
            Requests = new FakeNotifierRequests();
            Service = new DeliveryService(
                configured
                    ? ProposalFixture.Options()
                    : new AutopilotOptions(string.Empty, [], 0),
                Clock,
                new FakeDeliveryReader([Item("one"), Item("two")], null),
                Requests,
                new MemoryRouteStore(Routes()));
        }

        public MutableClock Clock { get; }

        public FakeNotifierRequests Requests { get; }

        public DeliveryService Service { get; }
    }

    private static DeliveryItem Item(string id)
    {
        return new DeliveryItem(
            id,
            Now,
            "payments",
            "Payments team",
            "lead",
            "email",
            "digest",
            2,
            "accepted",
            "ok");
    }

    private static Approver Operator =>
        new(ProposalFixture.OwnerId, "owner");

    [Fact]
    public async Task AnOperatorTestsADestinationThatIsInTheRoutesAndNothingElse()
    {
        var rig = new Rig();

        DestinationTestResult ok = await rig.Service.RequestTestAsync(
            "payments",
            "lead",
            Operator,
            default);
        DestinationTestResult backup = await rig.Service.RequestTestAsync(
            "payments",
            "backup",
            Operator,
            default);
        DestinationTestResult unknown = await rig.Service.RequestTestAsync(
            "payments",
            "nobody",
            Operator,
            default);
        DestinationTestResult route = await rig.Service.RequestTestAsync(
            "elsewhere",
            "lead",
            Operator,
            default);

        Assert.Equal("requested", ok.Status);
        Assert.Equal("requested", backup.Status);
        Assert.Equal("not_found", unknown.Status);
        Assert.Equal("not_found", route.Status);
        Assert.Equal(
            new[] { ("payments", "lead"), ("payments", "backup") },
            rig.Requests.Asked.ToArray());
    }

    [Fact]
    public async Task OnlyAnOperatorCanAskAndATestIsNotRepeatedWithinHalfAMinute()
    {
        var rig = new Rig();

        DestinationTestResult stranger = await rig.Service.RequestTestAsync(
            "payments",
            "lead",
            new Approver(ProposalFixture.OtherApproverId, "x"),
            default);
        DestinationTestResult first = await rig.Service.RequestTestAsync(
            "payments",
            "lead",
            Operator,
            default);
        DestinationTestResult again = await rig.Service.RequestTestAsync(
            "payments",
            "lead",
            Operator,
            default);
        rig.Clock.Now += TimeSpan.FromSeconds(31);
        DestinationTestResult later = await rig.Service.RequestTestAsync(
            "payments",
            "lead",
            Operator,
            default);

        Assert.Equal("forbidden", stranger.Status);
        Assert.Equal("requested", first.Status);
        Assert.Equal("too_soon", again.Status);
        Assert.Equal("requested", later.Status);
        Assert.Equal(2, rig.Requests.Asked.Count);
    }

    [Fact]
    public async Task NothingIsAskedOrShownWhenMessagesAreNotSetUp()
    {
        var rig = new Rig(configured: false);

        DeliveriesEnvelope list = await rig.Service.GetAsync(default);
        DestinationTestResult test = await rig.Service.RequestTestAsync(
            "payments",
            "lead",
            Operator,
            default);

        Assert.False(rig.Service.Enabled);
        Assert.False(list.Ready);
        Assert.Empty(list.Deliveries);
        Assert.Equal("unavailable", test.Status);
        Assert.Empty(rig.Requests.Asked);
    }

    [Fact]
    public async Task TheListIsLimitedAndSaysWhoTheNotifierIs()
    {
        var rig = new Rig();

        DeliveriesEnvelope list = await rig.Service.GetAsync(default);

        Assert.True(list.Ready);
        Assert.Equal(2, list.Deliveries.Count);
        Assert.Null(list.Notifier);
    }

    [Fact]
    public void TheConsoleReadsWhatTheNotifierWrites()
    {
        var written = new Notifier.DeliveryRecord(
            "abc123",
            Now,
            "payments",
            "Payments team",
            "lead",
            "email",
            "digest",
            3,
            Notifier.DeliveryStatus.Accepted,
            "Microsoft Graph accepted the message for sending.");
        var identity = new Notifier.NotifierIdentity(
            "99999999" + "-9999-4999-8999-" + "999999999999",
            "88888888" + "-8888-4888-8888-" + "888888888888",
            "id-augur-notifier-test",
            Now,
            Now);
        var web = new JsonSerializerOptions(JsonSerializerDefaults.Web);

        DeliveryItem? item = JsonSerializer.Deserialize<DeliveryItem>(
            JsonSerializer.Serialize(written, web),
            web);
        NotifierInfo? info = JsonSerializer.Deserialize<NotifierInfo>(
            JsonSerializer.Serialize(identity, web),
            web);

        Assert.NotNull(item);
        Assert.Equal(written.Id, item!.Id);
        Assert.Equal(written.At, item.At);
        Assert.Equal(written.Route, item.Route);
        Assert.Equal(written.RouteName, item.RouteName);
        Assert.Equal(written.Destination, item.Destination);
        Assert.Equal(written.Channel, item.Channel);
        Assert.Equal(written.Kind, item.Kind);
        Assert.Equal(written.Count, item.Count);
        Assert.Equal(written.Status, item.Status);
        Assert.Equal(written.Detail, item.Detail);
        Assert.NotNull(info);
        Assert.Equal(identity.PrincipalId, info!.PrincipalId);
        Assert.Equal(identity.Name, info.Name);
        Assert.Equal(identity.LastSweepAt, info.LastSweepAt);
    }

    [Fact]
    public void TheRequestTheConsoleQueuesIsTheOneTheNotifierReads()
    {
        string message = JsonSerializer.Serialize(
            new { kind = "test", route = "payments", destination = "lead" });

        Notifier.TestRequest? request =
            Notifier.NotificationService.ReadRequest(message);

        Assert.NotNull(request);
        Assert.Equal("test", request!.Kind);
        Assert.Equal("payments", request.Route);
        Assert.Equal("lead", request.Destination);
        Assert.Equal(
            NotificationQueues.Requests,
            "augur-notifier-requests");
    }
}
