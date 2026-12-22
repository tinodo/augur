using System.Text.Json;
using System.Text.RegularExpressions;
using Augur.OperatorConsole;
using Azure.Storage.Queues;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Augur.Build.Tests;

public sealed class ConsoleRuntimeTests
{
    private const string Host = "console.example.test";

    private const string Owner =
        "aaaaaaaa" + "-aaaa-4aaa-8aaa-" + "aaaaaaaaaaaa";

    private const string Other =
        "bbbbbbbb" + "-bbbb-4bbb-8bbb-" + "bbbbbbbbbbbb";

    private static readonly DateTimeOffset Now =
        DateTimeOffset.Parse("2026-12-20T10:00:00Z");

    [Fact]
    public void GuardAllowsOnlyAnAllowlistedEntraPrincipal()
    {
        ConsoleGuard guard = Guard(Owner);

        Assert.True(guard.Evaluate(Get(Owner)).IsAllowed);
        Assert.Equal(
            GuardOutcome.Forbidden,
            guard.Evaluate(Get(Other)).Outcome);
        Assert.Equal(
            GuardOutcome.Forbidden,
            guard.Evaluate(Get(null)).Outcome);
        Assert.Equal(
            GuardOutcome.Forbidden,
            guard.Evaluate(Get("not-a-guid")).Outcome);
        Assert.Equal(
            GuardOutcome.Forbidden,
            guard.Evaluate(Get(Owner, "github")).Outcome);
    }

    [Fact]
    public void GuardMatchesObjectIdsWithoutCaseSensitivity()
    {
        ConsoleGuard guard = Guard(Owner.ToUpperInvariant());

        Assert.True(guard.Evaluate(Get(Owner)).IsAllowed);
    }

    [Fact]
    public void GuardFailsClosedWithoutPlatformAuthenticationOrAllowlist()
    {
        var disabled = new ConsoleGuard(
            ConsoleAccessOptions.FromSettings("False", Owner));
        var missing = new ConsoleGuard(
            ConsoleAccessOptions.FromSettings(null, Owner));
        var empty = new ConsoleGuard(
            ConsoleAccessOptions.FromSettings("True", string.Empty));
        var malformed = new ConsoleGuard(
            ConsoleAccessOptions.FromSettings("True", "nope, ,"));

        Assert.Equal(
            "authentication-disabled",
            disabled.Evaluate(Get(Owner)).Reason);
        Assert.Equal(
            "authentication-disabled",
            missing.Evaluate(Get(Owner)).Reason);
        Assert.Equal(
            GuardOutcome.NotConfigured,
            empty.Evaluate(Get(Owner)).Outcome);
        Assert.Equal(
            GuardOutcome.NotConfigured,
            malformed.Evaluate(Get(Owner)).Outcome);
    }

    [Fact]
    public void StateChangesNeedASameOriginBrowserRequest()
    {
        ConsoleGuard guard = Guard(Owner);
        (string, string)[] good =
        [
            ("origin", $"https://{Host}"),
            ("sec-fetch-site", "same-origin"),
            ("x-requested-with", ConsoleGuard.RequestedWith),
        ];

        Assert.True(guard.Evaluate(Post(Owner, good)).IsAllowed);
        Assert.Equal(
            "origin",
            guard.Evaluate(Post(Owner, Without(good, "origin")))
                .Reason);
        Assert.Equal(
            "origin",
            guard.Evaluate(
                Post(Owner, Replace(good, "origin", "https://evil.test")))
                .Reason);
        Assert.Equal(
            "origin",
            guard.Evaluate(
                Post(Owner, Replace(good, "origin", $"http://{Host}")))
                .Reason);
        Assert.Equal(
            "fetch-site",
            guard.Evaluate(
                Post(Owner, Replace(good, "sec-fetch-site", "cross-site")))
                .Reason);
        Assert.Equal(
            "requested-with",
            guard.Evaluate(Post(Owner, Without(good, "x-requested-with")))
                .Reason);
    }

    [Fact]
    public void QueueMessagesUseTheEncodingTheFunctionsTriggerExpects()
    {
        Assert.Equal(
            QueueMessageEncoding.Base64,
            StorageClients.QueueOptions().MessageEncoding);
    }

    [Fact]
    public void SmokeEventIsAHeraldEventTheBrainAccepts()
    {
        string message = new SmokeEventFactory().Create(
            DateTimeOffset.Parse("2026-12-20T10:15:30Z"),
            out string eventId);

        Assert.Equal("operator-smoke-20261220101530", eventId);
        Augur.Brain.HeraldParseResult parsed =
            new Augur.Brain.HeraldEventParser().Parse(message);
        Assert.True(parsed.IsValid, parsed.RejectionReason);
        Assert.Equal("upsert", parsed.Candidate!.ProposedOperation);
    }

    [Fact]
    public async Task ThrottleAllowsOneRequestPerIntervalAcrossInstances()
    {
        var store = new MemoryThrottleStore();
        var first = new SmokeThrottle(store);
        var second = new SmokeThrottle(store);

        Assert.True((await first.TryAcquireAsync(Now, default)).Allowed);
        ThrottleDecision early = await second.TryAcquireAsync(
            Now.AddSeconds(10),
            default);
        Assert.False(early.Allowed);
        Assert.Equal(20, early.RetryAfterSeconds);
        Assert.True(
            (await second.TryAcquireAsync(Now.AddSeconds(31), default))
                .Allowed);
    }

    [Fact]
    public async Task ThrottleLetsExactlyOneConcurrentWriterWin()
    {
        var store = new MemoryThrottleStore { RaceOnNextWrite = true };

        ThrottleDecision lost =
            await new SmokeThrottle(store).TryAcquireAsync(Now, default);

        Assert.False(lost.Allowed);
        Assert.Equal(
            (int)SmokeThrottle.Interval.TotalSeconds,
            lost.RetryAfterSeconds);
    }

    [Fact]
    public void DraftSummaryReadsRealDraftsAndRejectsJunk()
    {
        byte[] draft = DraftBytes(RuntimeFixtures.HeraldChangedEvent());

        Assert.True(
            DraftSummaryParser.TryParse(draft, Now, out DraftSummary? summary));
        Assert.Equal("awaiting_approval", summary!.Status);
        Assert.Equal("upsert", summary.Operation);
        Assert.Equal(
            SmokeEventFactory.TargetIdFor(RuntimeFixtures.ResourceId),
            summary.Target);
        Assert.False(summary!.Synthetic);
        Assert.Equal("feed.resource.changed.v2", summary.SourceKind);
        Assert.StartsWith("draft:", summary.Id);

        Assert.False(
            DraftSummaryParser.TryParse(
                "[]"u8.ToArray(),
                Now,
                out _));
        Assert.False(
            DraftSummaryParser.TryParse(
                """{"kind":"other"}"""u8.ToArray(),
                Now,
                out _));
        Assert.False(
            DraftSummaryParser.TryParse(
                "not json"u8.ToArray(),
                Now,
                out _));
        string unsafeId = JsonSerializer.Serialize(
            new
            {
                kind = "rule_operation_draft",
                id = "../escape",
                version = 1,
                status = "awaiting_approval",
                operation = new
                {
                    operation = "upsert",
                    target = new { resourceId = "x" },
                    observedAt = "a",
                    expiresAt = "b",
                },
            });
        Assert.False(
            DraftSummaryParser.TryParse(
                System.Text.Encoding.UTF8.GetBytes(unsafeId),
                Now,
                out _));
    }

    [Fact]
    public void SmokeDraftsAreRecognisedAsSynthetic()
    {
        string message = new SmokeEventFactory().Create(Now, out _);

        Assert.True(
            DraftSummaryParser.TryParse(
                DraftBytes(message),
                Now,
                out DraftSummary? summary));
        Assert.True(summary!.Synthetic);
    }

    [Fact]
    public void SyntheticTargetMatchesWhatBrainDerivesFromTheSmokeEvent()
    {
        string message = new SmokeEventFactory().Create(Now, out _);

        Augur.Brain.MonitoringCandidate candidate =
            new Augur.Brain.HeraldEventParser().Parse(message).Candidate!;

        Assert.Equal(
            SmokeEventFactory.SyntheticTargetId,
            candidate.Target.ResourceId);
        Assert.Equal(
            SmokeEventFactory.TargetIdFor(RuntimeFixtures.ResourceId),
            new Augur.Brain.HeraldEventParser()
                .Parse(RuntimeFixtures.HeraldChangedEvent())
                .Candidate!.Target.ResourceId);
    }

    [Fact]
    public void NewestBlobsKeepTheLatestEntriesWhateverTheListingOrder()
    {
        var selector = new NewestBlobs(3);
        DateTimeOffset start = Now;
        // Hash-ordered names arrive in an order unrelated to their age.
        foreach ((string name, int minutes) in new[]
        {
            ("a", 5), ("b", 1), ("c", 9), ("d", 7), ("e", 3), ("f", 9),
        })
        {
            selector.Add(name, start.AddMinutes(minutes));
        }

        Assert.Equal(3, selector.Count);
        Assert.Equal(
            ["c", "f", "d"],
            selector.Newest().Select(value => value.Name).ToArray());
    }

    [Fact]
    public async Task SnapshotMarksExpiredDraftsAndCachesBriefly()
    {
        var clock = new MutableTimeProvider(Now);
        var drafts = new FakeDrafts(
            Summary("draft:open", Now.AddMinutes(5)),
            Summary("draft:old", Now.AddMinutes(-5)));
        ConsoleService service = Service(drafts, new FakeQueues(), clock);

        ConsoleSnapshot snapshot = await service.GetSnapshotAsync(default);
        await service.GetSnapshotAsync(default);

        Assert.True(snapshot.Drafts.Ok);
        Assert.False(
            snapshot.Drafts.Items.Single(item => item.Id == "draft:open")
                .Expired);
        Assert.True(
            snapshot.Drafts.Items.Single(item => item.Id == "draft:old")
                .Expired);
        Assert.Equal(1, drafts.Lists);

        clock.Now = Now.AddSeconds(11);
        await service.GetSnapshotAsync(default);
        Assert.Equal(2, drafts.Lists);
    }

    [Fact]
    public async Task SnapshotDegradesPerSectionWhenAReadFails()
    {
        ConsoleService service = Service(
            new FakeDrafts { Fail = true },
            new FakeQueues(),
            new MutableTimeProvider(Now));

        ConsoleSnapshot snapshot = await service.GetSnapshotAsync(default);

        Assert.False(snapshot.Drafts.Ok);
        Assert.Empty(snapshot.Drafts.Items);
        Assert.True(snapshot.Queues.Ok);
        Assert.Equal(4, snapshot.Queues.Items.Count);
        Assert.Equal(
            2,
            snapshot.Queues.Items.Count(item => item.Failed));
    }

    [Fact]
    public async Task SimulationIsOffUnlessTheDeploymentTurnsItOn()
    {
        var queues = new FakeQueues();
        ConsoleService service = Service(
            new FakeDrafts(),
            queues,
            new MutableTimeProvider(Now),
            simulation: false);

        Assert.False(service.SimulationEnabled);
        Assert.False((await service.GetSnapshotAsync(default)).SimulationEnabled);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.SubmitSmokeAsync(default));
        Assert.Empty(queues.Sent);

        Assert.False(ConsoleOptions.FromSettings(null).SimulationEnabled);
        Assert.False(ConsoleOptions.FromSettings("false").SimulationEnabled);
        Assert.False(ConsoleOptions.FromSettings("1").SimulationEnabled);
        Assert.True(ConsoleOptions.FromSettings(" True ").SimulationEnabled);
    }

    [Fact]
    public void ConsoleHasNoPathIntoTheFeedProducersData()
    {
        System.Reflection.Assembly console =
            typeof(ConsoleService).Assembly;

        Assert.DoesNotContain(
            console.GetTypes(),
            type => type.Name.Contains("Feed", StringComparison.Ordinal));
        Assert.Equal(
            ["Drafts", "State"],
            typeof(ConsoleContainers)
                .GetFields()
                .Select(field => field.Name)
                .Order());
        Assert.Equal(
            [
                "Inbound",
                "InboundFailed",
                "MonitoringCandidates",
                "MonitoringCandidatesFailed",
            ],
            typeof(ConsoleQueues)
                .GetFields()
                .Select(field => field.Name)
                .Order());
        Assert.DoesNotContain(
            console.GetTypes()
                .SelectMany(type => type.GetFields(
                    System.Reflection.BindingFlags.Public
                    | System.Reflection.BindingFlags.NonPublic
                    | System.Reflection.BindingFlags.Static))
                .Where(field => field.IsLiteral && field.FieldType == typeof(string))
                .Select(field => (string)field.GetRawConstantValue()!),
            value => value.Contains("archive", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SmokeSendsOneMessageAndHonoursTheThrottle()
    {
        var queues = new FakeQueues();
        var store = new MemoryThrottleStore();
        var clock = new MutableTimeProvider(Now);
        ConsoleService service = Service(
            new FakeDrafts(),
            queues,
            clock,
            new SmokeThrottle(store));

        SmokeOutcome accepted = await service.SubmitSmokeAsync(default);
        SmokeOutcome limited = await service.SubmitSmokeAsync(default);

        Assert.NotNull(accepted.Accepted);
        Assert.Equal(ConsoleQueues.Inbound, accepted.Accepted.Queue);
        Assert.Null(limited.Accepted);
        Assert.True(limited.RetryAfterSeconds > 0);
        Assert.Single(queues.Sent);
    }

    [Fact]
    public void PortalLinksUseOnlyWellFormedPlatformSettings()
    {
        string subscription = Owner;
        string workbook =
            $"/subscriptions/{subscription}/resourceGroups/rg-demo" +
            $"/providers/microsoft.insights/workbooks/{Other}";

        ConsoleLinks links =
            new PortalLinks(subscription, "rg-demo", workbook).Build();

        Assert.Equal(
            $"https://portal.azure.com/#resource/subscriptions/{subscription}" +
            "/resourceGroups/rg-demo/overview",
            links.ResourceGroup);
        Assert.Equal(
            "https://portal.azure.com/#resource" + workbook + "/workbook",
            links.Workbook);

        Assert.Null(
            new PortalLinks("nope", "rg-demo", workbook).Build()
                .ResourceGroup);
        Assert.Null(
            new PortalLinks(subscription, "rg/../x", workbook).Build()
                .ResourceGroup);
        Assert.Null(
            new PortalLinks(
                subscription,
                "rg-demo",
                "https://evil.test/workbook").Build().Workbook);
        Assert.Null(
            new PortalLinks(
                subscription,
                "rg-demo",
                $"/subscriptions/{subscription}/resourceGroups/other" +
                $"/providers/microsoft.insights/workbooks/{Other}")
                .Build().Workbook);
    }

    [Fact]
    public void AssetsAreEmbeddedAndFollowTheStrictContentPolicy()
    {
        Assert.True(ConsoleAssets.TryGet(null, out string htmlType, out byte[] html));
        Assert.True(
            ConsoleAssets.TryGet("assets/console.js", out _, out byte[] script));
        Assert.True(
            ConsoleAssets.TryGet("assets/console.css", out _, out byte[] css));
        Assert.False(ConsoleAssets.TryGet("../secrets", out _, out _));
        Assert.False(ConsoleAssets.TryGet("assets/other.js", out _, out _));
        Assert.StartsWith("text/html", htmlType);

        string page = System.Text.Encoding.UTF8.GetString(html);
        string code = System.Text.Encoding.UTF8.GetString(script);
        string style = System.Text.Encoding.UTF8.GetString(css);
        Assert.Contains("<title>Augur operations</title>", page);
        Assert.DoesNotContain("archive", page, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("archive", code, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch(@"<script(?![^>]*\bsrc=)", page);
        Assert.DoesNotMatch(@"\sstyle\s*=", page);
        Assert.DoesNotMatch(@"\son[a-z]+\s*=", page);
        Assert.DoesNotMatch(@"https?://", page);
        Assert.DoesNotMatch(@"https?://", style);
        foreach (string forbidden in new[]
        {
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        })
        {
            Assert.DoesNotContain(forbidden, code);
        }

        Assert.Contains("script-src 'self'", ConsoleResponses.ContentSecurityPolicy);
        Assert.DoesNotContain(
            "unsafe-inline",
            ConsoleResponses.ContentSecurityPolicy);
        Assert.Contains(
            "frame-ancestors 'none'",
            ConsoleResponses.ContentSecurityPolicy);
        Assert.Equal(
            "no-store",
            ConsoleResponses.SecurityHeaders["Cache-Control"]);
        Assert.Equal(
            "nosniff",
            ConsoleResponses.SecurityHeaders["X-Content-Type-Options"]);
    }

    [Fact]
    public void EveryElementTheScriptReachesForIsInThePageAndEveryViewHasATab()
    {
        Assert.True(ConsoleAssets.TryGet(null, out _, out byte[] html));
        Assert.True(ConsoleAssets.TryGet("assets/console.js", out _, out byte[] script));
        string page = System.Text.Encoding.UTF8.GetString(html);
        string code = System.Text.Encoding.UTF8.GetString(script);

        List<string> ids = System.Text.RegularExpressions.Regex
            .Matches(page, @"\bid=""([^""]+)""")
            .Select(match => match.Groups[1].Value)
            .ToList();
        Assert.Equal(ids.Count, ids.Distinct().Count());
        string[] reached = System.Text.RegularExpressions.Regex
            .Matches(code, @"\$\('([^']+)'\)")
            .Select(match => match.Groups[1].Value)
            .Distinct()
            .ToArray();
        Assert.All(reached, id => Assert.Contains(id, ids));

        System.Text.RegularExpressions.Match list =
            System.Text.RegularExpressions.Regex.Match(
                code,
                @"const VIEWS = \[([^\]]+)\]");
        Assert.True(list.Success);
        string[] views = System.Text.RegularExpressions.Regex
            .Matches(list.Groups[1].Value, "'([a-z]+)'")
            .Select(match => match.Groups[1].Value)
            .ToArray();
        Assert.NotEmpty(views);
        foreach (string view in views)
        {
            Assert.Contains($"id=\"view-{view}\"", page);
            Assert.Contains($"id=\"h-{view}\"", page);
            Assert.Contains($"id=\"nav-{view}\"", page);
            Assert.Contains($"href=\"?view={view}\"", page);
        }

        Assert.True(ConsoleAssets.TryGet("assets/favicon.svg", out string iconType, out byte[] icon));
        Assert.StartsWith("image/svg+xml", iconType);
        Assert.DoesNotContain("<script", System.Text.Encoding.UTF8.GetString(icon), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ConsolePublicSurfaceNamesNoRuntimeIdentifiers()
    {
        foreach (string asset in new[]
        {
            "index.html",
            "assets/console.js",
            "assets/console.css",
        })
        {
            Assert.True(ConsoleAssets.TryGet(asset, out _, out byte[] bytes));
            string text = System.Text.Encoding.UTF8.GetString(bytes);
            Assert.DoesNotMatch(
                @"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                text);
            Assert.DoesNotMatch(@"/subscriptions/[0-9a-fA-F]", text);
            Assert.DoesNotMatch(@"azurewebsites\.net", text);
        }
    }

    private static ConsoleGuard Guard(string allowed)
    {
        return new ConsoleGuard(
            ConsoleAccessOptions.FromSettings("True", allowed));
    }

    private static ConsoleRequestInfo Get(
        string? principal,
        string provider = "aad")
    {
        var headers = new Dictionary<string, string>(
            StringComparer.OrdinalIgnoreCase)
        {
            ["x-ms-client-principal-idp"] = provider,
        };
        if (principal is not null)
        {
            headers["x-ms-client-principal-id"] = principal;
        }

        return new ConsoleRequestInfo("GET", Host, headers);
    }

    private static ConsoleRequestInfo Post(
        string principal,
        IEnumerable<(string Name, string Value)> extra)
    {
        ConsoleRequestInfo baseRequest = Get(principal);
        var headers = new Dictionary<string, string>(
            baseRequest.Headers,
            StringComparer.OrdinalIgnoreCase);
        foreach ((string name, string value) in extra)
        {
            headers[name] = value;
        }

        return new ConsoleRequestInfo("POST", Host, headers);
    }

    private static (string, string)[] Without(
        (string Name, string Value)[] headers,
        string name)
    {
        return headers.Where(item => item.Name != name).ToArray();
    }

    private static (string, string)[] Replace(
        (string Name, string Value)[] headers,
        string name,
        string value)
    {
        return headers
            .Select(item => item.Name == name ? (item.Name, value) : item)
            .ToArray();
    }

    private static byte[] DraftBytes(string heraldEvent)
    {
        Augur.Brain.MonitoringCandidate brain =
            new Augur.Brain.HeraldEventParser()
                .Parse(heraldEvent).Candidate!;
        Assert.True(
            new Augur.Registrar.MonitoringCandidateParser().TryParse(
                JsonSerializer.Serialize(
                    brain,
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)),
                out Augur.Registrar.MonitoringCandidate? candidate));
        return Augur.Registrar.CanonicalJson.Serialize(
            new Augur.Registrar.ReviewDraftFactory().Create(candidate!));
    }

    private static DraftSummary Summary(string id, DateTimeOffset expires)
    {
        return new DraftSummary(
            id,
            1,
            "awaiting_approval",
            "upsert",
            RuntimeFixtures.ResourceId,
            "candidate:one",
            Now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            expires.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            Now,
            "hash",
            false,
            "feed.resource.changed.v2");
    }

    private static ConsoleService Service(
        IDraftReader drafts,
        FakeQueues queues,
        TimeProvider clock,
        ISmokeThrottle? throttle = null,
        bool simulation = true)
    {
        return new ConsoleService(
            drafts,
            queues,
            queues,
            throttle ?? new SmokeThrottle(new MemoryThrottleStore()),
            new SmokeEventFactory(),
            new PortalLinks(null, null, null),
            new ConsoleOptions(simulation),
            clock,
            NullLogger<ConsoleService>.Instance);
    }

    private sealed class MutableTimeProvider(DateTimeOffset start)
        : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;

        public override DateTimeOffset GetUtcNow()
        {
            return Now;
        }
    }

    private sealed class FakeDrafts : IDraftReader
    {
        private readonly DraftSummary[] items;

        public FakeDrafts(params DraftSummary[] items)
        {
            this.items = items;
        }

        public bool Fail { get; init; }

        public int Lists { get; private set; }

        public Task<DraftListing> ListAsync(
            int maximum,
            CancellationToken cancellationToken)
        {
            Lists++;
            if (Fail)
            {
                throw new InvalidOperationException("boom");
            }

            return Task.FromResult(
                new DraftListing(items, items.Length, false, 0));
        }

        public Task<byte[]?> GetRawAsync(
            string draftId,
            int version,
            CancellationToken cancellationToken)
        {
            return Task.FromResult<byte[]?>(null);
        }
    }

    private sealed class FakeQueues : IQueueInspector, ISmokeSender
    {
        public List<string> Sent { get; } = [];

        public Task<IReadOnlyList<QueueDepth>> GetDepthsAsync(
            CancellationToken cancellationToken)
        {
            IReadOnlyList<QueueDepth> depths =
            [
                new(ConsoleQueues.Inbound, 0, true),
                new(ConsoleQueues.MonitoringCandidates, 0, true),
                new(ConsoleQueues.InboundFailed, 0, true, true),
                new(ConsoleQueues.MonitoringCandidatesFailed, 0, true, true),
            ];
            return Task.FromResult(depths);
        }

        public Task SendAsync(
            string message,
            CancellationToken cancellationToken)
        {
            Sent.Add(message);
            return Task.CompletedTask;
        }
    }

    private sealed class MemoryThrottleStore : IThrottleStore
    {
        private ThrottleRecord? stored;
        private int version;

        public bool RaceOnNextWrite { get; set; }

        public Task<ThrottleRecord?> ReadAsync(
            CancellationToken cancellationToken)
        {
            return Task.FromResult(stored);
        }

        public Task<bool> TryWriteAsync(
            DateTimeOffset now,
            string? expectedETag,
            CancellationToken cancellationToken)
        {
            if (RaceOnNextWrite)
            {
                RaceOnNextWrite = false;
                return Task.FromResult(false);
            }

            if (stored?.ETag != expectedETag)
            {
                return Task.FromResult(false);
            }

            stored = new ThrottleRecord(now, $"v{++version}");
            return Task.FromResult(true);
        }
    }
}
