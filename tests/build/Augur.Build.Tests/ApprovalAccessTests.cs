using System.Net;
using System.Text;
using System.Text.Json;
using Augur.OperatorConsole;
using Azure.Core;
using Xunit;

namespace Augur.Build.Tests;

public sealed class PermissionEvaluatorTests
{
    private static PermissionEntry Entry(
        string[] actions,
        string[]? notActions = null,
        string? condition = null)
    {
        return new PermissionEntry(actions, notActions ?? [], condition);
    }

    [Fact]
    public void AContributorMayAuthorMonitoringAndAReaderMayNot()
    {
        PermissionEntry contributor = Entry(
            ["*"],
            ["Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write"]);
        PermissionEntry reader = Entry(["*/read"]);

        Assert.True(
            PermissionEvaluator.Evaluate(
                [contributor],
                EntitlementChecker.WriteRule).IsAllowed);
        Assert.False(
            PermissionEvaluator.Evaluate(
                [reader],
                EntitlementChecker.WriteRule).IsAllowed);
    }

    [Fact]
    public void ANotActionOnlyRemovesWhatItsOwnEntryGrants()
    {
        PermissionEntry broad = Entry(["*"], ["Microsoft.Insights/*"]);
        PermissionEntry narrow = Entry(["Microsoft.Insights/metricAlerts/*"]);

        Assert.False(
            PermissionEvaluator.Evaluate(
                [broad],
                EntitlementChecker.WriteRule).IsAllowed);
        Assert.True(
            PermissionEvaluator.Evaluate(
                [broad, narrow],
                EntitlementChecker.WriteRule).IsAllowed);
    }

    [Fact]
    public void WildcardsIgnoreCaseAndAConditionalGrantIsNeverReliedOn()
    {
        Assert.True(
            PermissionEvaluator.Evaluate(
                [Entry(["microsoft.INSIGHTS/metricalerts/WRITE"])],
                EntitlementChecker.WriteRule).IsAllowed);

        AccessResult conditional = PermissionEvaluator.Evaluate(
            [Entry(["*"], null, "(!(ActionMatches{'x'}))")],
            EntitlementChecker.WriteRule);

        Assert.False(conditional.IsAllowed);
        Assert.Contains("condition", conditional.Reason);
    }

    [Fact]
    public void ADenyAssignmentBlocksUnlessItNamesSomeoneElseOrExcludesTheApprover()
    {
        string resource = RuntimeFixtures.ResourceId;
        string approver = ProposalFixture.OwnerId;
        string everyone = "00000000" + "-0000-0000-0000-" + "000000000000";
        DenyPermission all = new(["*"], []);

        DenyEntry onEveryone = new(
            resource,
            false,
            [new DenyPrincipal(everyone, "SystemDefined")],
            [],
            [all]);
        DenyEntry excluded = onEveryone with
        {
            ExcludePrincipals = [new DenyPrincipal(approver, "User")],
        };
        DenyEntry elsewhere = onEveryone with
        {
            Scope = RuntimeFixtures.ResourceGroupId,
            DoNotApplyToChildScopes = true,
        };
        DenyEntry otherReadOnly = onEveryone with
        {
            Permissions = [new DenyPermission(["*/read"], [])],
        };
        DenyEntry unknownGroup = onEveryone with
        {
            Principals = [new DenyPrincipal(ProposalFixture.OtherApproverId, "Group")],
        };

        AccessResult Check(DenyEntry entry)
        {
            return PermissionEvaluator.EvaluateDenials(
                [entry],
                resource,
                approver,
                new HashSet<string>(),
                EntitlementChecker.WriteRule);
        }

        Assert.False(Check(onEveryone).IsAllowed);
        Assert.True(Check(excluded).IsAllowed);
        Assert.True(Check(elsewhere).IsAllowed);
        Assert.True(Check(otherReadOnly).IsAllowed);
        Assert.False(Check(unknownGroup).IsAllowed);
    }
}

public sealed class RouteRecordTests
{
    private static readonly DestinationRules Rules = new(
        ["example.net"],
        ["flows.example.net"]);

    private static readonly string Workflow =
        "https://flows.example.net/powerautomate/automations/direct/" +
        "workflows/" + new string('a', 32) +
        "/triggers/manual/paths/invoke?api-version=1";

    private static string Mail(string local, string domain = "example.net")
    {
        return local + "@" + domain;
    }

    private static RouteRecord Route(
        string key = "payments",
        RouteDestination[]? destinations = null,
        string policy = ApprovalPolicies.WriteAccess)
    {
        return new RouteRecord(
            key,
            "Payments team",
            [ProposalFixture.OwnerId],
            [ProposalFixture.OtherApproverId],
            destinations ?? [new RouteDestination("lead", "email", Mail("lead"))],
            [],
            policy,
            1440,
            2880);
    }

    private static RouteDocument Document(
        RouteRecord[]? routes = null,
        Declaration[]? declarations = null)
    {
        return new RouteDocument(
            0,
            DateTimeOffset.UnixEpoch,
            string.Empty,
            routes ?? [Route()],
            declarations ?? []);
    }

    [Fact]
    public void AValidDocumentIsKeptWithNormalisedAddresses()
    {
        RouteValidation result = RouteValidator.Validate(
            Document(
                [Route(destinations:
                [
                    new RouteDestination("lead", "email", Mail("Lead", "Example.NET")),
                    new RouteDestination("team", "teams", Workflow),
                ])],
                [new Declaration(
                    RuntimeFixtures.ResourceGroupId + "/",
                    "payments",
                    "Payments",
                    "high")]),
            Rules);

        Assert.True(result.IsValid, result.Message);
        Assert.Equal(
            Mail("lead"),
            result.Document!.Routes[0].Destinations[0].Address);
        Assert.Equal(
            RuntimeFixtures.ResourceGroupId,
            result.Document.Declarations[0].Scope);
    }

    [Theory]
    [InlineData("http://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke")]
    [InlineData("https://other.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke")]
    [InlineData("https://flows.example.net:8443/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke")]
    [InlineData("https://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke?api-version=1&sig=abc")]
    [InlineData("https://flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke?SIG=abc")]
    [InlineData("https://flows.example.net/api/anything")]
    [InlineData("https://sub.flows.example.net/powerautomate/automations/direct/workflows/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/triggers/manual/paths/invoke")]
    public void ATeamsAddressThatCouldLeakATokenOrActAsACredentialIsRefused(
        string address)
    {
        RouteValidation result = RouteValidator.Validate(
            Document(
                [Route(destinations:
                [new RouteDestination("team", "teams", address)])]),
            Rules);

        Assert.False(result.IsValid);
    }

    [Fact]
    public void ATeamsAddressWithUserInformationIsRefused()
    {
        string address = "https://user:secret" + "@flows.example.net/" +
            "powerautomate/automations/direct/workflows/" +
            new string('a', 32) + "/triggers/manual/paths/invoke";

        RouteValidation result = RouteValidator.Validate(
            Document(
                [Route(destinations:
                [new RouteDestination("team", "teams", address)])]),
            Rules);

        Assert.False(result.IsValid);
    }

    [Fact]
    public void TeamsAndMailAreOffUntilTheDeploymentNamesWhereTheyMayGo()
    {
        RouteValidation teams = RouteValidator.Validate(
            Document(
                [Route(destinations:
                [new RouteDestination("team", "teams", Workflow)])]),
            new DestinationRules(["example.net"], []));
        RouteValidation mail = RouteValidator.Validate(
            Document(),
            new DestinationRules([], ["flows.example.net"]));
        RouteValidation outside = RouteValidator.Validate(
            Document(
                [Route(destinations:
                [new RouteDestination("lead", "email", Mail("lead", "elsewhere.example"))])]),
            Rules);

        Assert.False(teams.IsValid);
        Assert.False(mail.IsValid);
        Assert.False(outside.IsValid);
        Assert.Contains("domain", outside.Message);
    }

    [Fact]
    public void KeysScopesAndPoliciesAreChecked()
    {
        Assert.False(
            RouteValidator.Validate(
                Document([Route(), Route()]),
                Rules).IsValid);
        Assert.False(
            RouteValidator.Validate(
                Document([Route("Bad Key")]),
                Rules).IsValid);
        Assert.False(
            RouteValidator.Validate(
                Document([Route(policy: "read")]),
                Rules).IsValid);
        Assert.False(
            RouteValidator.Validate(
                Document(declarations:
                [new Declaration(
                    RuntimeFixtures.ResourceGroupId,
                    "missing",
                    "Payments",
                    "high")]),
                Rules).IsValid);
        Assert.False(
            RouteValidator.Validate(
                Document(declarations:
                [
                    new Declaration(
                        RuntimeFixtures.ResourceGroupId,
                        "payments",
                        "Payments",
                        "high"),
                    new Declaration(
                        RuntimeFixtures.ResourceGroupId.Replace(
                            "rg-augur",
                            "RG-AUGUR"),
                        "payments",
                        "Payments",
                        "high"),
                ]),
                Rules).IsValid);
    }

    [Fact]
    public void TheMostSpecificDeclaredScopeWins()
    {
        RouteRecord platform = Route("platform");
        RouteRecord payments = Route("payments");
        RouteDocument document = Document(
            [platform, payments],
            [
                new Declaration(
                    "/subscriptions/" + RuntimeFixtures.SubscriptionId,
                    "platform",
                    "Platform",
                    "medium"),
                new Declaration(
                    RuntimeFixtures.ResourceGroupId,
                    "payments",
                    "Payments",
                    "high"),
            ]);

        (RouteRecord? inside, Declaration? declaration) =
            RouteResolver.Resolve(document, RuntimeFixtures.ResourceId);
        (RouteRecord? elsewhere, _) = RouteResolver.Resolve(
            document,
            ProposalFixture.OtherResourceId("other")
                .Replace("rg-augur", "rg-elsewhere"));

        Assert.Equal("payments", inside!.Key);
        Assert.Equal("Payments", declaration!.Team);
        Assert.Equal("platform", elsewhere!.Key);
    }
}

public sealed class ApprovalNominationTests
{
    private static readonly string Group =
        "cccccccc" + "-cccc-4ccc-8ccc-" + "cccccccccccc";

    private static ApproverIdentity Person(
        string id,
        string[]? groups = null,
        bool overflow = false)
    {
        return new ApproverIdentity(
            id,
            "someone",
            new HashSet<string>(groups ?? []),
            overflow);
    }

    private static RouteDocument Document(
        string policy = ApprovalPolicies.WriteAccess)
    {
        var route = new RouteRecord(
            "payments",
            "Payments team",
            [],
            [Group],
            [],
            [],
            policy,
            1440,
            2880);
        return new RouteDocument(
            1,
            DateTimeOffset.UnixEpoch,
            string.Empty,
            [route],
            [new Declaration(
                RuntimeFixtures.ResourceGroupId,
                "payments",
                "Payments",
                "high")]);
    }

    private static ApprovalNominations Nominations()
    {
        return new ApprovalNominations(ProposalFixture.Options());
    }

    [Fact]
    public void WithoutADeclarationOnlyAnOperatorMayApprove()
    {
        Nomination operatorResult = Nominations().Nominate(
            RouteDocument.Empty,
            RuntimeFixtures.ResourceId,
            Person(ProposalFixture.OwnerId));
        Nomination other = Nominations().Nominate(
            RouteDocument.Empty,
            RuntimeFixtures.ResourceId,
            Person(ProposalFixture.OtherApproverId));

        Assert.True(operatorResult.Allowed);
        Assert.False(other.Allowed);
        Assert.Contains("operator", other.Message);
    }

    [Fact]
    public void AMemberOfTheRoutesGroupIsNominatedAndAnOutsiderIsNot()
    {
        Nomination member = Nominations().Nominate(
            Document(),
            RuntimeFixtures.ResourceId,
            Person(ProposalFixture.OtherApproverId, [Group]));
        Nomination outsider = Nominations().Nominate(
            Document(),
            RuntimeFixtures.ResourceId,
            Person(ProposalFixture.OtherApproverId));

        Assert.True(member.Allowed);
        Assert.Equal("payments", member.RouteKey);
        Assert.False(outsider.Allowed);
        Assert.Contains("Payments team", outsider.Message);
    }

    [Fact]
    public void AnOverflowingGroupClaimNeverCountsAsMembership()
    {
        Nomination result = Nominations().Nominate(
            Document(),
            RuntimeFixtures.ResourceId,
            Person(ProposalFixture.OtherApproverId, [Group], true));

        Assert.False(result.Allowed);
        Assert.Contains("too many groups", result.Message);
    }

    [Fact]
    public void AnOperatorsOnlyRouteRefusesEveryoneElse()
    {
        Nomination member = Nominations().Nominate(
            Document(ApprovalPolicies.OperatorsOnly),
            RuntimeFixtures.ResourceId,
            Person(ProposalFixture.OtherApproverId, [Group]));
        Nomination op = Nominations().Nominate(
            Document(ApprovalPolicies.OperatorsOnly),
            RuntimeFixtures.ResourceId,
            Person(ProposalFixture.OwnerId));

        Assert.False(member.Allowed);
        Assert.True(op.Allowed);
    }
}

public sealed class DelegatedSignInTests
{
    private static readonly DateTimeOffset Now =
        DateTimeOffset.Parse("2026-12-20T10:00:00Z");

    private static readonly string Tenant =
        "11111111" + "-1111-4111-8111-" + "111111111111";

    private static readonly string Client =
        "22222222" + "-2222-4222-8222-" + "222222222222";

    private static SignInOptions Options =>
        SignInOptions.FromSettings(
            "https://login.microsoftonline.com",
            Tenant,
            Client,
            "console.example.net",
            "https://management.azure.com");

    [Fact]
    public async Task TheAuthorizeAddressCarriesPkceStateAndTheFixedRedirect()
    {
        var store = new MemorySignInStore();
        DelegatedSignIn signIn = Harness.SignIn(store, out _);

        SignInStart start = await signIn.StartAsync(
            Harness.Request(ProposalFixture.OwnerId),
            default);

        var uri = new Uri(start.AuthorizeUrl);
        var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
        Assert.Equal("login.microsoftonline.com", uri.Host);
        Assert.Equal($"/{Tenant}/oauth2/v2.0/authorize", uri.AbsolutePath);
        Assert.Equal("code", query["response_type"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.Equal(
            "https://console.example.net/arm/return",
            query["redirect_uri"]);
        Assert.Contains("user_impersonation", query["scope"]);
        Assert.DoesNotContain("offline_access", query["scope"]);
        SignInRecord record = store.Peek(query["state"]!);
        Assert.Equal(query["nonce"], record.Nonce);
        Assert.Equal(
            Convert.ToBase64String(
                System.Security.Cryptography.SHA256.HashData(
                    Encoding.ASCII.GetBytes(record.CodeVerifier)))
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_'),
            query["code_challenge"]);
        Assert.True(signIn.BindingMatches(record, start.Binding));
        Assert.False(signIn.BindingMatches(record, "other"));
        Assert.False(signIn.BindingMatches(record, null));
    }

    [Fact]
    public async Task RedeemingSendsTheVerifierAndTheManagedIdentityAssertion()
    {
        var store = new MemorySignInStore();
        DelegatedSignIn signIn = Harness.SignIn(store, out Responder http);
        SignInStart start = await signIn.StartAsync(
            Harness.Request(ProposalFixture.OwnerId),
            default);
        SignInRecord record = store.Single();
        string group = "dddddddd" + "-dddd-4ddd-8ddd-" + "dddddddddddd";
        http.Reply(Harness.Token(record, ProposalFixture.OwnerId, [group]));

        SignInGrant grant = await signIn.RedeemAsync(record, "the-code", default);

        Assert.Equal("arm-token", grant.AccessToken);
        Assert.Equal(ProposalFixture.OwnerId, grant.ObjectId);
        Assert.Contains(group, grant.Groups);
        Assert.False(grant.GroupsOverflow);
        Dictionary<string, string> form = http.Form();
        Assert.Equal("authorization_code", form["grant_type"]);
        Assert.Equal("the-code", form["code"]);
        Assert.Equal(record.CodeVerifier, form["code_verifier"]);
        Assert.Equal("assertion-token", form["client_assertion"]);
        Assert.Equal(Client, form["client_id"]);
        Assert.False(form.ContainsKey("client_secret"));
        Assert.Equal(
            $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/token",
            http.LastUri);
        Assert.NotNull(start.Binding);
    }

    [Theory]
    [InlineData("nonce")]
    [InlineData("account")]
    [InlineData("audience")]
    [InlineData("tenant")]
    [InlineData("expired")]
    [InlineData("issuer")]
    public async Task AnAnswerThatDoesNotBelongToTheRequestIsRefused(string flaw)
    {
        var store = new MemorySignInStore();
        DelegatedSignIn signIn = Harness.SignIn(store, out Responder http);
        await signIn.StartAsync(
            Harness.Request(ProposalFixture.OwnerId),
            default);
        SignInRecord record = store.Single();
        string oid = flaw == "account"
            ? ProposalFixture.OtherApproverId
            : ProposalFixture.OwnerId;
        http.Reply(Harness.Token(record, oid, [], flaw));

        await Assert.ThrowsAsync<SignInException>(
            () => signIn.RedeemAsync(record, "the-code", default));
    }

    [Fact]
    public async Task AFailedOrIncompleteAnswerIsRefused()
    {
        var store = new MemorySignInStore();
        DelegatedSignIn signIn = Harness.SignIn(store, out Responder http);
        await signIn.StartAsync(
            Harness.Request(ProposalFixture.OwnerId),
            default);
        SignInRecord record = store.Single();

        http.Reply("{}", HttpStatusCode.BadRequest);
        await Assert.ThrowsAsync<SignInException>(
            () => signIn.RedeemAsync(record, "c", default));

        http.Reply("""{"token_type":"Bearer","scope":"openid"}""");
        await Assert.ThrowsAsync<SignInException>(
            () => signIn.RedeemAsync(record, "c", default));
    }

    [Fact]
    public async Task AStateCanBeTakenOnceAndNotAfterItExpires()
    {
        var store = new MemorySignInStore();
        var clock = new MutableClock(Now);
        DelegatedSignIn signIn = Harness.SignIn(store, out _, clock);
        await signIn.StartAsync(
            Harness.Request(ProposalFixture.OwnerId),
            default);
        string state = store.Single().State;

        Assert.NotNull(await signIn.TakeAsync(state, default));
        Assert.Null(await signIn.TakeAsync(state, default));

        await signIn.StartAsync(
            Harness.Request(ProposalFixture.OwnerId),
            default);
        clock.Now = Now + DelegatedSignIn.StateLifetime + TimeSpan.FromSeconds(1);
        Assert.Null(await signIn.TakeAsync(store.Single().State, default));
    }

    [Fact]
    public void GroupsAreReadFromThePlatformPrincipalAndOverflowIsNoticed()
    {
        string group = "eeeeeeee" + "-eeee-4eee-8eee-" + "eeeeeeeeeeee";
        string header = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(
                    new
                    {
                        claims = new[]
                        {
                            new { typ = "groups", val = group },
                            new { typ = "name", val = "someone" },
                        },
                    })));
        string overflow = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(
                    new
                    {
                        claims = new[]
                        {
                            new { typ = "_claim_names", val = "{\"groups\":\"src1\"}" },
                        },
                    })));

        (IReadOnlySet<string> groups, bool flag) = ClientPrincipal.Groups(header);
        (_, bool over) = ClientPrincipal.Groups(overflow);
        (IReadOnlySet<string> none, bool noneFlag) = ClientPrincipal.Groups("not base64");

        Assert.Contains(group, groups);
        Assert.False(flag);
        Assert.True(over);
        Assert.Empty(none);
        Assert.False(noneFlag);
    }

    internal static class Harness
    {
        public static DelegatedSignIn SignIn(
            MemorySignInStore store,
            out Responder http,
            TimeProvider? clock = null)
        {
            http = new Responder();
            return new DelegatedSignIn(
                Options,
                new StaticCredential(),
                new HttpClient(http),
                store,
                clock ?? new MutableClock(Now));
        }

        public static SignInRequest Request(string objectId)
        {
            return new SignInRequest(
                new Approver(objectId, "someone"),
                [new SignInItem("proposal-" + new string('1', 32), "hash")],
                []);
        }

        public static string Token(
            SignInRecord record,
            string oid,
            string[] groups,
            string flaw = "")
        {
            var claims = new Dictionary<string, object?>
            {
                ["iss"] = flaw == "issuer"
                    ? "https://sts.example.net/x/v2.0"
                    : $"https://login.microsoftonline.com/{Tenant}/v2.0",
                ["aud"] = flaw == "audience" ? Tenant : Client,
                ["tid"] = flaw == "tenant" ? Client : Tenant,
                ["nonce"] = flaw == "nonce" ? "other" : record.Nonce,
                ["oid"] = oid,
                ["exp"] = flaw == "expired"
                    ? (Now - TimeSpan.FromHours(1)).ToUnixTimeSeconds()
                    : (Now + TimeSpan.FromHours(1)).ToUnixTimeSeconds(),
                ["groups"] = groups,
            };
            string idToken = Part("{\"alg\":\"RS256\"}") + "." +
                Part(JsonSerializer.Serialize(claims)) + ".signature";
            return JsonSerializer.Serialize(
                new
                {
                    token_type = "Bearer",
                    scope = "openid profile https://management.azure.com/user_impersonation",
                    access_token = "arm-token",
                    id_token = idToken,
                });
        }

        private static string Part(string json)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(json))
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
        }
    }
}

public sealed class ApprovalFlowTests
{
    private static readonly DateTimeOffset Now =
        DateTimeOffset.Parse("2026-12-20T10:00:00Z");

    private static readonly string Group =
        "cccccccc" + "-cccc-4ccc-8ccc-" + "cccccccccccc";

    private static ApproverIdentity Owner =>
        new(ProposalFixture.OwnerId, "owner", new HashSet<string>(), false);

    private static ApproverIdentity Member =>
        new(
            ProposalFixture.OtherApproverId,
            "member",
            new HashSet<string> { Group },
            false);

    private static readonly PermissionEntry Contributor = new(
        ["*"],
        ["Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write"],
        null);

    private sealed class Setup
    {
        public Setup(FakeArm arm, RouteDocument? routes = null)
        {
            World = new AutopilotWorld(
                approvers: [ProposalFixture.OwnerId]);
            Store = new MemorySignInStore();
            Arm = arm;
            Routes = new MemoryRouteStore(routes ?? RouteDocument.Empty);
            Clock = new MutableClock(Now);
            SignIn = DelegatedSignInTests.Harness.SignIn(
                Store,
                out Http,
                Clock);
            Service = World.Service(
                Clock,
                Routes,
                SignIn,
                new EntitlementChecker(arm),
                new DestinationRules(["example.net"], []));
        }

        public AutopilotWorld World { get; }

        public MemorySignInStore Store { get; }

        public FakeArm Arm { get; }

        public MemoryRouteStore Routes { get; }

        public MutableClock Clock { get; }

        public DelegatedSignIn SignIn { get; }

        public Responder Http = new();

        public AutopilotService Service { get; }

        // Sends the person to Microsoft Entra and back, the way a browser
        // would, and returns what the console stored for the page.
        public async Task<IReadOnlyList<DecisionResult>> ApproveAsync(
            ApprovalItem item,
            ApproverIdentity who,
            string? returnedAs = null,
            string[]? groups = null,
            string? binding = null)
        {
            ApprovalStart start = await Service.StartApprovalAsync(
                [item],
                who,
                default);
            if (start.SignInUrl is null)
            {
                return start.Results;
            }

            return await ReturnAsync(start, who, returnedAs, groups, binding);
        }

        public async Task<IReadOnlyList<DecisionResult>> ReturnAsync(
            ApprovalStart start,
            ApproverIdentity who,
            string? returnedAs = null,
            string[]? groups = null,
            string? binding = null)
        {
            var query = System.Web.HttpUtility.ParseQueryString(
                new Uri(start.SignInUrl!).Query);
            SignInRecord record = Store.Recorded(query["state"]!);
            Http.Reply(
                DelegatedSignInTests.Harness.Token(
                    record,
                    who.ObjectId,
                    groups ?? [.. who.Groups]));
            string id = await Service.CompleteApprovalAsync(
                new ReturnRequest(
                    query["state"],
                    "code",
                    null,
                    returnedAs ?? who.ObjectId,
                    who.Name,
                    binding ?? start.Binding),
                default);
            SignInResult? result = await Service.TakeResultAsync(
                id,
                returnedAs ?? who.ObjectId,
                default);
            return result!.Results;
        }
    }

    private static RouteDocument PaymentsRoute()
    {
        return new RouteDocument(
            1,
            DateTimeOffset.UnixEpoch,
            string.Empty,
            [new RouteRecord(
                "payments",
                "Payments team",
                [],
                [Group],
                [],
                [],
                ApprovalPolicies.WriteAccess,
                1440,
                2880)],
            [new Declaration(
                RuntimeFixtures.ResourceGroupId,
                "payments",
                "Payments",
                "high")]);
    }

    [Fact]
    public async Task NothingIsApprovedUntilAzureConfirmsThePersonsOwnAccess()
    {
        var setup = new Setup(new FakeArm { Permissions = [Contributor] });
        string id = setup.World.AddUpsert("one");

        ApprovalStart start = await setup.Service.StartApprovalAsync(
            [setup.World.Item(id)],
            Owner,
            default);

        Assert.NotNull(start.SignInUrl);
        Assert.Empty(setup.World.Approvals);
        Assert.Empty(setup.World.Dispatched);

        IReadOnlyList<DecisionResult> results = await setup.ReturnAsync(
            start,
            Owner);

        DecisionResult result = Assert.Single(results);
        Assert.Equal("approved", result.Status);
        Assert.Single(setup.World.Approvals);
        Assert.Equal(new[] { result.OperationId }, setup.World.Dispatched);
        using JsonDocument audit = JsonDocument.Parse(
            setup.World.Audits.Values.Single());
        JsonElement evidence = audit.RootElement.GetProperty("entitlement");
        Assert.Equal("delegated", evidence.GetProperty("via").GetString());
        Assert.Equal(
            "Microsoft.Insights/metricAlerts/write",
            evidence.GetProperty("action").GetString());
        Assert.Equal("arm-token", setup.Arm.LastToken);
    }

    [Fact]
    public async Task APersonAzureDoesNotAllowIsRefusedAndNothingIsRecorded()
    {
        var setup = new Setup(
            new FakeArm { Permissions = [new(["*/read"], [], null)] });
        string id = setup.World.AddUpsert("one");

        IReadOnlyList<DecisionResult> results = await setup.ApproveAsync(
            setup.World.Item(id),
            Owner);

        DecisionResult result = Assert.Single(results);
        Assert.Equal("forbidden", result.Status);
        Assert.Contains("Azure does not let you", result.Message);
        Assert.Empty(setup.World.Approvals);
        Assert.Empty(setup.World.Dispatched);
    }

    [Fact]
    public async Task ADenyAssignmentOrAMissingLiveReadStopsTheApproval()
    {
        var denied = new Setup(
            new FakeArm
            {
                Permissions = [Contributor],
                Denials =
                [
                    new DenyEntry(
                        RuntimeFixtures.ResourceId,
                        false,
                        [new DenyPrincipal(
                            "00000000" + "-0000-0000-0000-" + "000000000000",
                            "SystemDefined")],
                        [],
                        [new DenyPermission(["*"], [])]),
                ],
            });
        var blind = new Setup(
            new FakeArm { Permissions = [Contributor], CanRead = false });

        string first = denied.World.AddUpsert("one");
        string second = blind.World.AddUpsert("one");

        Assert.Equal(
            "forbidden",
            (await denied.ApproveAsync(denied.World.Item(first), Owner))
                .Single().Status);
        Assert.Equal(
            "forbidden",
            (await blind.ApproveAsync(blind.World.Item(second), Owner))
                .Single().Status);
        Assert.Empty(denied.World.Approvals);
        Assert.Empty(blind.World.Approvals);
    }

    [Fact]
    public async Task AnAnswerAzureCannotGiveIsARefusalNotAPermission()
    {
        var setup = new Setup(
            new FakeArm { Fail = "Azure Resource Manager could not be reached." });
        string id = setup.World.AddUpsert("one");

        DecisionResult result = (await setup.ApproveAsync(
            setup.World.Item(id),
            Owner)).Single();

        Assert.Equal("forbidden", result.Status);
        Assert.Contains("could not confirm", result.Message);
        Assert.Empty(setup.World.Approvals);
    }

    [Fact]
    public async Task ASignInCanOnlyBeUsedOnceByTheSamePersonInTheSameBrowser()
    {
        var setup = new Setup(new FakeArm { Permissions = [Contributor] });
        string id = setup.World.AddUpsert("one");
        ApprovalStart start = await setup.Service.StartApprovalAsync(
            [setup.World.Item(id)],
            Owner,
            default);

        DecisionResult elsewhere = (await setup.ReturnAsync(
            start,
            Owner,
            binding: "another-browser")).Single();
        Assert.Equal("expired", (await setup.ReturnAsync(start, Owner)).Single().Status);

        Assert.Equal("forbidden", elsewhere.Status);
        Assert.Empty(setup.World.Approvals);
    }

    [Fact]
    public async Task AnotherPersonCompletingMyReturnRecordsNothing()
    {
        var setup = new Setup(new FakeArm { Permissions = [Contributor] });
        string id = setup.World.AddUpsert("one");
        ApprovalStart start = await setup.Service.StartApprovalAsync(
            [setup.World.Item(id)],
            Owner,
            default);

        IReadOnlyList<DecisionResult> results = await setup.ReturnAsync(
            start,
            Owner,
            returnedAs: ProposalFixture.OtherApproverId);

        Assert.Equal("forbidden", results.Single().Status);
        Assert.Empty(setup.World.Approvals);
    }

    [Fact]
    public async Task AProposalThatChangedWhileThePersonWasAtEntraIsNotApproved()
    {
        var setup = new Setup(new FakeArm { Permissions = [Contributor] });
        string id = setup.World.AddUpsert("one");
        ApprovalItem shown = setup.World.Item(id);
        ApprovalStart start = await setup.Service.StartApprovalAsync(
            [shown],
            Owner,
            default);
        setup.World.Proposals[id] = ProposalFixture.Seal(
            ProposalFixture.Upsert("one", threshold: 95),
            false);

        DecisionResult result = (await setup.ReturnAsync(start, Owner)).Single();

        Assert.Equal("changed", result.Status);
        Assert.Empty(setup.World.Approvals);
    }

    [Fact]
    public async Task AMemberOfTheTeamsGroupApprovesAfterAzureAgreesAndAnOutsiderIsStoppedEarly()
    {
        var setup = new Setup(
            new FakeArm { Permissions = [Contributor] },
            PaymentsRoute());
        string id = setup.World.AddUpsert("one");

        DecisionResult stopped = (await setup.ApproveAsync(
            setup.World.Item(id),
            new ApproverIdentity(
                ProposalFixture.OtherApproverId,
                "outsider",
                new HashSet<string>(),
                false))).Single();
        DecisionResult approved = (await setup.ApproveAsync(
            setup.World.Item(id),
            Member)).Single();

        Assert.Equal("forbidden", stopped.Status);
        Assert.Contains("Payments team", stopped.Message);
        Assert.Equal("approved", approved.Status);
        using JsonDocument audit = JsonDocument.Parse(
            setup.World.Audits.Values.Single());
        Assert.Equal(
            "payments",
            audit.RootElement.GetProperty("entitlement")
                .GetProperty("routeKey").GetString());
    }

    [Fact]
    public async Task WithoutTheSignInSetUpNobodyCanApprove()
    {
        var world = new AutopilotWorld(approvers: [ProposalFixture.OwnerId]);
        AutopilotService service = world.Service(new MutableClock(Now));
        string id = world.AddUpsert("one");

        ApprovalStart start = await service.StartApprovalAsync(
            [world.Item(id)],
            Owner,
            default);

        Assert.Null(start.SignInUrl);
        Assert.Contains("sign-in for Azure", start.Results.Single().Message);
        Assert.False(service.SignInReady);
        IReadOnlyList<ProposalRouting> routing = await service.RoutingAsync(
            [],
            Owner,
            default);
        Assert.Empty(routing);
    }

    [Fact]
    public async Task OnlyAnOperatorSavesRoutesAndAStaleEditIsRefused()
    {
        var setup = new Setup(new FakeArm());
        RouteDocument candidate = PaymentsRoute();

        RouteSaveResult denied = await setup.Service.SaveRoutesAsync(
            candidate,
            0,
            new Approver(ProposalFixture.OtherApproverId, "member"),
            default);
        RouteSaveResult saved = await setup.Service.SaveRoutesAsync(
            candidate,
            0,
            new Approver(ProposalFixture.OwnerId, "owner"),
            default);
        RouteSaveResult stale = await setup.Service.SaveRoutesAsync(
            candidate,
            0,
            new Approver(ProposalFixture.OwnerId, "owner"),
            default);
        RouteSaveResult bad = await setup.Service.SaveRoutesAsync(
            candidate with
            {
                Routes = [candidate.Routes[0] with { ApprovalPolicy = "anything" }],
            },
            1,
            new Approver(ProposalFixture.OwnerId, "owner"),
            default);

        Assert.Equal("forbidden", denied.Status);
        Assert.Equal("saved", saved.Status);
        Assert.Equal(1, saved.Document!.Version);
        Assert.Equal(ProposalFixture.OwnerId, saved.Document.UpdatedBy);
        Assert.Equal("conflict", stale.Status);
        Assert.Equal("invalid", bad.Status);
    }

    [Fact]
    public async Task EachProposalSaysWhoMayApproveIt()
    {
        var setup = new Setup(
            new FakeArm { Permissions = [Contributor] },
            PaymentsRoute());
        setup.World.AddUpsert("one");
        AutopilotSnapshot snapshot = await setup.Service.GetSnapshotAsync(default);

        IReadOnlyList<ProposalRouting> member = await setup.Service.RoutingAsync(
            snapshot.Proposals,
            Member,
            default);
        IReadOnlyList<ProposalRouting> stranger = await setup.Service.RoutingAsync(
            snapshot.Proposals,
            new ApproverIdentity(
                ProposalFixture.OtherApproverId,
                "x",
                new HashSet<string>(),
                false),
            default);

        Assert.True(member.Single().MayApprove);
        Assert.Equal("Payments", member.Single().Team);
        Assert.False(stranger.Single().MayApprove);
        Assert.Contains("Payments team", stranger.Single().Why);
    }
}

internal sealed class StaticCredential : TokenCredential
{
    public override AccessToken GetToken(
        TokenRequestContext requestContext,
        CancellationToken cancellationToken)
    {
        return new AccessToken(
            "assertion-token",
            DateTimeOffset.UtcNow.AddHours(1));
    }

    public override ValueTask<AccessToken> GetTokenAsync(
        TokenRequestContext requestContext,
        CancellationToken cancellationToken)
    {
        return ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}

internal sealed class Responder : HttpMessageHandler
{
    private string body = "{}";
    private HttpStatusCode status = HttpStatusCode.OK;
    private string? requestBody;

    public string? LastUri { get; private set; }

    public void Reply(string json, HttpStatusCode code = HttpStatusCode.OK)
    {
        body = json;
        status = code;
    }

    public Dictionary<string, string> Form()
    {
        return requestBody!
            .Split('&')
            .Select(pair => pair.Split('=', 2))
            .ToDictionary(
                pair => Uri.UnescapeDataString(pair[0]),
                pair => Uri.UnescapeDataString(pair[1].Replace('+', ' ')));
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        LastUri = request.RequestUri!.ToString();
        requestBody = request.Content is null
            ? null
            : await request.Content.ReadAsStringAsync(cancellationToken);
        return new HttpResponseMessage(status)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
    }
}

internal sealed class MemorySignInStore : ISignInStore
{
    private readonly Dictionary<string, SignInRecord> records = [];
    private readonly Dictionary<string, SignInResult> results = [];

    public SignInRecord Peek(string state)
    {
        return records[state];
    }

    public SignInRecord Single()
    {
        return records.Values.Single();
    }

    public Task CreateAsync(SignInRecord record, CancellationToken cancellationToken)
    {
        records[record.State] = record;
        return Task.CompletedTask;
    }

    public Task<SignInRecord?> TakeAsync(string state, CancellationToken cancellationToken)
    {
        if (!records.TryGetValue(state, out SignInRecord? record))
        {
            return Task.FromResult<SignInRecord?>(null);
        }

        // Kept for the tests to look at, but a second take finds nothing.
        records.Remove(state);
        taken[state] = record;
        return Task.FromResult<SignInRecord?>(record);
    }

    private readonly Dictionary<string, SignInRecord> taken = [];

    public Task PutResultAsync(SignInResult result, CancellationToken cancellationToken)
    {
        results[result.Id] = result;
        return Task.CompletedTask;
    }

    public Task<SignInResult?> TakeResultAsync(string id, CancellationToken cancellationToken)
    {
        results.Remove(id, out SignInResult? result);
        return Task.FromResult(result);
    }

    // Lets a test read the request after the console consumed it.
    public SignInRecord Recorded(string state)
    {
        return records.TryGetValue(state, out SignInRecord? live)
            ? live
            : taken[state];
    }
}

internal sealed class MemoryRouteStore(RouteDocument initial) : IRouteStore
{
    private RouteDocument current = initial;

    public Task<RouteDocument> GetAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult(current);
    }

    public Task<RouteWriteResult> PutAsync(
        RouteDocument next,
        int expectedVersion,
        string updatedBy,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (current.Version != expectedVersion)
        {
            return Task.FromResult(new RouteWriteResult(false, current));
        }

        current = next with
        {
            Version = current.Version + 1,
            UpdatedAt = now,
            UpdatedBy = updatedBy,
        };
        return Task.FromResult(new RouteWriteResult(true, current));
    }
}

internal sealed class FakeArm : IArmAccess
{
    public IReadOnlyList<PermissionEntry> Permissions { get; init; } = [];

    public IReadOnlyList<DenyEntry> Denials { get; init; } = [];

    public bool CanRead { get; init; } = true;

    public string? Fail { get; init; }

    public string? LastToken { get; private set; }

    public Task<IReadOnlyList<PermissionEntry>> GetPermissionsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken)
    {
        LastToken = accessToken;
        return Fail is null
            ? Task.FromResult(Permissions)
            : throw new AccessUnavailableException(Fail);
    }

    public Task<IReadOnlyList<DenyEntry>> GetDenyAssignmentsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(Denials);
    }

    public Task<bool> CanReadMetricsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(CanRead);
    }
}
