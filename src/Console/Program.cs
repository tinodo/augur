using Augur.OperatorConsole;
using Azure.Core;
using Azure.Storage.Blobs;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

Host.CreateDefaultBuilder(args)
    .ConfigureFunctionsWorkerDefaults(worker =>
        worker.UseMiddleware<ConsoleGuardMiddleware>())
    .ConfigureServices((context, services) =>
    {
        IConfiguration configuration = context.Configuration;
        TokenCredential credential = ManagedIdentityFactory.Create(
            configuration["Console:ManagedIdentityClientId"]);
        var inspector = new QueueInspector(
            StorageClients.QueueService(
                configuration["Console:AugurQueueServiceUri"],
                credential));

        services.AddSingleton(credential);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(
            ConsoleAccessOptions.FromSettings(
                configuration["WEBSITE_AUTH_ENABLED"],
                configuration["Console:AllowedObjectIds"]));
        services.AddSingleton<ConsoleGuard>();
        services.AddSingleton<IDraftReader>(
            new BlobDraftReader(
                StorageClients.Container(
                    configuration["Console:AugurBlobServiceUri"],
                    credential,
                    ConsoleContainers.Drafts)));
        services.AddSingleton<IQueueInspector>(inspector);
        services.AddSingleton<ISmokeSender>(inspector);
        services.AddSingleton<ISmokeThrottle>(
            new SmokeThrottle(
                new BlobThrottleStore(
                    StorageClients.Container(
                        configuration["Console:StateBlobServiceUri"],
                        credential,
                        ConsoleContainers.State))));
        services.AddSingleton<SmokeEventFactory>();
        services.AddSingleton(
            ConsoleOptions.FromSettings(
                configuration["Console:SimulationEnabled"]));
        services.AddSingleton(
            PortalLinks.FromConfiguration(configuration));
        services.AddSingleton<ConsoleService>();
        AddAutopilot(services, configuration, credential);
    })
    .Build()
    .Run();

static void AddAutopilot(
    IServiceCollection services,
    IConfiguration configuration,
    TokenCredential credential)
{
    AutopilotOptions options = AutopilotOptions.FromSettings(
        configuration["Console:RulesResourceGroupId"],
        configuration["Console:EnrolledResourceGroupIds"],
        configuration["Console:RuleAllowanceMicrosUsd"],
        configuration["Console:ApproverObjectIds"],
        configuration["Console:AllowedMailDomains"],
        configuration["Console:TeamsHosts"],
        configuration["Console:NotifierPrincipalId"],
        configuration["Console:AllowedObjectIds"]);
    services.AddSingleton(options);
    services.AddSingleton<ProposalValidator>();
    if (options.Configured)
    {
        BlobServiceClient state = StorageClients.BlobService(
            configuration["Console:StateBlobServiceUri"],
            credential);
        SignInOptions signInOptions = SignInOptions.FromSettings(
            configuration["Console:EntraAuthority"],
            configuration["Console:EntraTenantId"],
            configuration["Console:EntraClientId"],
            configuration["Console:PublicHostName"],
            configuration["Console:ArmEndpoint"]);
        services.AddSingleton(signInOptions);
        services.AddSingleton<ISignInStore>(
            new BlobSignInStore(
                state.GetBlobContainerClient(ConsoleContainers.State)));
        services.AddSingleton<IApprovalSignIn>(
            provider => new DelegatedSignIn(
                signInOptions,
                credential,
                SignInHttp.Create(),
                provider.GetRequiredService<ISignInStore>(),
                TimeProvider.System));
        services.AddSingleton(
            new EntitlementChecker(
                new ArmAccessClient(SignInHttp.Create(), signInOptions)));
        services.AddSingleton<IRouteStore>(
            new BlobRouteStore(
                state.GetBlobContainerClient(RouteContainers.Routes),
                TimeProvider.System));
        services.AddSingleton<IDeliveryReader>(
            new BlobDeliveryReader(
                state.GetBlobContainerClient(
                    NotificationContainers.Notifications)));
        services.AddSingleton<INotifierRequests>(
            new QueueNotifierRequests(
                StorageClients.QueueService(
                    configuration["Console:AugurQueueServiceUri"],
                    credential)));
        services.AddSingleton<IProposalReader>(
            new BlobProposalReader(
                StorageClients.Container(
                    configuration["Console:AugurBlobServiceUri"],
                    credential,
                    AutopilotContainers.Proposals)));
        services.AddSingleton<IDecisionStore>(
            new BlobDecisionStore(state));
        services.AddSingleton<IOutcomeReader>(
            new BlobOutcomeReader(
                state.GetBlobContainerClient(
                    AutopilotContainers.Outcomes)));
        services.AddSingleton<IOperationDispatcher>(
            new QueueOperationDispatcher(
                StorageClients.QueueService(
                    configuration["Console:AugurQueueServiceUri"],
                    credential)));
        services.AddSingleton<IAssessmentThrottle>(
            new AssessmentThrottle(
                new BlobThrottleStore(
                    state.GetBlobContainerClient(
                        ConsoleContainers.State),
                    "assess-throttle.json")));
        services.AddSingleton<ILearningReader>(
            new BlobLearningReader(
                StorageClients.Container(
                    configuration["Console:AugurBlobServiceUri"],
                    credential,
                    AutopilotContainers.Proposals)));
    }
    else
    {
        var unavailable = new UnavailableAutopilot();
        services.AddSingleton<IProposalReader>(unavailable);
        services.AddSingleton<IDecisionStore>(unavailable);
        services.AddSingleton<IOutcomeReader>(unavailable);
        services.AddSingleton<IOperationDispatcher>(unavailable);
        services.AddSingleton<IAssessmentThrottle>(unavailable);
        services.AddSingleton<ILearningReader>(new NoLearning());
    }

    services.AddSingleton<AutopilotService>();
    services.AddSingleton<DeliveryService>();
    services.AddSingleton<LearningService>();
}
