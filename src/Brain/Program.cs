using Augur.Brain;
using Azure.Core;
using Azure.Storage.Blobs;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

Host.CreateDefaultBuilder(args)
    .ConfigureFunctionsWorkerDefaults()
    .ConfigureServices((context, services) =>
    {
        IConfiguration configuration = context.Configuration;
        BrainOptions options = BrainOptions.FromConfiguration(configuration);
        TokenCredential credential = ManagedIdentityFactory.Create(
            configuration["AugurIdentity:ClientId"]);

        services.AddSingleton<HeraldEventParser>();
        services.AddSingleton(options);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(credential);
        if (!options.Configured)
        {
            return;
        }

        var http = new HttpClient(
            new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            })
        {
            Timeout = TimeSpan.FromSeconds(60),
        };
        BlobServiceClient state = BlobClientFactory.Create(
            configuration["AugurState:BlobServiceUri"],
            credential);
        BlobServiceClient decisions = BlobClientFactory.Create(
            options.DecisionsBlobServiceUri,
            credential);
        var knowledge = new BlobKnowledgeStore(
            state.GetBlobContainerClient(BrainContainers.Knowledge),
            options);

        services.AddSingleton<IArmReader>(
            new HttpArmReader(http, credential, options));
        services.AddSingleton<IModelClient>(
            new AzureOpenAiModelClient(http, credential, options));
        services.AddSingleton<IKnowledgeStore>(knowledge);
        services.AddSingleton<IClassStore>(knowledge);
        services.AddSingleton<IModelBudget>(knowledge);
        services.AddSingleton<ILearningSource>(knowledge);
        services.AddSingleton<ILearningSummaryStore>(
            new BlobLearningSummaryStore(
                state.GetBlobContainerClient(BrainContainers.Proposals)));
        services.AddSingleton<ILearningSummaryPublisher, LearningSummaryPublisher>();
        services.AddSingleton<IProposalStore>(
            new BlobProposalStore(
                state.GetBlobContainerClient(BrainContainers.Proposals)));
        services.AddSingleton<IRuleLedger>(
            new BlobRuleLedger(
                decisions.GetBlobContainerClient(BrainContainers.Outcomes)));
        services.AddSingleton<ClassService>();
        services.AddSingleton<KnowledgeService>();
        services.AddSingleton<Backtester>();
        services.AddSingleton<ProposalFactory>();
        services.AddSingleton<AssessmentService>();
        services.AddSingleton<ReconcileService>();
    })
    .Build()
    .Run();
