using Augur.Registrar;
using Azure.Core;
using Azure.Storage.Blobs;
using Azure.Storage.Queues;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

Host.CreateDefaultBuilder(args)
    .ConfigureFunctionsWorkerDefaults()
    .ConfigureServices((context, services) =>
    {
        TokenCredential credential = ManagedIdentityFactory.Create(
            context.Configuration["AugurIdentity:ClientId"]);
        BlobContainerClient container = BlobClientFactory.Create(
            context.Configuration,
            credential,
            BlobContainers.Drafts);
        QueueServiceClient queueService =
            BlobClientFactory.CreateQueueService(
                context.Configuration,
                credential);

        services.AddSingleton(credential);
        services.AddSingleton(container);
        services.AddSingleton(queueService);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<MonitoringCandidateParser>();
        services.AddSingleton<ReviewDraftFactory>();
        services.AddSingleton<IReviewDraftStore, BlobReviewDraftStore>();
        services.AddSingleton<RegistrarService>();
        services.AddSingleton<IRuntimeQueueService, AzureRuntimeQueueService>();
        services.AddSingleton<OperatorSmokeEventFactory>();
        services.AddSingleton<OperatorService>();
    })
    .Build()
    .Run();
