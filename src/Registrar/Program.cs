using Augur.Registrar;
using Azure.Core;
using Azure.Storage.Blobs;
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

        services.AddSingleton(credential);
        services.AddSingleton(container);
        services.AddSingleton<MonitoringCandidateParser>();
        services.AddSingleton<ReviewDraftFactory>();
        services.AddSingleton<IReviewDraftStore, BlobReviewDraftStore>();
        services.AddSingleton<RegistrarService>();
    })
    .Build()
    .Run();
