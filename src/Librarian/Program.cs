using Augur.Librarian;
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
            BlobContainers.Evidence);

        services.AddSingleton(credential);
        services.AddSingleton(container);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<ProviderEvidenceParser>();
        services.AddSingleton<IEvidenceRecordStore, BlobEvidenceRecordStore>();
        services.AddSingleton<EvidenceBoundaryService>();
    })
    .Build()
    .Run();
