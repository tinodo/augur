using Augur.ScopeController;
using Azure.Core;
using Azure.Identity;
using Azure.Storage.Blobs;
using Microsoft.Extensions.Configuration;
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
            BlobContainers.Scopes);

        services.AddSingleton(credential);
        services.AddSingleton(container);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<ScopeRecordParser>();
        services.AddSingleton<IScopeRecordStore, BlobScopeRecordStore>();
        services.AddSingleton<ScopeRecordService>();
    })
    .Build()
    .Run();
