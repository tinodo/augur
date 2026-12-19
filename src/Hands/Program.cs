using Augur.Hands;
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
        BlobServiceClient blobService = BlobClientFactory.Create(
            context.Configuration,
            credential);

        services.AddSingleton(credential);
        services.AddSingleton(blobService);
        services.AddSingleton(TimeProvider.System);
        services.Configure<HandsOptions>(
            context.Configuration.GetSection("Hands"));
        services.AddSingleton<HandsExecutionParser>();
        services.AddSingleton<IExecutionScopeStore, BlobExecutionScopeStore>();
        services.AddSingleton<IApprovalStore, BlobApprovalStore>();
        services.AddSingleton<IMetricAlertClient, AzureMetricAlertClient>();
        services.AddSingleton<HandsOperationService>();
    })
    .Build()
    .Run();
