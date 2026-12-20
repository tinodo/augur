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
            context.Configuration["HandsIdentity:ClientId"]);
        // Approvals, scopes, requests and the ledger live in the console's
        // own storage: only the console can write what Hands trusts.
        BlobServiceClient decisions = BlobClientFactory.Create(
            context.Configuration["HandsDecisions:BlobServiceUri"],
            credential);

        services.AddSingleton(credential);
        services.AddSingleton(TimeProvider.System);
        services.Configure<HandsOptions>(
            context.Configuration.GetSection("Hands"));
        services.AddSingleton<HandsExecutionParser>();
        services.AddSingleton<IExecutionScopeStore>(
            new BlobExecutionScopeStore(decisions));
        services.AddSingleton<IApprovalStore>(
            new BlobApprovalStore(decisions));
        services.AddSingleton<IExecutionRequestStore>(
            new BlobExecutionRequestStore(decisions));
        services.AddSingleton<IOutcomeLedger>(
            new BlobOutcomeLedger(decisions));
        services.AddSingleton<IMetricAlertClient, AzureMetricAlertClient>();
        services.AddSingleton<IResourceProbe, AzureResourceProbe>();
        services.AddSingleton<HandsOperationService>();
        services.AddSingleton<ApprovedOperationRunner>();
    })
    .Build()
    .Run();
