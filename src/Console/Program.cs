using Augur.OperatorConsole;
using Azure.Core;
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
        services.AddSingleton<IFeedReader>(
            new BlobFeedReader(
                StorageClients.Container(
                    configuration["Console:HeraldBlobServiceUri"],
                    credential,
                    ConsoleContainers.HeraldArchive)));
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
            PortalLinks.FromConfiguration(configuration));
        services.AddSingleton<ConsoleService>();
    })
    .Build()
    .Run();
