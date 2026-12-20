using Augur.Notifier;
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
        NotifierOptions options =
            NotifierOptions.FromConfiguration(configuration);
        TokenCredential credential = ManagedIdentityFactory.Create(
            configuration["NotifierIdentity:ClientId"]);
        // Proposals live in Augur's storage. What was decided, what became
        // of it and the routes live in the console's own storage, which the
        // Notifier can read but never write, apart from its own container.
        BlobServiceClient proposals = BlobClientFactory.Create(
            configuration["NotifierSources:ProposalsBlobServiceUri"],
            credential);
        BlobServiceClient console = BlobClientFactory.Create(
            configuration["NotifierSources:ConsoleBlobServiceUri"],
            credential);
        var delivery = new BlobDeliveryStore(
            console.GetBlobContainerClient(NotifierContainers.Notifications));

        // Mail and Teams get a client each, so a token for one service is
        // only ever sent to that service.
        HttpClient mail = SafeHttp.Create();
        HttpClient flow = SafeHttp.Create();

        services.AddSingleton(options);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<IRouteSource>(
            new BlobRouteSource(
                console.GetBlobContainerClient(NotifierContainers.Routes)));
        services.AddSingleton<IWorkSource>(
            new BlobWorkSource(
                proposals.GetBlobContainerClient(NotifierContainers.Proposals),
                console.GetBlobContainerClient(NotifierContainers.Approvals),
                console.GetBlobContainerClient(NotifierContainers.Outcomes)));
        services.AddSingleton<IDeliveryStore>(delivery);
        services.AddSingleton(
            new ChannelSet(
                [
                    new MailChannel(options, credential, mail),
                    new TeamsChannel(options, credential, flow),
                ]));
        services.AddSingleton(
            new IdentityPublisher(options, credential, delivery));
        services.AddSingleton<NotificationService>();
    })
    .Build()
    .Run();
