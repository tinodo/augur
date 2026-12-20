// The Notifier: a separate Flex Consumption app with its own managed identity
// and its own place for its code and for its host's own state. It tells the
// people a route names that a monitoring change waits for them, through email
// (Microsoft Graph, from one mailbox) and Teams (a Workflows webhook). It reads
// what Augur proposed and what was decided and writes only its own record of
// what it sent. It holds no Azure Resource Manager role and no right to write
// an approval, a scope or an alert rule.
//
// It does not share the identity every other Augur worker uses for its host
// storage and telemetry. That identity can write the code of the other
// workers and send to their queues, and the Notifier is the one worker that
// holds a right outside Azure (to send mail), so no code that runs in it can
// reach those, and no other worker's code can reach it.
//
// It is deployed by the owner (enable_autopilot.py) after the runtime and the
// console, and not by the pipeline, because the mailbox, the mail domains and
// the Teams hosts belong to one deployment and a template that the pipeline
// applies would reset them. The pipeline only publishes its code.
targetScope = 'resourceGroup'

param location string = resourceGroup().location
param storageBlobDataOwnerRoleId string
param storageBlobDataReaderRoleId string
param storageBlobDataContributorRoleId string
param storageQueueDataContributorRoleId string
param monitoringMetricsPublisherRoleId string

@description('The mailbox the Notifier sends from. Empty leaves email off.')
param mailSender string = ''

@description('Comma-separated mail domains the Notifier may send to. Empty leaves email off.')
param allowedMailDomains string = ''

@description('Comma-separated exact hosts of the Workflows webhooks the Notifier may call. Empty leaves Teams off.')
param teamsHosts string = ''

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var augurStorageName = 'staugur${suffix}'
var consoleStorageName = 'stconsole${suffix}'
// Hands' code is kept in its own blob-only account that no worker can write.
// The Notifier gets containers of its own there, each writable only by its own
// identity: its code, and the two the Functions host keeps its state in. No
// role of the Notifier covers the account, so none covers Hands' container.
var packageStorageName = 'sthandspkg${suffix}'
var notifierPackageContainerName = 'deploy-notifier'
var notifierOwnContainers = [
  notifierPackageContainerName
  'azure-webjobs-hosts'
  'azure-webjobs-secrets'
]
var notifierIdentityName = 'id-augur-notifier-${suffix}'
var augurApplicationInsightsName = 'appi-augur-${suffix}'
var virtualNetworkName = 'vnet-monitoring-runtime-${suffix}'
var flexSubnetName = 'snet-flex-runtime'
var notifierAppName = 'func-augur-notifier-${suffix}'
var notifierPlanName = 'asp-augur-notifier-${suffix}'
var augurBlobEndpoint = 'https://${augurStorageName}.blob.${environment().suffixes.storage}/'
var augurQueueEndpoint = 'https://${augurStorageName}.queue.${environment().suffixes.storage}/'
var consoleBlobEndpoint = 'https://${consoleStorageName}.blob.${environment().suffixes.storage}/'
var consoleUrl = 'https://func-augur-console-${suffix}.azurewebsites.net/'
// environment().graph is Azure AD Graph, which is not Microsoft Graph, so the
// endpoint of Microsoft Graph is named here for each cloud.
var graphEndpoints = {
  AzureCloud: 'https://graph.microsoft.com/'
  AzureUSGovernment: 'https://graph.microsoft.us/'
  AzureChinaCloud: 'https://microsoftgraph.chinacloudapi.cn/'
}
var graphEndpoint = graphEndpoints[?environment().name] ?? graphEndpoints.AzureCloud
var tags = {
  product: 'augur'
  worker: 'Notifier'
  environment: 'development'
  purpose: 'runtime'
}

// What the Notifier reads in Augur's storage, in the console's storage, and
// the one container it writes. Every role below is built from these lists.
var proposalContainers = [
  'augur-proposals'
]
var decisionReadContainers = [
  'augur-approvals'
  'augur-outcomes'
  'augur-routes'
]
var notificationContainers = [
  'augur-notifications'
]
var requestQueues = [
  'augur-notifier-requests'
  'augur-notifier-requests-poison'
]

resource virtualNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  name: virtualNetworkName
}

resource augurApplicationInsights 'Microsoft.Insights/components@2020-02-02' existing = {
  name: augurApplicationInsightsName
}

// Only the Notifier signs in as this identity, and only to read what it
// reports on, to write its own record, to keep its host's state and to send.
resource notifierIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: notifierIdentityName
  location: location
  tags: tags
}

// It may publish telemetry to Augur's Application Insights and do nothing
// else there, which is all the shared identity's role on it is too.
resource notifierTelemetryRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurApplicationInsights.id, notifierIdentity.id, monitoringMetricsPublisherRoleId)
  scope: augurApplicationInsights
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisherRoleId)
    principalId: notifierIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource packageStorage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: packageStorageName
}

resource packageBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: packageStorage
  name: 'default'
}

resource notifierOwnContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [
  for name in notifierOwnContainers: {
    parent: packageBlobService
    name: name
  }
]

// The one identity that can read and write the Notifier's code and its host's
// state. Each role covers one container, so nothing of Hands' is reachable,
// and no other worker identity has a role on these containers.
resource notifierOwnContainerRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (name, index) in notifierOwnContainers: {
    name: guid(notifierOwnContainer[index].id, notifierIdentity.id, storageBlobDataOwnerRoleId)
    scope: notifierOwnContainer[index]
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwnerRoleId)
      principalId: notifierIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource augurStorage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: augurStorageName
}

resource augurBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: augurStorage
  name: 'default'
}

resource augurQueueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' existing = {
  parent: augurStorage
  name: 'default'
}

resource consoleStorage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: consoleStorageName
}

resource consoleBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: consoleStorage
  name: 'default'
}

resource proposalContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = [
  for name in proposalContainers: {
    parent: augurBlobService
    name: name
  }
]

resource decisionContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = [
  for name in decisionReadContainers: {
    parent: consoleBlobService
    name: name
  }
]

resource notificationContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = [
  for name in notificationContainers: {
    parent: consoleBlobService
    name: name
  }
]

resource requestQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = [
  for name in requestQueues: {
    parent: augurQueueService
    name: name
  }
]

resource proposalReadRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (name, index) in proposalContainers: {
    name: guid(proposalContainer[index].id, notifierIdentity.id, storageBlobDataReaderRoleId)
    scope: proposalContainer[index]
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
      principalId: notifierIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource decisionReadRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (name, index) in decisionReadContainers: {
    name: guid(decisionContainer[index].id, notifierIdentity.id, storageBlobDataReaderRoleId)
    scope: decisionContainer[index]
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
      principalId: notifierIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

// Its own record of what it sent is the one thing it writes in the console's
// storage, and the console reads it back.
resource notificationWriteRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (name, index) in notificationContainers: {
    name: guid(notificationContainer[index].id, notifierIdentity.id, storageBlobDataContributorRoleId)
    scope: notificationContainer[index]
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
      principalId: notifierIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

// It listens to exactly one queue, and the Functions host moves a message it
// cannot process to that queue's poison twin. Each role covers one queue.
resource requestQueueRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (name, index) in requestQueues: {
    name: guid(requestQueue[index].id, notifierIdentity.id, storageQueueDataContributorRoleId)
    scope: requestQueue[index]
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributorRoleId)
      principalId: notifierIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource notifierPlan 'Microsoft.Web/serverfarms@2025-03-01' = {
  name: notifierPlanName
  location: location
  kind: 'functionapp,linux'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
  tags: tags
}

// The settings of the Notifier: its host's own state and its telemetry use its
// own identity, never the shared one. The host's storage is the Notifier's two
// containers of the blob-only account, so only the blob endpoint is set. The
// mailbox, the mail domains and the Teams hosts come from the owner.
var notifierSettings = {
  AzureWebJobsStorage__credential: 'managedidentity'
  AzureWebJobsStorage__clientId: notifierIdentity.properties.clientId
  AzureWebJobsStorage__blobServiceUri: packageStorage.properties.primaryEndpoints.blob
  APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${notifierIdentity.properties.clientId};Authorization=AAD'
  APPLICATIONINSIGHTS_CONNECTION_STRING: augurApplicationInsights.properties.ConnectionString
  Runtime__Product: 'Augur'
  Runtime__Worker: 'Notifier'
  NotifierIdentity__ClientId: notifierIdentity.properties.clientId
  NotifierSources__ProposalsBlobServiceUri: augurBlobEndpoint
  NotifierSources__ConsoleBlobServiceUri: consoleBlobEndpoint
  NotifierQueue__credential: 'managedidentity'
  NotifierQueue__clientId: notifierIdentity.properties.clientId
  NotifierQueue__queueServiceUri: augurQueueEndpoint
  Notifier__ConsoleUrl: consoleUrl
  Notifier__MailSender: mailSender
  Notifier__AllowedMailDomains: allowedMailDomains
  Notifier__TeamsHosts: teamsHosts
  Notifier__GraphEndpoint: graphEndpoint
  Notifier__GraphScope: '${graphEndpoint}.default'
  Notifier__FlowScope: 'https://service.flow.microsoft.com//.default'
}

module notifierFunction 'br/public:avm/res/web/site:0.15.1' = {
  name: 'Notifier-runtime-function'
  dependsOn: [
    notifierOwnContainerRoles
    notifierTelemetryRole
    proposalReadRoles
    decisionReadRoles
    notificationWriteRoles
    requestQueueRoles
  ]
  params: {
    name: notifierAppName
    location: location
    kind: 'functionapp,linux'
    serverFarmResourceId: notifierPlan.id
    virtualNetworkSubnetId: '${virtualNetwork.id}/subnets/${flexSubnetName}'
    managedIdentities: {
      userAssignedResourceIds: [
        notifierIdentity.id
      ]
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${packageStorage.properties.primaryEndpoints.blob}${notifierPackageContainerName}'
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: notifierIdentity.id
          }
        }
      }
      scaleAndConcurrency: {
        instanceMemoryMB: 512
        maximumInstanceCount: 2
      }
      runtime: {
        name: 'dotnet-isolated'
        version: '10.0'
      }
    }
    appSettingsKeyValuePairs: notifierSettings
    httpsOnly: true
    clientAffinityEnabled: false
    publicNetworkAccess: 'Enabled'
    basicPublishingCredentialsPolicies: [
      {
        name: 'ftp'
        allow: false
      }
      {
        name: 'scm'
        allow: false
      }
    ]
    siteConfig: {
      alwaysOn: false
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      http20Enabled: true
    }
    enableTelemetry: false
    tags: tags
  }
}

output notifierIdentityResourceId string = notifierIdentity.id
output notifierIdentityPrincipalId string = notifierIdentity.properties.principalId
output notifierAppName string = notifierAppName
