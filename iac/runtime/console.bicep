// Hosted operator console for ONE product (Augur or Herald): a separate Flex
// Consumption app with its own managed identity, storage and sign-in. A
// console reads only its own product's containers and queues and never gets
// the shared worker identity of any product or any role on another product's
// storage. Deploy it once per product; the instances share nothing.
targetScope = 'resourceGroup'

@allowed([
  'augur'
  'herald'
])
@description('The product this console belongs to. Each product has its own console.')
param product string

param location string = resourceGroup().location
param storageBlobDataOwnerRoleId string
param storageBlobDataReaderRoleId string
param storageQueueDataMessageSenderRoleId string
param monitoringMetricsPublisherRoleId string

@description('Comma-separated Entra object IDs allowed to use the console. Empty keeps the console closed.')
param allowedObjectIds string = ''

@description('Entra tenant that issues sign-in tokens. Empty leaves built-in authentication unconfigured.')
param entraTenantId string = ''

@description('Entra application (client) ID of the console app registration. Empty leaves built-in authentication unconfigured.')
param entraClientId string = ''

@description('Lets the Augur console place one simulated delivery in its inbound queue. Leave off outside development. Ignored by the Herald console, which is read-only.')
param simulationEnabled bool = false

@description('Augur only: lets the console record approvals from the owner and tell the executor to carry them out. Off keeps the console read-only. Ignored by the Herald console.')
param autopilotEnabled bool = false

@description('Monthly allowance, in millionths of a US dollar, for the alert rules the owner approves. The console refuses an approval that would go over it.')
param ruleAllowanceMicrosUsd int = 5000000

@description('Augur only: comma-separated Entra object IDs that may approve changes. Everyone else on the allow list can look but not approve. Empty means nobody can approve.')
param approverObjectIds string = ''

@description('Comma-separated Entra object IDs of groups whose members may sign in to the console. The groups must also be assigned to the console enterprise application, and the app registration emits only those groups in its tokens.')
param allowedGroupObjectIds string = ''

@description('Augur only: comma-separated mail domains an operator may route messages to. Empty switches email destinations off.')
param allowedMailDomains string = ''

@description('Augur only: comma-separated exact hosts of Workflows webhooks an operator may register as Teams destinations. Empty switches Teams destinations off.')
param teamsHosts string = ''

@description('Augur only: object ID of the Notifier service principal, shown to operators so they can let it start a Workflows webhook.')
param notifierPrincipalId string = ''

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var virtualNetworkName = 'vnet-monitoring-runtime-${suffix}'
var flexSubnetName = 'snet-flex-runtime'
var privateEndpointSubnetName = 'snet-private-endpoints'
var blobPrivateDnsZoneName = 'privatelink.blob.${environment().suffixes.storage}'
var rulesResourceGroupName = 'rg-augur-rules-${suffix}'

// Exactly what each console may touch. The role assignments below are built
// from these lists and from nothing else, so widening a console is a visible
// change to this block.
var profiles = {
  augur: {
    displayName: 'Augur'
    productStorageName: 'staugur${suffix}'
    applicationInsightsName: 'appi-augur-${suffix}'
    consoleStorageName: 'stconsole${suffix}'
    privateEndpointName: 'pep-console-blob-${suffix}'
    workbookSeed: 'augur-operations-workbook'
    readContainers: [
      'augur-drafts'
    ]
    approvalReadContainers: [
      'augur-proposals'
    ]
    queues: [
      'herald-events'
      'augur-monitoring-candidates'
    ]
    poisonQueues: [
      'herald-events-poison'
      'augur-monitoring-candidates-poison'
    ]
    approvalSendQueues: [
      'augur-approved-operations'
      'augur-reconcile'
      'augur-notifier-requests'
    ]
    simulationQueues: [
      'herald-events'
    ]
  }
  herald: {
    displayName: 'Herald'
    productStorageName: 'stherald${suffix}'
    applicationInsightsName: 'appi-herald-${suffix}'
    consoleStorageName: 'stheraldconsole${suffix}'
    privateEndpointName: 'pep-herald-console-blob-${suffix}'
    workbookSeed: 'herald-operations-workbook'
    readContainers: [
      'herald-archive'
      'herald-registry'
    ]
    approvalReadContainers: []
    queues: [
      'raw-events'
      'herald-ingest'
      'herald-canonical'
    ]
    poisonQueues: [
      'raw-events-poison'
      'herald-ingest-poison'
      'herald-canonical-poison'
    ]
    approvalSendQueues: []
    simulationQueues: []
  }
}
var profile = profiles[product]

// Approving and carrying out monitoring changes is an Augur-only feature that
// the owner turns on. Everything it adds is listed here and in the profile
// above, so the console is read-only again the moment it is left off.
var approvalsOn = autopilotEnabled && product == 'augur'
var readContainerNames = concat(profile.readContainers, approvalsOn ? profile.approvalReadContainers : [])
// The owner's decisions are written to, and kept in, the console's own storage.
// Only the console identity can write there. The executor and Brain are granted
// their narrow access to these containers in autopilot-access.bicep.
var decisionContainerNames = approvalsOn ? [
  'augur-requests'
  'augur-scopes'
  'augur-approvals'
  'augur-outcomes'
  'augur-routes'
  'augur-notifications'
] : []
// Sending is always off for the console unless a feature below turns it on.
var baseConsoleContainers = [
  {
    name: 'deploy-console'
  }
  {
    name: 'console-state'
  }
]
var decisionContainers = [
  for name in decisionContainerNames: {
    name: name
  }
]
var sendQueueNames = concat(approvalsOn ? profile.approvalSendQueues : [], simulationEnabled ? profile.simulationQueues : [])

var consoleIdentityName = 'id-${product}-console-${suffix}'
var consolePlanName = 'asp-${product}-console-${suffix}'
var consoleAppName = 'func-${product}-console-${suffix}'
var consoleHostName = '${consoleAppName}.azurewebsites.net'
// Same name formula as workbook.bicep, so the console can link to its workbook.
var workbookResourceId = resourceId('Microsoft.Insights/workbooks', guid(resourceGroup().id, profile.workbookSeed))
var productBlobEndpoint = 'https://${profile.productStorageName}.blob.${environment().suffixes.storage}/'
var productQueueEndpoint = 'https://${profile.productStorageName}.queue.${environment().suffixes.storage}/'
var consoleTags = {
  product: product
  worker: 'Console'
  environment: 'development'
  purpose: 'runtime'
}
var authenticationConfigured = !empty(entraTenantId) && !empty(entraClientId) && !empty(allowedObjectIds)
// Users and groups share one list: the console's guard admits a person who
// is listed or who is in a listed group.
var allowedAll = empty(allowedGroupObjectIds) ? allowedObjectIds : '${allowedObjectIds},${allowedGroupObjectIds}'
// Built-in authentication starts a Microsoft Graph group lookup at sign-in
// whenever the group list exists, even when it is empty, and answers HTTP 500
// when it cannot get a Graph token. Leave the list out unless a group is
// allowed.
var allowedPrincipals = empty(allowedGroupObjectIds)
  ? {
      identities: split(allowedObjectIds, ',')
    }
  : {
      groups: split(allowedGroupObjectIds, ',')
      identities: split(allowedObjectIds, ',')
    }

resource virtualNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  name: virtualNetworkName
}

resource blobPrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' existing = {
  name: blobPrivateDnsZoneName
}

resource productStorage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: profile.productStorageName
}

resource productBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: productStorage
  name: 'default'
}

resource productQueueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' existing = {
  parent: productStorage
  name: 'default'
}

resource readContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = [
  for name in readContainerNames: {
    parent: productBlobService
    name: name
  }
]

resource productQueues 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = [
  for name in profile.queues: {
    parent: productQueueService
    name: name
  }
]

resource sendQueues 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = [
  for name in sendQueueNames: {
    parent: productQueueService
    name: name
  }
]

// The Functions runtime parks messages it cannot process in "<queue>-poison".
// Creating them up front lets the console show failed messages instead of
// hiding them, and lets the read role be scoped to exactly these queues.
resource poisonQueues 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = [
  for name in profile.poisonQueues: {
    parent: productQueueService
    name: name
  }
]

resource applicationInsightsComponent 'Microsoft.Insights/components@2020-02-02' existing = {
  name: profile.applicationInsightsName
}

resource consoleIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: consoleIdentityName
  location: location
  tags: consoleTags
}

module consoleStorage 'br/public:avm/res/storage/storage-account:0.8.3' = {
  name: '${product}-console-storage'
  params: {
    name: profile.consoleStorageName
    location: location
    kind: 'StorageV2'
    skuName: 'Standard_LRS'
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    allowBlobPublicAccess: false
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      bypass: 'None'
      defaultAction: 'Deny'
    }
    minimumTlsVersion: 'TLS1_2'
    requireInfrastructureEncryption: true
    privateEndpoints: [
      {
        name: profile.privateEndpointName
        service: 'blob'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          blobPrivateDnsZone.id
        ]
      }
    ]
    blobServices: {
      containers: concat(baseConsoleContainers, decisionContainers)
    }
    enableTelemetry: false
    tags: consoleTags
  }
}

resource consoleStorageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: profile.consoleStorageName
}

// The built-in Storage Queue Data Reader also lets its holder read message
// bodies, and a message in a failed queue can predate sanitization. The
// console only shows counts, so it gets a role that reads queue properties
// (which include the approximate message count) and nothing else: no peeking,
// receiving, adding or deleting. Reading queue properties is authorized by the
// control-plane action below; the message data actions are deliberately
// absent. Both products' consoles share this one definition, so deploying
// either console writes the same content.
var queueMetadataReaderRoleName = guid(resourceGroup().id, 'console-queue-metadata-reader')

resource queueMetadataReaderRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: queueMetadataReaderRoleName
  properties: {
    roleName: 'Queue metadata reader (${resourceGroup().name})'
    description: 'Reads queue properties and the approximate message count. Cannot read, receive, add or delete messages.'
    type: 'CustomRole'
    permissions: [
      {
        actions: [
          'Microsoft.Storage/storageAccounts/queueServices/queues/read'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
    assignableScopes: [
      resourceGroup().id
    ]
  }
}

resource consoleStorageBlobRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(consoleStorageAccount.id, consoleIdentity.id, storageBlobDataOwnerRoleId)
  scope: consoleStorageAccount
  dependsOn: [
    consoleStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwnerRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource containerReaderRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for index in range(0, length(readContainerNames)): {
    name: guid(readContainers[index].id, consoleIdentity.id, storageBlobDataReaderRoleId)
    scope: readContainers[index]
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
      principalId: consoleIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource queueReaderRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for index in range(0, length(profile.queues)): {
    name: guid(productQueues[index].id, consoleIdentity.id, queueMetadataReaderRoleName)
    scope: productQueues[index]
    properties: {
      roleDefinitionId: queueMetadataReaderRole.id
      principalId: consoleIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource poisonQueueReaderRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for index in range(0, length(profile.poisonQueues)): {
    name: guid(poisonQueues[index].id, consoleIdentity.id, queueMetadataReaderRoleName)
    scope: poisonQueues[index]
    properties: {
      roleDefinitionId: queueMetadataReaderRole.id
      principalId: consoleIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

// Only the Augur console can send: to hand an approved change to the executor,
// to ask for a fresh look at the resources, and (only while the simulated
// delivery is switched on) to place a test event. Turning a feature off again
// drops its grant on the next run of the enable script, which removes every
// role the template no longer declares.
resource queueSenderRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for index in range(0, length(sendQueueNames)): {
    name: guid(sendQueues[index].id, consoleIdentity.id, storageQueueDataMessageSenderRoleId)
    scope: sendQueues[index]
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataMessageSenderRoleId)
      principalId: consoleIdentity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource consoleTelemetryRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(applicationInsightsComponent.id, consoleIdentity.id, monitoringMetricsPublisherRoleId)
  scope: applicationInsightsComponent
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisherRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource consolePlan 'Microsoft.Web/serverfarms@2025-03-01' = {
  name: consolePlanName
  location: location
  kind: 'functionapp,linux'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
  tags: consoleTags
}

var commonSettings = {
  AzureWebJobsStorage__credential: 'managedidentity'
  AzureWebJobsStorage__clientId: consoleIdentity.properties.clientId
  AzureWebJobsStorage__blobServiceUri: consoleStorage.outputs.primaryBlobEndpoint
  APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${consoleIdentity.properties.clientId};Authorization=AAD'
  APPLICATIONINSIGHTS_CONNECTION_STRING: applicationInsightsComponent.properties.ConnectionString
  Runtime__Product: profile.displayName
  Runtime__Worker: 'Console'
  Console__ManagedIdentityClientId: consoleIdentity.properties.clientId
  Console__StateBlobServiceUri: consoleStorage.outputs.primaryBlobEndpoint
  Console__AllowedObjectIds: allowedAll
  Console__WorkbookResourceId: workbookResourceId
  OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID: consoleIdentity.properties.clientId
}
var approvalSettings = approvalsOn
  ? {
      Console__RulesResourceGroupId: subscriptionResourceId('Microsoft.Resources/resourceGroups', rulesResourceGroupName)
      Console__EnrolledResourceGroupIds: resourceGroup().id
      Console__RuleAllowanceMicrosUsd: string(ruleAllowanceMicrosUsd)
      Console__ApproverObjectIds: approverObjectIds
      // An approval sends the person to Microsoft Entra for their own Azure
      // sign-in, so the console needs to know its own registration and the
      // addresses it may send people to. None of these is a secret.
      Console__EntraTenantId: entraTenantId
      Console__EntraClientId: entraClientId
      Console__PublicHostName: consoleHostName
      Console__EntraAuthority: environment().authentication.loginEndpoint
      Console__ArmEndpoint: environment().resourceManager
      Console__AllowedMailDomains: allowedMailDomains
      Console__TeamsHosts: teamsHosts
      Console__NotifierPrincipalId: notifierPrincipalId
    }
  : {}
var productSettings = product == 'augur'
  ? union(
      {
        Console__AugurBlobServiceUri: productBlobEndpoint
        Console__AugurQueueServiceUri: productQueueEndpoint
        Console__SimulationEnabled: string(simulationEnabled)
      },
      approvalSettings
    )
  : {
      Console__HeraldBlobServiceUri: productBlobEndpoint
      Console__HeraldQueueServiceUri: productQueueEndpoint
      Herald__ArchiveContainer: 'herald-archive'
      Herald__RegistryContainer: 'herald-registry'
    }

module consoleFunction 'br/public:avm/res/web/site:0.15.1' = {
  name: '${product}-console-function'
  dependsOn: [
    consoleStorageBlobRole
    consoleTelemetryRole
    containerReaderRoles
    queueReaderRoles
    poisonQueueReaderRoles
    queueSenderRoles
  ]
  params: {
    name: consoleAppName
    location: location
    kind: 'functionapp,linux'
    serverFarmResourceId: consolePlan.id
    virtualNetworkSubnetId: '${virtualNetwork.id}/subnets/${flexSubnetName}'
    managedIdentities: {
      userAssignedResourceIds: [
        consoleIdentity.id
      ]
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${consoleStorage.outputs.primaryBlobEndpoint}deploy-console'
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: consoleIdentity.id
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
    appSettingsKeyValuePairs: union(commonSettings, productSettings)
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
      scmIpSecurityRestrictionsUseMain: false
    }
    enableTelemetry: false
    tags: consoleTags
  }
}

resource consoleSite 'Microsoft.Web/sites@2024-04-01' existing = {
  name: consoleAppName
}

resource consoleAuthentication 'Microsoft.Web/sites/config@2024-04-01' = if (authenticationConfigured) {
  parent: consoleSite
  name: 'authsettingsV2'
  dependsOn: [
    consoleFunction
  ]
  properties: {
    platform: {
      enabled: true
      runtimeVersion: '~1'
    }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: 'RedirectToLoginPage'
      redirectToProvider: 'azureactivedirectory'
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          openIdIssuer: '${environment().authentication.loginEndpoint}${entraTenantId}/v2.0'
          clientId: entraClientId
          clientSecretSettingName: 'OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID'
        }
        validation: {
          allowedAudiences: [
            entraClientId
          ]
          defaultAuthorizationPolicy: {
            allowedPrincipals: allowedPrincipals
          }
        }
        login: {
          loginParameters: [
            'scope=openid profile'
          ]
        }
      }
    }
    login: {
      tokenStore: {
        enabled: false
      }
      preserveUrlFragmentsForLogins: false
      // Built-in authentication rejects cookie-authenticated POSTs whose
      // origin is not listed here, including the app's own origin.
      allowedExternalRedirectUrls: [
        'https://${consoleHostName}'
      ]
      cookieExpiration: {
        convention: 'FixedTime'
        timeToExpiration: '08:00:00'
      }
    }
    httpSettings: {
      requireHttps: true
      routes: {
        apiPrefix: '/.auth'
      }
      forwardProxy: {
        convention: 'NoProxy'
      }
    }
  }
}

output consoleAppName string = consoleAppName
output consoleIdentityName string = consoleIdentityName
output consoleIdentityPrincipalId string = consoleIdentity.properties.principalId
output consoleIdentityClientId string = consoleIdentity.properties.clientId
output consoleHostName string = consoleHostName

// Every role the console's identity is meant to hold. The enable script
// removes any other role the identity holds in this resource group, because a
// deployment only ever adds roles.
output singleRoleIds array = [
  consoleStorageBlobRole.id
  consoleTelemetryRole.id
]
output containerReaderRoleIds array = [for index in range(0, length(readContainerNames)): containerReaderRoles[index].id]
output queueReaderRoleIds array = [for index in range(0, length(profile.queues)): queueReaderRoles[index].id]
output poisonQueueReaderRoleIds array = [for index in range(0, length(profile.poisonQueues)): poisonQueueReaderRoles[index].id]
output queueSenderRoleIds array = [for index in range(0, length(sendQueueNames)): queueSenderRoles[index].id]

