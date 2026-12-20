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

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var virtualNetworkName = 'vnet-monitoring-runtime-${suffix}'
var flexSubnetName = 'snet-flex-runtime'
var privateEndpointSubnetName = 'snet-private-endpoints'
var blobPrivateDnsZoneName = 'privatelink.blob.${environment().suffixes.storage}'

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
    queues: [
      'herald-events'
      'augur-monitoring-candidates'
    ]
    poisonQueues: [
      'herald-events-poison'
      'augur-monitoring-candidates-poison'
    ]
    sendQueues: [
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
    sendQueues: []
  }
}
var profile = profiles[product]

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
  for name in profile.readContainers: {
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
  for name in profile.sendQueues: {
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
      containers: [
        {
          name: 'deploy-console'
        }
        {
          name: 'console-state'
        }
      ]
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
  for index in range(0, length(profile.readContainers)): {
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

// Only the Augur console can send, and only while the simulated delivery is
// switched on. Turning it off again drops the grant on the next run of the
// enable script, which removes every role the template no longer declares.
var sendQueueNames = simulationEnabled ? profile.sendQueues : []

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
  Console__AllowedObjectIds: allowedObjectIds
  Console__WorkbookResourceId: workbookResourceId
  OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID: consoleIdentity.properties.clientId
}
var productSettings = product == 'augur'
  ? {
      Console__AugurBlobServiceUri: productBlobEndpoint
      Console__AugurQueueServiceUri: productQueueEndpoint
      Console__SimulationEnabled: string(simulationEnabled)
    }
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
            allowedPrincipals: {
              identities: split(allowedObjectIds, ',')
            }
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
output containerReaderRoleIds array = [for index in range(0, length(profile.readContainers)): containerReaderRoles[index].id]
output queueReaderRoleIds array = [for index in range(0, length(profile.queues)): queueReaderRoles[index].id]
output poisonQueueReaderRoleIds array = [for index in range(0, length(profile.poisonQueues)): poisonQueueReaderRoles[index].id]
output queueSenderRoleIds array = [for index in range(0, length(sendQueueNames)): queueSenderRoles[index].id]
