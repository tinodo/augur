// Hosted operator console: a separate Flex Consumption app with its own
// managed identity and storage. The identity can only read the Augur review
// drafts, the Herald archive and four named queues (depth and failed messages)
// and send one synthetic event to herald-events; it never receives the shared
// Augur worker identity or any write access to approvals, scopes or evidence.
targetScope = 'resourceGroup'

param location string = resourceGroup().location
param storageBlobDataOwnerRoleId string
param storageBlobDataReaderRoleId string
param storageQueueDataReaderRoleId string
param storageQueueDataMessageSenderRoleId string
param monitoringMetricsPublisherRoleId string

@description('Comma-separated Entra object IDs allowed to use the console. Empty keeps the console closed.')
param allowedObjectIds string = ''

@description('Entra tenant that issues sign-in tokens. Empty leaves built-in authentication unconfigured.')
param entraTenantId string = ''

@description('Entra application (client) ID of the console app registration. Empty leaves built-in authentication unconfigured.')
param entraClientId string = ''

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var augurStorageName = 'staugur${suffix}'
var heraldStorageName = 'stherald${suffix}'
var augurApplicationInsightsName = 'appi-augur-${suffix}'
var virtualNetworkName = 'vnet-monitoring-runtime-${suffix}'
var flexSubnetName = 'snet-flex-runtime'
var privateEndpointSubnetName = 'snet-private-endpoints'
var blobPrivateDnsZoneName = 'privatelink.blob.${environment().suffixes.storage}'
var consoleStorageName = 'stconsole${suffix}'
var consoleIdentityName = 'id-augur-console-${suffix}'
var consolePlanName = 'asp-augur-console-${suffix}'
var consoleAppName = 'func-augur-console-${suffix}'
var consoleHostName = '${consoleAppName}.azurewebsites.net'
// Same name formula as workbook.bicep, so the console can link to it.
var workbookResourceId = resourceId('Microsoft.Insights/workbooks', guid(resourceGroup().id, 'herald-augur-operations-workbook'))
var consoleTags = {
  product: 'augur'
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

resource augurStorageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: augurStorageName
}

resource augurBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: augurStorageAccount
  name: 'default'
}

resource augurDraftsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = {
  parent: augurBlobService
  name: 'augur-drafts'
}

resource augurQueueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' existing = {
  parent: augurStorageAccount
  name: 'default'
}

resource heraldEventsQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = {
  parent: augurQueueService
  name: 'herald-events'
}

resource candidatesQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = {
  parent: augurQueueService
  name: 'augur-monitoring-candidates'
}

// The Functions runtime parks messages it cannot process in "<queue>-poison".
// Creating them up front lets the console show failed messages instead of
// hiding them, and lets the read role be scoped to exactly these queues.
resource heraldEventsFailedQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: augurQueueService
  name: 'herald-events-poison'
}

resource candidatesFailedQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: augurQueueService
  name: 'augur-monitoring-candidates-poison'
}

resource augurApplicationInsightsComponent 'Microsoft.Insights/components@2020-02-02' existing = {
  name: augurApplicationInsightsName
}

resource heraldStorageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: heraldStorageName
}

resource heraldBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: heraldStorageAccount
  name: 'default'
}

resource heraldArchiveContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = {
  parent: heraldBlobService
  name: 'herald-archive'
}

resource consoleIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: consoleIdentityName
  location: location
  tags: consoleTags
}

module consoleStorage 'br/public:avm/res/storage/storage-account:0.8.3' = {
  name: 'console-runtime-storage'
  params: {
    name: consoleStorageName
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
        name: 'pep-console-blob-${suffix}'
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
  name: consoleStorageName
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

resource draftsReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurDraftsContainer.id, consoleIdentity.id, storageBlobDataReaderRoleId)
  scope: augurDraftsContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource heraldArchiveReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldArchiveContainer.id, consoleIdentity.id, storageBlobDataReaderRoleId)
  scope: heraldArchiveContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource heraldEventsReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldEventsQueue.id, consoleIdentity.id, storageQueueDataReaderRoleId)
  scope: heraldEventsQueue
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataReaderRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource candidatesReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(candidatesQueue.id, consoleIdentity.id, storageQueueDataReaderRoleId)
  scope: candidatesQueue
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataReaderRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource heraldEventsFailedReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldEventsFailedQueue.id, consoleIdentity.id, storageQueueDataReaderRoleId)
  scope: heraldEventsFailedQueue
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataReaderRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource candidatesFailedReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(candidatesFailedQueue.id, consoleIdentity.id, storageQueueDataReaderRoleId)
  scope: candidatesFailedQueue
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataReaderRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource heraldEventsSenderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldEventsQueue.id, consoleIdentity.id, storageQueueDataMessageSenderRoleId)
  scope: heraldEventsQueue
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataMessageSenderRoleId)
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource consoleTelemetryRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurApplicationInsightsComponent.id, consoleIdentity.id, monitoringMetricsPublisherRoleId)
  scope: augurApplicationInsightsComponent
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

module consoleFunction 'br/public:avm/res/web/site:0.15.1' = {
  name: 'Console-runtime-function'
  dependsOn: [
    consoleStorageBlobRole
    consoleTelemetryRole
    draftsReaderRole
    heraldArchiveReaderRole
    heraldEventsReaderRole
    candidatesReaderRole
    heraldEventsFailedReaderRole
    candidatesFailedReaderRole
    heraldEventsSenderRole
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
    appSettingsKeyValuePairs: {
      AzureWebJobsStorage__credential: 'managedidentity'
      AzureWebJobsStorage__clientId: consoleIdentity.properties.clientId
      AzureWebJobsStorage__blobServiceUri: consoleStorage.outputs.primaryBlobEndpoint
      APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${consoleIdentity.properties.clientId};Authorization=AAD'
      APPLICATIONINSIGHTS_CONNECTION_STRING: augurApplicationInsightsComponent.properties.ConnectionString
      Runtime__Product: 'Augur'
      Runtime__Worker: 'Console'
      Console__ManagedIdentityClientId: consoleIdentity.properties.clientId
      Console__AugurBlobServiceUri: 'https://${augurStorageName}.blob.${environment().suffixes.storage}/'
      Console__AugurQueueServiceUri: 'https://${augurStorageName}.queue.${environment().suffixes.storage}/'
      Console__HeraldBlobServiceUri: 'https://${heraldStorageName}.blob.${environment().suffixes.storage}/'
      Console__StateBlobServiceUri: consoleStorage.outputs.primaryBlobEndpoint
      Console__AllowedObjectIds: allowedObjectIds
      Console__WorkbookResourceId: workbookResourceId
      OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID: consoleIdentity.properties.clientId
    }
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
