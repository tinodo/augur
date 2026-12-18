targetScope = 'resourceGroup'

param location string = resourceGroup().location
param runtimeIdentityName string
param storageAccountName string
param functionAppName string
param appServicePlanName string
param applicationInsightsName string
param logAnalyticsName string
param virtualNetworkName string
param flexSubnetName string
param privateEndpointSubnetName string
param probeSubnetName string
param blobPrivateDnsZoneName string
param queuePrivateDnsZoneName string
param storageBlobDataOwnerRoleId string
param storageQueueDataContributorRoleId string
param monitoringMetricsPublisherRoleId string

var product = 'augur'
var queueName = 'flex-proof-invocations'
var deploymentStorageContainerName = 'app-package-augur-flex-proof'
var storageQueueServiceUri = 'https://${storageAccountName}.queue.${environment().suffixes.storage}/'
var blobPrivateEndpointName = 'pep-tinodo-augur-flex-blob-010'
var queuePrivateEndpointName = 'pep-tinodo-augur-flex-queue-010'
var tags = {
  product: product
  purpose: 'flex-proof'
}

resource runtimeIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: runtimeIdentityName
}

resource virtualNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  name: virtualNetworkName
}

resource blobPrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' existing = {
  name: blobPrivateDnsZoneName
}

resource queuePrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' existing = {
  name: queuePrivateDnsZoneName
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: logAnalyticsName
}

module applicationInsights 'br/public:avm/res/insights/component:0.6.0' = {
  name: 'augur-flex-proof-application-insights'
  params: {
    name: applicationInsightsName
    location: location
    workspaceResourceId: logAnalytics.id
    disableLocalAuth: true
    enableTelemetry: false
    tags: tags
  }
}

module storage 'br/public:avm/res/storage/storage-account:0.8.3' = {
  name: 'augur-flex-proof-storage'
  params: {
    name: storageAccountName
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
    privateEndpoints: [
      {
        name: blobPrivateEndpointName
        service: 'blob'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          blobPrivateDnsZone.id
        ]
      }
      {
        name: queuePrivateEndpointName
        service: 'queue'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          queuePrivateDnsZone.id
        ]
      }
    ]
    blobServices: {
      containers: [
        {
          name: deploymentStorageContainerName
        }
      ]
    }
    queueServices: {
      queues: [
        {
          name: queueName
        }
      ]
    }
    enableTelemetry: false
    tags: tags
  }
}

resource appServicePlan 'Microsoft.Web/serverfarms@2025-03-01' = {
  name: appServicePlanName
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

resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: storageAccountName
}

resource applicationInsightsComponent 'Microsoft.Insights/components@2020-02-02' existing = {
  name: applicationInsightsName
}

module functionApp 'br/public:avm/res/web/site:0.15.1' = {
  name: 'augur-flex-proof-function-app'
  dependsOn: [
    applicationInsights
    applicationInsightsRole
    storage
    storageBlobRole
    storageQueueRole
  ]
  params: {
    name: functionAppName
    location: location
    kind: 'functionapp,linux'
    serverFarmResourceId: appServicePlan.id
    virtualNetworkSubnetId: '${virtualNetwork.id}/subnets/${flexSubnetName}'
    managedIdentities: {
      userAssignedResourceIds: [
        runtimeIdentity.id
      ]
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.outputs.primaryBlobEndpoint}${deploymentStorageContainerName}'
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: runtimeIdentity.id
          }
        }
      }
      scaleAndConcurrency: {
        instanceMemoryMB: 512
        maximumInstanceCount: 1
      }
      runtime: {
        name: 'dotnet-isolated'
        version: '10.0'
      }
    }
    appSettingsKeyValuePairs: {
      AzureWebJobsStorage__credential: 'managedidentity'
      AzureWebJobsStorage__clientId: runtimeIdentity.properties.clientId
      AzureWebJobsStorage__blobServiceUri: storage.outputs.primaryBlobEndpoint
      AzureWebJobsStorage__queueServiceUri: storageQueueServiceUri
      APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${runtimeIdentity.properties.clientId};Authorization=AAD'
      APPLICATIONINSIGHTS_CONNECTION_STRING: applicationInsights.outputs.connectionString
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
    }
    enableTelemetry: false
    tags: tags
  }
}

resource storageBlobRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storageAccount.id, runtimeIdentity.id, storageBlobDataOwnerRoleId)
  scope: storageAccount
  dependsOn: [
    storage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwnerRoleId)
    principalId: runtimeIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource storageQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storageAccount.id, runtimeIdentity.id, storageQueueDataContributorRoleId)
  scope: storageAccount
  dependsOn: [
    storage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributorRoleId)
    principalId: runtimeIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource applicationInsightsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(applicationInsightsComponent.id, runtimeIdentity.id, monitoringMetricsPublisherRoleId)
  scope: applicationInsightsComponent
  dependsOn: [
    applicationInsights
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisherRoleId)
    principalId: runtimeIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

output functionAppName string = functionApp.outputs.name
output functionAppResourceId string = functionApp.outputs.resourceId
output storageResourceId string = storage.outputs.resourceId
output queueName string = queueName
output applicationInsightsResourceId string = applicationInsights.outputs.resourceId
output logAnalyticsResourceId string = logAnalytics.id
output virtualNetworkResourceId string = virtualNetwork.id
output probeSubnetResourceId string = '${virtualNetwork.id}/subnets/${probeSubnetName}'
