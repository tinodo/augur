targetScope = 'resourceGroup'

param location string = resourceGroup().location
param namePrefix string
param storageAccountName string

var workerNames = [
  'brain'
  'hands'
  'scope-controller'
  'librarian'
  'registrar'
]

module identities 'br/public:avm/res/managed-identity/user-assigned-identity:0.6.0' = [
  for workerName in workerNames: {
    name: '${namePrefix}-${workerName}-identity-proof'
    params: {
      name: '${namePrefix}-${workerName}-identity'
      location: location
      enableTelemetry: false
      tags: {
        product: 'augur'
        purpose: 'proof'
        worker: workerName
      }
    }
  }
]

module storage 'br/public:avm/res/storage/storage-account:0.33.4' = {
  name: '${namePrefix}-storage-proof'
  params: {
    name: storageAccountName
    location: location
    kind: 'StorageV2'
    skuName: 'Standard_LRS'
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    publicNetworkAccess: 'Enabled'
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    requireInfrastructureEncryption: true
    enableTelemetry: false
    tags: {
      product: 'augur'
      purpose: 'proof'
    }
  }
}

resource flexPlan 'Microsoft.Web/serverfarms@2025-03-01' = {
  name: '${namePrefix}-functions-plan'
  location: location
  kind: 'functionapp,linux'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
  tags: {
    product: 'augur'
    purpose: 'proof'
  }
}

module workers 'br/public:avm/res/web/site:0.24.1' = [
  for (workerName, index) in workerNames: {
    name: '${namePrefix}-${workerName}-proof'
    params: {
      name: '${namePrefix}-${workerName}'
      location: location
      kind: 'functionapp,linux'
      serverFarmResourceId: flexPlan.id
      managedIdentities: {
        userAssignedResourceIds: [
          identities[index].outputs.resourceId
        ]
      }
      httpsOnly: true
      clientAffinityEnabled: false
      storageAccountRequired: true
      siteConfig: {
        minTlsVersion: '1.2'
        ftpsState: 'FtpsOnly'
        http20Enabled: true
        alwaysOn: false
      }
      configs: [
        {
          name: 'appsettings'
          storageAccountResourceId: storage.outputs.resourceId
          storageAccountUseIdentityAuthentication: true
          properties: {
            FUNCTIONS_EXTENSION_VERSION: '~4'
            FUNCTIONS_WORKER_RUNTIME: 'dotnet-isolated'
          }
        }
      ]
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
      enableTelemetry: false
      tags: {
        product: 'augur'
        purpose: 'proof'
        worker: workerName
      }
    }
  }
]

output identityResourceIds array = [
  for (workerName, index) in workerNames: identities[index].outputs.resourceId
]
output storageResourceId string = storage.outputs.resourceId
output workerResourceIds array = [
  for (workerName, index) in workerNames: workers[index].outputs.resourceId
]
