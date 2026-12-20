// Integrated Herald and Augur development runtime.
targetScope = 'resourceGroup'

param location string = resourceGroup().location
param storageBlobDataOwnerRoleId string
param storageQueueDataContributorRoleId string
param storageQueueDataMessageSenderRoleId string
param storageTableDataContributorRoleId string
param monitoringMetricsPublisherRoleId string

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var heraldStorageName = 'stherald${suffix}'
var augurStorageName = 'staugur${suffix}'
// Hands runs with the right to write alert rules, so the code it runs is kept
// where no other Augur worker can write it: its own blob-only storage account,
// reachable only by Hands' own identity.
var handsPackageStorageName = 'sthandspkg${suffix}'
var handsPackageContainerName = 'deploy-hands'
var heraldIdentityName = 'id-herald-runtime-${suffix}'
var augurIdentityName = 'id-augur-runtime-${suffix}'
var handsIdentityName = 'id-augur-hands-${suffix}'
var aiAccountName = 'aif-augur-${suffix}'
var aiDeploymentName = 'gpt-6-luna'
var rulesResourceGroupName = 'rg-augur-rules-${suffix}'
var logAnalyticsName = 'log-monitoring-autopilot-${suffix}'
var heraldApplicationInsightsName = 'appi-herald-${suffix}'
var augurApplicationInsightsName = 'appi-augur-${suffix}'
var virtualNetworkName = 'vnet-monitoring-runtime-${suffix}'
var networkSecurityGroupName = 'nsg-monitoring-runtime-${suffix}'
var flexSubnetName = 'snet-flex-runtime'
var privateEndpointSubnetName = 'snet-private-endpoints'
var blobPrivateDnsZoneName = 'privatelink.blob.${environment().suffixes.storage}'
var queuePrivateDnsZoneName = 'privatelink.queue.${environment().suffixes.storage}'
var tablePrivateDnsZoneName = 'privatelink.table.${environment().suffixes.storage}'
var dnsLinkName = 'lnk-${virtualNetworkName}'
var heraldQueueEndpoint = 'https://${heraldStorageName}.queue.${environment().suffixes.storage}/'
var augurQueueEndpoint = 'https://${augurStorageName}.queue.${environment().suffixes.storage}/'
var heraldTableEndpoint = 'https://${heraldStorageName}.table.${environment().suffixes.storage}/'
var augurTableEndpoint = 'https://${augurStorageName}.table.${environment().suffixes.storage}/'
var aiEndpoint = 'https://${aiAccountName}.cognitiveservices.azure.com/'
var rulesResourceGroupId = subscriptionResourceId('Microsoft.Resources/resourceGroups', rulesResourceGroupName)
// The decisions the owner makes live in the console's own storage, so only the console can write them.
var consoleBlobEndpoint = 'https://stconsole${suffix}.blob.${environment().suffixes.storage}/'
var deploymentContainers = [
  'deploy-feed-controller'
  'deploy-sanitizer'
  'deploy-archive'
  'deploy-brain'
  'deploy-scope-controller'
  'deploy-librarian'
  'deploy-registrar'
]
var runtimeContainers = [
  'herald-archive'
  'herald-registry'
  'herald-state'
  'augur-drafts'
  'augur-scopes'
  'augur-evidence'
  'augur-approvals'
  'augur-knowledge'
  'augur-proposals'
]
var heraldContainers = concat(take(deploymentContainers, 3), take(runtimeContainers, 3))
var augurContainers = concat(skip(deploymentContainers, 3), skip(runtimeContainers, 3))
var heraldApps = [
  {
    name: 'func-herald-feed-${suffix}'
    worker: 'FeedController'
    container: 'deploy-feed-controller'
    plan: 'asp-herald-feed-${suffix}'
  }
  {
    name: 'func-herald-sanitize-${suffix}'
    worker: 'Sanitizer'
    container: 'deploy-sanitizer'
    plan: 'asp-herald-runtime-${suffix}'
  }
  {
    name: 'func-herald-archive-${suffix}'
    worker: 'Archive'
    container: 'deploy-archive'
    plan: 'asp-herald-archive-${suffix}'
  }
]
var augurApps = [
  {
    name: 'func-augur-brain-${suffix}'
    worker: 'Brain'
    container: 'deploy-brain'
    plan: 'asp-augur-brain-${suffix}'
  }
  {
    name: 'func-augur-hands-${suffix}'
    worker: 'Hands'
    container: handsPackageContainerName
    plan: 'asp-augur-runtime-${suffix}'
  }
  {
    name: 'func-augur-scope-${suffix}'
    worker: 'ScopeController'
    container: 'deploy-scope-controller'
    plan: 'asp-augur-scope-${suffix}'
  }
  {
    name: 'func-augur-librarian-${suffix}'
    worker: 'Librarian'
    container: 'deploy-librarian'
    plan: 'asp-augur-librarian-${suffix}'
  }
  {
    name: 'func-augur-registrar-${suffix}'
    worker: 'Registrar'
    container: 'deploy-registrar'
    plan: 'asp-augur-registrar-${suffix}'
  }
]
var commonTags = {
  product: 'monitoring-autopilot'
  environment: 'development'
  purpose: 'runtime'
}

resource networkSecurityGroup 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: networkSecurityGroupName
  location: location
  properties: {
    securityRules: []
  }
  tags: commonTags
}

resource virtualNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: virtualNetworkName
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.220.0.0/16'
      ]
    }
    subnets: [
      {
        name: flexSubnetName
        properties: {
          addressPrefix: '10.220.1.0/24'
          networkSecurityGroup: {
            id: networkSecurityGroup.id
          }
          delegations: [
            {
              name: 'delegation'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
      {
        name: privateEndpointSubnetName
        properties: {
          addressPrefix: '10.220.2.0/24'
          networkSecurityGroup: {
            id: networkSecurityGroup.id
          }
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
  tags: commonTags
}

resource blobPrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: blobPrivateDnsZoneName
  location: 'global'
  properties: {}
  tags: commonTags
}

resource queuePrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: queuePrivateDnsZoneName
  location: 'global'
  properties: {}
  tags: commonTags
}

resource tablePrivateDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: tablePrivateDnsZoneName
  location: 'global'
  properties: {}
  tags: commonTags
}

resource blobDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: blobPrivateDnsZone
  name: dnsLinkName
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: virtualNetwork.id
    }
  }
}

resource queueDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: queuePrivateDnsZone
  name: dnsLinkName
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: virtualNetwork.id
    }
  }
}

resource tableDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: tablePrivateDnsZone
  name: dnsLinkName
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: virtualNetwork.id
    }
  }
}

resource heraldIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: heraldIdentityName
  location: location
  tags: union(commonTags, {
    product: 'herald'
  })
}

resource augurIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: augurIdentityName
  location: location
  tags: union(commonTags, {
    product: 'augur'
  })
}

// Only Hands signs in as this identity, and only to write alert rules in the
// rules group and to read the owner's decisions. The shared identity above
// never gets either right.
resource handsIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: handsIdentityName
  location: location
  tags: union(commonTags, {
    product: 'augur'
    worker: 'Hands'
  })
}

// The model that drafts what to watch. It sees only a resource type and the
// metric names Azure publishes for it, answers through Microsoft Entra only,
// and is limited to a small daily number of calls by Brain.
resource aiAccount 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: aiAccountName
  location: location
  kind: 'AIServices'
  sku: {
    name: 'S0'
  }
  properties: {
    customSubDomainName: aiAccountName
    publicNetworkAccess: 'Enabled'
    disableLocalAuth: true
  }
  tags: union(commonTags, {
    product: 'augur'
  })
}

resource aiDeployment 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: aiAccount
  name: aiDeploymentName
  sku: {
    name: 'GlobalStandard'
    capacity: 20
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: aiDeploymentName
      version: '2026-09-22'
    }
    versionUpgradeOption: 'NoAutoUpgrade'
    raiPolicyName: 'Microsoft.DefaultV2'
  }
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logAnalyticsName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
    workspaceCapping: {
      dailyQuotaGb: json('0.5')
    }
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
    features: {
      disableLocalAuth: true
    }
  }
  tags: commonTags
}

module heraldApplicationInsights 'br/public:avm/res/insights/component:0.6.0' = {
  name: 'herald-application-insights'
  params: {
    name: heraldApplicationInsightsName
    location: location
    workspaceResourceId: logAnalytics.id
    disableLocalAuth: true
    enableTelemetry: false
    tags: union(commonTags, {
      product: 'herald'
    })
  }
}

module augurApplicationInsights 'br/public:avm/res/insights/component:0.6.0' = {
  name: 'augur-application-insights'
  params: {
    name: augurApplicationInsightsName
    location: location
    workspaceResourceId: logAnalytics.id
    disableLocalAuth: true
    enableTelemetry: false
    tags: union(commonTags, {
      product: 'augur'
    })
  }
}

module heraldStorage 'br/public:avm/res/storage/storage-account:0.8.3' = {
  name: 'herald-runtime-storage'
  params: {
    name: heraldStorageName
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
        name: 'pep-herald-blob-${suffix}'
        service: 'blob'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          blobPrivateDnsZone.id
        ]
      }
      {
        name: 'pep-herald-queue-${suffix}'
        service: 'queue'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          queuePrivateDnsZone.id
        ]
      }
      {
        name: 'pep-herald-table-${suffix}'
        service: 'table'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          tablePrivateDnsZone.id
        ]
      }
    ]
    blobServices: {
      containers: [
        for containerName in heraldContainers: {
          name: containerName
        }
      ]
    }
    queueServices: {
      queues: [
        {
          name: 'raw-events'
        }
        {
          name: 'herald-ingest'
        }
        {
          name: 'herald-canonical'
        }
      ]
    }
    enableTelemetry: false
    tags: union(commonTags, {
      product: 'herald'
    })
  }
}

module augurStorage 'br/public:avm/res/storage/storage-account:0.8.3' = {
  name: 'augur-runtime-storage'
  params: {
    name: augurStorageName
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
        name: 'pep-augur-blob-${suffix}'
        service: 'blob'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          blobPrivateDnsZone.id
        ]
      }
      {
        name: 'pep-augur-queue-${suffix}'
        service: 'queue'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          queuePrivateDnsZone.id
        ]
      }
      {
        name: 'pep-augur-table-${suffix}'
        service: 'table'
        subnetResourceId: '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
        privateDnsZoneGroupName: 'default'
        privateDnsZoneResourceIds: [
          tablePrivateDnsZone.id
        ]
      }
    ]
    blobServices: {
      containers: [
        for containerName in augurContainers: {
          name: containerName
        }
      ]
    }
    queueServices: {
      queues: [
        {
          name: 'herald-events'
        }
        {
          name: 'augur-monitoring-candidates'
        }
        {
          name: 'augur-approved-operations'
        }
        {
          name: 'augur-approved-operations-poison'
        }
        {
          name: 'augur-assessments'
        }
        {
          name: 'augur-assessments-poison'
        }
        {
          name: 'augur-reconcile'
        }
        {
          name: 'augur-reconcile-poison'
        }
        {
          name: 'augur-notifier-requests'
        }
        {
          name: 'augur-notifier-requests-poison'
        }
      ]
    }
    enableTelemetry: false
    tags: union(commonTags, {
      product: 'augur'
    })
  }
}

module handsPackageStorage 'br/public:avm/res/storage/storage-account:0.8.3' = {
  name: 'hands-package-storage'
  params: {
    name: handsPackageStorageName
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
        name: 'pep-augur-handspkg-blob-${suffix}'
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
          name: handsPackageContainerName
        }
      ]
    }
    enableTelemetry: false
    tags: union(commonTags, {
      product: 'augur'
      worker: 'Hands'
    })
  }
}

resource heraldPlans 'Microsoft.Web/serverfarms@2025-03-01' = [
  for app in heraldApps: {
    name: app.plan
    location: location
    kind: 'functionapp,linux'
    sku: {
      name: 'FC1'
      tier: 'FlexConsumption'
    }
    properties: {
      reserved: true
    }
    tags: union(commonTags, {
      product: 'herald'
      worker: app.worker
    })
  }
]

resource augurPlans 'Microsoft.Web/serverfarms@2025-03-01' = [
  for app in augurApps: {
    name: app.plan
    location: location
    kind: 'functionapp,linux'
    sku: {
      name: 'FC1'
      tier: 'FlexConsumption'
    }
    properties: {
      reserved: true
    }
    tags: union(commonTags, {
      product: 'augur'
      worker: app.worker
    })
  }
]

resource heraldStorageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: heraldStorageName
}

resource augurStorageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: augurStorageName
}

resource heraldApplicationInsightsComponent 'Microsoft.Insights/components@2020-02-02' existing = {
  name: heraldApplicationInsightsName
}

resource augurApplicationInsightsComponent 'Microsoft.Insights/components@2020-02-02' existing = {
  name: augurApplicationInsightsName
}

resource heraldStorageBlobRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldStorageAccount.id, heraldIdentity.id, storageBlobDataOwnerRoleId)
  scope: heraldStorageAccount
  dependsOn: [
    heraldStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwnerRoleId)
    principalId: heraldIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource heraldStorageQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldStorageAccount.id, heraldIdentity.id, storageQueueDataContributorRoleId)
  scope: heraldStorageAccount
  dependsOn: [
    heraldStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributorRoleId)
    principalId: heraldIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource heraldStorageTableRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldStorageAccount.id, heraldIdentity.id, storageTableDataContributorRoleId)
  scope: heraldStorageAccount
  dependsOn: [
    heraldStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageTableDataContributorRoleId)
    principalId: heraldIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource augurStorageBlobRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurStorageAccount.id, augurIdentity.id, storageBlobDataOwnerRoleId)
  scope: augurStorageAccount
  dependsOn: [
    augurStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwnerRoleId)
    principalId: augurIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource augurStorageQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurStorageAccount.id, augurIdentity.id, storageQueueDataContributorRoleId)
  scope: augurStorageAccount
  dependsOn: [
    augurStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributorRoleId)
    principalId: augurIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource augurStorageTableRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurStorageAccount.id, augurIdentity.id, storageTableDataContributorRoleId)
  scope: augurStorageAccount
  dependsOn: [
    augurStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageTableDataContributorRoleId)
    principalId: augurIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource handsPackageStorageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: handsPackageStorageName
}

resource handsPackageBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: handsPackageStorageAccount
  name: 'default'
}

resource handsPackageContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = {
  parent: handsPackageBlobService
  name: handsPackageContainerName
}

// The one identity that can read and write Hands' code. The shared worker
// identity has no role on this account, so another worker cannot replace it.
resource handsPackageRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(handsPackageContainer.id, handsIdentity.id, storageBlobDataOwnerRoleId)
  scope: handsPackageContainer
  dependsOn: [
    handsPackageStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwnerRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource augurQueueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' existing = {
  parent: augurStorageAccount
  name: 'default'
}

resource augurInboundQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = {
  parent: augurQueueService
  name: 'herald-events'
}

// Herald delivers into exactly one Augur queue. A role on the whole account
// would also let it write to Augur's other queues, including the candidates
// queue that sits behind Brain.
resource heraldToAugurQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurInboundQueue.id, heraldIdentity.id, storageQueueDataMessageSenderRoleId)
  scope: augurInboundQueue
  dependsOn: [
    augurStorage
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataMessageSenderRoleId)
    principalId: heraldIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource heraldApplicationInsightsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(heraldApplicationInsightsComponent.id, heraldIdentity.id, monitoringMetricsPublisherRoleId)
  scope: heraldApplicationInsightsComponent
  dependsOn: [
    heraldApplicationInsights
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisherRoleId)
    principalId: heraldIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource augurApplicationInsightsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(augurApplicationInsightsComponent.id, augurIdentity.id, monitoringMetricsPublisherRoleId)
  scope: augurApplicationInsightsComponent
  dependsOn: [
    augurApplicationInsights
  ]
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisherRoleId)
    principalId: augurIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

module heraldFunctions 'br/public:avm/res/web/site:0.15.1' = [
  for (app, index) in heraldApps: {
    name: '${app.worker}-runtime-function'
    dependsOn: [
      heraldStorageBlobRole
      heraldStorageQueueRole
      heraldStorageTableRole
      heraldToAugurQueueRole
      heraldApplicationInsightsRole
    ]
    params: {
      name: app.name
      location: location
      kind: 'functionapp,linux'
      serverFarmResourceId: heraldPlans[index].id
      virtualNetworkSubnetId: '${virtualNetwork.id}/subnets/${flexSubnetName}'
      managedIdentities: {
        userAssignedResourceIds: [
          heraldIdentity.id
        ]
      }
      functionAppConfig: {
        deployment: {
          storage: {
            type: 'blobContainer'
            value: '${heraldStorage.outputs.primaryBlobEndpoint}${app.container}'
            authentication: {
              type: 'UserAssignedIdentity'
              userAssignedIdentityResourceId: heraldIdentity.id
            }
          }
        }
        scaleAndConcurrency: {
          instanceMemoryMB: 512
          maximumInstanceCount: 10
        }
        runtime: {
          name: 'dotnet-isolated'
          version: '10.0'
        }
      }
      appSettingsKeyValuePairs: {
        AzureWebJobsStorage__credential: 'managedidentity'
        AzureWebJobsStorage__clientId: heraldIdentity.properties.clientId
        AzureWebJobsStorage__blobServiceUri: heraldStorage.outputs.primaryBlobEndpoint
        AzureWebJobsStorage__queueServiceUri: heraldQueueEndpoint
        AzureWebJobsStorage__tableServiceUri: heraldTableEndpoint
        APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${heraldIdentity.properties.clientId};Authorization=AAD'
        APPLICATIONINSIGHTS_CONNECTION_STRING: heraldApplicationInsights.outputs.connectionString
        Runtime__Product: 'Herald'
        Runtime__Worker: app.worker
        Herald__BlobServiceUri: heraldStorage.outputs.primaryBlobEndpoint
        Herald__ArchiveContainer: 'herald-archive'
        Herald__RegistryContainer: 'herald-registry'
        Herald__ManagedIdentityClientId: heraldIdentity.properties.clientId
        Herald__StorageDnsSuffix: environment().suffixes.storage
        Herald__MaximumReplayEvents: '1024'
        AugurStorage__credential: 'managedidentity'
        AugurStorage__clientId: heraldIdentity.properties.clientId
        AugurStorage__queueServiceUri: augurQueueEndpoint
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
        ipSecurityRestrictionsDefaultAction: app.worker == 'FeedController' ? 'Deny' : 'Allow'
        ipSecurityRestrictions: app.worker == 'FeedController' ? [
          {
            action: 'Allow'
            ipAddress: 'AzureEventGrid'
            name: 'Allow Azure Event Grid'
            priority: 100
            tag: 'ServiceTag'
          }
        ] : []
        minTlsVersion: '1.2'
        ftpsState: 'Disabled'
        http20Enabled: true
        scmIpSecurityRestrictionsUseMain: false
      }
      enableTelemetry: false
      tags: union(commonTags, {
        product: 'herald'
        worker: app.worker
      })
    }
  }
]

// Settings every Augur worker gets. The ones below it belong to one worker
// each, so a worker is never handed a setting for something it does not do.
var augurAppSettings = {
  AzureWebJobsStorage__credential: 'managedidentity'
  AzureWebJobsStorage__clientId: augurIdentity.properties.clientId
  AzureWebJobsStorage__blobServiceUri: augurStorage.outputs.primaryBlobEndpoint
  AzureWebJobsStorage__queueServiceUri: augurQueueEndpoint
  AzureWebJobsStorage__tableServiceUri: augurTableEndpoint
  APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${augurIdentity.properties.clientId};Authorization=AAD'
  APPLICATIONINSIGHTS_CONNECTION_STRING: augurApplicationInsights.outputs.connectionString
  Runtime__Product: 'Augur'
  AugurState__BlobServiceUri: augurStorage.outputs.primaryBlobEndpoint
  AugurIdentity__ClientId: augurIdentity.properties.clientId
  AugurStorage__credential: 'managedidentity'
  AugurStorage__clientId: augurIdentity.properties.clientId
  AugurStorage__queueServiceUri: augurQueueEndpoint
  HeraldQueue__credential: 'managedidentity'
  HeraldQueue__clientId: augurIdentity.properties.clientId
  HeraldQueue__queueServiceUri: augurQueueEndpoint
}

// Brain looks at resources and drafts proposals. It reads Azure and calls the
// model; it can write nothing the executor trusts.
var brainAppSettings = {
  Brain__ArmEndpoint: environment().resourceManager
  Brain__ArmScope: '${environment().resourceManager}/.default'
  Brain__ModelEndpoint: aiEndpoint
  Brain__ModelScope: 'https://cognitiveservices.azure.com/.default'
  Brain__ModelDeployment: aiDeploymentName
  Brain__ModelApiVersion: '2025-04-01-preview'
  Brain__ModelCallsPerDay: '60'
  Brain__EnrolledResourceGroupIds: resourceGroup().id
  Brain__RulesResourceGroupId: rulesResourceGroupId
  Brain__DecisionsBlobServiceUri: consoleBlobEndpoint
  Brain__ProposalHours: '24'
}

// Hands carries out what the owner approved. It signs in as its own identity,
// reads the decisions from the console's storage, and writes alert rules only
// into the rules group.
var handsAppSettings = {
  Hands__ExecutionEnabled: 'true'
  Hands__RulesResourceGroupId: rulesResourceGroupId
  Hands__EnrolledResourceGroupIds: resourceGroup().id
  HandsIdentity__ClientId: handsIdentity.properties.clientId
  HandsDecisions__BlobServiceUri: consoleBlobEndpoint
  HandsQueue__credential: 'managedidentity'
  HandsQueue__clientId: handsIdentity.properties.clientId
  HandsQueue__queueServiceUri: augurQueueEndpoint
}

module augurFunctions 'br/public:avm/res/web/site:0.15.1' = [
  for (app, index) in augurApps: {
    name: '${app.worker}-runtime-function'
    dependsOn: [
      augurStorageBlobRole
      augurStorageQueueRole
      augurStorageTableRole
      augurApplicationInsightsRole
      handsPackageRole
    ]
    params: {
      name: app.name
      location: location
      kind: 'functionapp,linux'
      serverFarmResourceId: augurPlans[index].id
      virtualNetworkSubnetId: '${virtualNetwork.id}/subnets/${flexSubnetName}'
      managedIdentities: {
        userAssignedResourceIds: app.worker == 'Hands' ? [
          augurIdentity.id
          handsIdentity.id
        ] : [
          augurIdentity.id
        ]
      }
      functionAppConfig: {
        deployment: {
          storage: {
            type: 'blobContainer'
            value: app.worker == 'Hands'
              ? '${handsPackageStorage.outputs.primaryBlobEndpoint}${handsPackageContainerName}'
              : '${augurStorage.outputs.primaryBlobEndpoint}${app.container}'
            authentication: {
              type: 'UserAssignedIdentity'
              userAssignedIdentityResourceId: app.worker == 'Hands' ? handsIdentity.id : augurIdentity.id
            }
          }
        }
        scaleAndConcurrency: {
          instanceMemoryMB: 512
          maximumInstanceCount: 10
        }
        runtime: {
          name: 'dotnet-isolated'
          version: '10.0'
        }
      }
      appSettingsKeyValuePairs: union(
        augurAppSettings,
        {
          Runtime__Worker: app.worker
        },
        app.worker == 'Brain' ? brainAppSettings : {},
        app.worker == 'Hands' ? handsAppSettings : {}
      )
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
      tags: union(commonTags, {
        product: 'augur'
        worker: app.worker
      })
    }
  }
]

resource resourceGroupTopic 'Microsoft.EventGrid/systemTopics@2025-02-15' = {
  name: 'egst-runtime-${suffix}'
  location: 'global'
  identity: {
    type: 'None'
  }
  properties: {
    source: resourceGroup().id
    topicType: 'Microsoft.Resources.ResourceGroups'
  }
  tags: commonTags
}

output heraldStorageAccountName string = heraldStorageName
output augurStorageAccountName string = augurStorageName
output handsPackageStorageAccountName string = handsPackageStorageName
output heraldFunctionApps array = [for app in heraldApps: app.name]
output augurFunctionApps array = [for app in augurApps: app.name]
output heraldIdentityResourceId string = heraldIdentity.id
output augurIdentityResourceId string = augurIdentity.id
output handsIdentityResourceId string = handsIdentity.id
output aiAccountName string = aiAccount.name
output rulesResourceGroupName string = rulesResourceGroupName
output logAnalyticsResourceId string = logAnalytics.id
output resourceGroupTopicName string = resourceGroupTopic.name
output virtualNetworkResourceId string = virtualNetwork.id
output flexSubnetResourceId string = '${virtualNetwork.id}/subnets/${flexSubnetName}'
output privateEndpointSubnetResourceId string = '${virtualNetwork.id}/subnets/${privateEndpointSubnetName}'
