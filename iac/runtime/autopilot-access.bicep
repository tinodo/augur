// Who may reach what for the monitoring apply path. Every grant here is as
// narrow as the thing it enables: one queue, one model, or a read of the
// resources Augur is allowed to watch. Applied by the owner after main.bicep.
targetScope = 'resourceGroup'

param cognitiveServicesOpenAiUserRoleId string
param readerRoleId string
param storageQueueDataContributorRoleId string
param storageBlobDataReaderRoleId string
param storageBlobDataContributorRoleId string

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var augurStorageName = 'staugur${suffix}'
var consoleStorageName = 'stconsole${suffix}'
var augurIdentityName = 'id-augur-runtime-${suffix}'
var handsIdentityName = 'id-augur-hands-${suffix}'
var aiAccountName = 'aif-augur-${suffix}'

resource augurIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: augurIdentityName
}

resource handsIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: handsIdentityName
}

resource aiAccount 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: aiAccountName
}

resource augurStorage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: augurStorageName
}

resource augurQueueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' existing = {
  parent: augurStorage
  name: 'default'
}

// The owner's decisions live in the console's own storage, where only the
// console can write them. These containers are created when the console's
// approval feature is turned on.
resource consoleStorage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: consoleStorageName
}

resource consoleBlobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: consoleStorage
  name: 'default'
}

resource requestsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = {
  parent: consoleBlobService
  name: 'augur-requests'
}

resource scopesContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = {
  parent: consoleBlobService
  name: 'augur-scopes'
}

resource approvalsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = {
  parent: consoleBlobService
  name: 'augur-approvals'
}

resource outcomesContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' existing = {
  parent: consoleBlobService
  name: 'augur-outcomes'
}

resource approvedOperationsQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = {
  parent: augurQueueService
  name: 'augur-approved-operations'
}

resource approvedOperationsPoisonQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' existing = {
  parent: augurQueueService
  name: 'augur-approved-operations-poison'
}

// Brain asks the model about a resource type, and nothing else.
resource brainModelRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(aiAccount.id, augurIdentity.id, cognitiveServicesOpenAiUserRoleId)
  scope: aiAccount
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', cognitiveServicesOpenAiUserRoleId)
    principalId: augurIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Reading is all Brain needs from the watched resources: their metric
// catalog, their metric history and the list of what exists.
resource brainReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, augurIdentity.id, readerRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', readerRoleId)
    principalId: augurIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Hands has to read a resource to confirm it is gone before it deletes that
// resource's rule, and Azure requires read access to the resource a metric
// alert watches before it accepts the rule.
resource handsReaderRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, handsIdentity.id, readerRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', readerRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Hands listens to exactly one queue, and the Functions host moves a message
// it cannot process to that queue's poison twin. Each role covers one queue,
// not the account.
resource handsOperationsQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(approvedOperationsQueue.id, handsIdentity.id, storageQueueDataContributorRoleId)
  scope: approvedOperationsQueue
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributorRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource handsOperationsPoisonQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(approvedOperationsPoisonQueue.id, handsIdentity.id, storageQueueDataContributorRoleId)
  scope: approvedOperationsPoisonQueue
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributorRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Hands reads the request, the scope and the approval for each change the
// owner approved, and nothing else in the console's storage...
resource handsRequestsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(requestsContainer.id, handsIdentity.id, storageBlobDataReaderRoleId)
  scope: requestsContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource handsScopesRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(scopesContainer.id, handsIdentity.id, storageBlobDataReaderRoleId)
  scope: scopesContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource handsApprovalsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(approvalsContainer.id, handsIdentity.id, storageBlobDataReaderRoleId)
  scope: approvalsContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ...and writes what it did to one container, which the console reads back.
resource handsOutcomesRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(outcomesContainer.id, handsIdentity.id, storageBlobDataContributorRoleId)
  scope: outcomesContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: handsIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Brain reads what the executor recorded, to know which resources already
// have a rule. It can read nothing else there and write nothing.
resource brainOutcomesRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(outcomesContainer.id, augurIdentity.id, storageBlobDataReaderRoleId)
  scope: outcomesContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
    principalId: augurIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

output handsIdentityPrincipalId string = handsIdentity.properties.principalId
output roleAssignmentIds array = [
  brainModelRole.id
  brainReaderRole.id
  handsReaderRole.id
  handsOperationsQueueRole.id
  handsOperationsPoisonQueueRole.id
  handsRequestsRole.id
  handsScopesRole.id
  handsApprovalsRole.id
  handsOutcomesRole.id
  brainOutcomesRole.id
]
