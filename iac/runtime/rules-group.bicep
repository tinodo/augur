// The one resource group that holds every alert rule Augur creates, and the
// single narrow right the executor needs there. The group is never deleted by
// the system: removing it is the owner's decision.
targetScope = 'subscription'

param location string = 'eastus2'

@description('The runtime resource group, which holds the executor identity.')
param runtimeResourceGroupName string

@description('The 8-character suffix every runtime resource carries.')
param suffix string

var rulesResourceGroupName = 'rg-augur-rules-${suffix}'
var handsIdentityName = 'id-augur-hands-${suffix}'
var rulesTags = {
  product: 'augur'
  environment: 'development'
  purpose: 'managed-alert-rules'
}

resource rulesGroup 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: rulesResourceGroupName
  location: location
  tags: rulesTags
}

resource handsIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: handsIdentityName
  scope: resourceGroup(runtimeResourceGroupName)
}

module rulesAccess 'rules-access.bicep' = {
  name: 'augur-rules-access'
  scope: rulesGroup
  params: {
    handsPrincipalId: handsIdentity.properties.principalId
  }
}

output rulesResourceGroupName string = rulesGroup.name
output rulesResourceGroupId string = rulesGroup.id
output roleAssignmentIds array = rulesAccess.outputs.roleAssignmentIds
