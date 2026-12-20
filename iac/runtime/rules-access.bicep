// What the executor may do in the rules group, and nothing more: read, write
// and delete metric alert rules. It cannot create other resources, read
// secrets, or change access.
targetScope = 'resourceGroup'

param handsPrincipalId string

var metricAlertWriterRoleName = guid(resourceGroup().id, 'augur-metric-alert-writer')

resource metricAlertWriterRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: metricAlertWriterRoleName
  properties: {
    roleName: 'Augur metric alert writer (${resourceGroup().name})'
    description: 'Reads, creates, updates and deletes metric alert rules in this resource group. Nothing else.'
    type: 'CustomRole'
    permissions: [
      {
        actions: [
          'Microsoft.Insights/metricAlerts/read'
          'Microsoft.Insights/metricAlerts/write'
          'Microsoft.Insights/metricAlerts/delete'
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

resource handsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, handsPrincipalId, metricAlertWriterRoleName)
  properties: {
    roleDefinitionId: metricAlertWriterRole.id
    principalId: handsPrincipalId
    principalType: 'ServicePrincipal'
  }
}

output roleAssignmentIds array = [
  handsRole.id
]
