// Azure Monitor workbook that shows the deployed Herald and Augur runtime.
// It reads only workspace telemetry, Azure Resource Graph and Event Grid
// metrics with the viewer's own permissions; it grants nothing to any worker.
targetScope = 'resourceGroup'

param location string = resourceGroup().location

@description('Display name shown in Azure Monitor.')
param displayName string = 'Herald and Augur operations'

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var logAnalyticsName = 'log-monitoring-autopilot-${suffix}'
var eventGridSystemTopicName = 'egst-runtime-${suffix}'
var workbookTags = {
  product: 'monitoring-autopilot'
  environment: 'development'
  purpose: 'runtime'
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: logAnalyticsName
}

resource eventGridSystemTopic 'Microsoft.EventGrid/systemTopics@2025-02-15' existing = {
  name: eventGridSystemTopicName
}

var serializedWorkbook = replace(
  replace(loadTextContent('workbooks/operations.workbook.json'), '__WORKSPACE_ID__', logAnalytics.id),
  '__EVENT_GRID_TOPIC_ID__',
  eventGridSystemTopic.id
)

resource workbook 'Microsoft.Insights/workbooks@2023-06-01' = {
  name: guid(resourceGroup().id, 'herald-augur-operations-workbook')
  location: location
  kind: 'shared'
  tags: union(workbookTags, {
    'hidden-title': displayName
  })
  properties: {
    displayName: displayName
    serializedData: serializedWorkbook
    version: '1.0'
    sourceId: logAnalytics.id
    category: 'workbook'
  }
}

output workbookResourceId string = workbook.id
