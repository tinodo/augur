// Azure Monitor workbook for ONE product. It reads only that product's own
// Application Insights component (so Azure RBAC on the component decides who
// can see it, not the shared workspace), Azure Resource Graph and, for Herald,
// the Event Grid intake metrics, with the viewer's own permissions. It grants
// nothing to any worker.
targetScope = 'resourceGroup'

@allowed([
  'augur'
  'herald'
])
@description('The product whose workbook is deployed. Each product has its own.')
param product string

param location string = resourceGroup().location

var suffix = take(uniqueString(subscription().subscriptionId, resourceGroup().id, 'monitoring-autopilot-runtime'), 8)
var profiles = {
  augur: {
    displayName: 'Augur operations'
    seed: 'augur-operations-workbook'
    componentName: 'appi-augur-${suffix}'
  }
  herald: {
    displayName: 'Herald operations'
    seed: 'herald-operations-workbook'
    componentName: 'appi-herald-${suffix}'
  }
}
var profile = profiles[product]
var componentId = resourceId('Microsoft.Insights/components', profile.componentName)
var eventGridTopicId = resourceId('Microsoft.EventGrid/systemTopics', 'egst-runtime-${suffix}')
var workbookTemplate = product == 'herald'
  ? loadTextContent('workbooks/herald.workbook.json')
  : loadTextContent('workbooks/augur.workbook.json')
var serializedWorkbook = replace(
  replace(
    replace(workbookTemplate, '__COMPONENT_ID__', componentId),
    '__EVENT_GRID_TOPIC_ID__',
    eventGridTopicId
  ),
  '__RESOURCE_GROUP__',
  resourceGroup().name
)
var workbookTags = {
  product: product
  environment: 'development'
  purpose: 'runtime'
}

resource workbook 'Microsoft.Insights/workbooks@2023-06-01' = {
  name: guid(resourceGroup().id, profile.seed)
  location: location
  kind: 'shared'
  tags: union(workbookTags, {
    'hidden-title': profile.displayName
  })
  properties: {
    displayName: profile.displayName
    serializedData: serializedWorkbook
    version: '1.0'
    sourceId: componentId
    category: 'workbook'
  }
}

output workbookResourceId string = workbook.id
