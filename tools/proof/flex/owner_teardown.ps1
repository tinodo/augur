[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern("^[0-9a-fA-F-]{36}$")]
    [string]$SubscriptionId
)

$ErrorActionPreference = "Stop"
$ResourceGroup = "rg-monitoring-autopilot-proof"
$IdentityName = "uami-tinodo-augur-flex-proof-010"
$RuntimeIdentityName = "uami-tinodo-augur-flex-runtime-010"
$Repository = "tinodo/augur"

az account set --subscription $SubscriptionId
$Account = az account show --output json | ConvertFrom-Json
if ($Account.id -ne $SubscriptionId) {
    throw "The selected subscription does not match the requested subscription."
}
$OidcConfiguration = gh api `
    "repos/$Repository/actions/oidc/customization/sub" | ConvertFrom-Json
if (
    $OidcConfiguration.use_default -ne $true -or
    $OidcConfiguration.use_immutable_subject -ne $true -or
    [string]::IsNullOrWhiteSpace($OidcConfiguration.sub_claim_prefix)
) {
    throw "The Augur GitHub Actions OIDC subject is not immutable."
}
$ExpectedSubject = `
    "$($OidcConfiguration.sub_claim_prefix):environment:deploy"

$Group = az group show `
    --name $ResourceGroup `
    --output json | ConvertFrom-Json
if (
    $Group.location -ne "eastus2" -or
    $Group.tags.product -ne "monitoring-autopilot" -or
    $Group.tags.purpose -ne "flex-proof"
) {
    throw "The proof resource group ownership or location does not match."
}
$Inventory = @(az resource list `
    --resource-group $ResourceGroup `
    --output json | ConvertFrom-Json)
$OwnedProofNames = @(
    "tinodo-augur-flex-proof-010-1044bc",
    "asp-tinodo-augur-proof-010",
    "appi-tinodo-augur-proof-010",
    "stinodoaugurp0101044bc",
    "pep-tinodo-augur-flex-blob-010",
    "pep-tinodo-augur-flex-queue-010",
    "aci-tinodo-augur-flex-probe-010"
)
if ($Inventory.name | Where-Object { $_ -in $OwnedProofNames }) {
    throw "The Augur teardown preflight found owned proof resources; run exact cleanup first."
}

$Identity = az identity list `
    --resource-group $ResourceGroup `
    --query "[?name=='$IdentityName'] | [0]" `
    --output json | ConvertFrom-Json
if ($Identity -and (
    $Identity.tags.product -ne "augur" -or
    $Identity.tags.purpose -ne "flex-proof" -or
    $Identity.tags.role -ne "deployment"
)) {
    throw "The Augur identity is not owned by the exact proof."
}
$RuntimeIdentity = az identity list `
    --resource-group $ResourceGroup `
    --query "[?name=='$RuntimeIdentityName'] | [0]" `
    --output json | ConvertFrom-Json
if ($RuntimeIdentity -and (
    $RuntimeIdentity.tags.product -ne "augur" -or
    $RuntimeIdentity.tags.purpose -ne "flex-proof" -or
    $RuntimeIdentity.tags.role -ne "runtime"
)) {
    throw "The Augur runtime identity is not owned by the exact proof."
}
$GroupId = az group show `
    --name $ResourceGroup `
    --query id `
    --output tsv
$Credentials = @()
$Assignments = @()
if ($Identity) {
    $Credentials = @(az identity federated-credential list `
        --identity-name $IdentityName `
        --resource-group $ResourceGroup `
        --output json | ConvertFrom-Json)
    if (
        $Credentials.Count -gt 1 -or
        $Credentials.Count -eq 1 -and (
            $Credentials[0].name -ne "github-deploy" -or
            $Credentials[0].subject -ne $ExpectedSubject -or
            $Credentials[0].issuer -ne "https://token.actions.githubusercontent.com" -or
            @($Credentials[0].audiences).Count -ne 1 -or
            $Credentials[0].audiences[0] -ne "api://AzureADTokenExchange"
        )
    ) {
        throw "The Augur deployment identity has an unexpected federated credential."
    }
    $Assignments = @(az role assignment list `
        --assignee-object-id $Identity.principalId `
        --all `
        --include-inherited `
        --output json | ConvertFrom-Json)
    $UnexpectedAssignments = @(
        $Assignments | Where-Object {
            $_.scope -ne $GroupId -or
            $_.roleDefinitionName -notin @(
                "Contributor",
                "Role Based Access Control Administrator",
                "Storage Queue Data Message Sender"
            )
        }
    )
    if (
        $UnexpectedAssignments.Count -ne 0 -or
        @($Assignments | Where-Object {
            $_.roleDefinitionName -eq "Contributor"
        }).Count -gt 1 -or
        @($Assignments | Where-Object {
            $_.roleDefinitionName -eq "Role Based Access Control Administrator"
        }).Count -gt 1
    ) {
        throw "The Augur teardown found unexpected direct role assignments."
    }
}
if ($RuntimeIdentity) {
    $RuntimeCredentials = @(az identity federated-credential list `
        --identity-name $RuntimeIdentityName `
        --resource-group $ResourceGroup `
        --output json | ConvertFrom-Json)
    $RuntimeAssignments = @(az role assignment list `
        --assignee-object-id $RuntimeIdentity.principalId `
        --all `
        --include-inherited `
        --output json | ConvertFrom-Json)
    if ($RuntimeCredentials.Count -ne 0 -or $RuntimeAssignments.Count -ne 0) {
        throw "The Augur runtime identity still has a federation or role assignment."
    }
}
$SecretInventory = gh api `
    "repos/$Repository/environments/deploy/secrets" | ConvertFrom-Json
$SecretNames = @($SecretInventory.secrets.name | Sort-Object)
$AllowedSecretNames = @(
    "AZURE_CLIENT_ID",
    "AZURE_SUBSCRIPTION_ID",
    "AZURE_TENANT_ID"
)
if (
    $SecretNames.Count -ne $SecretInventory.total_count -or
    @($SecretNames | Where-Object { $_ -notin $AllowedSecretNames }).Count -ne 0
) {
    throw "The Augur deploy environment has unexpected secrets."
}

foreach ($Assignment in $Assignments) {
    az role assignment delete `
        --ids $Assignment.id `
        --only-show-errors `
        --output none
}
if ($Identity) {
    $PendingAssignments = @(az role assignment list `
        --assignee-object-id $Identity.principalId `
        --all `
        --output json | ConvertFrom-Json)
    if ($PendingAssignments.Count -ne 0) {
        throw "Augur role deletion did not converge; identity deletion is paused."
    }
}

if ($Credentials.Count -eq 1) {
    az identity federated-credential delete `
        --name github-deploy `
        --identity-name $IdentityName `
        --resource-group $ResourceGroup `
        --only-show-errors `
        --yes `
        --output none
}
if ($Identity) {
    az resource delete `
        --ids $Identity.id `
        --only-show-errors `
        --output none
}
if ($RuntimeIdentity) {
    az resource delete `
        --ids $RuntimeIdentity.id `
        --only-show-errors `
        --output none
}
foreach ($Secret in $SecretNames) {
    gh secret delete $Secret `
        --env deploy `
        --repo $Repository
    if ($LASTEXITCODE -ne 0) {
        throw "The Augur $Secret secret deletion failed."
    }
}

if ($Identity) {
    $RemainingAssignments = @(az role assignment list `
        --assignee-object-id $Identity.principalId `
        --all `
        --output json | ConvertFrom-Json)
    if ($RemainingAssignments.Count -ne 0) {
        throw "Augur role assignments remain after teardown."
    }
}
$RemainingIdentity = @(az identity list `
    --resource-group $ResourceGroup `
    --query "[?name=='$IdentityName']" `
    --output json | ConvertFrom-Json)
if ($RemainingIdentity.Count -ne 0) {
    throw "The Augur identity remains after teardown."
}
$RuntimeRemaining = @(az identity list `
    --resource-group $ResourceGroup `
    --query "[?name=='$RuntimeIdentityName']" `
    --output json | ConvertFrom-Json)
if ($RuntimeRemaining.Count -ne 0) {
    throw "The Augur runtime identity remains after teardown."
}
$RemainingSecrets = gh api `
    "repos/$Repository/environments/deploy/secrets" | ConvertFrom-Json
if ($RemainingSecrets.total_count -ne 0) {
    throw "The Augur deploy environment still contains secrets."
}
Write-Output "Augur OIDC proof prerequisites: removed"
