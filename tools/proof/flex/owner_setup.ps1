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
$Location = "eastus2"
$Issuer = "https://token.actions.githubusercontent.com"
$Audience = "api://AzureADTokenExchange"

$GitHubOwner = gh api user | ConvertFrom-Json
$OidcConfiguration = gh api `
    "repos/$Repository/actions/oidc/customization/sub" | ConvertFrom-Json
if (
    $OidcConfiguration.use_default -ne $true -or
    $OidcConfiguration.use_immutable_subject -ne $true -or
    [string]::IsNullOrWhiteSpace($OidcConfiguration.sub_claim_prefix)
) {
    throw "The Augur GitHub Actions OIDC subject is not immutable."
}
$Subject = "$($OidcConfiguration.sub_claim_prefix):environment:deploy"
$DeployEnvironment = gh api `
    "repos/$Repository/environments/deploy" | ConvertFrom-Json
if (
    $DeployEnvironment.deployment_branch_policy.protected_branches -ne $false -or
    $DeployEnvironment.deployment_branch_policy.custom_branch_policies -ne $true -or
    $DeployEnvironment.can_admins_bypass -ne $false
) {
    throw "The deploy environment branch or administrator policy is not protected."
}
$ReviewerRules = @(
    $DeployEnvironment.protection_rules
    | Where-Object { $_.type -eq "required_reviewers" }
)
if (
    $ReviewerRules.Count -ne 1 -or
    $ReviewerRules[0].prevent_self_review -ne $false -or
    @($ReviewerRules[0].reviewers).Count -ne 1 -or
    $ReviewerRules[0].reviewers[0].reviewer.id -ne $GitHubOwner.id
) {
    throw "The deploy environment does not require the authenticated owner."
}
$BranchPolicies = gh api `
    "repos/$Repository/environments/deploy/deployment-branch-policies" `
    | ConvertFrom-Json
if (
    $BranchPolicies.total_count -ne 1 -or
    @($BranchPolicies.branch_policies).Count -ne 1 -or
    $BranchPolicies.branch_policies[0].name -ne "main" -or
    $BranchPolicies.branch_policies[0].type -ne "branch"
) {
    throw "The deploy environment must accept only main."
}
$ExistingSecrets = gh api `
    "repos/$Repository/environments/deploy/secrets" | ConvertFrom-Json
$AllowedSecretNames = @(
    "AZURE_CLIENT_ID",
    "AZURE_SUBSCRIPTION_ID",
    "AZURE_TENANT_ID"
)
if (
    @($ExistingSecrets.secrets | Where-Object {
        $_.name -notin $AllowedSecretNames
    }).Count -ne 0
) {
    throw "The Augur deploy environment has unexpected existing secrets."
}

az account set --subscription $SubscriptionId
$Account = az account show --output json | ConvertFrom-Json
if ($Account.id -ne $SubscriptionId) {
    throw "The selected subscription does not match the requested subscription."
}

$Group = $null
if ((az group exists --name $ResourceGroup) -eq "true") {
    $Group = az group show `
        --name $ResourceGroup `
        --output json | ConvertFrom-Json
}
if (-not $Group) {
    $Group = az group create `
        --name $ResourceGroup `
        --location $Location `
        --tags product=monitoring-autopilot purpose=flex-proof `
        --only-show-errors `
        --output json | ConvertFrom-Json
}
elseif (
    $Group.location -ne $Location -or
    $Group.tags.product -ne "monitoring-autopilot" -or
    $Group.tags.purpose -ne "flex-proof"
) {
    throw "The existing proof resource group is not owned by this proof."
}

$Identity = az identity list `
    --resource-group $ResourceGroup `
    --query "[?name=='$IdentityName'] | [0]" `
    --output json | ConvertFrom-Json
if (-not $Identity) {
    $Identity = az identity create `
        --name $IdentityName `
        --resource-group $ResourceGroup `
        --location $Location `
        --tags product=augur purpose=flex-proof role=deployment `
        --only-show-errors `
        --output json | ConvertFrom-Json
}
elseif (
    $Identity.tags.product -ne "augur" -or
    $Identity.tags.purpose -ne "flex-proof" -or
    $Identity.tags.role -ne "deployment"
) {
    throw "The existing deployment identity is not owned by this proof."
}

$RuntimeIdentity = az identity list `
    --resource-group $ResourceGroup `
    --query "[?name=='$RuntimeIdentityName'] | [0]" `
    --output json | ConvertFrom-Json
if (-not $RuntimeIdentity) {
    $RuntimeIdentity = az identity create `
        --name $RuntimeIdentityName `
        --resource-group $ResourceGroup `
        --location $Location `
        --tags product=augur purpose=flex-proof role=runtime `
        --only-show-errors `
        --output json | ConvertFrom-Json
}
elseif (
    $RuntimeIdentity.tags.product -ne "augur" -or
    $RuntimeIdentity.tags.purpose -ne "flex-proof" -or
    $RuntimeIdentity.tags.role -ne "runtime"
) {
    throw "The existing runtime identity is not owned by this proof."
}
$RuntimeCredentials = @(az identity federated-credential list `
    --identity-name $RuntimeIdentityName `
    --resource-group $ResourceGroup `
    --output json | ConvertFrom-Json)
$RuntimeAssignments = @(az role assignment list `
    --assignee-object-id $RuntimeIdentity.principalId `
    --all `
    --include-inherited `
    --output json | ConvertFrom-Json)
$ExpectedRuntimeRoles = @{
    "$($Group.id)/providers/Microsoft.Storage/storageAccounts/stinodoaugurp0101044bc" = @(
        "Storage Blob Data Owner",
        "Storage Queue Data Contributor"
    )
    "$($Group.id)/providers/Microsoft.Insights/components/appi-tinodo-augur-proof-010" = @(
        "Monitoring Metrics Publisher"
    )
}
$UnexpectedRuntimeAssignments = @(
    $RuntimeAssignments | Where-Object {
        $ExpectedRoles = $ExpectedRuntimeRoles[$_.scope]
        -not $ExpectedRoles -or
        $_.roleDefinitionName -notin $ExpectedRoles
    }
)
$DuplicateRuntimeAssignments = @(
    $RuntimeAssignments |
        Group-Object scope, roleDefinitionName |
        Where-Object { $_.Count -gt 1 }
)
if (
    $RuntimeCredentials.Count -ne 0 -or
    $UnexpectedRuntimeAssignments.Count -ne 0 -or
    $DuplicateRuntimeAssignments.Count -ne 0
) {
    throw "The runtime identity has an unexpected federation or role assignment."
}

$Credentials = @(az identity federated-credential list `
    --identity-name $IdentityName `
    --resource-group $ResourceGroup `
    --output json | ConvertFrom-Json)
if ($Credentials.Count -eq 0) {
    az identity federated-credential create `
        --name github-deploy `
        --identity-name $IdentityName `
        --resource-group $ResourceGroup `
        --issuer $Issuer `
        --subject $Subject `
        --audiences $Audience `
        --only-show-errors `
        --output none
}
elseif (
    $Credentials.Count -ne 1 -or
    $Credentials[0].name -ne "github-deploy" -or
    $Credentials[0].subject -ne $Subject -or
    $Credentials[0].issuer -ne $Issuer -or
    @($Credentials[0].audiences).Count -ne 1 -or
    $Credentials[0].audiences[0] -ne $Audience
) {
    throw "The proof identity has an unexpected federated credential."
}

$GroupId = az group show `
    --name $ResourceGroup `
    --query id `
    --output tsv
$ExistingAssignments = @(az role assignment list `
    --assignee-object-id $Identity.principalId `
    --all `
    --include-inherited `
    --output json | ConvertFrom-Json)
$UnexpectedAssignments = @(
    $ExistingAssignments | Where-Object {
        $_.scope -ne $GroupId -or
        $_.roleDefinitionName -notin @(
            "Contributor",
            "Role Based Access Control Administrator",
            "Storage Queue Data Message Sender"
        )
    }
)
if ($UnexpectedAssignments.Count -ne 0) {
    throw "The deployment identity has an unexpected inherited or direct role."
}
foreach ($Role in @(
    "Contributor",
    "Role Based Access Control Administrator",
    "Storage Queue Data Message Sender"
)) {
    $Matching = @(az role assignment list `
        --assignee-object-id $Identity.principalId `
        --scope $GroupId `
        --output json | ConvertFrom-Json)
    $Matching = @(
        $Matching | Where-Object { $_.roleDefinitionName -eq $Role }
    )
    if ($Matching.Count -gt 1) {
        throw "The deployment identity has duplicate $Role roles."
    }
    if ($Matching.Count -eq 0) {
        az role assignment create `
            --assignee-object-id $Identity.principalId `
            --assignee-principal-type ServicePrincipal `
            --role $Role `
            --scope $GroupId `
            --only-show-errors `
            --output none
        if ($LASTEXITCODE -ne 0) {
            throw "The $Role role assignment failed."
        }
    }
}
$Assignments = @(az role assignment list `
    --assignee-object-id $Identity.principalId `
    --all `
    --include-inherited `
    --output json | ConvertFrom-Json)
if (
    $Assignments.Count -ne 3 -or
    @($Assignments | Where-Object {
        $_.roleDefinitionName -eq "Contributor"
    }).Count -ne 1 -or
    @($Assignments | Where-Object {
        $_.roleDefinitionName -eq "Role Based Access Control Administrator"
    }).Count -ne 1 -or
    @($Assignments | Where-Object {
        $_.roleDefinitionName -eq "Storage Queue Data Message Sender"
    }).Count -ne 1
) {
    throw "The proof identity has unexpected resource-group roles."
}

$Identity.clientId | gh secret set AZURE_CLIENT_ID `
    --env deploy `
    --repo $Repository
if ($LASTEXITCODE -ne 0) {
    throw "The Augur AZURE_CLIENT_ID secret write failed."
}
$Account.tenantId | gh secret set AZURE_TENANT_ID `
    --env deploy `
    --repo $Repository
if ($LASTEXITCODE -ne 0) {
    throw "The Augur AZURE_TENANT_ID secret write failed."
}
$Account.id | gh secret set AZURE_SUBSCRIPTION_ID `
    --env deploy `
    --repo $Repository
if ($LASTEXITCODE -ne 0) {
    throw "The Augur AZURE_SUBSCRIPTION_ID secret write failed."
}

$VerifiedCredentials = @(az identity federated-credential list `
    --identity-name $IdentityName `
    --resource-group $ResourceGroup `
    --output json | ConvertFrom-Json)
if (
    $LASTEXITCODE -ne 0 -or
    $VerifiedCredentials.Count -ne 1 -or
    $VerifiedCredentials[0].name -ne "github-deploy" -or
    $VerifiedCredentials[0].subject -ne $Subject -or
    $VerifiedCredentials[0].issuer -ne $Issuer -or
    @($VerifiedCredentials[0].audiences).Count -ne 1 -or
    $VerifiedCredentials[0].audiences[0] -ne $Audience
) {
    throw "The Augur federated credential did not verify after setup."
}
$VerifiedSecrets = gh api `
    "repos/$Repository/environments/deploy/secrets" | ConvertFrom-Json
$VerifiedSecretNames = @($VerifiedSecrets.secrets.name | Sort-Object)
if (
    $LASTEXITCODE -ne 0 -or
    $VerifiedSecrets.total_count -ne 3 -or
    (Compare-Object $VerifiedSecretNames $AllowedSecretNames).Count -ne 0
) {
    throw "The Augur deploy environment does not contain exactly the OIDC secrets."
}

Write-Output "Augur OIDC proof prerequisites: ready"
