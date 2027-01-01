# Community research project. Use at your own risk. No warranty. Not affiliated with the author's employer or Microsoft.
#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.99.99' }

BeforeAll {
    $script:RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    $script:FedModulePath = Join-Path $script:RepoRoot 'scripts/deploy/FederalAvdDeploy.psm1'
    $script:MlzModulePath = Join-Path $script:RepoRoot 'scripts/deploy/MissionLzDeploy.psm1'
    $script:FedEntryScript = Join-Path $script:RepoRoot 'scripts/deploy/Invoke-FederalAvdDeploy.ps1'
    $script:MlzEntryScript = Join-Path $script:RepoRoot 'scripts/deploy/Invoke-MissionLzDeploy.ps1'
    $script:ControlPlanesScript = Join-Path $script:RepoRoot 'scripts/deploy/Invoke-AvdControlPlanes.ps1'
    $script:ControlPlanesPins = Join-Path $script:RepoRoot 'contracts/control-planes.json'
    $script:SourceDeployDir = Join-Path $script:RepoRoot 'contracts/deploy'
    $script:ValidFedConfigFixture = Join-Path $PSScriptRoot 'fixtures/deploy-config.valid.json'
    $script:ValidFedCheckpointFixture = Join-Path $PSScriptRoot 'fixtures/deploy-checkpoint.valid.json'

    $script:SubId = '11111111-1111-1111-1111-111111111111'
    $script:TenantId = '22222222-2222-2222-2222-222222222222'
    $script:FixedNow = [DateTimeOffset]::Parse('2026-12-28T22:00:00Z', [System.Globalization.CultureInfo]::InvariantCulture)
    $script:RealGitExe = (Get-Command -Name 'git' -CommandType Application | Select-Object -First 1).Source

    function script:New-OfflineTestTempDir {
        param([string]$Prefix = 'avdops-offline-')
        $name = $Prefix + [System.Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(6)).ToLowerInvariant()
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) $name
        [void][System.IO.Directory]::CreateDirectory($dir)
        return [System.IO.Path]::GetFullPath($dir)
    }

    function script:Write-OfflineLockFile {
        param(
            [Parameter(Mandatory)][string]$TargetPath,
            [Parameter(Mandatory)][string]$LockPath,
            [Parameter(Mandatory)][string]$CatalogPathLabel,
            [string]$SchemaId = 'avd-pricing-catalog-lock/v1',
            [switch]$UseSha256Field
        )
        $rawBytes = [System.IO.File]::ReadAllBytes($TargetPath)
        $shaHex = ([System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($rawBytes))).ToLowerInvariant()
        $lockObj = if ($UseSha256Field) {
            [ordered]@{
                schema      = $SchemaId
                catalogPath = $CatalogPathLabel
                sha256      = $shaHex
                bytes       = $rawBytes.LongLength
            }
        }
        else {
            [ordered]@{
                schema      = $SchemaId
                catalogPath = $CatalogPathLabel
                pricedAtUtc = '2026-12-29T16:30:00Z'
                rawLfSha256 = "sha256:$shaHex"
                bytes       = $rawBytes.LongLength
            }
        }
        $json = (($lockObj | ConvertTo-Json -Depth 5) -replace "`r`n", "`n") + "`n"
        [System.IO.File]::WriteAllText($LockPath, $json, [System.Text.UTF8Encoding]::new($false))
    }

    function script:Invoke-WithIsolatedGit {
        param(
            [Parameter(Mandatory)][string]$RepoDir,
            [Parameter(Mandatory)][string[]]$GitArgs
        )
        $nullDev = if ($IsWindows) { 'NUL' } else { '/dev/null' }
        $prevNoSys = $env:GIT_CONFIG_NOSYSTEM
        $prevGlobal = $env:GIT_CONFIG_GLOBAL
        $prevPrompt = $env:GIT_TERMINAL_PROMPT
        try {
            $env:GIT_CONFIG_NOSYSTEM = '1'
            $env:GIT_CONFIG_GLOBAL = $nullDev
            $env:GIT_TERMINAL_PROMPT = '0'
            $out = & $script:RealGitExe -C $RepoDir @GitArgs
            if ($LASTEXITCODE -ne 0) {
                throw "git $($GitArgs -join ' ') failed with exit code $LASTEXITCODE."
            }
            return $out
        }
        finally {
            $env:GIT_CONFIG_NOSYSTEM = $prevNoSys
            $env:GIT_CONFIG_GLOBAL = $prevGlobal
            $env:GIT_TERMINAL_PROMPT = $prevPrompt
        }
    }

    function script:New-MockFederalAvdCheckout {
        param(
            [Parameter(Mandatory)][string]$BaseDir,
            [string]$OriginUrl = 'https://github.com/Azure/FederalAVD'
        )
        $repoDir = Join-Path $BaseDir 'FederalAVD'
        $mockRoot = Join-Path $BaseDir 'avdops-root'
        $siteDeploy = Join-Path $mockRoot 'site/deploy'
        [void][System.IO.Directory]::CreateDirectory($repoDir)
        [void][System.IO.Directory]::CreateDirectory($siteDeploy)

        $realTemplates = @(
            'deployments/networking/networking.json',
            'deployments/sharedServices/sharedServices.json',
            'deployments/hostpoolPoc/hostpoolPoc.json',
            'deployments/hostpools/hostpool.json',
            'deployments/automatedHostPools/automatedHostPool.json'
        )
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        foreach ($rel in $realTemplates) {
            $dst = Join-Path $repoDir $rel
            [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $dst))
            $src = Join-Path $script:RepoRoot (Join-Path 'tests/fixtures/federalavd-snapshot' $rel)
            if (Test-Path -LiteralPath $src) {
                $txt = ([System.IO.File]::ReadAllText($src, $utf8NoBom)) -replace "`r`n", "`n"
                [System.IO.File]::WriteAllText($dst, $txt, $utf8NoBom)
            }
            else {
                $fallback = (@{
                    '$schema'      = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'
                    contentVersion = '1.0.0.0'
                    parameters     = @{
                        virtualMachineAdminUserName = @{ type = 'secureString' }
                        virtualMachineAdminPassword = @{ type = 'secureString' }
                        domainJoinUserPrincipalName = @{ type = 'secureString' }
                        domainJoinUserPassword      = @{ type = 'secureString' }
                    }
                    resources      = @()
                    outputs        = @{}
                } | ConvertTo-Json -Depth 6) -replace "`r`n", "`n"
                [System.IO.File]::WriteAllText($dst, $fallback, $utf8NoBom)
            }
        }

        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('init', '-q'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('config', 'user.name', 'avdops-test'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('config', 'user.email', 'test@contoso.com'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('remote', 'add', 'origin', $OriginUrl))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('add', '-A'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('commit', '-q', '-m', 'init pinned federalavd'))
        $sha = ([string](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('rev-parse', 'HEAD'))).Trim().ToLowerInvariant()

        foreach ($jf in (Get-ChildItem -LiteralPath $script:SourceDeployDir -Filter '*.json' -File)) {
            if ($jf.Name -eq 'baseline.lock.json') { continue }
            Copy-Item -LiteralPath $jf.FullName -Destination (Join-Path $siteDeploy $jf.Name) -Force
        }

        foreach ($fn in @('deploy-contract.json', 'federalavd-schema-snapshot.json')) {
            $dstPath = Join-Path $siteDeploy $fn
            $obj = ([System.IO.File]::ReadAllText($dstPath, $utf8NoBom)) | ConvertFrom-Json -AsHashtable
            if ($fn -eq 'deploy-contract.json') {
                $obj['pinnedSha40'] = $sha
            }
            else {
                $obj['ref'] = $sha
            }
            $rawLf = (($obj | ConvertTo-Json -Depth 14) -replace "`r`n", "`n") + "`n"
            [System.IO.File]::WriteAllText($dstPath, $rawLf, $utf8NoBom)
            if ($fn -eq 'deploy-contract.json') {
                Write-OfflineLockFile -TargetPath $dstPath -LockPath (Join-Path $siteDeploy 'deploy-contract.lock.json') -CatalogPathLabel 'site/deploy/deploy-contract.json'
            }
        }

        return [pscustomobject]@{
            RepoDir   = $repoDir
            RepoRoot  = $mockRoot
            CommitSha = $sha
        }
    }

    function script:New-MockMissionLzCheckout {
        param(
            [Parameter(Mandatory)][string]$BaseDir,
            [string]$OriginUrl = 'https://github.com/Azure/missionlz'
        )
        $repoDir = Join-Path $BaseDir 'missionlz'
        $mockRoot = Join-Path $BaseDir 'mlz-root'
        $siteDeploy = Join-Path $mockRoot 'site/deploy'
        [void][System.IO.Directory]::CreateDirectory($repoDir)
        [void][System.IO.Directory]::CreateDirectory($siteDeploy)
        [void][System.IO.Directory]::CreateDirectory((Join-Path $repoDir 'src/add-ons/nat-gateway'))
        [void][System.IO.Directory]::CreateDirectory((Join-Path $repoDir 'src/add-ons/virtual-network-gateway'))

        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        $mlzCore = '{"$schema":"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#","contentVersion":"1.0.0.0","parameters":{"identifier":{"type":"string"}},"resources":[]}' + "`n"
        $natGw = '{"$schema":"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#","contentVersion":"1.0.0.0","parameters":{"hubVirtualNetworkResourceId":{"type":"string"}},"resources":[]}' + "`n"
        $vpnGw = '{"$schema":"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#","contentVersion":"1.0.0.0","parameters":{"sharedKey":{"type":"securestring"}},"resources":[]}' + "`n"
        [System.IO.File]::WriteAllText((Join-Path $repoDir 'src/mlz.json'), $mlzCore, $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $repoDir 'src/add-ons/nat-gateway/solution.json'), $natGw, $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $repoDir 'src/add-ons/virtual-network-gateway/solution.json'), $vpnGw, $utf8NoBom)

        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('init', '-q'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('config', 'user.name', 'avdops-test'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('config', 'user.email', 'test@contoso.com'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('remote', 'add', 'origin', $OriginUrl))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('add', '-A'))
        [void](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('commit', '-q', '-m', 'init pinned missionlz'))
        $sha = ([string](Invoke-WithIsolatedGit -RepoDir $repoDir -GitArgs @('rev-parse', 'HEAD'))).Trim().ToLowerInvariant()

        foreach ($jf in (Get-ChildItem -LiteralPath $script:SourceDeployDir -Filter '*.json' -File)) {
            if ($jf.Name -eq 'baseline.lock.json') { continue }
            Copy-Item -LiteralPath $jf.FullName -Destination (Join-Path $siteDeploy $jf.Name) -Force
        }

        $mlzContractPath = Join-Path $siteDeploy 'missionlz-contract.json'
        $mlzContractObj = ([System.IO.File]::ReadAllText($mlzContractPath, $utf8NoBom)) | ConvertFrom-Json -AsHashtable
        $mlzContractObj['pinnedSha40'] = $sha
        $mlzContractRaw = (($mlzContractObj | ConvertTo-Json -Depth 20) -replace "`r`n", "`n") + "`n"
        [System.IO.File]::WriteAllText($mlzContractPath, $mlzContractRaw, $utf8NoBom)
        Write-OfflineLockFile -TargetPath $mlzContractPath -LockPath (Join-Path $siteDeploy 'missionlz-contract.lock.json') -CatalogPathLabel 'site/deploy/missionlz-contract.json'

        return [pscustomobject]@{
            RepoDir   = $repoDir
            RepoRoot  = $mockRoot
            CommitSha = $sha
        }
    }

    function script:Invoke-WithGitSpy {
        param(
            [Parameter(Mandatory)][scriptblock]$Action
        )
        $spyDir = New-OfflineTestTempDir -Prefix 'avdops-gitspy-'
        $logPath = Join-Path $spyDir 'git-spy.jsonl'
        $shimPath = Join-Path $spyDir 'git.ps1'
        $shimBody = @'
param()
$logFile = $env:AVDOPS_GIT_SPY_LOG
$realGit = $env:AVDOPS_REAL_GIT
$subcmd = ''
$skipNext = $false
foreach ($a in $args) {
    $s = [string]$a
    if ($skipNext) {
        $skipNext = $false
        continue
    }
    if ($s -in @('-C', '-c', '--git-dir', '--work-tree')) {
        $skipNext = $true
        continue
    }
    if ($s.StartsWith('-')) {
        continue
    }
    $subcmd = $s
    break
}
$entry = [ordered]@{
    subcommand = $subcmd
    args       = @($args | ForEach-Object { [string]$_ })
    env        = [ordered]@{
        GIT_CONFIG_NOSYSTEM     = $env:GIT_CONFIG_NOSYSTEM
        GIT_CONFIG_GLOBAL       = $env:GIT_CONFIG_GLOBAL
        GIT_SSL_NO_VERIFY       = $env:GIT_SSL_NO_VERIFY
        GIT_TERMINAL_PROMPT     = $env:GIT_TERMINAL_PROMPT
        GIT_NO_REPLACE_OBJECTS  = $env:GIT_NO_REPLACE_OBJECTS
        GIT_CONFIG_COUNT        = $env:GIT_CONFIG_COUNT
        GIT_CONFIG_PARAMETERS   = $env:GIT_CONFIG_PARAMETERS
        GIT_DIR                 = $env:GIT_DIR
        GIT_WORK_TREE           = $env:GIT_WORK_TREE
        GIT_SSL_CAPATH          = $env:GIT_SSL_CAPATH
        SSL_CERT_FILE           = $env:SSL_CERT_FILE
    }
} | ConvertTo-Json -Compress -Depth 4
[System.IO.File]::AppendAllText($logFile, $entry + "`n", [System.Text.UTF8Encoding]::new($false))
if ($MyInvocation.ExpectingInput) {
    $input | & $realGit @args
}
else {
    & $realGit @args
}
exit $LASTEXITCODE
'@
        [System.IO.File]::WriteAllText($shimPath, ($shimBody -replace "`r`n", "`n"), [System.Text.UTF8Encoding]::new($false))
        $prevPath = $env:PATH
        $prevLog = $env:AVDOPS_GIT_SPY_LOG
        $prevReal = $env:AVDOPS_REAL_GIT
        try {
            $env:AVDOPS_GIT_SPY_LOG = $logPath
            $env:AVDOPS_REAL_GIT = $script:RealGitExe
            $env:PATH = "$spyDir$([System.IO.Path]::PathSeparator)$prevPath"

            $result = $null
            $thrown = $null
            try {
                $result = & $Action
            }
            catch {
                $thrown = $_
            }

            $calls = @()
            if (Test-Path -LiteralPath $logPath -PathType Leaf) {
                $calls = @(
                    Get-Content -LiteralPath $logPath |
                        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                        ForEach-Object { $_ | ConvertFrom-Json }
                )
            }
            return [pscustomobject]@{
                Result = $result
                Error  = $thrown
                Calls  = $calls
            }
        }
        finally {
            $env:PATH = $prevPath
            $env:AVDOPS_GIT_SPY_LOG = $prevLog
            $env:AVDOPS_REAL_GIT = $prevReal
            if (Test-Path -LiteralPath $spyDir) {
                Remove-Item -LiteralPath $spyDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    function script:New-TestFedConfig {
        param([string]$CommitSha, [hashtable]$Overrides = @{})
        $cfg = Read-DeployJsonSafe -Path $script:ValidFedConfigFixture
        if ($CommitSha) { $cfg['federalAvdRef'] = $CommitSha }
        $cfg['teardownDeadlineUtc'] = $script:FixedNow.AddHours(4).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        foreach ($k in $Overrides.Keys) { $cfg[$k] = $Overrides[$k] }
        return $cfg
    }

    function script:New-TestMlzConfig {
        param([string]$CommitSha, [hashtable]$Overrides = @{})
        $cfg = [ordered]@{
            schema                                    = 'missionlz-config/v1'
            missionLzRef                              = $CommitSha
            labRunId                                  = 'mlz-off-01'
            cloud                                     = 'commercial'
            location                                  = 'eastus2'
            tenantId                                  = $script:TenantId
            approvedSubscriptions                     = @($script:SubId)
            hubSubscriptionId                         = $script:SubId
            operationsSubscriptionId                  = $script:SubId
            sharedServicesSubscriptionId              = $script:SubId
            identifier                                = 'mlz01'
            environmentAbbreviation                   = 'dev'
            isLab                                     = $true
            teardownDeadlineUtc                       = $script:FixedNow.AddHours(4).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            horizonHours                              = 4
            firewallSupernetIPAddress                 = '10.0.128.0/18'
            hubVirtualNetworkAddressPrefix            = '10.0.128.0/23'
            operationsVirtualNetworkAddressPrefix     = '10.0.131.0/24'
            sharedServicesVirtualNetworkAddressPrefix = '10.0.132.0/24'
            plannedAvdSpokePrefixes                   = @('10.0.140.0/23')
            firewallSkuTier                           = 'Standard'
            firewallIntrusionDetectionMode            = 'Off'
            firewallThreatIntelMode                   = 'Alert'
            enableProxy                               = $true
            dnsServers                                = @('168.63.129.16')
            additionalFwPipCount                      = 0
            enableAvdFirewallRules                    = $true
            enableEntraJoinRules                      = $true
            enableShortpathTurnRule                   = $true
            enableWindowsUpdateRules                  = $true
            deployBastion                             = $false
            deployWindowsVirtualMachine               = $false
            deployLinuxVirtualMachine                 = $false
            deployIdentity                            = $false
            deployActiveDirectoryDomainServices       = $false
            deployPolicy                              = $false
            policy                                    = 'NISTRev4'
            deployDefender                            = $false
            defenderSkuTier                           = 'Free'
            deploySentinel                            = $false
            deployNetworkWatcherTrafficAnalytics      = $false
            logAnalyticsDailyQuotaGb                  = 0.05
            logStorageSkuName                         = 'Standard_LRS'
            deployHubNatGateway                       = $false
            deployVpnGateway                          = $false
            emitCafBindingReadOnlyPlatform            = $false
        }
        foreach ($k in $Overrides.Keys) { $cfg[$k] = $Overrides[$k] }
        return $cfg
    }

    function script:New-MockAzContextObj {
        return [pscustomobject]@{
            Name         = 'avdops-offline-mock'
            Subscription = [pscustomobject]@{ Id = $script:SubId; Name = 'lab-sub' }
            Tenant       = [pscustomobject]@{ Id = $script:TenantId }
            Environment  = [pscustomobject]@{ Name = 'AzureCloud' }
            Account      = [pscustomobject]@{ Id = 'operator@contoso.com' }
        }
    }

    $script:CreatedGlobalStubs = [System.Collections.Generic.List[string]]::new()
    $stubList = @(
        'Disable-AzContextAutosave', 'Connect-AzAccount', 'Set-AzContext', 'Get-AzContext',
        'Get-AzTenant', 'Get-AzSubscription', 'Invoke-AzRestMethod', 'Get-AzResourceProvider',
        'Get-AzRoleAssignment', 'Get-AzVMUsage', 'Get-AzNetworkUsage', 'Get-AzStorageUsage',
        'Get-AzComputeResourceSku', 'Get-AzKeyVault', 'Get-AzKeyVaultSecret',
        'Get-AzKeyVaultManagedHsm', 'Get-AzVirtualNetwork', 'Get-AzMarketplaceTerms',
        'Get-AzProviderFeature', 'Get-AzSubscriptionDeploymentWhatIfResult',
        'New-AzSubscriptionDeployment', 'Get-AzSubscriptionDeploymentOperation'
    )
    foreach ($fnName in $stubList) {
        if (Test-Path -Path "Alias:\$fnName") {
            Remove-Item -Path "Alias:\$fnName" -Force -ErrorAction SilentlyContinue
        }
        if (-not (Test-Path -Path "Function:\global:$fnName")) {
            $script:CreatedGlobalStubs.Add($fnName)
        }
        Set-Item -Path "Function:\global:$fnName" -Value ([scriptblock]::Create('param() return $null'))
    }

    Import-Module -Name $script:FedModulePath -Force
    Import-Module -Name $script:MlzModulePath -Force

    $script:SuiteTemp = New-OfflineTestTempDir -Prefix 'avdops-offsuite-'
}

AfterAll {
    foreach ($fnName in @($script:CreatedGlobalStubs)) {
        Remove-Item -Path "Function:\global:$fnName" -Force -ErrorAction SilentlyContinue
    }
    if ($script:SuiteTemp -and (Test-Path -LiteralPath $script:SuiteTemp)) {
        Remove-Item -LiteralPath $script:SuiteTemp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe '1. Approved Mirror, Default Origin, Pinning, and Blob Integrity (FederalAVD & MissionLZ)' {
    BeforeEach {
        $script:CaseTemp = New-OfflineTestTempDir -Prefix 'avdops-offcase-'
    }
    AfterEach {
        if ($script:CaseTemp -and (Test-Path -LiteralPath $script:CaseTemp)) {
            Remove-Item -LiteralPath $script:CaseTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'accepts default GitHub origin without -ApprovedMirrorUrl or -OfflineOnly and rejects mirrors when -ApprovedMirrorUrl is omitted' {
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CaseTemp 'fed-def')
        $fedRes = Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot
        $fedRes.Verified | Should -BeTrue
        $fedRes.HeadSha | Should -Be $fed.CommitSha

        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('remote', 'set-url', 'origin', 'https://gitlab.contoso.com/platform/federalavd.git'))
        { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot } | Should -Throw '*Unexpected FederalAVD origin remote*'

        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CaseTemp 'mlz-def')
        $mlzRes = Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot
        $mlzRes.Verified | Should -BeTrue
        $mlzRes.CommitSha | Should -Be $mlz.CommitSha

        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('remote', 'set-url', 'origin', 'https://gitlab.contoso.com/platform/missionlz.git'))
        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot } | Should -Throw '*Unexpected MissionLZ origin remote*'
    }

    It 'accepts approved mirror at pinned commit with and without .git suffix equivalence for FederalAVD and MissionLZ' {
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CaseTemp 'fed-mir') -OriginUrl 'https://gitlab.contoso.com/platform/federalavd.git'
        ($fedRes1 = Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/federalavd.git').Verified | Should -BeTrue
        ($fedRes2 = Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/federalavd').Verified | Should -BeTrue
        $fedRes1.HeadSha | Should -Be $fed.CommitSha
        $fedRes2.HeadSha | Should -Be $fed.CommitSha

        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('remote', 'set-url', 'origin', 'https://gitlab.contoso.com/platform/federalavd'))
        (Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/federalavd.git').Verified | Should -BeTrue

        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CaseTemp 'mlz-mir') -OriginUrl 'https://gitlab.contoso.com/platform/missionlz'
        ($mlzRes1 = Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/missionlz').Verified | Should -BeTrue
        ($mlzRes2 = Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/missionlz.git').Verified | Should -BeTrue
        $mlzRes1.CommitSha | Should -Be $mlz.CommitSha
        $mlzRes2.CommitSha | Should -Be $mlz.CommitSha
    }

    It 'accepts multi-segment HTTPS mirror paths (GitLab nested subgroups, Azure DevOps /_git/, and valid %20 encoding) for both targets' -TestCases @(
        @{ MirrorOrigin = 'https://gitlab.contoso.com/platform/avd/mirror/federalavd.git'; ApprovedParam = 'https://gitlab.contoso.com/platform/avd/mirror/federalavd' }
        @{ MirrorOrigin = 'https://dev.azure.com/contoso-org/avd-project/_git/federalavd'; ApprovedParam = 'https://dev.azure.com/contoso-org/avd-project/_git/federalavd.git' }
        @{ MirrorOrigin = 'https://dev.azure.com/contoso-org/My%20Project/_git/missionlz'; ApprovedParam = 'https://dev.azure.com/contoso-org/My%20Project/_git/missionlz' }
    ) {
        (Resolve-ApprovedMirrorUrl -ApprovedMirrorUrl $ApprovedParam) | Should -Not -BeNullOrEmpty

        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CaseTemp 'fed-seg') -OriginUrl $MirrorOrigin
        (Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $ApprovedParam).Verified | Should -BeTrue

        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CaseTemp 'mlz-seg') -OriginUrl $MirrorOrigin
        (Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $ApprovedParam).Verified | Should -BeTrue
    }

    It 'rejects unapproved mirror remotes and percent-encoded dot-segment origin bypasses even when -ApprovedMirrorUrl is supplied' {
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CaseTemp 'fed-unapp') -OriginUrl 'https://gitlab.contoso.com/other-team/federalavd.git'
        { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/federalavd.git' } |
            Should -Throw '*Unexpected FederalAVD origin remote*'

        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CaseTemp 'mlz-unapp') -OriginUrl 'https://gitlab.contoso.com/other-team/missionlz.git'
        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/missionlz.git' } |
            Should -Throw '*Unexpected MissionLZ origin remote*'

        $bypassOrigin = 'https://mirror.contoso.com/other/%2e%2e/platform/federalavd.git'
        $approvedMirror = 'https://mirror.contoso.com/platform/federalavd.git'

        $fedBypass = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CaseTemp 'fed-pct-bypass') -OriginUrl $bypassOrigin
        { Test-FederalAvdCheckout -FederalAvdPath $fedBypass.RepoDir -RepoRoot $fedBypass.RepoRoot -OfflineOnly -ApprovedMirrorUrl $approvedMirror } |
            Should -Throw '*Unexpected FederalAVD origin remote*'

        $mlzBypass = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CaseTemp 'mlz-pct-bypass') -OriginUrl $bypassOrigin
        { Test-MissionLzCheckout -MissionLzPath $mlzBypass.RepoDir -RepoRoot $mlzBypass.RepoRoot -OfflineOnly -ApprovedMirrorUrl $approvedMirror } |
            Should -Throw '*Unexpected MissionLZ origin remote*'
    }

    It 'rejects approved mirror at wrong commit both with -OfflineOnly and without -OfflineOnly' {
        $mirrorUrl = 'https://127.0.0.1:1/platform/avd/repo.git'

        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CaseTemp 'fed-wrongsha') -OriginUrl $mirrorUrl
        $fedExtra = Join-Path $fed.RepoDir 'README.md'
        [System.IO.File]::WriteAllText($fedExtra, "extra`n", [System.Text.UTF8Encoding]::new($false))
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('add', 'README.md'))
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('commit', '-q', '-m', 'wrong commit'))

        { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mirrorUrl } |
            Should -Throw '*does not match pinned SHA*'
        { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -ApprovedMirrorUrl $mirrorUrl } |
            Should -Throw '*git fetch failed*'

        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CaseTemp 'mlz-wrongsha') -OriginUrl $mirrorUrl
        $mlzExtra = Join-Path $mlz.RepoDir 'README.md'
        [System.IO.File]::WriteAllText($mlzExtra, "extra`n", [System.Text.UTF8Encoding]::new($false))
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('add', 'README.md'))
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('commit', '-q', '-m', 'wrong commit'))

        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mirrorUrl } |
            Should -Throw '*does not match pinned SHA*'
        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -ApprovedMirrorUrl $mirrorUrl } |
            Should -Throw '*git fetch failed*'
    }

    It 'rejects tampered file at pinned commit on approved mirror with Blob hash mismatch' {
        $fedMirror = 'https://gitlab.contoso.com/platform/federalavd.git'
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CaseTemp 'fed-tamper') -OriginUrl $fedMirror
        $fedTpl = Join-Path $fed.RepoDir 'deployments/hostpoolPoc/hostpoolPoc.json'
        $fedTime = [System.DateTime]::UtcNow.AddSeconds(-5)
        [System.IO.File]::SetLastWriteTimeUtc($fedTpl, $fedTime)
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('update-index', '--refresh', '-q'))
        $fedPre = [System.IO.File]::ReadAllText($fedTpl, [System.Text.UTF8Encoding]::new($false))
        $fedTampered = $fedPre -replace 'Standard_D4ads_v5', 'Standard_D4ads_v6'
        ($fedTampered -cne $fedPre) | Should -BeTrue
        [System.IO.File]::WriteAllText($fedTpl, $fedTampered, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::SetLastWriteTimeUtc($fedTpl, $fedTime)

        { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } |
            Should -Throw '*Blob hash mismatch*'

        $mlzMirror = 'https://gitlab.contoso.com/platform/missionlz.git'
        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CaseTemp 'mlz-tamper') -OriginUrl $mlzMirror
        $mlzTpl = Join-Path $mlz.RepoDir 'src/mlz.json'
        $mlzTime = [System.DateTime]::UtcNow.AddSeconds(-5)
        [System.IO.File]::SetLastWriteTimeUtc($mlzTpl, $mlzTime)
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('update-index', '--refresh', '-q'))
        $mlzPre = [System.IO.File]::ReadAllText($mlzTpl, [System.Text.UTF8Encoding]::new($false))
        $mlzTampered = $mlzPre -replace '1\.0\.0\.0', '1.0.0.1'
        ($mlzTampered -cne $mlzPre) | Should -BeTrue
        [System.IO.File]::WriteAllText($mlzTpl, $mlzTampered, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::SetLastWriteTimeUtc($mlzTpl, $mlzTime)

        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
            Should -Throw '*Blob hash mismatch*'
    }
}

Describe '2. Mirror URL Validation (Reject Non-HTTPS, Userinfo, Wildcards, Query/Fragment, Dot-Segments, Control Chars)' {
    It 'rejects malformed/unsafe URL <BadUrl> in Resolve-ApprovedMirrorUrl and checkout validators' -TestCases @(
        @{ BadUrl = 'http://gitlab.contoso.com/platform/repo.git' }
        @{ BadUrl = 'ssh://git@gitlab.contoso.com/platform/repo.git' }
        @{ BadUrl = 'file:///tmp/repo.git' }
        @{ BadUrl = 'https://user@gitlab.contoso.com/platform/repo.git' }
        @{ BadUrl = 'https://user:pass@gitlab.contoso.com/platform/repo.git' }
        @{ BadUrl = 'https://token@gitlab.contoso.com/platform/repo.git' }
        @{ BadUrl = 'https://:@gitlab.contoso.com/platform/repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/*' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/repo.git?foo=1' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/repo.git#frag' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/../repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/./repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/%2e%2e/repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/%2E%2E/repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/%2e/repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/.%2e/repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/%2e./repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/%2e%2e%2frepo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/%2e.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/%2e%2e.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/repo/' }
        @{ BadUrl = 'https://gitlab.contoso.com/.git' }
        @{ BadUrl = ' https://gitlab.contoso.com/platform/repo.git' }
        @{ BadUrl = 'https://gitlab.contoso.com/platform/my repo.git' }
        @{ BadUrl = "https://gitlab.contoso.com/platform/repo`n.git" }
    ) {
        { Resolve-ApprovedMirrorUrl -ApprovedMirrorUrl $BadUrl } | Should -Throw '*Invalid ApprovedMirrorUrl*'
        { Test-FederalAvdCheckout -FederalAvdPath $script:SuiteTemp -RepoRoot $script:RepoRoot -ApprovedMirrorUrl $BadUrl } | Should -Throw '*Invalid ApprovedMirrorUrl*'
        { Test-MissionLzCheckout -MissionLzPath $script:SuiteTemp -RepoRoot $script:RepoRoot -ApprovedMirrorUrl $BadUrl } | Should -Throw '*Invalid ApprovedMirrorUrl*'
    }

    It 'rejects invalid -ApprovedMirrorUrl upfront in FederalAVD and MissionLZ CLIs (including -EstimateOnly)' {
        $cliTemp = New-OfflineTestTempDir -Prefix 'avdops-badurl-cli-'
        try {
            $fedCfgPath = Join-Path $cliTemp 'fed-cfg.json'
            $fedCfg = New-TestFedConfig
            [System.IO.File]::WriteAllText($fedCfgPath, ($fedCfg | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))

            $fedBadErr = $null
            $fedBadRc = Invoke-FederalAvdCli -ParameterSetName 'Config' -ConfigFile $fedCfgPath -EstimateOnly `
                -OfflineOnly -ApprovedMirrorUrl 'http://gitlab.contoso.com/platform/federalavd.git' `
                -NowUtc $script:FixedNow -RepoRoot $script:RepoRoot -ErrorVariable fedBadErr -ErrorAction Continue
            $fedBadRc | Should -Be 1
            (($fedBadErr | ForEach-Object { $_.Exception.Message }) -join "`n") | Should -Match 'Invalid ApprovedMirrorUrl'

            $mlzCfgPath = Join-Path $cliTemp 'mlz-cfg.json'
            $mlzCfg = New-TestMlzConfig -CommitSha '31545b31b8ba08c6acc35e2114f68864917c5e38'
            [System.IO.File]::WriteAllText($mlzCfgPath, ($mlzCfg | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))

            {
                Invoke-MissionLzCli -ParameterSetName 'Config' -ConfigFile $mlzCfgPath -EstimateOnly `
                    -OfflineOnly -ApprovedMirrorUrl 'https://token@gitlab.contoso.com/platform/missionlz.git' `
                    -NowUtc $script:FixedNow -RepoRoot $script:RepoRoot
            } | Should -Throw '*Invalid ApprovedMirrorUrl*'

            & pwsh -NoProfile -NonInteractive -File $script:FedEntryScript -ConfigFile $fedCfgPath -EstimateOnly -OfflineOnly -ApprovedMirrorUrl 'https://user:pass@gitlab.contoso.com/platform/federalavd' -NowUtc $script:FixedNow.ToString('o') 2>$null 1>$null
            $LASTEXITCODE | Should -Not -Be 0

            & pwsh -NoProfile -NonInteractive -File $script:MlzEntryScript -ConfigFile $mlzCfgPath -EstimateOnly -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/platform/*' -NowUtc $script:FixedNow.ToString('o') 2>$null 1>$null
            $LASTEXITCODE | Should -Not -Be 0
        }
        finally {
            Remove-Item -LiteralPath $cliTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe '3. Zero Network Calls in -OfflineOnly & PKI Enforcement Checks' {
    BeforeEach {
        $script:PkiTemp = New-OfflineTestTempDir -Prefix 'avdops-pki-'
    }
    AfterEach {
        if ($script:PkiTemp -and (Test-Path -LiteralPath $script:PkiTemp)) {
            Remove-Item -LiteralPath $script:PkiTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'makes zero fetch, clone, or ls-remote git calls in -OfflineOnly for both passing and wrong-commit checkouts' {
        $fedMirror = 'https://gitlab.contoso.com/platform/avd/federalavd.git'
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:PkiTemp 'fed-spy') -OriginUrl $fedMirror
        $mlzMirror = 'https://dev.azure.com/contoso-org/avd-project/_git/missionlz'
        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:PkiTemp 'mlz-spy') -OriginUrl $mlzMirror

        $fedPassSpy = Invoke-WithGitSpy {
            Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror
        }
        $fedPassSpy.Error | Should -BeNullOrEmpty
        $fedPassSpy.Result.Verified | Should -BeTrue
        $fedPassSpy.Calls.Count | Should -BeGreaterThan 0
        @($fedPassSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        $mlzPassSpy = Invoke-WithGitSpy {
            Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror
        }
        $mlzPassSpy.Error | Should -BeNullOrEmpty
        $mlzPassSpy.Result.Verified | Should -BeTrue
        $mlzPassSpy.Calls.Count | Should -BeGreaterThan 0
        @($mlzPassSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        # Advance HEAD to wrong commit and assert zero network calls on failure
        [System.IO.File]::WriteAllText((Join-Path $fed.RepoDir 'bump.txt'), "1`n", [System.Text.UTF8Encoding]::new($false))
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('add', 'bump.txt'))
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('commit', '-q', '-m', 'wrong'))

        $fedFailSpy = Invoke-WithGitSpy {
            Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror
        }
        $fedFailSpy.Error | Should -Not -BeNullOrEmpty
        $fedFailSpy.Error.Exception.Message | Should -Match 'does not match pinned SHA'
        @($fedFailSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        [System.IO.File]::WriteAllText((Join-Path $mlz.RepoDir 'bump.txt'), "1`n", [System.Text.UTF8Encoding]::new($false))
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('add', 'bump.txt'))
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('commit', '-q', '-m', 'wrong'))

        $mlzFailSpy = Invoke-WithGitSpy {
            Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror
        }
        $mlzFailSpy.Error | Should -Not -BeNullOrEmpty
        $mlzFailSpy.Error.Exception.Message | Should -Match 'does not match pinned SHA'
        @($mlzFailSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0
    }

    It 'enforces http.sslVerify=true, GIT_CONFIG_NOSYSTEM=1, null GIT_CONFIG_GLOBAL, clears/restores GIT_SSL_NO_VERIFY, and handles CA/SChannel' {
        $fedMirror = 'https://gitlab.contoso.com/platform/federalavd.git'
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:PkiTemp 'fed-pki') -OriginUrl $fedMirror
        $mlzMirror = 'https://gitlab.contoso.com/platform/missionlz.git'
        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:PkiTemp 'mlz-pki') -OriginUrl $mlzMirror

        $nullDev = if ($IsWindows) { 'NUL' } else { '/dev/null' }
        $prevSslNoVerify = $env:GIT_SSL_NO_VERIFY
        $prevCaInfo = $env:GIT_SSL_CAINFO
        try {
            $env:GIT_SSL_NO_VERIFY = '1'
            $env:GIT_SSL_CAINFO = $null

            foreach ($pair in @(
                @{ Label = 'FederalAVD'; Run = { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } },
                @{ Label = 'MissionLZ'; Run = { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } }
            )) {
                $spy = Invoke-WithGitSpy $pair.Run
                $spy.Error | Should -BeNullOrEmpty -Because $pair.Label
                $spy.Calls.Count | Should -BeGreaterThan 0
                foreach ($c in $spy.Calls) {
                    $c.env.GIT_CONFIG_NOSYSTEM | Should -Be '1'
                    $c.env.GIT_CONFIG_GLOBAL | Should -Be $nullDev
                    $c.env.GIT_SSL_NO_VERIFY | Should -BeNullOrEmpty
                    $c.env.GIT_NO_REPLACE_OBJECTS | Should -Be '1'
                    $c.env.GIT_CONFIG_COUNT | Should -BeNullOrEmpty
                    $c.env.GIT_CONFIG_PARAMETERS | Should -BeNullOrEmpty
                    $c.env.GIT_DIR | Should -BeNullOrEmpty
                    $c.env.GIT_SSL_CAPATH | Should -BeNullOrEmpty
                    $c.env.SSL_CERT_FILE | Should -BeNullOrEmpty
                    ($c.args -join ' ') | Should -Match 'http\.sslVerify=true'
                    if ($IsWindows) {
                        ($c.args -join ' ') | Should -Match 'http\.sslBackend=schannel'
                    }
                }
                # Parent GIT_SSL_NO_VERIFY must be restored after call
                $env:GIT_SSL_NO_VERIFY | Should -Be '1'
            }

            # When GIT_SSL_CAINFO points to a real leaf file, pass -c http.sslCAInfo=<path> (and schannelUseSSLCAInfo=true on Windows SChannel)
            $caFile = Join-Path $script:PkiTemp 'enterprise-ca.pem'
            [System.IO.File]::WriteAllText($caFile, "-----BEGIN CERTIFICATE-----`nMIIB`n-----END CERTIFICATE-----`n", [System.Text.UTF8Encoding]::new($false))
            $env:GIT_SSL_CAINFO = $caFile

            foreach ($pair in @(
                @{ Label = 'FederalAVD-CA'; Run = { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } },
                @{ Label = 'MissionLZ-CA'; Run = { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } }
            )) {
                $spyCa = Invoke-WithGitSpy $pair.Run
                $spyCa.Error | Should -BeNullOrEmpty -Because $pair.Label
                foreach ($c in $spyCa.Calls) {
                    ($c.args -join ' ') | Should -Match ([regex]::Escape("http.sslCAInfo=$caFile"))
                    if ($IsWindows) {
                        ($c.args -join ' ') | Should -Match 'http\.sslBackend=schannel'
                        ($c.args -join ' ') | Should -Match 'http\.schannelUseSSLCAInfo=true'
                    }
                }
            }

            # Missing GIT_SSL_CAINFO fails closed
            $env:GIT_SSL_CAINFO = Join-Path $script:PkiTemp 'missing-ca.pem'
            { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } |
                Should -Throw '*GIT_SSL_CAINFO file not found*'
            { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
                Should -Throw '*GIT_SSL_CAINFO file not found*'

            # Non-leaf directory GIT_SSL_CAINFO fails closed
            $env:GIT_SSL_CAINFO = $script:PkiTemp
            { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } |
                Should -Throw '*GIT_SSL_CAINFO file not found*'
            { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
                Should -Throw '*GIT_SSL_CAINFO file not found*'

            # Symlink/reparse point GIT_SSL_CAINFO fails closed when symlink creation is permitted
            $linkCa = Join-Path $script:PkiTemp 'symlink-ca.pem'
            $symlinkCreated = $false
            try {
                [void](New-Item -ItemType SymbolicLink -Path $linkCa -Target $caFile -ErrorAction Stop)
                $symlinkCreated = $true
            }
            catch {
                $symlinkCreated = $false
            }
            if ($symlinkCreated) {
                $env:GIT_SSL_CAINFO = $linkCa
                { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } |
                    Should -Throw '*Refusing symlink/reparse point GIT_SSL_CAINFO*'
                { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
                    Should -Throw '*Refusing symlink/reparse point GIT_SSL_CAINFO*'
            }
        }
        finally {
            $env:GIT_SSL_NO_VERIFY = $prevSslNoVerify
            $env:GIT_SSL_CAINFO = $prevCaInfo
        }
    }

    It 'rejects repo-local .git/config entries disabling http.sslVerify or overriding http.sslCAInfo' {
        $fedMirror = 'https://gitlab.contoso.com/platform/federalavd.git'
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:PkiTemp 'fed-localssl') -OriginUrl $fedMirror
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('config', '--local', 'http.sslVerify', 'false'))
        { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } |
            Should -Throw '*Forbidden local git config*'
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('config', '--local', '--unset', 'http.sslVerify'))
        [void](Invoke-WithIsolatedGit -RepoDir $fed.RepoDir -GitArgs @('config', '--local', 'http.sslCAInfo', '/tmp/rogue.pem'))
        { Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror } |
            Should -Throw '*Forbidden local git config*'

        $mlzMirror = 'https://gitlab.contoso.com/platform/missionlz.git'
        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:PkiTemp 'mlz-localssl') -OriginUrl $mlzMirror
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('config', '--local', 'http.sslVerify', 'false'))
        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
            Should -Throw '*Forbidden local git config*'
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('config', '--local', '--unset', 'http.sslVerify'))
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('config', '--local', 'http.sslCAInfo', '/tmp/rogue.pem'))
        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
            Should -Throw '*Forbidden local git config*'
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('config', '--local', '--unset', 'http.sslCAInfo'))
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('config', '--local', 'http.https://gitlab.contoso.com/.extraHeader', 'Authorization: Bearer dummy'))
        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
            Should -Throw '*Forbidden local git config*'
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('config', '--local', '--unset', 'http.https://gitlab.contoso.com/.extraHeader'))
        [void](Invoke-WithIsolatedGit -RepoDir $mlz.RepoDir -GitArgs @('config', '--local', 'remote.origin.proxy', 'http://127.0.0.1:8080'))
        { Test-MissionLzCheckout -MissionLzPath $mlz.RepoDir -RepoRoot $mlz.RepoRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror } |
            Should -Throw '*Forbidden local git config*'
    }

    It 'redacts embedded userinfo from thrown mirror and origin error messages' {
        $fedErr = ''
        try {
            [void](Resolve-ApprovedMirrorUrl -ApprovedMirrorUrl 'https://alice:supersecret@mirror.contoso.com/team/federalavd.git')
        }
        catch {
            $fedErr = $_.Exception.Message
        }
        $fedErr | Should -Match 'userinfo'
        $fedErr | Should -Not -Match 'supersecret'
        $fedErr | Should -Not -Match 'alice:'
        $fedErr | Should -Match '\*\*\*@'

        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:PkiTemp 'fed-userinfo-origin') -OriginUrl 'https://bob:tokenvalue@mirror.contoso.com/team/federalavd.git'
        $originErr = ''
        try {
            [void](Test-FederalAvdCheckout -FederalAvdPath $fed.RepoDir -RepoRoot $fed.RepoRoot -OfflineOnly -ApprovedMirrorUrl 'https://mirror.contoso.com/team/federalavd.git')
        }
        catch {
            $originErr = $_.Exception.Message
        }
        $originErr | Should -Match 'Unexpected FederalAVD origin remote'
        $originErr | Should -Not -Match 'tokenvalue'
        $originErr | Should -Not -Match 'bob:'
        $originErr | Should -Match '\*\*\*@'
    }
}

Describe '4. CLI Parameter Sets, PreflightOnly, WhatIfOnly, Resume, EstimateOnly, and Mutual Exclusions' {
    BeforeEach {
        $script:CliTemp = New-OfflineTestTempDir -Prefix 'avdops-cli-'
    }
    AfterEach {
        if ($script:CliTemp -and (Test-Path -LiteralPath $script:CliTemp)) {
            Remove-Item -LiteralPath $script:CliTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'exposes -OfflineOnly and -ApprovedMirrorUrl on Interactive, Config, and Resume parameter sets plus -PreflightOnly, -WhatIfOnly, and -EstimateOnly' {
        $fedCmd = Get-Command -Name $script:FedEntryScript
        foreach ($p in @('OfflineOnly', 'ApprovedMirrorUrl')) {
            @($fedCmd.Parameters[$p].ParameterSets.Keys | Sort-Object) | Should -Be @('Config', 'Interactive', 'Resume')
        }
        @($fedCmd.Parameters['PreflightOnly'].ParameterSets.Keys) | Should -Contain 'Config'
        @($fedCmd.Parameters['EstimateOnly'].ParameterSets.Keys) | Should -Contain 'Config'

        $mlzCmd = Get-Command -Name $script:MlzEntryScript
        foreach ($p in @('OfflineOnly', 'ApprovedMirrorUrl')) {
            @($mlzCmd.Parameters[$p].ParameterSets.Keys | Sort-Object) | Should -Be @('Config', 'Interactive', 'Resume')
        }
        @($mlzCmd.Parameters['PreflightOnly'].ParameterSets.Keys) | Should -Contain 'Config'
        @($mlzCmd.Parameters['EstimateOnly'].ParameterSets.Keys) | Should -Contain 'Config'
        @($mlzCmd.Parameters['WhatIfOnly'].ParameterSets.Keys | Sort-Object) | Should -Be @('Config', 'Resume')
    }

    It 'rejects -OfflineOnly combined with -LivePricing (both CLIs) or -LiveEgressProbe (FederalAVD) upfront' {
        $fedLpErr = $null
        $fedLpRc = Invoke-FederalAvdCli -ParameterSetName 'Interactive' -OfflineOnly -LivePricing -NowUtc $script:FixedNow -RepoRoot $script:RepoRoot -ErrorVariable fedLpErr -ErrorAction Continue
        $fedLpRc | Should -Be 1
        (($fedLpErr | ForEach-Object { $_.Exception.Message }) -join "`n") | Should -Match '-OfflineOnly cannot be combined with -LivePricing'

        $fedProbeErr = $null
        $fedProbeRc = Invoke-FederalAvdCli -ParameterSetName 'Config' -ConfigFile (Join-Path $script:CliTemp 'unused.json') -PreflightOnly -OfflineOnly -LiveEgressProbe -NowUtc $script:FixedNow -RepoRoot $script:RepoRoot -ErrorVariable fedProbeErr -ErrorAction Continue
        $fedProbeRc | Should -Be 1
        (($fedProbeErr | ForEach-Object { $_.Exception.Message }) -join "`n") | Should -Match '-OfflineOnly cannot be combined with -LiveEgressProbe'

        {
            Invoke-MissionLzCli -ParameterSetName 'Interactive' -OfflineOnly -LivePricing -NowUtc $script:FixedNow -RepoRoot $script:RepoRoot
        } | Should -Throw '*-OfflineOnly cannot be combined with -LivePricing*'

        $cfgPath = Join-Path $script:CliTemp 'fed-cfg.json'
        [System.IO.File]::WriteAllText($cfgPath, ((New-TestFedConfig) | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $fedOut = & pwsh -NoProfile -NonInteractive -File $script:FedEntryScript -ConfigFile $cfgPath -EstimateOnly -OfflineOnly -LivePricing -NowUtc $script:FixedNow.ToString('o') 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($fedOut -join "`n") | Should -Match '-OfflineOnly cannot be combined with -LivePricing'

        $mlzCfgPath = Join-Path $script:CliTemp 'mlz-cfg.json'
        [System.IO.File]::WriteAllText($mlzCfgPath, ((New-TestMlzConfig -CommitSha ('a' * 40)) | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $mlzOut = & pwsh -NoProfile -NonInteractive -File $script:MlzEntryScript -ConfigFile $mlzCfgPath -EstimateOnly -OfflineOnly -LivePricing -NowUtc $script:FixedNow.ToString('o') 2>&1
        $LASTEXITCODE | Should -Not -Be 0
        ($mlzOut -join "`n") | Should -Match '-OfflineOnly cannot be combined with -LivePricing'
    }

    It 'wires -OfflineOnly and -ApprovedMirrorUrl in FederalAVD Config (-PreflightOnly with and without checkout path, -EstimateOnly) and Resume' {
        $fedMirror = 'https://gitlab.contoso.com/platform/avd/mirror/federalavd.git'
        $fed = New-MockFederalAvdCheckout -BaseDir (Join-Path $script:CliTemp 'fed-cli') -OriginUrl $fedMirror
        $cfg = New-TestFedConfig -CommitSha $fed.CommitSha
        $cfgPath = Join-Path $script:CliTemp 'fed-cfg.json'
        [System.IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $outDir = Join-Path $script:CliTemp 'fed-out'
        [void][System.IO.Directory]::CreateDirectory($outDir)

        # -EstimateOnly with -OfflineOnly -ApprovedMirrorUrl succeeds offline
        $estRc = Invoke-FederalAvdCli -ParameterSetName 'Config' -ConfigFile $cfgPath -EstimateOnly -OfflineOnly -ApprovedMirrorUrl $fedMirror -NowUtc $script:FixedNow -RepoRoot $fed.RepoRoot
        $estRc | Should -Be 0

        Mock -ModuleName FederalAvdDeploy Test-RequiredAzCommands { [pscustomobject]@{ Ok = $true } }
        Mock -ModuleName FederalAvdDeploy Initialize-DeployAzContext { New-MockAzContextObj }
        Mock -ModuleName FederalAvdDeploy Test-DeployPreflight { [pscustomobject]@{ Passed = $true; Errors = @() } }

        # -PreflightOnly WITH checkout path runs checkout verification
        $pfSpy = Invoke-WithGitSpy {
            Invoke-FederalAvdCli -ParameterSetName 'Config' -ConfigFile $cfgPath -FederalAvdPath $fed.RepoDir -PreflightOnly -OfflineOnly -ApprovedMirrorUrl $fedMirror -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $fed.RepoRoot
        }
        $pfSpy.Error | Should -BeNullOrEmpty
        $pfSpy.Result | Should -Be 0
        @($pfSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        # -PreflightOnly WITH checkout path and wrong mirror fails
        $fedPfErr = $null
        $fedPfRc = Invoke-FederalAvdCli -ParameterSetName 'Config' -ConfigFile $cfgPath -FederalAvdPath $fed.RepoDir -PreflightOnly -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/wrong/federalavd.git' -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $fed.RepoRoot -ErrorVariable fedPfErr -ErrorAction Continue
        $fedPfRc | Should -Be 1
        (($fedPfErr | ForEach-Object { $_.Exception.Message }) -join "`n") | Should -Match 'Unexpected FederalAVD origin remote'

        # -PreflightOnly WITHOUT checkout path skips checkout verification
        $pfSkip = Invoke-WithGitSpy {
            Invoke-FederalAvdCli -ParameterSetName 'Config' -ConfigFile $cfgPath -PreflightOnly -OfflineOnly -ApprovedMirrorUrl $fedMirror -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $fed.RepoRoot
        }
        $pfSkip.Error | Should -BeNullOrEmpty
        $pfSkip.Result | Should -Be 0
        $pfSkip.Calls.Count | Should -Be 0

        # Resume parameter set wires -OfflineOnly and -ApprovedMirrorUrl through Resume-FederalAvdDeploy -> Test-FederalAvdCheckout
        $cp = Read-DeployJsonSafe -Path $script:ValidFedCheckpointFixture
        $cp['federalAvdRef'] = $fed.CommitSha
        $cp['teardownDeadlineUtc'] = $script:FixedNow.AddHours(4).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        $cp['resolvedConfig'] = $cfg
        $cp['resolvedConfigDigest'] = Get-Sha256Hex -Text (ConvertTo-CanonicalJson -InputObject $cfg)
        $cp['stages'] = @()
        $cpPath = Join-Path $outDir 'deploy-checkpoint.json'
        [System.IO.File]::WriteAllText($cpPath, ($cp | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))

        Mock -ModuleName FederalAvdDeploy Test-DeployCheckpointHmac { [pscustomobject]@{ Verified = $true } }
        Mock -ModuleName FederalAvdDeploy Confirm-SpendGate { $true }
        Mock -ModuleName FederalAvdDeploy Get-AzSubscriptionDeploymentOperation { @() }
        Mock -ModuleName FederalAvdDeploy Invoke-FederalAvdStage { [pscustomobject]@{ Stage = 'poc'; Status = 'succeeded' } }
        Mock -ModuleName FederalAvdDeploy Export-FederalAvdHandoff { $null }
        Mock -ModuleName FederalAvdDeploy Write-DeploySummaryReport { $null }

        $resSpy = Invoke-WithGitSpy {
            Invoke-FederalAvdCli -ParameterSetName 'Resume' -Resume $cpPath -FederalAvdPath $fed.RepoDir -TenantId $script:TenantId -ApprovedSubscriptions @($script:SubId) -Unattended -OfflineOnly -ApprovedMirrorUrl $fedMirror -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $fed.RepoRoot
        }
        $resSpy.Error | Should -BeNullOrEmpty
        $resSpy.Result | Should -Be 0
        @($resSpy.Calls | Where-Object { $_.subcommand -eq 'rev-parse' }).Count | Should -BeGreaterThan 0
        @($resSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        $fedResErr = $null
        $fedResRc = Invoke-FederalAvdCli -ParameterSetName 'Resume' -Resume $cpPath -FederalAvdPath $fed.RepoDir -TenantId $script:TenantId -ApprovedSubscriptions @($script:SubId) -Unattended -OfflineOnly -ApprovedMirrorUrl 'https://gitlab.contoso.com/wrong/federalavd.git' -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $fed.RepoRoot -ErrorVariable fedResErr -ErrorAction Continue
        $fedResRc | Should -Be 1
        (($fedResErr | ForEach-Object { $_.Exception.Message }) -join "`n") | Should -Match 'Unexpected FederalAVD origin remote'
    }

    It 'wires -OfflineOnly and -ApprovedMirrorUrl in MissionLZ Config (-PreflightOnly with and without checkout path, -WhatIfOnly, -EstimateOnly) and Resume' {
        $mlzMirror = 'https://dev.azure.com/contoso-org/avd-project/_git/missionlz'
        $mlz = New-MockMissionLzCheckout -BaseDir (Join-Path $script:CliTemp 'mlz-cli') -OriginUrl $mlzMirror
        $cfg = New-TestMlzConfig -CommitSha $mlz.CommitSha
        $cfgPath = Join-Path $script:CliTemp 'mlz-cfg.json'
        [System.IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $outDir = Join-Path $script:CliTemp 'mlz-out'
        [void][System.IO.Directory]::CreateDirectory($outDir)

        # -EstimateOnly with -OfflineOnly -ApprovedMirrorUrl succeeds offline
        $estRc = Invoke-MissionLzCli -ParameterSetName 'Config' -ConfigFile $cfgPath -EstimateOnly -OfflineOnly -ApprovedMirrorUrl $mlzMirror -NowUtc $script:FixedNow -RepoRoot $mlz.RepoRoot
        $estRc | Should -Be 0

        Mock -ModuleName MissionLzDeploy Initialize-DeployAzContext { New-MockAzContextObj }
        Mock -ModuleName MissionLzDeploy Test-MissionLzPreflight { [pscustomobject]@{ Passed = $true; Errors = @() } }

        # -PreflightOnly WITH checkout path runs checkout verification
        $pfSpy = Invoke-WithGitSpy {
            Invoke-MissionLzCli -ParameterSetName 'Config' -ConfigFile $cfgPath -MissionLzPath $mlz.RepoDir -PreflightOnly -OfflineOnly -ApprovedMirrorUrl $mlzMirror -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $mlz.RepoRoot
        }
        $pfSpy.Error | Should -BeNullOrEmpty
        $pfSpy.Result | Should -Be 0
        @($pfSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        # -PreflightOnly WITH checkout path and wrong mirror fails
        {
            Invoke-MissionLzCli -ParameterSetName 'Config' -ConfigFile $cfgPath -MissionLzPath $mlz.RepoDir -PreflightOnly -OfflineOnly -ApprovedMirrorUrl 'https://dev.azure.com/contoso-org/other/_git/missionlz' -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $mlz.RepoRoot
        } | Should -Throw '*Unexpected MissionLZ origin remote*'

        # -PreflightOnly WITHOUT checkout path skips checkout verification
        $pfSkip = Invoke-WithGitSpy {
            Invoke-MissionLzCli -ParameterSetName 'Config' -ConfigFile $cfgPath -PreflightOnly -OfflineOnly -ApprovedMirrorUrl $mlzMirror -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $mlz.RepoRoot
        }
        $pfSkip.Error | Should -BeNullOrEmpty
        $pfSkip.Result | Should -Be 0
        $pfSkip.Calls.Count | Should -Be 0

        # -WhatIfOnly (Config) reaches Test-MissionLzCheckout with -OfflineOnly and -ApprovedMirrorUrl
        Mock -ModuleName MissionLzDeploy Invoke-MissionLzStage { [pscustomobject]@{ Stage = 'mlzCore'; Status = 'whatif' } }
        $wiSpy = Invoke-WithGitSpy {
            Invoke-MissionLzCli -ParameterSetName 'Config' -ConfigFile $cfgPath -MissionLzPath $mlz.RepoDir -WhatIfOnly -OfflineOnly -ApprovedMirrorUrl $mlzMirror -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $mlz.RepoRoot
        }
        $wiSpy.Error | Should -BeNullOrEmpty
        $wiSpy.Result | Should -Be 0
        @($wiSpy.Calls | Where-Object { $_.subcommand -eq 'rev-parse' }).Count | Should -BeGreaterThan 0
        @($wiSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        # Resume + -WhatIfOnly reaches Test-MissionLzCheckout with -OfflineOnly and -ApprovedMirrorUrl
        $cpPath = Join-Path $outDir 'missionlz-checkpoint.json'
        $cpObj = [ordered]@{
            schema               = 'missionlz-checkpoint/v1'
            missionLzRef         = $mlz.CommitSha
            cloud                = 'commercial'
            tenantId             = $script:TenantId
            approvedSubscriptions = @($script:SubId)
            isLab                = $true
            startedAtUtc         = $script:FixedNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            teardownDeadlineUtc  = $script:FixedNow.AddHours(4).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            resolvedConfig       = $cfg
            resolvedConfigDigest = Get-Sha256Hex -Text (ConvertTo-CanonicalJson -InputObject $cfg)
            estimateDigest       = ('b' * 64)
            stages               = @()
            ownershipManifest    = [ordered]@{
                subscriptionIds         = @($script:SubId)
                deploymentNames         = @()
                resourceGroupIds        = @()
                resourceIds             = @()
                verifiedByDeploymentOps = $false
            }
            discoveredHubOutputs   = [ordered]@{}
            completedTeardownSteps = @()
        }
        [System.IO.File]::WriteAllText($cpPath, ($cpObj | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))
        Mock -ModuleName MissionLzDeploy Assert-MissionLzCheckpointIntegrity { $true }

        $resSpy = Invoke-WithGitSpy {
            Invoke-MissionLzCli -ParameterSetName 'Resume' -Resume $cpPath -MissionLzPath $mlz.RepoDir -TenantId $script:TenantId -ApprovedSubscriptions @($script:SubId) -WhatIfOnly -OfflineOnly -ApprovedMirrorUrl $mlzMirror -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $mlz.RepoRoot
        }
        $resSpy.Error | Should -BeNullOrEmpty
        $resSpy.Result | Should -Be 0
        @($resSpy.Calls | Where-Object { $_.subcommand -eq 'rev-parse' }).Count | Should -BeGreaterThan 0
        @($resSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote') }).Count | Should -Be 0

        {
            Invoke-MissionLzCli -ParameterSetName 'Resume' -Resume $cpPath -MissionLzPath $mlz.RepoDir -TenantId $script:TenantId -ApprovedSubscriptions @($script:SubId) -WhatIfOnly -OfflineOnly -ApprovedMirrorUrl 'https://dev.azure.com/contoso-org/wrong/_git/missionlz' -OutputPath $outDir -NowUtc $script:FixedNow -RepoRoot $mlz.RepoRoot
        } | Should -Throw '*Unexpected MissionLZ origin remote*'
    }
}

Describe '5. Invoke-AvdControlPlanes.ps1 Offline Fail-Fast Path' {
    BeforeEach {
        $script:CpTemp = New-OfflineTestTempDir -Prefix 'avdops-cp-'
        $basePins = ([System.IO.File]::ReadAllText($script:ControlPlanesPins, [System.Text.UTF8Encoding]::new($false))) | ConvertFrom-Json -AsHashtable
        # Remove localPath so Resolve-AvdControlPlaneRepo resolves against isolated -WorkspaceDirectory
        foreach ($k in @($basePins['planes'].Keys)) {
            [void]$basePins['planes'][$k].Remove('localPath')
        }
        $script:IsolatedPinsPath = Join-Path $script:CpTemp 'control-planes.json'
        [System.IO.File]::WriteAllText($script:IsolatedPinsPath, ($basePins | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $script:CpWorkspace = Join-Path $script:CpTemp 'workspace'
        $script:CpManifest = Join-Path $script:CpTemp 'manifests'
        [void][System.IO.Directory]::CreateDirectory($script:CpWorkspace)
        [void][System.IO.Directory]::CreateDirectory($script:CpManifest)
        $script:ExpectedPlaneName = [string]$basePins['planes']['entra']['name']
        $script:ExpectedPlaneCommit = [string]$basePins['planes']['entra']['commit']
    }
    AfterEach {
        if ($script:CpTemp -and (Test-Path -LiteralPath $script:CpTemp)) {
            Remove-Item -LiteralPath $script:CpTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'fails fast with missing folder path/name and pinned commit SHA under -OfflineOnly without calling git clone' {
        $expectedMissingPath = [System.IO.Path]::GetFullPath((Join-Path $script:CpWorkspace $script:ExpectedPlaneName))
        $spy = Invoke-WithGitSpy {
            & $script:ControlPlanesScript -Planes 'entra' -NamePrefix 'avdlz' -Environment 'dev' -Location 'eastus2' `
                -WorkspaceDirectory $script:CpWorkspace -ManifestDirectory $script:CpManifest -PinsPath $script:IsolatedPinsPath `
                -DryRun -OfflineOnly
        }
        $spy.Error | Should -Not -BeNullOrEmpty
        $msg = $spy.Error.Exception.Message
        $msg | Should -Match ([regex]::Escape($expectedMissingPath))
        $msg | Should -Match ([regex]::Escape($script:ExpectedPlaneName))
        $msg | Should -Match ([regex]::Escape($script:ExpectedPlaneCommit))
        @($spy.Calls | Where-Object { $_.subcommand -in @('clone', 'fetch', 'ls-remote', 'pull') }).Count | Should -Be 0
    }

    It 'fails fast when an existing control-plane folder is not a git checkout (missing .git) under -OfflineOnly' {
        $planeDir = Join-Path $script:CpWorkspace $script:ExpectedPlaneName
        [void][System.IO.Directory]::CreateDirectory($planeDir)
        $expectedResolvedDir = [System.IO.Path]::GetFullPath($planeDir)
        $spy = Invoke-WithGitSpy {
            & $script:ControlPlanesScript -Planes 'entra' -NamePrefix 'avdlz' -Environment 'dev' -Location 'eastus2' `
                -WorkspaceDirectory $script:CpWorkspace -ManifestDirectory $script:CpManifest -PinsPath $script:IsolatedPinsPath `
                -DryRun -OfflineOnly
        }
        $spy.Error | Should -Not -BeNullOrEmpty
        $msg = $spy.Error.Exception.Message
        $msg | Should -Match ([regex]::Escape($expectedResolvedDir))
        $msg | Should -Match 'missing \.git'
        $msg | Should -Match ([regex]::Escape($script:ExpectedPlaneCommit))
        @($spy.Calls | Where-Object { $_.subcommand -in @('clone', 'fetch', 'ls-remote', 'pull') }).Count | Should -Be 0
    }

    It 'fails fast with folder path/name and pinned commit SHA when existing plane checkout is at wrong commit under -OfflineOnly (even with -SkipCheckout) without calling git fetch' {
        $planeDir = Join-Path $script:CpWorkspace $script:ExpectedPlaneName
        [void][System.IO.Directory]::CreateDirectory($planeDir)
        [System.IO.File]::WriteAllText((Join-Path $planeDir 'README.md'), "wrong commit`n", [System.Text.UTF8Encoding]::new($false))
        [void](Invoke-WithIsolatedGit -RepoDir $planeDir -GitArgs @('init', '-q'))
        [void](Invoke-WithIsolatedGit -RepoDir $planeDir -GitArgs @('config', '--local', 'user.name', 'avdops-test'))
        [void](Invoke-WithIsolatedGit -RepoDir $planeDir -GitArgs @('config', '--local', 'user.email', 'test@contoso.com'))
        [void](Invoke-WithIsolatedGit -RepoDir $planeDir -GitArgs @('add', 'README.md'))
        [void](Invoke-WithIsolatedGit -RepoDir $planeDir -GitArgs @('commit', '-q', '-m', 'wrong sha'))

        $expectedResolvedDir = [System.IO.Path]::GetFullPath($planeDir)
        $spy = Invoke-WithGitSpy {
            & $script:ControlPlanesScript -Planes 'entra' -NamePrefix 'avdlz' -Environment 'dev' -Location 'eastus2' `
                -WorkspaceDirectory $script:CpWorkspace -ManifestDirectory $script:CpManifest -PinsPath $script:IsolatedPinsPath `
                -DryRun -OfflineOnly -SkipCheckout
        }
        $spy.Error | Should -Not -BeNullOrEmpty
        $msg = $spy.Error.Exception.Message
        $msg | Should -Match ([regex]::Escape($expectedResolvedDir))
        $msg | Should -Match ([regex]::Escape($script:ExpectedPlaneName))
        $msg | Should -Match ([regex]::Escape($script:ExpectedPlaneCommit))
        @($spy.Calls | Where-Object { $_.subcommand -in @('clone', 'fetch', 'ls-remote', 'pull') }).Count | Should -Be 0
    }
}

Describe '6. Help Parity and AST Verification for -OfflineOnly and -ApprovedMirrorUrl' {
    It 'confirms AST cleanliness, .PARAMETER OfflineOnly, and .PARAMETER ApprovedMirrorUrl help parity on both deploy entry points' {
        foreach ($scriptPath in @($script:FedEntryScript, $script:MlzEntryScript)) {
            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0

            $hdrEnd = if ($ast.ParamBlock) { $ast.ParamBlock.Extent.StartOffset } else { $ast.Extent.Text.Length }
            $hdrText = $ast.Extent.Text.Substring(0, $hdrEnd)
            $hdrText | Should -Not -Match '(?m)^[ \t]*#[^\r\n]*\r?\n[ \t]*<#'

            $helpObj = Get-Help -Name $scriptPath -Full
            $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
            $rawDocParams = @([regex]::Matches($hdrText, '(?im)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value })
            $helpMap = @{}
            foreach ($hp in @($helpObj.parameters.parameter)) { $helpMap["$($hp.name)"] = $hp }

            foreach ($reqParam in @('OfflineOnly', 'ApprovedMirrorUrl')) {
                ($declared -contains $reqParam) | Should -BeTrue -Because "$scriptPath declared $reqParam"
                ($rawDocParams -contains $reqParam) | Should -BeTrue -Because "$scriptPath .PARAMETER $reqParam"
                $helpMap.ContainsKey($reqParam) | Should -BeTrue -Because "$scriptPath Get-Help $reqParam"
                ([string]$helpMap[$reqParam].description.Text).Trim() | Should -Not -BeNullOrEmpty -Because "$scriptPath $reqParam description"
            }
            foreach ($pname in $declared) {
                ($rawDocParams -contains $pname) | Should -BeTrue -Because "$scriptPath missing .PARAMETER $pname"
                $helpMap.ContainsKey($pname) | Should -BeTrue -Because "$scriptPath Get-Help missing $pname"
            }
            foreach ($dp in $rawDocParams) {
                ($declared -contains $dp) | Should -BeTrue -Because "$scriptPath orphaned .PARAMETER $dp"
            }
        }

        $helpParityScript = Join-Path $script:RepoRoot 'scripts/ops/Check-PsHelpParity.ps1'
        if (Test-Path -LiteralPath $helpParityScript -PathType Leaf) {
            $parityOut = & pwsh -NoProfile -File $helpParityScript -Root $script:RepoRoot -EntryPoints 'scripts/deploy/Invoke-FederalAvdDeploy.ps1,scripts/deploy/Invoke-MissionLzDeploy.ps1'
            $LASTEXITCODE | Should -Be 0
            ($parityOut -join "`n") | Should -Match 'RESULT PASS'
        }
    }
}
