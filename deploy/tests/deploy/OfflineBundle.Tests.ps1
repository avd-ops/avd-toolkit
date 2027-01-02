# Community research project. Use at your own risk. No warranty.
#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.99.99' }

BeforeAll {
    $script:RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    $script:BuilderScript = Join-Path $script:RepoRoot 'scripts/deploy/New-AvdOfflineDeliveryBundle.ps1'
    $script:VerifierScript = Join-Path $script:RepoRoot 'scripts/deploy/Test-AvdOfflineDeliveryBundle.ps1'
    $script:FedModulePath = Join-Path $script:RepoRoot 'scripts/deploy/FederalAvdDeploy.psm1'
    $script:MlzModulePath = Join-Path $script:RepoRoot 'scripts/deploy/MissionLzDeploy.psm1'
    $script:SourceDeployDir = Join-Path $script:RepoRoot 'contracts/deploy'
    $script:SourceAzModulesPath = Join-Path $script:RepoRoot 'contracts/az-modules.json'
    $script:RealGitExe = (Get-Command -Name 'git' -CommandType Application | Select-Object -First 1).Source
    $script:Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

    function script:New-BundleTestTempDir {
        param([string]$Prefix = 'avdops-phase4-')
        $suffix = [System.Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(6)).ToLowerInvariant()
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ($Prefix + $suffix)
        [void][System.IO.Directory]::CreateDirectory($dir)
        return [System.IO.Path]::GetFullPath($dir)
    }

    function script:Write-Utf8NoBomLf {
        param(
            [Parameter(Mandatory)][string]$Path,
            [Parameter(Mandatory)][string]$Content
        )
        $parent = Split-Path -Parent $Path
        if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
            [void][System.IO.Directory]::CreateDirectory($parent)
        }
        $normalized = ($Content -replace "`r`n", "`n") -replace "`r", "`n"
        [System.IO.File]::WriteAllText($Path, $normalized, $script:Utf8NoBom)
    }

    function script:Invoke-IsolatedTestGit {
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
            $out = & $script:RealGitExe -C $RepoDir @GitArgs 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "git $($GitArgs -join ' ') failed ($LASTEXITCODE): $($out | Out-String)"
            }
            return $out
        }
        finally {
            if ($null -eq $prevNoSys) {
                Remove-Item -LiteralPath 'Env:GIT_CONFIG_NOSYSTEM' -ErrorAction SilentlyContinue
            }
            else {
                $env:GIT_CONFIG_NOSYSTEM = $prevNoSys
            }
            if ($null -eq $prevGlobal) {
                Remove-Item -LiteralPath 'Env:GIT_CONFIG_GLOBAL' -ErrorAction SilentlyContinue
            }
            else {
                $env:GIT_CONFIG_GLOBAL = $prevGlobal
            }
            if ($null -eq $prevPrompt) {
                Remove-Item -LiteralPath 'Env:GIT_TERMINAL_PROMPT' -ErrorAction SilentlyContinue
            }
            else {
                $env:GIT_TERMINAL_PROMPT = $prevPrompt
            }
        }
    }

    function script:Write-ContractLockFile {
        param(
            [Parameter(Mandatory)][string]$TargetPath,
            [Parameter(Mandatory)][string]$LockPath,
            [Parameter(Mandatory)][string]$CatalogPathLabel
        )
        $rawBytes = [System.IO.File]::ReadAllBytes($TargetPath)
        $shaHex = ([System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($rawBytes))).ToLowerInvariant()
        $lockObj = [ordered]@{
            schema      = 'avd-pricing-catalog-lock/v1'
            catalogPath = $CatalogPathLabel
            pricedAtUtc = '2027-01-02T00:00:00Z'
            rawLfSha256 = "sha256:$shaHex"
            bytes       = $rawBytes.LongLength
        }
        $json = (($lockObj | ConvertTo-Json -Depth 5) -replace "`r`n", "`n") + "`n"
        Write-Utf8NoBomLf -Path $LockPath -Content $json
    }

    function script:New-DummyZipWithSha256 {
        param(
            [Parameter(Mandatory)][string]$StageDir,
            [Parameter(Mandatory)][string]$ZipName,
            [string]$EntryName = 'payload.txt',
            [string]$EntryContent = 'dummy-offline-payload'
        )
        [void][System.IO.Directory]::CreateDirectory($StageDir)
        $zipPath = Join-Path $StageDir $ZipName
        $srcDir = Join-Path $StageDir ([System.IO.Path]::GetFileNameWithoutExtension($ZipName) + '-src')
        [void][System.IO.Directory]::CreateDirectory($srcDir)
        Write-Utf8NoBomLf -Path (Join-Path $srcDir $EntryName) -Content ($EntryContent + "`n")
        if (Test-Path -LiteralPath $zipPath) {
            Remove-Item -LiteralPath $zipPath -Force
        }
        [System.IO.Compression.ZipFile]::CreateFromDirectory($srcDir, $zipPath)
        Remove-Item -LiteralPath $srcDir -Recurse -Force

        $zipBytes = [System.IO.File]::ReadAllBytes($zipPath)
        $shaHex = ([System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($zipBytes))).ToLowerInvariant()
        $shaPath = "$zipPath.sha256"
        Write-Utf8NoBomLf -Path $shaPath -Content "$shaHex  $ZipName`n"
        return [pscustomobject]@{
            ZipPath = $zipPath
            ShaPath = $shaPath
            Sha256  = $shaHex
        }
    }

    function script:New-MockAzModulesTree {
        param([Parameter(Mandatory)][string]$RootDir)
        [void][System.IO.Directory]::CreateDirectory($RootDir)
        $azSpec = ([System.IO.File]::ReadAllText($script:SourceAzModulesPath, $script:Utf8NoBom)) | ConvertFrom-Json -AsHashtable
        foreach ($entry in $azSpec['modules'].GetEnumerator()) {
            $modName = [string]$entry.Key
            $pinVer = [string]$entry.Value['pinnedVersion']
            $modVerDir = Join-Path (Join-Path $RootDir $modName) $pinVer
            [void][System.IO.Directory]::CreateDirectory($modVerDir)
            Write-Utf8NoBomLf -Path (Join-Path $modVerDir "$modName.psd1") -Content "@{ ModuleVersion = '$pinVer'; RootModule = '$modName.psm1' }`n"
            Write-Utf8NoBomLf -Path (Join-Path $modVerDir "$modName.psm1") -Content "# mock $modName $pinVer`n"
        }
        # Include excluded Az.ResourceGraph in source tree to verify builder excludes it
        $excludedDir = Join-Path $RootDir 'Az.ResourceGraph/1.0.0'
        [void][System.IO.Directory]::CreateDirectory($excludedDir)
        Write-Utf8NoBomLf -Path (Join-Path $excludedDir 'Az.ResourceGraph.psd1') -Content "@{ ModuleVersion = '1.0.0'; RootModule = 'Az.ResourceGraph.psm1' }`n"
        Write-Utf8NoBomLf -Path (Join-Path $excludedDir 'Az.ResourceGraph.psm1') -Content "# excluded module`n"
        return $azSpec
    }

    function script:New-SyntheticPhase4Fixture {
        param([Parameter(Mandatory)][string]$BaseDir)
        $fedRepo = Join-Path $BaseDir 'src-federalavd'
        $mlzRepo = Join-Path $BaseDir 'src-missionlz'
        $contractRoot = Join-Path $BaseDir 'mock-contract-root'
        $siteDeploy = Join-Path $contractRoot 'site/deploy'
        $contractsDir = Join-Path $contractRoot 'contracts'
        $scriptsDeployDir = Join-Path $contractRoot 'scripts/deploy'
        $assetsDir = Join-Path $BaseDir 'staged-assets'
        $azModulesSrc = Join-Path $BaseDir 'staged-az-modules'

        [void][System.IO.Directory]::CreateDirectory($fedRepo)
        [void][System.IO.Directory]::CreateDirectory($mlzRepo)
        [void][System.IO.Directory]::CreateDirectory($siteDeploy)
        [void][System.IO.Directory]::CreateDirectory($contractsDir)
        [void][System.IO.Directory]::CreateDirectory($scriptsDeployDir)

        # Synthetic FederalAVD repo matching snapshot template paths
        $fedTemplates = @(
            'deployments/networking/networking.json',
            'deployments/sharedServices/sharedServices.json',
            'deployments/hostpoolPoc/hostpoolPoc.json',
            'deployments/hostpools/hostpool.json',
            'deployments/automatedHostPools/automatedHostPool.json'
        )
        foreach ($rel in $fedTemplates) {
            $dst = Join-Path $fedRepo $rel
            $snapSrc = Join-Path $script:RepoRoot (Join-Path 'tests/fixtures/federalavd-snapshot' $rel)
            if (Test-Path -LiteralPath $snapSrc -PathType Leaf) {
                $txt = [System.IO.File]::ReadAllText($snapSrc, $script:Utf8NoBom)
                Write-Utf8NoBomLf -Path $dst -Content $txt
            }
            else {
                $arm = (@{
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
                } | ConvertTo-Json -Depth 6) + "`n"
                Write-Utf8NoBomLf -Path $dst -Content $arm
            }
        }
        [void](Invoke-IsolatedTestGit -RepoDir $fedRepo -GitArgs @('init', '-q'))
        [void](Invoke-IsolatedTestGit -RepoDir $fedRepo -GitArgs @('config', 'user.name', 'avdops-test'))
        [void](Invoke-IsolatedTestGit -RepoDir $fedRepo -GitArgs @('config', 'user.email', 'test@contoso.example'))
        [void](Invoke-IsolatedTestGit -RepoDir $fedRepo -GitArgs @('add', '-A'))
        [void](Invoke-IsolatedTestGit -RepoDir $fedRepo -GitArgs @('commit', '-q', '-m', 'init synthetic federalavd'))
        $fedSha = ([string](Invoke-IsolatedTestGit -RepoDir $fedRepo -GitArgs @('rev-parse', 'HEAD'))).Trim().ToLowerInvariant()

        # Synthetic MissionLZ repo matching contract template paths
        Write-Utf8NoBomLf -Path (Join-Path $mlzRepo 'src/mlz.json') -Content ('{"$schema":"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#","contentVersion":"1.0.0.0","parameters":{"identifier":{"type":"string"}},"resources":[]}' + "`n")
        Write-Utf8NoBomLf -Path (Join-Path $mlzRepo 'src/add-ons/nat-gateway/solution.json') -Content ('{"$schema":"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#","contentVersion":"1.0.0.0","parameters":{"hubVirtualNetworkResourceId":{"type":"string"}},"resources":[]}' + "`n")
        Write-Utf8NoBomLf -Path (Join-Path $mlzRepo 'src/add-ons/virtual-network-gateway/solution.json') -Content ('{"$schema":"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#","contentVersion":"1.0.0.0","parameters":{"sharedKey":{"type":"securestring"}},"resources":[]}' + "`n")
        [void](Invoke-IsolatedTestGit -RepoDir $mlzRepo -GitArgs @('init', '-q'))
        [void](Invoke-IsolatedTestGit -RepoDir $mlzRepo -GitArgs @('config', 'user.name', 'avdops-test'))
        [void](Invoke-IsolatedTestGit -RepoDir $mlzRepo -GitArgs @('config', 'user.email', 'test@contoso.example'))
        [void](Invoke-IsolatedTestGit -RepoDir $mlzRepo -GitArgs @('add', '-A'))
        [void](Invoke-IsolatedTestGit -RepoDir $mlzRepo -GitArgs @('commit', '-q', '-m', 'init synthetic missionlz'))
        $mlzSha = ([string](Invoke-IsolatedTestGit -RepoDir $mlzRepo -GitArgs @('rev-parse', 'HEAD'))).Trim().ToLowerInvariant()

        # Copy contracts and pin synthetic SHAs with valid lockfiles
        foreach ($jf in (Get-ChildItem -LiteralPath $script:SourceDeployDir -Filter '*.json' -File)) {
            if ($jf.Name -eq 'baseline.lock.json') { continue }
            if ($jf.Name -eq 'probe-contract.json') {
                Copy-Item -LiteralPath $jf.FullName -Destination (Join-Path $scriptsDeployDir 'probe-contract.json') -Force
                continue
            }
            Copy-Item -LiteralPath $jf.FullName -Destination (Join-Path $siteDeploy $jf.Name) -Force
        }
        Copy-Item -LiteralPath $script:SourceAzModulesPath -Destination (Join-Path $contractsDir 'az-modules.json') -Force

        $fedContractPath = Join-Path $siteDeploy 'deploy-contract.json'
        $fedContractObj = ([System.IO.File]::ReadAllText($fedContractPath, $script:Utf8NoBom)) | ConvertFrom-Json -AsHashtable
        $fedContractObj['pinnedSha40'] = $fedSha
        Write-Utf8NoBomLf -Path $fedContractPath -Content ((($fedContractObj | ConvertTo-Json -Depth 14)) + "`n")
        Write-ContractLockFile -TargetPath $fedContractPath -LockPath (Join-Path $siteDeploy 'deploy-contract.lock.json') -CatalogPathLabel 'site/deploy/deploy-contract.json'

        $snapPath = Join-Path $siteDeploy 'federalavd-schema-snapshot.json'
        $snapObj = ([System.IO.File]::ReadAllText($snapPath, $script:Utf8NoBom)) | ConvertFrom-Json -AsHashtable
        $snapObj['ref'] = $fedSha
        Write-Utf8NoBomLf -Path $snapPath -Content ((($snapObj | ConvertTo-Json -Depth 14)) + "`n")

        $mlzContractPath = Join-Path $siteDeploy 'missionlz-contract.json'
        $mlzContractObj = ([System.IO.File]::ReadAllText($mlzContractPath, $script:Utf8NoBom)) | ConvertFrom-Json -AsHashtable
        $mlzContractObj['pinnedSha40'] = $mlzSha
        Write-Utf8NoBomLf -Path $mlzContractPath -Content ((($mlzContractObj | ConvertTo-Json -Depth 20)) + "`n")
        Write-ContractLockFile -TargetPath $mlzContractPath -LockPath (Join-Path $siteDeploy 'missionlz-contract.lock.json') -CatalogPathLabel 'site/deploy/missionlz-contract.json'

        # Dummy pre-staged release ZIPs + .sha256, portal ZIP, Sigstore artifacts, and Az modules
        $inspectZip = New-DummyZipWithSha256 -StageDir $assetsDir -ZipName 'avd-inspect-v1.2.3.zip' -EntryName 'avd_deployment_validator.ps1' -EntryContent '# dummy validator'
        $toolkitZip = New-DummyZipWithSha256 -StageDir $assetsDir -ZipName 'avd-toolkit-deploy-1.0.0.zip' -EntryName 'Invoke-FederalAvdDeploy.ps1' -EntryContent '# dummy toolkit'
        $portalZip = New-DummyZipWithSha256 -StageDir $assetsDir -ZipName 'federalavd-deploy-offline.zip' -EntryName 'index.html' -EntryContent '<html><body>offline</body></html>'

        $trustedRootPath = Join-Path $assetsDir 'trusted_root.jsonl'
        Write-Utf8NoBomLf -Path $trustedRootPath -Content ('{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}' + "`n")
        $inspectIntotoPath = Join-Path $assetsDir 'avd-inspect-v1.2.3.zip.intoto.jsonl'
        Write-Utf8NoBomLf -Path $inspectIntotoPath -Content ('{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}' + "`n")
        $toolkitIntotoPath = Join-Path $assetsDir 'avd-toolkit-deploy-1.0.0.zip.intoto.jsonl'
        Write-Utf8NoBomLf -Path $toolkitIntotoPath -Content ('{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}' + "`n")

        $azSpec = New-MockAzModulesTree -RootDir $azModulesSrc

        return [pscustomobject]@{
            BaseDir             = $BaseDir
            FederalAvdRepo      = $fedRepo
            FederalAvdSha       = $fedSha
            MissionLzRepo       = $mlzRepo
            MissionLzSha        = $mlzSha
            ContractRoot        = $contractRoot
            InspectAssetPath    = $inspectZip.ZipPath
            ToolkitAssetPath    = $toolkitZip.ZipPath
            PortalZipPath       = $portalZip.ZipPath
            TrustedRootPath     = $trustedRootPath
            InspectIntotoPath   = $inspectIntotoPath
            ToolkitIntotoPath   = $toolkitIntotoPath
            AzModulesSourcePath = $azModulesSrc
            AzModulesSpec       = $azSpec
        }
    }

    function script:Invoke-GitSpyForIntegration {
        param([Parameter(Mandatory)][scriptblock]$Action)
        $spyDir = New-BundleTestTempDir -Prefix 'avdops-p4spy-'
        $logPath = Join-Path $spyDir 'git-calls.jsonl'
        $psShimPath = Join-Path $spyDir 'git-spy.ps1'
        $shimBody = @'
$logFile = $env:AVDOPS_P4_SPY_LOG
$realGit = $env:AVDOPS_P4_REAL_GIT
$subcmd = ''
$skipNext = $false
foreach ($a in $args) {
    $s = [string]$a
    if ($skipNext) { $skipNext = $false; continue }
    if ($s -in @('-C', '-c', '--git-dir', '--work-tree')) { $skipNext = $true; continue }
    if ($s.StartsWith('-')) { continue }
    $subcmd = $s
    break
}
$entry = [ordered]@{ subcommand = $subcmd; args = @($args | ForEach-Object { [string]$_ }) } | ConvertTo-Json -Compress
[System.IO.File]::AppendAllText($logFile, $entry + "`n", [System.Text.UTF8Encoding]::new($false))
& $realGit @args
exit $LASTEXITCODE
'@
        Write-Utf8NoBomLf -Path $psShimPath -Content $shimBody
        if ($IsWindows) {
            $cmdPath = Join-Path $spyDir 'git.cmd'
            $cmdBody = "@echo off`r`npwsh -NoProfile -ExecutionPolicy Bypass -File `"%~dp0git-spy.ps1`" %*`r`n"
            [System.IO.File]::WriteAllText($cmdPath, $cmdBody, [System.Text.UTF8Encoding]::new($false))
        }
        else {
            $shPath = Join-Path $spyDir 'git'
            $shBody = "#!/bin/sh`nexec pwsh -NoProfile -File `"`$(dirname `"`$0`")/git-spy.ps1`" `"`$@`"`n"
            Write-Utf8NoBomLf -Path $shPath -Content $shBody
            & chmod +x $shPath
        }
        $prevPath = $env:PATH
        $prevLog = $env:AVDOPS_P4_SPY_LOG
        $prevReal = $env:AVDOPS_P4_REAL_GIT
        try {
            $env:AVDOPS_P4_SPY_LOG = $logPath
            $env:AVDOPS_P4_REAL_GIT = $script:RealGitExe
            $env:PATH = "$spyDir$([System.IO.Path]::PathSeparator)$prevPath"
            $res = & $Action
            $calls = @()
            if (Test-Path -LiteralPath $logPath -PathType Leaf) {
                $calls = @(Get-Content -LiteralPath $logPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_ | ConvertFrom-Json })
            }
            return [pscustomobject]@{ Result = $res; Calls = $calls }
        }
        finally {
            $env:PATH = $prevPath
            if ($null -eq $prevLog) { Remove-Item -LiteralPath 'Env:AVDOPS_P4_SPY_LOG' -ErrorAction SilentlyContinue } else { $env:AVDOPS_P4_SPY_LOG = $prevLog }
            if ($null -eq $prevReal) { Remove-Item -LiteralPath 'Env:AVDOPS_P4_REAL_GIT' -ErrorAction SilentlyContinue } else { $env:AVDOPS_P4_REAL_GIT = $prevReal }
            if (Test-Path -LiteralPath $spyDir) {
                Remove-Item -LiteralPath $spyDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Import-Module -Name $script:FedModulePath -Force
    Import-Module -Name $script:MlzModulePath -Force
    $script:SuiteTemp = New-BundleTestTempDir -Prefix 'avdops-p4suite-'
}

AfterAll {
    if ($script:SuiteTemp -and (Test-Path -LiteralPath $script:SuiteTemp)) {
        Remove-Item -LiteralPath $script:SuiteTemp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe '1. Bundle Generation and Manifest Schema (avd-offline-delivery-manifest/v1)' {
    BeforeEach {
        $script:CaseTemp = New-BundleTestTempDir -Prefix 'avdops-p4case1-'
    }
    AfterEach {
        if ($script:CaseTemp -and (Test-Path -LiteralPath $script:CaseTemp)) {
            Remove-Item -LiteralPath $script:CaseTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'builds a complete offline bundle with pinned git bundles, releases, 14 Az modules (excluding Az.ResourceGraph), copied verifier, and valid manifest' {
        $fx = New-SyntheticPhase4Fixture -BaseDir (Join-Path $script:CaseTemp 'fx')
        $bundleOut = Join-Path $script:CaseTemp 'bundle-out'

        $buildResult = & $script:BuilderScript `
            -OutputPath $bundleOut `
            -AvdInspectAssetPath $fx.InspectAssetPath `
            -AvdToolkitAssetPath $fx.ToolkitAssetPath `
            -FederalAvdSource $fx.FederalAvdRepo `
            -MissionLzSource $fx.MissionLzRepo `
            -AzModulesSourcePath $fx.AzModulesSourcePath `
            -RepoRoot $script:RepoRoot `
            -ContractRoot $fx.ContractRoot

        $buildResult | Should -Not -BeNullOrEmpty
        $buildResult.OutputPath | Should -Be $bundleOut
        $buildResult.ManifestSha256 | Should -Match '\A[0-9a-f]{64}\z'
        $buildResult.FileCount | Should -BeGreaterThan 0

        $fedShort8 = $fx.FederalAvdSha.Substring(0, 8)
        $mlzShort8 = $fx.MissionLzSha.Substring(0, 8)

        Test-Path -LiteralPath (Join-Path $bundleOut 'manifest.sha256.json') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleOut 'Test-AvdOfflineDeliveryBundle.ps1') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleOut "repos/federalavd-$fedShort8.bundle") -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleOut "repos/missionlz-$mlzShort8.bundle") -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleOut 'releases/avd-inspect/avd-inspect-v1.2.3.zip') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleOut 'releases/avd-inspect/avd-inspect-v1.2.3.zip.sha256') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleOut 'releases/avd-toolkit/avd-toolkit-deploy-1.0.0.zip') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleOut 'releases/avd-toolkit/avd-toolkit-deploy-1.0.0.zip.sha256') -PathType Leaf | Should -BeTrue

        # Default opt-in outputs must be omitted
        Test-Path -LiteralPath (Join-Path $bundleOut 'portal') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $bundleOut 'attestations') | Should -BeFalse

        # All 14 Az modules staged, Az.ResourceGraph excluded
        $stagedModDirs = @(Get-ChildItem -LiteralPath (Join-Path $bundleOut 'az-modules') -Directory | Select-Object -ExpandProperty Name | Sort-Object)
        $expectedMods = @($fx.AzModulesSpec['modules'].Keys | Sort-Object)
        $stagedModDirs | Should -Be $expectedMods
        ($stagedModDirs -contains 'Az.ResourceGraph') | Should -BeFalse

        # Validate manifest schema and per-file metadata
        $manifestBytes = [System.IO.File]::ReadAllBytes((Join-Path $bundleOut 'manifest.sha256.json'))
        ($manifestBytes.Length -ge 3 -and $manifestBytes[0] -eq 0xEF) | Should -BeFalse
        $manifest = ([System.IO.File]::ReadAllText((Join-Path $bundleOut 'manifest.sha256.json'), $script:Utf8NoBom)) | ConvertFrom-Json -AsHashtable
        $manifest['schema'] | Should -Be 'avd-offline-delivery-manifest/v1'
        $manifest['pins']['federalAvdSha40'] | Should -Be $fx.FederalAvdSha
        $manifest['pins']['missionLzSha40'] | Should -Be $fx.MissionLzSha
        $manifest['pins']['avdInspectTag'] | Should -Be 'v1.2.3'
        $manifest['pins']['avdToolkitTag'] | Should -Be 'deploy/v1.0.0'
        $manifest['pins']['azModulesSchema'] | Should -Be 'avd-deploy-az-modules/v1'

        @($manifest['files']).Count | Should -Be $buildResult.FileCount
        foreach ($entry in $manifest['files']) {
            @($entry.Keys) | Should -Contain 'path'
            @($entry.Keys) | Should -Contain 'category'
            @($entry.Keys) | Should -Contain 'source'
            @($entry.Keys) | Should -Contain 'version'
            @($entry.Keys) | Should -Contain 'size'
            @($entry.Keys) | Should -Contain 'sha256'
            [string]::IsNullOrWhiteSpace([string]$entry['source']) | Should -BeFalse
            [string]::IsNullOrWhiteSpace([string]$entry['version']) | Should -BeFalse
            [long]$entry['size'] | Should -BeGreaterOrEqual 0
            [string]$entry['sha256'] | Should -Match '\A[0-9a-f]{64}\z'
            [string]$entry['path'] | Should -Not -Match 'Az\.ResourceGraph'
        }
    }
}

Describe '2. Verifier Pass and Out-of-Band ExpectedManifestSha256 Enforcement' {
    BeforeEach {
        $script:CaseTemp = New-BundleTestTempDir -Prefix 'avdops-p4case2-'
    }
    AfterEach {
        if ($script:CaseTemp -and (Test-Path -LiteralPath $script:CaseTemp)) {
            Remove-Item -LiteralPath $script:CaseTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'passes -PassThru with exact -ExpectedManifestSha256 and rejects wrong -ExpectedManifestSha256 before parsing manifest JSON' {
        $fx = New-SyntheticPhase4Fixture -BaseDir (Join-Path $script:CaseTemp 'fx')
        $bundleOut = Join-Path $script:CaseTemp 'bundle-out'

        $buildResult = & $script:BuilderScript `
            -OutputPath $bundleOut `
            -AvdInspectAssetPath $fx.InspectAssetPath `
            -AvdToolkitAssetPath $fx.ToolkitAssetPath `
            -FederalAvdSource $fx.FederalAvdRepo `
            -MissionLzSource $fx.MissionLzRepo `
            -AzModulesSourcePath $fx.AzModulesSourcePath `
            -RepoRoot $script:RepoRoot `
            -ContractRoot $fx.ContractRoot

        $copiedVerifier = Join-Path $bundleOut 'Test-AvdOfflineDeliveryBundle.ps1'
        (Get-FileHash -Algorithm SHA256 -LiteralPath $copiedVerifier).Hash | Should -Be (Get-FileHash -Algorithm SHA256 -LiteralPath $script:VerifierScript).Hash
        $verifyRes = & $copiedVerifier -BundlePath $bundleOut -ExpectedManifestSha256 $buildResult.ManifestSha256 -PassThru
        $verifyRes.IsValid | Should -BeTrue
        $verifyRes.ManifestSha256 | Should -Be $buildResult.ManifestSha256
        $verifyRes.VerifiedFileCount | Should -Be $buildResult.FileCount
        $verifyRes.Pins.federalAvdSha40 | Should -Be $fx.FederalAvdSha

        # Wrong ExpectedManifestSha256 must fail
        $wrongSha = if ($buildResult.ManifestSha256.StartsWith('0')) { 'f' + ('0' * 63) } else { '0' * 64 }
        { & $script:VerifierScript -BundlePath $bundleOut -ExpectedManifestSha256 $wrongSha } |
            Should -Throw '*Manifest SHA-256 mismatch*'

        # Prove ExpectedManifestSha256 is checked BEFORE parsing JSON (invalid JSON + mismatched expected SHA throws SHA mismatch, not JSON parse error)
        Write-Utf8NoBomLf -Path (Join-Path $bundleOut 'manifest.sha256.json') -Content '{not-valid-json'
        { & $script:VerifierScript -BundlePath $bundleOut -ExpectedManifestSha256 $buildResult.ManifestSha256 } |
            Should -Throw '*Manifest SHA-256 mismatch*'
    }
}

Describe '3. Single-Byte Tamper, Missing/Extra Files, Case-Collision, and OutputPath Guards' {
    BeforeEach {
        $script:CaseTemp = New-BundleTestTempDir -Prefix 'avdops-p4case3-'
        $script:Fx3 = New-SyntheticPhase4Fixture -BaseDir (Join-Path $script:CaseTemp 'fx')
        $script:Bundle3 = Join-Path $script:CaseTemp 'bundle'
        $script:Build3 = & $script:BuilderScript `
            -OutputPath $script:Bundle3 `
            -AvdInspectAssetPath $script:Fx3.InspectAssetPath `
            -AvdToolkitAssetPath $script:Fx3.ToolkitAssetPath `
            -FederalAvdSource $script:Fx3.FederalAvdRepo `
            -MissionLzSource $script:Fx3.MissionLzRepo `
            -AzModulesSourcePath $script:Fx3.AzModulesSourcePath `
            -RepoRoot $script:RepoRoot `
            -ContractRoot $script:Fx3.ContractRoot
    }
    AfterEach {
        if ($script:CaseTemp -and (Test-Path -LiteralPath $script:CaseTemp)) {
            Remove-Item -LiteralPath $script:CaseTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'fails when a single byte is flipped in <TargetKind>' -TestCases @(
        @{ TargetKind = 'git bundle'; RelPattern = 'repos/federalavd-*.bundle' }
        @{ TargetKind = 'release zip'; RelPattern = 'releases/avd-inspect/*.zip' }
        @{ TargetKind = 'az-modules file'; RelPattern = 'az-modules/Az.Accounts/*/Az.Accounts.psm1' }
    ) {
        $targetFile = Get-Item -Path (Join-Path $script:Bundle3 $RelPattern) | Select-Object -First 1
        $targetFile | Should -Not -BeNullOrEmpty
        $bytes = [System.IO.File]::ReadAllBytes($targetFile.FullName)
        $bytes.Length | Should -BeGreaterThan 0
        $bytes[0] = $bytes[0] -bxor 0x01
        [System.IO.File]::WriteAllBytes($targetFile.FullName, $bytes)

        { & $script:VerifierScript -BundlePath $script:Bundle3 -ExpectedManifestSha256 $script:Build3.ManifestSha256 } |
            Should -Throw '*SHA-256 mismatch for*'
    }

    It 'fails when a listed file is deleted' {
        $zipFile = Join-Path $script:Bundle3 'releases/avd-toolkit/avd-toolkit-deploy-1.0.0.zip'
        Remove-Item -LiteralPath $zipFile -Force

        { & $script:VerifierScript -BundlePath $script:Bundle3 -ExpectedManifestSha256 $script:Build3.ManifestSha256 } |
            Should -Throw '*Missing bundle file listed in manifest*'
    }

    It 'fails on unlisted extra files by default and passes when -AllowExtraFiles is supplied' {
        Write-Utf8NoBomLf -Path (Join-Path $script:Bundle3 'notes-extra.txt') -Content "extra`n"

        { & $script:VerifierScript -BundlePath $script:Bundle3 -ExpectedManifestSha256 $script:Build3.ManifestSha256 } |
            Should -Throw '*Unlisted extra file found in bundle*'

        $res = & $script:VerifierScript -BundlePath $script:Bundle3 -ExpectedManifestSha256 $script:Build3.ManifestSha256 -AllowExtraFiles -PassThru
        $res.IsValid | Should -BeTrue
    }

    It 'rejects duplicate manifest path entries differing only by case (NTFS case-collision)' {
        $manifestPath = Join-Path $script:Bundle3 'manifest.sha256.json'
        $manifestObj = ([System.IO.File]::ReadAllText($manifestPath, $script:Utf8NoBom)) | ConvertFrom-Json -AsHashtable
        $firstEntry = $manifestObj['files'][0]
        $dupEntry = [ordered]@{
            path     = ([string]$firstEntry['path']).ToUpperInvariant()
            category = $firstEntry['category']
            source   = $firstEntry['source']
            version  = $firstEntry['version']
            size     = $firstEntry['size']
            sha256   = $firstEntry['sha256']
        }
        $manifestObj['files'] = @($manifestObj['files']) + @($dupEntry)
        Write-Utf8NoBomLf -Path $manifestPath -Content ((($manifestObj | ConvertTo-Json -Depth 8)) + "`n")

        { & $script:VerifierScript -BundlePath $script:Bundle3 } |
            Should -Throw '*Duplicate manifest path detected (case-insensitive)*'
    }

    It 'rejects JSON object for files and fractional numeric size' {
        $manifestPath = Join-Path $script:Bundle3 'manifest.sha256.json'
        $manifestObj = ([System.IO.File]::ReadAllText($manifestPath, $script:Utf8NoBom)) | ConvertFrom-Json -AsHashtable
        $manifestObj['files'] = @{ 'a' = 'b' }
        Write-Utf8NoBomLf -Path $manifestPath -Content ((($manifestObj | ConvertTo-Json -Depth 8)) + "`n")
        { & $script:VerifierScript -BundlePath $script:Bundle3 } |
            Should -Throw "*Manifest missing 'files' array*"

        $manifestObj2 = [ordered]@{
            schema = 'avd-offline-delivery-manifest/v1'
            generatedAtUtc = '2027-01-02T00:00:00Z'
            pins = [ordered]@{}
            files = @([ordered]@{
                path = 'Test-AvdOfflineDeliveryBundle.ps1'
                category = 'verifier-script'
                source = 'test'
                version = '1.0.0'
                size = 10.9
                sha256 = ('0' * 64)
            })
        }
        Write-Utf8NoBomLf -Path $manifestPath -Content ((($manifestObj2 | ConvertTo-Json -Depth 8)) + "`n")
        { & $script:VerifierScript -BundlePath $script:Bundle3 } |
            Should -Throw '*non-integer number*'
    }

    It 'rejects non-empty -OutputPath without -Force and refuses git working trees without -AllowInRepo' {
        $nonEmptyDir = Join-Path $script:CaseTemp 'non-empty'
        [void][System.IO.Directory]::CreateDirectory($nonEmptyDir)
        Write-Utf8NoBomLf -Path (Join-Path $nonEmptyDir 'preexisting.txt') -Content "keep`n"

        {
            & $script:BuilderScript `
                -OutputPath $nonEmptyDir `
                -AvdInspectAssetPath $script:Fx3.InspectAssetPath `
                -AvdToolkitAssetPath $script:Fx3.ToolkitAssetPath `
                -FederalAvdSource $script:Fx3.FederalAvdRepo `
                -SkipMissionLz `
                -AzModulesSourcePath $script:Fx3.AzModulesSourcePath `
                -RepoRoot $script:RepoRoot `
                -ContractRoot $script:Fx3.ContractRoot
        } | Should -Throw '*already exists and is non-empty*'

        # -Force overwrites non-empty directory cleanly
        $forced = & $script:BuilderScript `
            -OutputPath $nonEmptyDir `
            -Force `
            -AvdInspectAssetPath $script:Fx3.InspectAssetPath `
            -AvdToolkitAssetPath $script:Fx3.ToolkitAssetPath `
            -FederalAvdSource $script:Fx3.FederalAvdRepo `
            -SkipMissionLz `
            -AzModulesSourcePath $script:Fx3.AzModulesSourcePath `
            -RepoRoot $script:RepoRoot `
            -ContractRoot $script:Fx3.ContractRoot
        $forced.FileCount | Should -BeGreaterThan 0
        Test-Path -LiteralPath (Join-Path $nonEmptyDir 'preexisting.txt') | Should -BeFalse

        # Synthetic git working tree in temp must be rejected unless -AllowInRepo is passed
        $mockGitTree = Join-Path $script:CaseTemp 'mock-git-worktree'
        [void][System.IO.Directory]::CreateDirectory($mockGitTree)
        [void](Invoke-IsolatedTestGit -RepoDir $mockGitTree -GitArgs @('init', '-q'))
        $inRepoOut = Join-Path $mockGitTree 'nested-bundle'

        {
            & $script:BuilderScript `
                -OutputPath $inRepoOut `
                -AvdInspectAssetPath $script:Fx3.InspectAssetPath `
                -AvdToolkitAssetPath $script:Fx3.ToolkitAssetPath `
                -FederalAvdSource $script:Fx3.FederalAvdRepo `
                -SkipMissionLz `
                -AzModulesSourcePath $script:Fx3.AzModulesSourcePath `
                -RepoRoot $script:RepoRoot `
                -ContractRoot $script:Fx3.ContractRoot
        } | Should -Throw '*Refusing OutputPath inside a git working tree*'
    }
}

Describe '4. Opt-In Switches (-IncludeOfflinePortalZip, -IncludeSigstoreAttestations, -SkipMissionLz, -AzModulesScope)' {
    BeforeEach {
        $script:CaseTemp = New-BundleTestTempDir -Prefix 'avdops-p4case4-'
    }
    AfterEach {
        if ($script:CaseTemp -and (Test-Path -LiteralPath $script:CaseTemp)) {
            Remove-Item -LiteralPath $script:CaseTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'stages portal archive and Sigstore artifacts when opted in, omits MissionLZ with -SkipMissionLz, and narrows Az modules for Deploy (12) and Validator (9)' {
        $fx = New-SyntheticPhase4Fixture -BaseDir (Join-Path $script:CaseTemp 'fx')

        $deployBundleOut = Join-Path $script:CaseTemp 'bundle-deploy'
        $deployRes = & $script:BuilderScript `
            -OutputPath $deployBundleOut `
            -AvdInspectAssetPath $fx.InspectAssetPath `
            -AvdToolkitAssetPath $fx.ToolkitAssetPath `
            -FederalAvdSource $fx.FederalAvdRepo `
            -SkipMissionLz `
            -AzModulesScope 'Deploy' `
            -AzModulesSourcePath $fx.AzModulesSourcePath `
            -IncludeOfflinePortalZip `
            -OfflinePortalZipPath $fx.PortalZipPath `
            -IncludeSigstoreAttestations `
            -SigstoreTrustedRootPath $fx.TrustedRootPath `
            -SigstoreBundlePaths @($fx.InspectIntotoPath, $fx.ToolkitIntotoPath) `
            -RepoRoot $script:RepoRoot `
            -ContractRoot $fx.ContractRoot

        Test-Path -LiteralPath (Join-Path $deployBundleOut 'portal/federalavd-deploy-offline.zip') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $deployBundleOut 'attestations/trusted_root.jsonl') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $deployBundleOut 'releases/avd-inspect/avd-inspect-v1.2.3.zip.intoto.jsonl') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $deployBundleOut 'releases/avd-toolkit/avd-toolkit-deploy-1.0.0.zip.intoto.jsonl') -PathType Leaf | Should -BeTrue
        @(Get-ChildItem -LiteralPath (Join-Path $deployBundleOut 'repos') -Filter 'missionlz-*.bundle' -File).Count | Should -Be 0

        $deployMods = @(Get-ChildItem -LiteralPath (Join-Path $deployBundleOut 'az-modules') -Directory | Select-Object -ExpandProperty Name | Sort-Object)
        $deployMods.Count | Should -Be 12
        ($deployMods -contains 'Az.Monitor') | Should -BeFalse
        ($deployMods -contains 'Az.Storage') | Should -BeFalse
        ($deployMods -contains 'Az.ResourceGraph') | Should -BeFalse

        $deployVerify = & $script:VerifierScript -BundlePath $deployBundleOut -ExpectedManifestSha256 $deployRes.ManifestSha256 -PassThru
        $deployVerify.IsValid | Should -BeTrue

        $validatorBundleOut = Join-Path $script:CaseTemp 'bundle-validator'
        $validatorRes = & $script:BuilderScript `
            -OutputPath $validatorBundleOut `
            -AvdInspectAssetPath $fx.InspectAssetPath `
            -AvdToolkitAssetPath $fx.ToolkitAssetPath `
            -FederalAvdSource $fx.FederalAvdRepo `
            -SkipMissionLz `
            -AzModulesScope 'Validator' `
            -AzModulesSourcePath $fx.AzModulesSourcePath `
            -RepoRoot $script:RepoRoot `
            -ContractRoot $fx.ContractRoot

        $validatorMods = @(Get-ChildItem -LiteralPath (Join-Path $validatorBundleOut 'az-modules') -Directory | Select-Object -ExpandProperty Name | Sort-Object)
        $validatorMods.Count | Should -Be 9
        $expectedValidatorMods = @(
            'Az.Accounts', 'Az.Compute', 'Az.DesktopVirtualization', 'Az.Monitor',
            'Az.Network', 'Az.OperationalInsights', 'Az.RecoveryServices', 'Az.Resources', 'Az.Storage'
        )
        $validatorMods | Should -Be $expectedValidatorMods
        ($validatorMods -contains 'Az.ResourceGraph') | Should -BeFalse

        $validatorVerify = & $script:VerifierScript -BundlePath $validatorBundleOut -ExpectedManifestSha256 $validatorRes.ManifestSha256 -PassThru
        $validatorVerify.IsValid | Should -BeTrue
    }
}

Describe '5. Phase 3 -OfflineOnly End-to-End Integration From Generated Git Bundles' {
    BeforeEach {
        $script:CaseTemp = New-BundleTestTempDir -Prefix 'avdops-p4case5-'
    }
    AfterEach {
        if ($script:CaseTemp -and (Test-Path -LiteralPath $script:CaseTemp)) {
            Remove-Item -LiteralPath $script:CaseTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'clones FederalAVD and MissionLZ from Phase 4 bundles and passes Phase 3 Test-*-Checkout -OfflineOnly -ApprovedMirrorUrl with zero network calls' {
        $fx = New-SyntheticPhase4Fixture -BaseDir (Join-Path $script:CaseTemp 'fx')
        $bundleOut = Join-Path $script:CaseTemp 'bundle'

        $buildResult = & $script:BuilderScript `
            -OutputPath $bundleOut `
            -AvdInspectAssetPath $fx.InspectAssetPath `
            -AvdToolkitAssetPath $fx.ToolkitAssetPath `
            -FederalAvdSource $fx.FederalAvdRepo `
            -MissionLzSource $fx.MissionLzRepo `
            -AzModulesSourcePath $fx.AzModulesSourcePath `
            -RepoRoot $script:RepoRoot `
            -ContractRoot $fx.ContractRoot

        $copiedVerifierInt = Join-Path $bundleOut 'Test-AvdOfflineDeliveryBundle.ps1'
        (Get-FileHash -Algorithm SHA256 -LiteralPath $copiedVerifierInt).Hash | Should -Be (Get-FileHash -Algorithm SHA256 -LiteralPath $script:VerifierScript).Hash
        $verifyRes = & $copiedVerifierInt -BundlePath $bundleOut -ExpectedManifestSha256 $buildResult.ManifestSha256 -PassThru
        $verifyRes.IsValid | Should -BeTrue

        $fedBundleFile = Get-Item -Path (Join-Path $bundleOut 'repos/federalavd-*.bundle') | Select-Object -First 1
        $mlzBundleFile = Get-Item -Path (Join-Path $bundleOut 'repos/missionlz-*.bundle') | Select-Object -First 1
        $fedCloneDir = Join-Path $script:CaseTemp 'cloned-FederalAVD'
        $mlzCloneDir = Join-Path $script:CaseTemp 'cloned-missionlz'

        $fedCloneOut = & $script:RealGitExe clone --quiet $fedBundleFile.FullName $fedCloneDir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($fedCloneOut | Out-String)
        $fedMirror = 'https://mirror.contoso.example/org/FederalAVD.git'
        [void](Invoke-IsolatedTestGit -RepoDir $fedCloneDir -GitArgs @('remote', 'set-url', 'origin', $fedMirror))

        $fedSpy = Invoke-GitSpyForIntegration {
            Test-FederalAvdCheckout -FederalAvdPath $fedCloneDir -RepoRoot $fx.ContractRoot -OfflineOnly -ApprovedMirrorUrl $fedMirror
        }
        $fedSpy.Result.Verified | Should -BeTrue
        $fedSpy.Result.HeadSha | Should -Be $fx.FederalAvdSha
        $fedSpy.Calls.Count | Should -BeGreaterThan 0
        @($fedSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote', 'pull') }).Count | Should -Be 0

        $mlzCloneOut = & $script:RealGitExe clone --quiet $mlzBundleFile.FullName $mlzCloneDir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($mlzCloneOut | Out-String)
        $mlzMirror = 'https://mirror.contoso.example/org/missionlz.git'
        [void](Invoke-IsolatedTestGit -RepoDir $mlzCloneDir -GitArgs @('remote', 'set-url', 'origin', $mlzMirror))

        $mlzSpy = Invoke-GitSpyForIntegration {
            Test-MissionLzCheckout -MissionLzPath $mlzCloneDir -RepoRoot $fx.ContractRoot -OfflineOnly -ApprovedMirrorUrl $mlzMirror
        }
        $mlzSpy.Result.Verified | Should -BeTrue
        $mlzSpy.Result.CommitSha | Should -Be $fx.MissionLzSha
        $mlzSpy.Calls.Count | Should -BeGreaterThan 0
        @($mlzSpy.Calls | Where-Object { $_.subcommand -in @('fetch', 'clone', 'ls-remote', 'pull') }).Count | Should -Be 0
    }
}
