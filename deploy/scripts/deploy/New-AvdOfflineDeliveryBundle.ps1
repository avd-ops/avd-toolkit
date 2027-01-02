# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft. MIT.
#Requires -Version 7.2

<#
.SYNOPSIS
Builds a self-contained, SHA-256-verified offline delivery bundle for avd-toolkit deploy and avd-inspect.

.DESCRIPTION
Prepares a connected-side staging folder containing pinned git bundles for Azure/FederalAVD and Azure/missionlz,
unsigned SLSA-attested avd-inspect and avd-toolkit release archives, pinned Az PowerShell modules from
deploy/contracts/az-modules.json (excluding Az.ResourceGraph), optional offline Deploy portal archive,
optional Sigstore offline attestation artifacts, a copy of Test-AvdOfflineDeliveryBundle.ps1, and a strict
manifest.sha256.json (avd-offline-delivery-manifest/v1).

.PARAMETER OutputPath
Target directory outside git working trees (unless -AllowInRepo is set) where the offline bundle is written.

.PARAMETER AvdInspectTag
Optional avd-inspect release tag (for example, v1.2.3). Defaults to the latest avd-ops/avd-inspect release when downloading online.

.PARAMETER AvdToolkitTag
Optional avd-toolkit release tag (for example, deploy/v1.0.0). Defaults to the latest deploy/v* release when downloading online.

.PARAMETER AvdInspectAssetPath
Optional local path to a pre-staged avd-inspect release ZIP file (bypasses GitHub Release download).

.PARAMETER AvdToolkitAssetPath
Optional local path to a pre-staged avd-toolkit release ZIP file (bypasses GitHub Release download).

.PARAMETER FederalAvdSource
Optional git URL or local git repository path for Azure/FederalAVD. Defaults to pinnedRepoUrl in deploy-contract.json.

.PARAMETER MissionLzSource
Optional git URL or local git repository path for Azure/missionlz. Defaults to pinnedRepoUrl in missionlz-contract.json.

.PARAMETER SkipMissionLz
Omits the Azure/missionlz git bundle when staging spoke-only deployments.

.PARAMETER FullHistory
Creates full-history git bundles instead of shallow/single-commit bundles.

.PARAMETER AzModulesScope
Selects which Az modules from contracts/az-modules.json to stage: All (default, 14 modules), Deploy (12 required deploy modules), or Validator (9 avd_deployment_validator.ps1 modules).

.PARAMETER AzModulesSourcePath
Optional pre-saved local PowerShell module root containing <ModuleName>/<pinnedVersion>/ directories (bypasses Save-Module from PSGallery).

.PARAMETER IncludeOfflinePortalZip
Opt-in switch to stage portal/federalavd-deploy-offline.zip for disconnected Deploy portal usage.

.PARAMETER OfflinePortalZipPath
Optional local path to a pre-staged federalavd-deploy-offline.zip archive used when -IncludeOfflinePortalZip is specified.

.PARAMETER IncludeSigstoreAttestations
Opt-in switch to stage attestations/trusted_root.jsonl and <release>.intoto.jsonl bundles for offline gh attestation verify checks.

.PARAMETER SigstoreTrustedRootPath
Optional local path to a pre-fetched Sigstore trusted_root.jsonl file used when -IncludeSigstoreAttestations is specified.

.PARAMETER SigstoreBundlePaths
Optional local paths to pre-fetched *.intoto.jsonl attestation bundle files used when -IncludeSigstoreAttestations is specified.

.PARAMETER AllowInRepo
Allows -OutputPath to reside inside a git working tree (intended only for controlled local tests).

.PARAMETER Force
Overwrites existing contents when -OutputPath already exists and is non-empty.

.PARAMETER RepoRoot
Optional override path to the avd-toolkit deploy root directory (defaults to two levels above this script).

.PARAMETER ContractRoot
Optional override root directory containing vendored deploy contracts (supports repo-shaped or flat layouts).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [string]$AvdInspectTag = '',

    [Parameter()]
    [string]$AvdToolkitTag = '',

    [Parameter()]
    [string]$AvdInspectAssetPath = '',

    [Parameter()]
    [string]$AvdToolkitAssetPath = '',

    [Parameter()]
    [string]$FederalAvdSource = '',

    [Parameter()]
    [string]$MissionLzSource = '',

    [Parameter()]
    [switch]$SkipMissionLz,

    [Parameter()]
    [switch]$FullHistory,

    [Parameter()]
    [ValidateSet('All', 'Deploy', 'Validator')]
    [string]$AzModulesScope = 'All',

    [Parameter()]
    [string]$AzModulesSourcePath = '',

    [Parameter()]
    [switch]$IncludeOfflinePortalZip,

    [Parameter()]
    [string]$OfflinePortalZipPath = '',

    [Parameter()]
    [switch]$IncludeSigstoreAttestations,

    [Parameter()]
    [string]$SigstoreTrustedRootPath = '',

    [Parameter()]
    [string[]]$SigstoreBundlePaths = @(),

    [Parameter()]
    [switch]$AllowInRepo,

    [Parameter()]
    [switch]$Force,

    [Parameter()]
    [string]$RepoRoot = '',

    [Parameter()]
    [string]$ContractRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ReservedWindowsNames = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(
        'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$',
        'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
        'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9',
        "COM`u{00B9}", "COM`u{00B2}", "COM`u{00B3}",
        "LPT`u{00B9}", "LPT`u{00B2}", "LPT`u{00B3}"
    ),
    [System.StringComparer]::OrdinalIgnoreCase
)

$script:ReservedJsonKeys = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@('__proto__', 'constructor', 'prototype', 'psobject', 'psbase', 'psadapted', 'psextended', 'pstypenames'),
    [System.StringComparer]::OrdinalIgnoreCase
)

function Assert-SafeLocalPath {
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Path,
        [string]$Purpose = 'Path'
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Purpose path cannot be empty."
    }
    foreach ($ch in $Path.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "$Purpose path contains disallowed control characters."
        }
    }
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//')) {
        throw "$Purpose rejects UNC and Windows device paths: '$Path'."
    }
    if ($Path -match '\A[A-Za-z]:(?![\\/])') {
        throw "$Purpose rejects drive-relative paths: '$Path'."
    }
    if ($Path -match '\A\\\\\?\\' -or $Path -match '\A\\\?\?\\' -or $Path -match '\A/dev(?:/|\z)' -or $Path -match '\A/proc(?:/|\z)') {
        throw "$Purpose rejects device or pseudo-filesystem paths: '$Path'."
    }
    $checkColonTarget = $Path
    if ($checkColonTarget -match '\A[A-Za-z]:(.*)$') {
        $checkColonTarget = $Matches[1]
    }
    if ($checkColonTarget.Contains(':')) {
        throw "$Purpose rejects NTFS alternate data streams or embedded colons: '$Path'."
    }
    $segments = $Path -split '[\\/]+'
    for ($i = 0; $i -lt $segments.Length; $i++) {
        $seg = $segments[$i]
        if ([string]::IsNullOrEmpty($seg)) { continue }
        if ($i -eq 0 -and $seg -match '\A[A-Za-z]:\z') { continue }
        if ($seg -ceq '.' -or $seg -ceq '..') { continue }
        if ($seg -match '[ .]\z') {
            throw "$Purpose rejects path segment with trailing dot or space: '$seg'."
        }
        $baseName = ($seg -split '\.')[0]
        if ($script:ReservedWindowsNames.Contains($baseName)) {
            throw "$Purpose rejects reserved Windows device name '$baseName' in path '$Path'."
        }
    }
    $fullPath = try {
        [System.IO.Path]::GetFullPath($Path)
    }
    catch {
        throw "$Purpose is not a valid local filesystem path: '$Path'."
    }
    if ($fullPath.StartsWith('\\') -or $fullPath.StartsWith('//')) {
        throw "$Purpose rejects UNC and Windows device paths: '$fullPath'."
    }
    if ($fullPath -match '\A\\\\\?\\' -or $fullPath -match '\A\\\?\?\\' -or $fullPath -match '\A/dev(?:/|\z)' -or $fullPath -match '\A/proc(?:/|\z)') {
        throw "$Purpose rejects device or pseudo-filesystem paths: '$fullPath'."
    }
    $fullColonCheck = $fullPath
    if ($fullColonCheck -match '\A[A-Za-z]:(.*)$') {
        $fullColonCheck = $Matches[1]
    }
    if ($fullColonCheck.Contains(':')) {
        throw "$Purpose rejects NTFS alternate data streams or embedded colons: '$fullPath'."
    }
    $fullSegments = $fullPath -split '[\\/]+'
    for ($i = 0; $i -lt $fullSegments.Length; $i++) {
        $seg = $fullSegments[$i]
        if ([string]::IsNullOrEmpty($seg)) { continue }
        if ($i -eq 0 -and $seg -match '\A[A-Za-z]:\z') { continue }
        if ($seg -match '[ .]\z') {
            throw "$Purpose rejects path segment with trailing dot or space: '$seg'."
        }
        $baseName = ($seg -split '\.')[0]
        if ($script:ReservedWindowsNames.Contains($baseName)) {
            throw "$Purpose rejects reserved Windows device name '$baseName' in path '$fullPath'."
        }
    }
    return $fullPath
}

function Assert-NoReparsePointInSubtree {
    param(
        [string]$BasePath,
        [Parameter(Mandatory)][string]$TargetPath
    )
    $targetFull = [System.IO.Path]::GetFullPath($TargetPath)
    if (-not [string]::IsNullOrWhiteSpace($BasePath)) {
        $baseFull = [System.IO.Path]::GetFullPath($BasePath).TrimEnd('\', '/')
        $cur = $baseFull
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Refusing symlink/reparse point directory: $cur"
            }
        }
        $baseWithSep = $baseFull + [System.IO.Path]::DirectorySeparatorChar
        $cmpBase = if ($IsWindows) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
        if ($targetFull.Equals($baseFull, $cmpBase) -or $targetFull.StartsWith($baseWithSep, $cmpBase)) {
            $rel = $targetFull.Substring($baseFull.Length).TrimStart('\', '/')
            foreach ($part in ($rel -split '[\\/]+')) {
                if ([string]::IsNullOrEmpty($part)) { continue }
                $cur = Join-Path $cur $part
                if (Test-Path -LiteralPath $cur) {
                    $it = Get-Item -LiteralPath $cur -Force
                    if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                        throw "Refusing symlink/reparse point in path: $cur"
                    }
                }
            }
            return
        }
    }
    $root = [System.IO.Path]::GetPathRoot($targetFull)
    $relFromRoot = if (-not [string]::IsNullOrEmpty($root) -and $targetFull.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        $targetFull.Substring($root.Length)
    }
    else {
        $targetFull
    }
    $curPath = $root
    foreach ($seg in ($relFromRoot -split '[\\/]+')) {
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $curPath = if ([string]::IsNullOrEmpty($curPath)) { $seg } else { Join-Path $curPath $seg }
        if (Test-Path -LiteralPath $curPath) {
            $it = Get-Item -LiteralPath $curPath -Force
            if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                if ($IsMacOS -and $curPath -in @('/var', '/tmp')) { continue }
                throw "Refusing symlink/reparse point in path: $curPath"
            }
        }
    }
}

function Assert-RegularNonReparseLeaf {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Purpose
    )
    $full = Assert-SafeLocalPath -Path $Path -Purpose $Purpose
    Assert-NoReparsePointInSubtree -TargetPath $full
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "$Purpose file does not exist or is not a regular file: '$full'."
    }
    $item = Get-Item -LiteralPath $full -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing symlink/reparse point $Purpose file: '$full'."
    }
    return $full
}

function Assert-NoReparsePointsRecursively {
    param(
        [Parameter(Mandatory)][string]$DirectoryPath,
        [Parameter(Mandatory)][string]$Purpose
    )
    $resolvedDir = Assert-SafeLocalPath -Path $DirectoryPath -Purpose $Purpose
    Assert-NoReparsePointInSubtree -TargetPath $resolvedDir
    if (-not (Test-Path -LiteralPath $resolvedDir -PathType Container)) {
        throw "$Purpose directory does not exist: '$resolvedDir'."
    }
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($resolvedDir)
    while ($queue.Count -gt 0) {
        $cur = $queue.Dequeue()
        foreach ($child in (Get-ChildItem -LiteralPath $cur -Force)) {
            if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Refusing symlink/reparse point inside ${Purpose}: '$($child.FullName)'."
            }
            if ($child.PSIsContainer) {
                $queue.Enqueue($child.FullName)
            }
        }
    }
    return $resolvedDir
}

function Test-IsInsideGitRepo {
    param([Parameter(Mandatory)][string]$Path)
    $full = Assert-SafeLocalPath -Path $Path -Purpose 'GitRepoCheck'
    $cur = $full
    while (-not [string]::IsNullOrEmpty($cur)) {
        if (Test-Path -LiteralPath $cur) {
            if (Test-Path -LiteralPath (Join-Path $cur '.git')) {
                return $true
            }
        }
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cur) { break }
        $cur = $parent
    }
    return $false
}

function ConvertFrom-JsonElementStrict {
    param(
        [Parameter(Mandatory)][System.Text.Json.JsonElement]$Element,
        [int]$Depth = 1,
        [int]$MaxDepth = 16
    )
    if ($Depth -gt $MaxDepth) {
        throw "JSON nesting depth exceeds maximum ($MaxDepth)."
    }
    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $dict = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $seenCaseInsensitive = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($prop in $Element.EnumerateObject()) {
                $key = $prop.Name
                if (-not $seenCaseInsensitive.Add($key)) {
                    throw "Duplicate JSON key detected (case-insensitive): '$key'."
                }
                if ($script:ReservedJsonKeys.Contains($key)) {
                    throw "Disallowed reserved JSON key detected: '$key'."
                }
                $val = ConvertFrom-JsonElementStrict -Element $prop.Value -Depth ($Depth + 1) -MaxDepth $MaxDepth
                $dict[$key] = $val
            }
            return $dict
        }
        ([System.Text.Json.JsonValueKind]::Array) {
            $list = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $Element.EnumerateArray()) {
                $list.Add((ConvertFrom-JsonElementStrict -Element $item -Depth ($Depth + 1) -MaxDepth $MaxDepth))
            }
            return ,$list.ToArray()
        }
        ([System.Text.Json.JsonValueKind]::String) { return $Element.GetString() }
        ([System.Text.Json.JsonValueKind]::Number) {
            $longVal = [long]0
            if ($Element.TryGetInt64([ref]$longVal)) { return $longVal }
            $decVal = [decimal]0
            if ($Element.TryGetDecimal([ref]$decVal)) { return $decVal }
            return $Element.GetDouble()
        }
        ([System.Text.Json.JsonValueKind]::True) { return $true }
        ([System.Text.Json.JsonValueKind]::False) { return $false }
        ([System.Text.Json.JsonValueKind]::Null) { return $null }
        default { throw "Unsupported JSON value kind: $($Element.ValueKind)" }
    }
}

function Read-JsonStrict {
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$MaxBytes = 4194304,
        [int]$MaxDepth = 16
    )
    $fullPath = Assert-RegularNonReparseLeaf -Path $Path -Purpose 'JsonFile'
    $fi = [System.IO.FileInfo]::new($fullPath)
    if ($fi.Length -gt $MaxBytes) {
        throw "JSON file '$fullPath' exceeds maximum allowed size ($MaxBytes bytes)."
    }
    $bytes = [System.IO.File]::ReadAllBytes($fullPath)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        throw "Disallowed UTF-8 BOM in JSON file '$fullPath'."
    }
    $utf8Strict = [System.Text.UTF8Encoding]::new($false, $true)
    $decoded = $utf8Strict.GetString($bytes)
    if ([string]::IsNullOrWhiteSpace($decoded)) {
        throw "JSON file '$fullPath' is empty."
    }
    $opts = [System.Text.Json.JsonDocumentOptions]::new()
    $opts.MaxDepth = $MaxDepth
    $opts.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
    $opts.AllowTrailingCommas = $false
    $doc = $null
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse($decoded, $opts)
        return ConvertFrom-JsonElementStrict -Element $doc.RootElement -Depth 1 -MaxDepth $MaxDepth
    }
    finally {
        if ($null -ne $doc) { $doc.Dispose() }
    }
}

function Save-Utf8NoBomLfText {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Text
    )
    $normalized = ($Text -replace "`r`n", "`n") -replace "`r", "`n"
    [System.IO.File]::WriteAllText($Path, $normalized, [System.Text.UTF8Encoding]::new($false))
}

function Get-FileSha256Hex {
    param([Parameter(Mandatory)][string]$Path)
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $hashBytes = [System.Security.Cryptography.SHA256]::HashData($fs)
        return ([System.Convert]::ToHexString($hashBytes)).ToLowerInvariant()
    }
    finally {
        $fs.Dispose()
    }
}

function Resolve-ContractFileSet {
    param(
        [string]$ExplicitRepoRoot,
        [string]$ExplicitContractRoot
    )
    $resolvedRepoRoot = if (-not [string]::IsNullOrWhiteSpace($ExplicitRepoRoot)) {
        Assert-NoReparsePointsRecursively -DirectoryPath $ExplicitRepoRoot -Purpose 'RepoRoot'
    }
    else {
        Assert-SafeLocalPath -Path ([System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))) -Purpose 'RepoRoot'
    }
    if (-not (Test-Path -LiteralPath $resolvedRepoRoot -PathType Container)) {
        throw "RepoRoot directory does not exist: '$resolvedRepoRoot'."
    }
    Assert-NoReparsePointInSubtree -TargetPath $resolvedRepoRoot

    $deployContractPath = ''
    $missionLzContractPath = ''
    $azModulesPath = ''

    if (-not [string]::IsNullOrWhiteSpace($ExplicitContractRoot)) {
        $cRoot = Assert-SafeLocalPath -Path $ExplicitContractRoot -Purpose 'ContractRoot'
        Assert-NoReparsePointInSubtree -TargetPath $cRoot
        if (-not (Test-Path -LiteralPath $cRoot -PathType Container)) {
            throw "ContractRoot directory does not exist: '$cRoot'."
        }
        $cRootItem = Get-Item -LiteralPath $cRoot -Force
        if ($cRootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing symlink/reparse point ContractRoot: '$cRoot'."
        }

        if (Test-Path -LiteralPath (Join-Path $cRoot 'contracts/deploy/deploy-contract.json') -PathType Leaf) {
            $deployContractPath = Join-Path $cRoot 'contracts/deploy/deploy-contract.json'
            $missionLzContractPath = Join-Path $cRoot 'contracts/deploy/missionlz-contract.json'
        }
        elseif (Test-Path -LiteralPath (Join-Path $cRoot 'site/deploy/deploy-contract.json') -PathType Leaf) {
            $deployContractPath = Join-Path $cRoot 'site/deploy/deploy-contract.json'
            $missionLzContractPath = Join-Path $cRoot 'site/deploy/missionlz-contract.json'
        }
        else {
            $deployContractPath = Join-Path $cRoot 'deploy-contract.json'
            $missionLzContractPath = Join-Path $cRoot 'missionlz-contract.json'
        }

        if (Test-Path -LiteralPath (Join-Path $cRoot 'contracts/az-modules.json') -PathType Leaf) {
            $azModulesPath = Join-Path $cRoot 'contracts/az-modules.json'
        }
        elseif (Test-Path -LiteralPath (Join-Path $cRoot 'az-modules.json') -PathType Leaf) {
            $azModulesPath = Join-Path $cRoot 'az-modules.json'
        }
        else {
            $azModulesPath = Join-Path $resolvedRepoRoot 'contracts/az-modules.json'
        }
    }
    else {
        if (Test-Path -LiteralPath (Join-Path $resolvedRepoRoot 'contracts/deploy/deploy-contract.json') -PathType Leaf) {
            $deployContractPath = Join-Path $resolvedRepoRoot 'contracts/deploy/deploy-contract.json'
            $missionLzContractPath = Join-Path $resolvedRepoRoot 'contracts/deploy/missionlz-contract.json'
        }
        else {
            $deployContractPath = Join-Path $resolvedRepoRoot 'site/deploy/deploy-contract.json'
            $missionLzContractPath = Join-Path $resolvedRepoRoot 'site/deploy/missionlz-contract.json'
        }
        $azModulesPath = Join-Path $resolvedRepoRoot 'contracts/az-modules.json'
    }

    return [pscustomobject]@{
        RepoRoot              = $resolvedRepoRoot
        DeployContractPath    = (Assert-RegularNonReparseLeaf -Path $deployContractPath -Purpose 'DeployContract')
        MissionLzContractPath = if (Test-Path -LiteralPath $missionLzContractPath -PathType Leaf) {
            Assert-RegularNonReparseLeaf -Path $missionLzContractPath -Purpose 'MissionLzContract'
        }
        else {
            ''
        }
        AzModulesPath         = (Assert-RegularNonReparseLeaf -Path $azModulesPath -Purpose 'AzModulesContract')
    }
}

function Invoke-IsolatedGitCommand {
    param(
        [Parameter(Mandatory)][string[]]$GitArgs,
        [string]$WorkingDirectory = ''
    )
    $gitCmd = Get-Command -Name 'git' -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $nullDev = if ($IsWindows) { 'NUL' } else { '/dev/null' }
    $scrubVars = @(
        'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_TERMINAL_PROMPT', 'GIT_NO_REPLACE_OBJECTS',
        'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_OBJECT_DIRECTORY',
        'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_INDEX_FILE', 'GIT_CONFIG_PARAMETERS',
        'GIT_CONFIG_COUNT', 'GIT_SSL_NO_VERIFY', 'GIT_SSL_CAPATH', 'GIT_SSL_CERT',
        'GIT_SSL_KEY', 'SSL_CERT_FILE', 'SSL_CERT_DIR'
    )
    $savedEnv = @{}
    foreach ($vn in $scrubVars) {
        $envItem = Get-Item -LiteralPath "Env:$vn" -ErrorAction SilentlyContinue
        $savedEnv[$vn] = if ($null -ne $envItem) { $envItem.Value } else { $null }
    }
    try {
        foreach ($vn in $scrubVars) {
            Remove-Item -LiteralPath "Env:$vn" -ErrorAction SilentlyContinue
        }
        $env:GIT_CONFIG_NOSYSTEM = '1'
        $env:GIT_CONFIG_GLOBAL = $nullDev
        $env:GIT_TERMINAL_PROMPT = '0'
        $env:GIT_NO_REPLACE_OBJECTS = '1'

        $fullArgs = [System.Collections.Generic.List[string]]::new()
        $fullArgs.Add('-c')
        $fullArgs.Add('http.sslVerify=true')
        if ($IsWindows -and -not [string]::IsNullOrWhiteSpace($env:GIT_SSL_CAINFO)) {
            $fullArgs.Add('-c')
            $fullArgs.Add('http.sslBackend=schannel')
            $fullArgs.Add('-c')
            $fullArgs.Add('http.schannelUseSSLCAInfo=true')
        }
        if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
            $fullArgs.Add('-C')
            $fullArgs.Add($WorkingDirectory)
        }
        foreach ($arg in $GitArgs) {
            $fullArgs.Add($arg)
        }
        $output = & $gitCmd.Source @fullArgs 2>&1
        return [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Output   = ($output | ForEach-Object { [string]$_ }) -join "`n"
        }
    }
    finally {
        foreach ($vn in $scrubVars) {
            if ($null -eq $savedEnv[$vn]) {
                Remove-Item -LiteralPath "Env:$vn" -ErrorAction SilentlyContinue
            }
            else {
                Set-Item -LiteralPath "Env:$vn" -Value $savedEnv[$vn]
            }
        }
    }
}

function Resolve-GitSourceSpecification {
    param(
        [string]$ExplicitSource,
        [Parameter(Mandatory)][string]$DefaultRepoUrl,
        [Parameter(Mandatory)][string]$Purpose
    )
    if ([string]::IsNullOrWhiteSpace($ExplicitSource)) {
        return [pscustomobject]@{
            CloneUri    = $DefaultRepoUrl
            DisplayName = $DefaultRepoUrl
            IsLocal     = $false
        }
    }
    $trimmed = $ExplicitSource.Trim()
    if ($trimmed -match '\Ahttps://') {
        if ($trimmed -match '\Ahttps://[^/@]+@') {
            throw "$Purpose URL must not contain embedded userinfo credentials."
        }
        return [pscustomobject]@{
            CloneUri    = $trimmed
            DisplayName = $DefaultRepoUrl
            IsLocal     = $false
        }
    }
    if ($trimmed -match '\A[A-Za-z][A-Za-z0-9+.-]*://') {
        throw "$Purpose rejects non-HTTPS remote URL scheme: '$trimmed'."
    }
    $localDir = Assert-SafeLocalPath -Path $trimmed -Purpose $Purpose
    Assert-NoReparsePointInSubtree -TargetPath $localDir
    if (-not (Test-Path -LiteralPath $localDir -PathType Container)) {
        throw "$Purpose local git repository directory not found: '$localDir'."
    }
    $localUri = ([System.Uri]$localDir).AbsoluteUri
    return [pscustomobject]@{
        CloneUri    = $localUri
        DisplayName = $DefaultRepoUrl
        IsLocal     = $true
    }
}

function Export-VerifiedGitBundle {
    param(
        [Parameter(Mandatory)][string]$CloneUri,
        [Parameter(Mandatory)][string]$PinnedSha40,
        [Parameter(Mandatory)][string]$OutputBundlePath,
        [Parameter(Mandatory)][string]$TempWorkDir,
        [switch]$UseFullHistory
    )
    $cloneDir = Join-Path $TempWorkDir 'repo'
    $verifyCloneDir = Join-Path $TempWorkDir 'verify-clone'
    $emptyVerifyDir = Join-Path $TempWorkDir 'empty-verify'

    if ($UseFullHistory) {
        $cloneRes = Invoke-IsolatedGitCommand -GitArgs @('clone', '--quiet', '--no-hardlinks', $CloneUri, $cloneDir)
        if ($cloneRes.ExitCode -ne 0) {
            throw "git clone failed for '$CloneUri': $($cloneRes.Output)"
        }
    }
    else {
        $cloneRes = Invoke-IsolatedGitCommand -GitArgs @('clone', '--quiet', '--depth', '1', $CloneUri, $cloneDir)
        if ($cloneRes.ExitCode -ne 0) {
            throw "git clone --depth 1 failed for '$CloneUri': $($cloneRes.Output)"
        }
    }

    $hasCommit = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('cat-file', '-e', "$PinnedSha40^{commit}")
    if ($hasCommit.ExitCode -ne 0) {
        $fetchArgs = if ($UseFullHistory) { @('fetch', '--quiet', 'origin', $PinnedSha40) } else { @('fetch', '--quiet', '--depth', '1', 'origin', $PinnedSha40) }
        $fetchRes = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs $fetchArgs
        if ($fetchRes.ExitCode -ne 0) {
            $unshallowRes = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('fetch', '--quiet', '--unshallow', 'origin')
            if ($unshallowRes.ExitCode -ne 0) {
                $fullFetch = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('fetch', '--quiet', 'origin')
                if ($fullFetch.ExitCode -ne 0) {
                    throw "git fetch for pinned commit '$PinnedSha40' failed: $($fetchRes.Output)`n$($fullFetch.Output)"
                }
            }
        }
        $hasCommit = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('cat-file', '-e', "$PinnedSha40^{commit}")
        if ($hasCommit.ExitCode -ne 0) {
            throw "Pinned commit '$PinnedSha40' was not found in '$CloneUri'."
        }
    }

    $checkoutRes = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('checkout', '--quiet', '-B', 'pinned', $PinnedSha40)
    if ($checkoutRes.ExitCode -ne 0) {
        throw "git checkout pinned '$PinnedSha40' failed: $($checkoutRes.Output)"
    }

    $bundleDir = Split-Path -Parent $OutputBundlePath
    if (-not (Test-Path -LiteralPath $bundleDir -PathType Container)) {
        [void][System.IO.Directory]::CreateDirectory($bundleDir)
    }

    $createRes = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('bundle', 'create', $OutputBundlePath, 'HEAD', 'refs/heads/pinned')
    if ($createRes.ExitCode -ne 0) {
        throw "git bundle create failed for '$OutputBundlePath': $($createRes.Output)"
    }

    # Verify standalone clonability in an isolated empty repo/target (catches shallow graft prerequisites)
    [void][System.IO.Directory]::CreateDirectory($emptyVerifyDir)
    $initEmpty = Invoke-IsolatedGitCommand -WorkingDirectory $emptyVerifyDir -GitArgs @('init', '--quiet', '--bare')
    if ($initEmpty.ExitCode -ne 0) {
        throw "Failed to initialize verification repo: $($initEmpty.Output)"
    }
    $verifyRes = Invoke-IsolatedGitCommand -WorkingDirectory $emptyVerifyDir -GitArgs @('bundle', 'verify', $OutputBundlePath)
    $cloneVerifyRes = Invoke-IsolatedGitCommand -GitArgs @('clone', '--quiet', $OutputBundlePath, $verifyCloneDir)

    if (($verifyRes.ExitCode -ne 0 -or $cloneVerifyRes.ExitCode -ne 0) -and -not $UseFullHistory) {
        if (Test-Path -LiteralPath $verifyCloneDir) {
            Remove-Item -LiteralPath $verifyCloneDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        $deepenRes = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('fetch', '--quiet', '--unshallow', 'origin')
        if ($deepenRes.ExitCode -ne 0) {
            $deepenRes = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('fetch', '--quiet', 'origin')
            if ($deepenRes.ExitCode -ne 0) {
                throw "Shallow bundle verification failed and deepening failed for '$PinnedSha40': $($deepenRes.Output)"
            }
        }
        $recheckout = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('checkout', '--quiet', '-B', 'pinned', $PinnedSha40)
        if ($recheckout.ExitCode -ne 0) {
            throw "git checkout after deepening failed for '$PinnedSha40': $($recheckout.Output)"
        }
        $recreateRes = Invoke-IsolatedGitCommand -WorkingDirectory $cloneDir -GitArgs @('bundle', 'create', $OutputBundlePath, 'HEAD', 'refs/heads/pinned')
        if ($recreateRes.ExitCode -ne 0) {
            throw "git bundle create after deepening failed: $($recreateRes.Output)"
        }
        $verifyRes = Invoke-IsolatedGitCommand -WorkingDirectory $emptyVerifyDir -GitArgs @('bundle', 'verify', $OutputBundlePath)
        $cloneVerifyRes = Invoke-IsolatedGitCommand -GitArgs @('clone', '--quiet', $OutputBundlePath, $verifyCloneDir)
    }

    if ($verifyRes.ExitCode -ne 0) {
        throw "git bundle verify failed for '$OutputBundlePath': $($verifyRes.Output)"
    }
    if ($cloneVerifyRes.ExitCode -ne 0) {
        throw "git clone test against '$OutputBundlePath' failed: $($cloneVerifyRes.Output)"
    }
    if ($PinnedSha40 -cnotmatch '\A[0-9a-fA-F]{40}\z') {
        throw "Invalid PinnedSha40 '$PinnedSha40' (expected 40 hex characters)."
    }
    $expectedShaLower = $PinnedSha40.ToLowerInvariant()
    $headCheck = Invoke-IsolatedGitCommand -WorkingDirectory $verifyCloneDir -GitArgs @('rev-parse', 'HEAD')
    $actualHead = ($headCheck.Output -split "`r?`n" | Where-Object { $_ -match '\A[0-9a-fA-F]{40}\z' } | Select-Object -Last 1)
    if ($headCheck.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($actualHead) -or $actualHead.ToLowerInvariant() -cne $expectedShaLower) {
        throw "Verified bundle HEAD '$($headCheck.Output.Trim())' does not match expected '$expectedShaLower'."
    }
}

function Invoke-Tls12DownloadFile {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$DestinationPath
    )
    if ($Uri -notmatch '\Ahttps://') {
        throw "Refusing non-HTTPS download URI: '$Uri'."
    }
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.SslProtocols = [System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13
    $handler.AllowAutoRedirect = $true
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [timespan]::FromMinutes(5)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('avd-toolkit-offline-bundle/1.0')
    try {
        $resp = $client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if (-not $resp.IsSuccessStatusCode) {
            throw "HTTP $([int]$resp.StatusCode) downloading '$Uri'."
        }
        $destDir = Split-Path -Parent $DestinationPath
        if (-not (Test-Path -LiteralPath $destDir -PathType Container)) {
            [void][System.IO.Directory]::CreateDirectory($destDir)
        }
        $fs = [System.IO.File]::Create($DestinationPath)
        try {
            $resp.Content.CopyToAsync($fs).GetAwaiter().GetResult()
        }
        finally {
            $fs.Dispose()
        }
        $fi = [System.IO.FileInfo]::new($DestinationPath)
        if ($fi.Length -le 0) {
            throw "Downloaded file '$DestinationPath' from '$Uri' is empty."
        }
    }
    finally {
        $client.Dispose()
        $handler.Dispose()
    }
}

function Invoke-Tls12GetJson {
    param([Parameter(Mandatory)][string]$Uri)
    if ($Uri -notmatch '\Ahttps://') {
        throw "Refusing non-HTTPS API URI: '$Uri'."
    }
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.SslProtocols = [System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [timespan]::FromSeconds(60)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('avd-toolkit-offline-bundle/1.0')
    $client.DefaultRequestHeaders.Accept.ParseAdd('application/vnd.github+json')
    try {
        $resp = $client.GetAsync($Uri).GetAwaiter().GetResult()
        $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if (-not $resp.IsSuccessStatusCode) {
            throw "HTTP $([int]$resp.StatusCode) querying '$Uri'."
        }
        return ($body | ConvertFrom-Json -AsHashtable)
    }
    finally {
        $client.Dispose()
        $handler.Dispose()
    }
}

function Resolve-ReleaseAssetAndStage {
    param(
        [Parameter(Mandatory)][string]$RepoSlug,
        [Parameter(Mandatory)][string]$StageDir,
        [string]$ExplicitAssetPath,
        [string]$RequestedTag,
        [Parameter(Mandatory)][string]$DefaultTagPrefix,
        [Parameter(Mandatory)][string]$AssetKind
    )
    if (-not (Test-Path -LiteralPath $StageDir -PathType Container)) {
        [void][System.IO.Directory]::CreateDirectory($StageDir)
    }

    if (-not [string]::IsNullOrWhiteSpace($ExplicitAssetPath)) {
        $srcFile = Assert-RegularNonReparseLeaf -Path $ExplicitAssetPath -Purpose "$AssetKind AssetPath"
        $leafName = Split-Path -Leaf $srcFile
        $destFile = Join-Path $StageDir $leafName
        Copy-Item -LiteralPath $srcFile -Destination $destFile -Force

        $siblingShaPath = "$srcFile.sha256"
        $destShaPath = ''
        if (Test-Path -LiteralPath $siblingShaPath) {
            $verifiedShaSrc = Assert-RegularNonReparseLeaf -Path $siblingShaPath -Purpose "$AssetKind Checksum"
            $destShaPath = Join-Path $StageDir "$leafName.sha256"
            Copy-Item -LiteralPath $verifiedShaSrc -Destination $destShaPath -Force
            Assert-ReleaseSha256Match -AssetPath $destFile -ShaFilePath $destShaPath
        }

        $effectiveTag = if ([string]::IsNullOrWhiteSpace($RequestedTag)) { '' } else { $RequestedTag.Trim() }
        if ([string]::IsNullOrWhiteSpace($effectiveTag)) {
            if ($AssetKind -eq 'avd-inspect' -and $leafName -match '\Aavd-inspect-(v\d+\.\d+\.\d+)\.zip\z') {
                $effectiveTag = $Matches[1]
            }
            elseif ($AssetKind -eq 'avd-toolkit' -and $leafName -match '\Aavd-toolkit-(deploy|standards)-v?(\d+\.\d+\.\d+)\.zip\z') {
                $effectiveTag = "$($Matches[1])/v$($Matches[2])"
            }
        }
        return [pscustomobject]@{
            Tag         = $effectiveTag
            AssetPath   = $destFile
            AssetName   = $leafName
            ShaFilePath = $destShaPath
        }
    }

    $ghCmd = Get-Command -Name 'gh' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $resolvedTag = $RequestedTag.Trim()
    if ([string]::IsNullOrWhiteSpace($resolvedTag)) {
        if ($AssetKind -eq 'avd-inspect') {
            if ($null -ne $ghCmd) {
                $rawTag = (& $ghCmd.Source release view --repo $RepoSlug --json tagName --jq .tagName 2>&1)
                if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace([string]$rawTag)) {
                    $resolvedTag = ([string]$rawTag).Trim()
                }
            }
            if ([string]::IsNullOrWhiteSpace($resolvedTag)) {
                $relJson = Invoke-Tls12GetJson -Uri "https://api.github.com/repos/$RepoSlug/releases/latest"
                $resolvedTag = [string]$relJson['tag_name']
            }
        }
        else {
            if ($null -ne $ghCmd) {
                $rawList = (& $ghCmd.Source release list --repo $RepoSlug --limit 30 --json tagName 2>&1)
                if ($LASTEXITCODE -eq 0) {
                    $tags = ($rawList | Out-String) | ConvertFrom-Json
                    $matched = @($tags | Where-Object { $_.tagName -like "$DefaultTagPrefix*" } | Select-Object -First 1)
                    if ($matched.Count -gt 0) {
                        $resolvedTag = [string]$matched[0].tagName
                    }
                }
            }
            if ([string]::IsNullOrWhiteSpace($resolvedTag)) {
                $rels = Invoke-Tls12GetJson -Uri "https://api.github.com/repos/$RepoSlug/releases?per_page=30"
                foreach ($r in @($rels)) {
                    $tName = [string]$r['tag_name']
                    if ($tName -like "$DefaultTagPrefix*") {
                        $resolvedTag = $tName
                        break
                    }
                }
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($resolvedTag)) {
        throw "Could not resolve release tag for '$RepoSlug' (provide -AvdInspectTag / -AvdToolkitTag or pre-staged asset path)."
    }
    if ($resolvedTag -cnotmatch '\A[A-Za-z0-9._/-]+\z' -or $resolvedTag.StartsWith('-') -or $resolvedTag.Contains('..')) {
        throw "Invalid release tag '$resolvedTag' for '$RepoSlug'."
    }

    $expectedZipName = if ($AssetKind -eq 'avd-inspect') {
        "avd-inspect-$resolvedTag.zip"
    }
    elseif ($resolvedTag -match '\Astandards/v(.+)\z') {
        "avd-toolkit-standards-$($Matches[1]).zip"
    }
    elseif ($resolvedTag -match '\Adeploy/v(.+)\z') {
        "avd-toolkit-deploy-$($Matches[1]).zip"
    }
    else {
        $verPart = $resolvedTag -replace '\A(?:deploy|standards)/v?', '' -replace '\Av', ''
        "avd-toolkit-deploy-$verPart.zip"
    }
    $expectedShaName = "$expectedZipName.sha256"

    $destZip = Join-Path $StageDir $expectedZipName
    $destSha = Join-Path $StageDir $expectedShaName
    $downloadedViaGh = $false

    if ($null -ne $ghCmd) {
        $null = & $ghCmd.Source release download $resolvedTag --repo $RepoSlug --pattern $expectedZipName --dir $StageDir 2>&1
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $destZip -PathType Leaf)) {
            $downloadedViaGh = $true
            $null = & $ghCmd.Source release download $resolvedTag --repo $RepoSlug --pattern $expectedShaName --dir $StageDir 2>&1
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $destSha -PathType Leaf)) {
                $encodedTagFallback = [System.Uri]::EscapeDataString($resolvedTag)
                $relFallback = Invoke-Tls12GetJson -Uri "https://api.github.com/repos/$RepoSlug/releases/tags/$encodedTagFallback"
                foreach ($asset in @($relFallback['assets'])) {
                    if ([string]$asset['name'] -ceq $expectedShaName) {
                        Invoke-Tls12DownloadFile -Uri ([string]$asset['browser_download_url']) -DestinationPath $destSha
                        break
                    }
                }
            }
        }
    }

    if (-not $downloadedViaGh) {
        $encodedTag = [System.Uri]::EscapeDataString($resolvedTag)
        $relData = Invoke-Tls12GetJson -Uri "https://api.github.com/repos/$RepoSlug/releases/tags/$encodedTag"
        $zipUrl = ''
        $shaUrl = ''
        foreach ($asset in @($relData['assets'])) {
            $aName = [string]$asset['name']
            if ($aName -ceq $expectedZipName) {
                $zipUrl = [string]$asset['browser_download_url']
            }
            elseif ($aName -ceq $expectedShaName) {
                $shaUrl = [string]$asset['browser_download_url']
            }
        }
        if ([string]::IsNullOrWhiteSpace($zipUrl)) {
            throw "Release '$resolvedTag' in '$RepoSlug' does not contain expected asset '$expectedZipName'."
        }
        Invoke-Tls12DownloadFile -Uri $zipUrl -DestinationPath $destZip
        if (-not [string]::IsNullOrWhiteSpace($shaUrl)) {
            Invoke-Tls12DownloadFile -Uri $shaUrl -DestinationPath $destSha
        }
    }

    $actualShaPath = ''
    if (Test-Path -LiteralPath $destSha -PathType Leaf) {
        Assert-ReleaseSha256Match -AssetPath $destZip -ShaFilePath $destSha
        $actualShaPath = $destSha
    }

    return [pscustomobject]@{
        Tag         = $resolvedTag
        AssetPath   = $destZip
        AssetName   = $expectedZipName
        ShaFilePath = $actualShaPath
    }
}

function Assert-ReleaseSha256Match {
    param(
        [Parameter(Mandatory)][string]$AssetPath,
        [Parameter(Mandatory)][string]$ShaFilePath
    )
    $rawLine = ([System.IO.File]::ReadAllText($ShaFilePath, [System.Text.UTF8Encoding]::new($false))).Trim()
    if ($rawLine -notmatch '\A([0-9a-fA-F]{64})(?:\s+\*?(.+))?\z') {
        throw "Invalid SHA-256 checksum file format in '$ShaFilePath'."
    }
    $expectedHex = $Matches[1].ToLowerInvariant()
    $listedName = if ($Matches.ContainsKey(2) -and -not [string]::IsNullOrWhiteSpace($Matches[2])) { $Matches[2].Trim() } else { '' }
    $assetLeaf = [System.IO.Path]::GetFileName($AssetPath)
    if (-not [string]::IsNullOrWhiteSpace($listedName)) {
        $listedLeaf = [System.IO.Path]::GetFileName($listedName)
        if ($listedLeaf -ine $assetLeaf) {
            throw "Checksum file '$ShaFilePath' targets '$listedName', expected '$assetLeaf'."
        }
    }
    $actualHex = (Get-FileSha256Hex -Path $AssetPath).ToLowerInvariant()
    if ($actualHex -cne $expectedHex) {
        throw "Release asset checksum mismatch for '$AssetPath': expected $expectedHex, got $actualHex."
    }
}

function Read-AzModulesContractStrict {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('All', 'Deploy', 'Validator')][string]$Scope
    )
    $doc = Read-JsonStrict -Path $Path
    if ($doc -isnot [System.Collections.IDictionary]) {
        throw "Az modules contract '$Path' must be a JSON object."
    }
    $schema = if ($doc.Contains('schema')) { [string]$doc['schema'] } else { '' }
    if ($schema -cne 'avd-deploy-az-modules/v1') {
        throw "Az modules contract '$Path' schema must be 'avd-deploy-az-modules/v1' (got '$schema')."
    }
    if (-not $doc.Contains('excludedModules') -or $null -eq $doc['excludedModules'] -or ($doc['excludedModules'] -is [string]) -or ($doc['excludedModules'] -is [System.Collections.IDictionary]) -or ($doc['excludedModules'] -isnot [System.Collections.IEnumerable])) {
        throw "Az modules contract '$Path' missing 'excludedModules' array."
    }
    $excludedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ex in $doc['excludedModules']) {
        $exStr = [string]$ex
        if (-not [string]::IsNullOrWhiteSpace($exStr)) {
            [void]$excludedSet.Add($exStr)
        }
    }
    if (-not $excludedSet.Contains('Az.ResourceGraph')) {
        throw "Az modules contract '$Path' must explicitly exclude 'Az.ResourceGraph'."
    }
    if (-not $doc.Contains('modules') -or $doc['modules'] -isnot [System.Collections.IDictionary] -or $doc['modules'].Count -eq 0) {
        throw "Az modules contract '$Path' must define a non-empty 'modules' object."
    }

    $selected = [System.Collections.Generic.List[pscustomobject]]::new()
    foreach ($entry in $doc['modules'].GetEnumerator()) {
        $name = [string]$entry.Key
        if ([string]::IsNullOrWhiteSpace($name) -or $name -cnotmatch '\A[A-Za-z][A-Za-z0-9._-]*\z' -or $name.Contains('..') -or $name -ieq 'Az.ResourceGraph' -or $excludedSet.Contains($name)) {
            throw "Az modules contract '$Path' contains invalid or disallowed excluded module '$name'."
        }
        $meta = $entry.Value
        if ($meta -isnot [System.Collections.IDictionary]) {
            throw "Az modules contract '$Path' entry '$name' must be an object."
        }
        foreach ($reqKey in @('pinnedVersion', 'minVersion', 'maxVersion', 'deploy', 'avdInspectValidator')) {
            if (-not $meta.Contains($reqKey)) {
                throw "Az modules contract '$Path' entry '$name' missing '$reqKey'."
            }
        }
        $pin = [string]$meta['pinnedVersion']
        $minV = [string]$meta['minVersion']
        $maxV = [string]$meta['maxVersion']
        foreach ($vText in @($pin, $minV, $maxV)) {
            if ($vText -cnotmatch '\A\d+\.\d+\.\d+\z') {
                throw "Az module '$name' has invalid SemVer '$vText' in '$Path'."
            }
        }
        if ([version]$pin -lt [version]$minV -or [version]$pin -gt [version]$maxV) {
            throw "Az module '$name' pinnedVersion '$pin' is outside [$minV, $maxV] in '$Path'."
        }
        $deployScope = [string]$meta['deploy']
        $validatorScope = [string]$meta['avdInspectValidator']
        $include = switch ($Scope) {
            'All'       { $true }
            'Deploy'    { $deployScope -ceq 'required' }
            'Validator' { $validatorScope -in @('required', 'optional') }
        }
        if ($include) {
            $selected.Add([pscustomobject]@{
                Name          = $name
                PinnedVersion = $pin
            })
        }
    }
    if ($selected.Count -eq 0) {
        throw "Az modules selection for scope '$Scope' yielded zero modules."
    }
    return [pscustomobject]@{
        Schema          = $schema
        ExcludedModules = $excludedSet
        Modules         = $selected.ToArray()
    }
}

function Copy-StagedAzModuleDirectory {
    param(
        [Parameter(Mandatory)][pscustomobject[]]$SelectedModules,
        [Parameter(Mandatory)][System.Collections.Generic.HashSet[string]]$ExcludedModules,
        [Parameter(Mandatory)][string]$DestinationRoot,
        [string]$SourceRoot
    )
    if (-not (Test-Path -LiteralPath $DestinationRoot -PathType Container)) {
        [void][System.IO.Directory]::CreateDirectory($DestinationRoot)
    }

    if (-not [string]::IsNullOrWhiteSpace($SourceRoot)) {
        $resolvedSrcRoot = Assert-NoReparsePointsRecursively -DirectoryPath $SourceRoot -Purpose 'AzModulesSourcePath'
        foreach ($mod in $SelectedModules) {
            $modDir = Join-Path $resolvedSrcRoot $mod.Name
            if (-not (Test-Path -LiteralPath $modDir -PathType Container)) {
                throw "AzModulesSourcePath missing required module directory: '$modDir'."
            }
            $verDir = Join-Path $modDir $mod.PinnedVersion
            if (-not (Test-Path -LiteralPath $verDir -PathType Container)) {
                throw "AzModulesSourcePath missing pinned version directory '$($mod.PinnedVersion)' for '$($mod.Name)' at '$verDir'."
            }
            $destVerDir = Join-Path (Join-Path $DestinationRoot $mod.Name) $mod.PinnedVersion
            [void][System.IO.Directory]::CreateDirectory($destVerDir)
            $copiedCount = 0
            $queue = [System.Collections.Generic.Queue[string]]::new()
            $queue.Enqueue($verDir)
            while ($queue.Count -gt 0) {
                $cur = $queue.Dequeue()
                foreach ($child in (Get-ChildItem -LiteralPath $cur -Force)) {
                    if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                        throw "Refusing symlink/reparse point inside AzModulesSourcePath: '$($child.FullName)'."
                    }
                    if ($child.PSIsContainer) {
                        $queue.Enqueue($child.FullName)
                        continue
                    }
                    $relInner = [System.IO.Path]::GetRelativePath($verDir, $child.FullName)
                    $destFile = Join-Path $destVerDir $relInner
                    $destParent = Split-Path -Parent $destFile
                    if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
                        [void][System.IO.Directory]::CreateDirectory($destParent)
                    }
                    Copy-Item -LiteralPath $child.FullName -Destination $destFile -Force -ErrorAction Stop
                    $copiedCount++
                }
            }
            if ($copiedCount -eq 0) {
                throw "AzModulesSourcePath directory '$verDir' contains zero regular files for '$($mod.Name)' $($mod.PinnedVersion)."
            }
        }
        return
    }

    foreach ($mod in $SelectedModules) {
        Save-Module -Name $mod.Name -RequiredVersion $mod.PinnedVersion -Path $DestinationRoot -Repository PSGallery -AcceptLicense -Force -ErrorAction Stop
    }

    foreach ($modDir in (Get-ChildItem -LiteralPath $DestinationRoot -Directory -Force)) {
        if ($ExcludedModules.Contains($modDir.Name) -or $modDir.Name -ieq 'Az.ResourceGraph') {
            throw "Disallowed excluded module '$($modDir.Name)' materialized in '$DestinationRoot'."
        }
    }
}

function Resolve-SigstoreBundlePathForAsset {
    param(
        [Parameter(Mandatory)][string]$AssetName,
        [Parameter(Mandatory)][string[]]$CandidatePaths
    )
    $expectedExact = "$AssetName.intoto.jsonl"
    $matchesExact = @($CandidatePaths | Where-Object { (Split-Path -Leaf $_) -ieq $expectedExact })
    if ($matchesExact.Count -eq 1) {
        return $matchesExact[0]
    }
    if ($matchesExact.Count -gt 1) {
        throw "Multiple Sigstore bundle files matched '$expectedExact'."
    }
    throw "Missing Sigstore attestation bundle for '$AssetName' (expected '$expectedExact' in -SigstoreBundlePaths)."
}

function Export-SigstoreAttestationBundle {
    param(
        [Parameter(Mandatory)][string]$AssetFilePath,
        [Parameter(Mandatory)][string]$RepoSlug,
        [Parameter(Mandatory)][string]$DestinationPath,
        [Parameter(Mandatory)][string]$TempWorkDir
    )
    $ghCmd = Get-Command -Name 'gh' -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $dlDir = Join-Path $TempWorkDir ([System.Guid]::NewGuid().ToString('N').Substring(0, 8))
    [void][System.IO.Directory]::CreateDirectory($dlDir)
    Push-Location -LiteralPath $dlDir
    try {
        $dlOut = & $ghCmd.Source attestation download $AssetFilePath --repo $RepoSlug 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "gh attestation download failed for '$AssetFilePath' ($RepoSlug): $($dlOut | Out-String)"
        }
    }
    finally {
        Pop-Location
    }
    $downloaded = @(Get-ChildItem -LiteralPath $dlDir -Filter '*.jsonl' -File | Sort-Object Name)
    if ($downloaded.Count -eq 0) {
        throw "gh attestation download produced no .jsonl bundle for '$AssetFilePath'."
    }
    Copy-Item -LiteralPath $downloaded[0].FullName -Destination $DestinationPath -Force
}

# --- Main Execution ---

# 1. Validate OutputPath and all pre-staged local file/directory inputs upfront (fail closed)
$resolvedOutputPath = Assert-SafeLocalPath -Path $OutputPath -Purpose 'OutputPath'
Assert-NoReparsePointInSubtree -TargetPath $resolvedOutputPath

if ((-not $AllowInRepo) -and (Test-IsInsideGitRepo -Path $resolvedOutputPath)) {
    throw "Refusing OutputPath inside a git working tree: '$resolvedOutputPath' (pass -AllowInRepo only for controlled local tests)."
}

$safeInspectAssetInput = ''
if (-not [string]::IsNullOrWhiteSpace($AvdInspectAssetPath)) {
    $safeInspectAssetInput = Assert-RegularNonReparseLeaf -Path $AvdInspectAssetPath -Purpose 'AvdInspectAssetPath'
}
$safeToolkitAssetInput = ''
if (-not [string]::IsNullOrWhiteSpace($AvdToolkitAssetPath)) {
    $safeToolkitAssetInput = Assert-RegularNonReparseLeaf -Path $AvdToolkitAssetPath -Purpose 'AvdToolkitAssetPath'
}
$safePortalZipInput = ''
if (-not [string]::IsNullOrWhiteSpace($OfflinePortalZipPath)) {
    $safePortalZipInput = Assert-RegularNonReparseLeaf -Path $OfflinePortalZipPath -Purpose 'OfflinePortalZipPath'
}
$safeTrustedRootInput = ''
if (-not [string]::IsNullOrWhiteSpace($SigstoreTrustedRootPath)) {
    $safeTrustedRootInput = Assert-RegularNonReparseLeaf -Path $SigstoreTrustedRootPath -Purpose 'SigstoreTrustedRootPath'
}
$safeSigstoreBundles = [System.Collections.Generic.List[string]]::new()
foreach ($sb in @($SigstoreBundlePaths)) {
    if (-not [string]::IsNullOrWhiteSpace($sb)) {
        $safeSigstoreBundles.Add((Assert-RegularNonReparseLeaf -Path $sb -Purpose 'SigstoreBundlePaths'))
    }
}
$safeAzModulesSource = ''
if (-not [string]::IsNullOrWhiteSpace($AzModulesSourcePath)) {
    $safeAzModulesSource = Assert-NoReparsePointsRecursively -DirectoryPath $AzModulesSourcePath -Purpose 'AzModulesSourcePath'
}

# 2. Validate contracts and verifier source
$contracts = Resolve-ContractFileSet -ExplicitRepoRoot $RepoRoot -ExplicitContractRoot $ContractRoot
$deployContract = Read-JsonStrict -Path $contracts.DeployContractPath
$fedPinnedUrl = [string]$deployContract['pinnedRepoUrl']
$fedPinnedSha = ([string]$deployContract['pinnedSha40']).Trim().ToLowerInvariant()
if ([string]::IsNullOrWhiteSpace($fedPinnedUrl) -or $fedPinnedSha -cnotmatch '\A[0-9a-f]{40}\z') {
    throw "Invalid pinnedRepoUrl or pinnedSha40 in '$($contracts.DeployContractPath)'."
}

$mlzPinnedUrl = ''
$mlzPinnedSha = ''
if (-not $SkipMissionLz) {
    if ([string]::IsNullOrWhiteSpace($contracts.MissionLzContractPath)) {
        throw "Missing missionlz-contract.json (required unless -SkipMissionLz is passed)."
    }
    $mlzContract = Read-JsonStrict -Path $contracts.MissionLzContractPath
    $mlzPinnedUrl = [string]$mlzContract['pinnedRepoUrl']
    $mlzPinnedSha = ([string]$mlzContract['pinnedSha40']).Trim().ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($mlzPinnedUrl) -or $mlzPinnedSha -cnotmatch '\A[0-9a-f]{40}\z') {
        throw "Invalid pinnedRepoUrl or pinnedSha40 in '$($contracts.MissionLzContractPath)'."
    }
}

$azContract = Read-AzModulesContractStrict -Path $contracts.AzModulesPath -Scope $AzModulesScope
$verifierSourcePath = Assert-RegularNonReparseLeaf -Path (Join-Path $PSScriptRoot 'Test-AvdOfflineDeliveryBundle.ps1') -Purpose 'VerifierScript'

$fedGitSource = Resolve-GitSourceSpecification -ExplicitSource $FederalAvdSource -DefaultRepoUrl $fedPinnedUrl -Purpose 'FederalAvdSource'
$mlzGitSource = $null
if (-not $SkipMissionLz) {
    $mlzGitSource = Resolve-GitSourceSpecification -ExplicitSource $MissionLzSource -DefaultRepoUrl $mlzPinnedUrl -Purpose 'MissionLzSource'
}

# 3. Prepare OutputPath cleanly (reject non-empty unless -Force)
if (Test-Path -LiteralPath $resolvedOutputPath) {
    $outItem = Get-Item -LiteralPath $resolvedOutputPath -Force
    if (-not $outItem.PSIsContainer) {
        throw "OutputPath exists as a file, expected a directory: '$resolvedOutputPath'."
    }
    $null = Assert-NoReparsePointsRecursively -DirectoryPath $resolvedOutputPath -Purpose 'OutputPath'
    $existingItems = @(Get-ChildItem -LiteralPath $resolvedOutputPath -Force)
    if ($existingItems.Count -gt 0) {
        if (-not $Force) {
            throw "OutputPath '$resolvedOutputPath' already exists and is non-empty (pass -Force to overwrite)."
        }
        foreach ($child in $existingItems) {
            Remove-Item -LiteralPath $child.FullName -Recurse -Force
        }
    }
}
else {
    [void][System.IO.Directory]::CreateDirectory($resolvedOutputPath)
}

$tempWorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('avd-bundle-work-' + [System.Guid]::NewGuid().ToString('N').Substring(0, 10))
[void][System.IO.Directory]::CreateDirectory($tempWorkRoot)

try {
    # 4. Stage release archives
    $inspectStageDir = Join-Path $resolvedOutputPath 'releases/avd-inspect'
    $toolkitStageDir = Join-Path $resolvedOutputPath 'releases/avd-toolkit'
    $inspectInfo = Resolve-ReleaseAssetAndStage -RepoSlug 'avd-ops/avd-inspect' -StageDir $inspectStageDir -ExplicitAssetPath $safeInspectAssetInput -RequestedTag $AvdInspectTag -DefaultTagPrefix 'v' -AssetKind 'avd-inspect'
    $toolkitInfo = Resolve-ReleaseAssetAndStage -RepoSlug 'avd-ops/avd-toolkit' -StageDir $toolkitStageDir -ExplicitAssetPath $safeToolkitAssetInput -RequestedTag $AvdToolkitTag -DefaultTagPrefix 'deploy/v' -AssetKind 'avd-toolkit'

    # 5. Stage verified git bundles
    $reposDir = Join-Path $resolvedOutputPath 'repos'
    [void][System.IO.Directory]::CreateDirectory($reposDir)

    $fedShort8 = $fedPinnedSha.Substring(0, 8)
    $fedBundlePath = Join-Path $reposDir "federalavd-$fedShort8.bundle"
    Export-VerifiedGitBundle -CloneUri $fedGitSource.CloneUri -PinnedSha40 $fedPinnedSha -OutputBundlePath $fedBundlePath -TempWorkDir (Join-Path $tempWorkRoot 'fed') -UseFullHistory:$FullHistory

    $mlzBundlePath = ''
    if (-not $SkipMissionLz) {
        $mlzShort8 = $mlzPinnedSha.Substring(0, 8)
        $mlzBundlePath = Join-Path $reposDir "missionlz-$mlzShort8.bundle"
        Export-VerifiedGitBundle -CloneUri $mlzGitSource.CloneUri -PinnedSha40 $mlzPinnedSha -OutputBundlePath $mlzBundlePath -TempWorkDir (Join-Path $tempWorkRoot 'mlz') -UseFullHistory:$FullHistory
    }

    # 6. Stage pinned Az PowerShell modules
    $azModulesDir = Join-Path $resolvedOutputPath 'az-modules'
    Copy-StagedAzModuleDirectory -SelectedModules $azContract.Modules -ExcludedModules $azContract.ExcludedModules -DestinationRoot $azModulesDir -SourceRoot $safeAzModulesSource

    # 7. Optional offline portal archive
    $portalZipDest = ''
    if ($IncludeOfflinePortalZip) {
        $portalDir = Join-Path $resolvedOutputPath 'portal'
        [void][System.IO.Directory]::CreateDirectory($portalDir)
        $portalZipDest = Join-Path $portalDir 'federalavd-deploy-offline.zip'
        if (-not [string]::IsNullOrWhiteSpace($safePortalZipInput)) {
            Copy-Item -LiteralPath $safePortalZipInput -Destination $portalZipDest -Force
        }
        else {
            Invoke-Tls12DownloadFile -Uri 'https://avd-ops.dev/deploy/federalavd-deploy-offline.zip' -DestinationPath $portalZipDest
        }
    }

    # 8. Optional Sigstore offline verification artifacts
    $trustedRootDest = ''
    $inspectIntotoDest = ''
    $toolkitIntotoDest = ''
    if ($IncludeSigstoreAttestations) {
        $attDir = Join-Path $resolvedOutputPath 'attestations'
        [void][System.IO.Directory]::CreateDirectory($attDir)
        $trustedRootDest = Join-Path $attDir 'trusted_root.jsonl'
        if (-not [string]::IsNullOrWhiteSpace($safeTrustedRootInput)) {
            $rawRootText = [System.IO.File]::ReadAllText($safeTrustedRootInput, [System.Text.UTF8Encoding]::new($false))
            if ($rawRootText.StartsWith("`u{FEFF}")) {
                $rawRootText = $rawRootText.Substring(1)
            }
            if ([string]::IsNullOrWhiteSpace($rawRootText)) {
                throw "SigstoreTrustedRootPath '$safeTrustedRootInput' is empty."
            }
            Save-Utf8NoBomLfText -Path $trustedRootDest -Text $rawRootText
        }
        else {
            $ghCmd = Get-Command -Name 'gh' -CommandType Application -ErrorAction Stop | Select-Object -First 1
            $trOut = & $ghCmd.Source attestation trusted-root
            if ($LASTEXITCODE -ne 0) {
                throw "gh attestation trusted-root failed with exit code $LASTEXITCODE."
            }
            $trText = ($trOut | ForEach-Object { [string]$_ }) -join "`n"
            if ([string]::IsNullOrWhiteSpace($trText)) {
                throw 'gh attestation trusted-root returned empty output.'
            }
            $firstLine = ($trText -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1)
            if ([string]::IsNullOrWhiteSpace($firstLine) -or -not $firstLine.TrimStart().StartsWith('{')) {
                throw 'gh attestation trusted-root did not return valid JSONL output.'
            }
            Save-Utf8NoBomLfText -Path $trustedRootDest -Text ($trText.TrimEnd() + "`n")
        }

        $inspectIntotoDest = Join-Path $inspectStageDir "$($inspectInfo.AssetName).intoto.jsonl"
        $toolkitIntotoDest = Join-Path $toolkitStageDir "$($toolkitInfo.AssetName).intoto.jsonl"
        if ($safeSigstoreBundles.Count -gt 0) {
            $inspectBundleSrc = Resolve-SigstoreBundlePathForAsset -AssetName $inspectInfo.AssetName -CandidatePaths $safeSigstoreBundles.ToArray()
            $toolkitBundleSrc = Resolve-SigstoreBundlePathForAsset -AssetName $toolkitInfo.AssetName -CandidatePaths $safeSigstoreBundles.ToArray()
            Copy-Item -LiteralPath $inspectBundleSrc -Destination $inspectIntotoDest -Force
            Copy-Item -LiteralPath $toolkitBundleSrc -Destination $toolkitIntotoDest -Force
        }
        else {
            $dlTmpInspect = Join-Path $tempWorkRoot 'attestations-inspect'
            $dlTmpToolkit = Join-Path $tempWorkRoot 'attestations-toolkit'
            [void][System.IO.Directory]::CreateDirectory($dlTmpInspect)
            [void][System.IO.Directory]::CreateDirectory($dlTmpToolkit)
            Export-SigstoreAttestationBundle -AssetFilePath $inspectInfo.AssetPath -RepoSlug 'avd-ops/avd-inspect' -DestinationPath $inspectIntotoDest -TempWorkDir $dlTmpInspect
            Export-SigstoreAttestationBundle -AssetFilePath $toolkitInfo.AssetPath -RepoSlug 'avd-ops/avd-toolkit' -DestinationPath $toolkitIntotoDest -TempWorkDir $dlTmpToolkit
        }
    }

    # 9. Copy self-contained verifier script into bundle root
    $verifierDestPath = Join-Path $resolvedOutputPath 'Test-AvdOfflineDeliveryBundle.ps1'
    $verifierText = [System.IO.File]::ReadAllText($verifierSourcePath, [System.Text.UTF8Encoding]::new($false))
    Save-Utf8NoBomLfText -Path $verifierDestPath -Text $verifierText

    # 10. Walk staged files, hash every individual file, and emit manifest.sha256.json
    $fileRecords = [System.Collections.Generic.List[object]]::new()
    $selectedModVersions = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sm in $azContract.Modules) {
        $selectedModVersions[$sm.Name] = $sm.PinnedVersion
    }
    $walkQueue = [System.Collections.Generic.Queue[string]]::new()
    $walkQueue.Enqueue($resolvedOutputPath)
    while ($walkQueue.Count -gt 0) {
        $curDir = $walkQueue.Dequeue()
        foreach ($child in (Get-ChildItem -LiteralPath $curDir -Force)) {
            if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Refusing symlink/reparse point in staged bundle: '$($child.FullName)'."
            }
            if ($child.PSIsContainer) {
                $walkQueue.Enqueue($child.FullName)
                continue
            }
            $relPosix = [System.IO.Path]::GetRelativePath($resolvedOutputPath, $child.FullName).Replace('\', '/')
            if ($relPosix -ceq 'manifest.sha256.json') {
                continue
            }

            $category = ''
            $source = ''
            $version = ''
            if ($relPosix -ceq 'Test-AvdOfflineDeliveryBundle.ps1') {
                $category = 'verifier-script'
                $source = 'avd-toolkit/deploy/scripts/deploy/Test-AvdOfflineDeliveryBundle.ps1'
                $version = if (-not [string]::IsNullOrWhiteSpace($toolkitInfo.Tag)) { $toolkitInfo.Tag } else { 'workspace' }
            }
            elseif ($relPosix -ceq 'portal/federalavd-deploy-offline.zip') {
                $category = 'offline-portal'
                $source = 'https://avd-ops.dev/deploy/federalavd-deploy-offline.zip'
                $version = if (-not [string]::IsNullOrWhiteSpace($toolkitInfo.Tag)) { $toolkitInfo.Tag } else { 'latest' }
            }
            elseif ($relPosix -ceq 'attestations/trusted_root.jsonl') {
                $category = 'sigstore-trusted-root'
                $source = 'sigstore-trusted-root'
                $version = 'tuf'
            }
            elseif ($relPosix -like 'releases/avd-inspect/*.intoto.jsonl') {
                $category = 'sigstore-attestation'
                $source = 'https://github.com/avd-ops/avd-inspect'
                $version = $inspectInfo.Tag
            }
            elseif ($relPosix -like 'releases/avd-toolkit/*.intoto.jsonl') {
                $category = 'sigstore-attestation'
                $source = 'https://github.com/avd-ops/avd-toolkit'
                $version = $toolkitInfo.Tag
            }
            elseif ($relPosix -like 'releases/avd-inspect/*.sha256') {
                $category = 'release-checksum'
                $source = 'https://github.com/avd-ops/avd-inspect'
                $version = $inspectInfo.Tag
            }
            elseif ($relPosix -like 'releases/avd-toolkit/*.sha256') {
                $category = 'release-checksum'
                $source = 'https://github.com/avd-ops/avd-toolkit'
                $version = $toolkitInfo.Tag
            }
            elseif ($relPosix -like 'releases/avd-inspect/*') {
                $category = 'release-asset'
                $source = 'https://github.com/avd-ops/avd-inspect'
                $version = $inspectInfo.Tag
            }
            elseif ($relPosix -like 'releases/avd-toolkit/*') {
                $category = 'release-asset'
                $source = 'https://github.com/avd-ops/avd-toolkit'
                $version = $toolkitInfo.Tag
            }
            elseif ($relPosix -like 'repos/federalavd-*.bundle') {
                $category = 'git-bundle'
                $source = $fedGitSource.DisplayName
                $version = $fedPinnedSha
            }
            elseif ($relPosix -like 'repos/missionlz-*.bundle') {
                if ($null -eq $mlzGitSource) {
                    throw "Unexpected MissionLZ bundle staged when -SkipMissionLz is set: '$relPosix'."
                }
                $category = 'git-bundle'
                $source = $mlzGitSource.DisplayName
                $version = $mlzPinnedSha
            }
            elseif ($relPosix -match '\Aaz-modules/([^/]+)/([^/]+)/') {
                $modName = $Matches[1]
                $modVer = $Matches[2]
                if ($modName -ieq 'Az.ResourceGraph' -or $azContract.ExcludedModules.Contains($modName)) {
                    throw "Disallowed excluded Az module file detected in bundle: '$relPosix'."
                }
                if (-not $selectedModVersions.ContainsKey($modName)) {
                    throw "Unexpected unselected Az module '$modName' detected in bundle: '$relPosix'."
                }
                if ($selectedModVersions[$modName] -cne $modVer) {
                    throw "Az module '$modName' version '$modVer' does not match pinned version '$($selectedModVersions[$modName])' in '$relPosix'."
                }
                $category = 'az-module'
                $source = "https://www.powershellgallery.com/packages/$modName"
                $version = $modVer
            }
            else {
                throw "Unexpected file staged inside bundle directory: '$relPosix'."
            }

            $fileInfo = [System.IO.FileInfo]::new($child.FullName)
            $shaHex = Get-FileSha256Hex -Path $child.FullName
            $fileRecords.Add([ordered]@{
                path     = $relPosix
                category = $category
                source   = $source
                version  = $version
                size     = $fileInfo.Length
                sha256   = $shaHex
            })
        }
    }

    $sortedRecords = @(
        $fileRecords | Sort-Object -Property { $_['path'] } -Culture ([System.Globalization.CultureInfo]::InvariantCulture)
    )
    $pins = [ordered]@{
        federalAvdSha40 = $fedPinnedSha
        missionLzSha40  = $mlzPinnedSha
        avdInspectTag   = $inspectInfo.Tag
        avdToolkitTag   = $toolkitInfo.Tag
        azModulesSchema = $azContract.Schema
    }
    $manifestObj = [ordered]@{
        schema         = 'avd-offline-delivery-manifest/v1'
        generatedAtUtc = ([System.DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture))
        pins           = $pins
        files          = $sortedRecords
    }
    $manifestPath = Join-Path $resolvedOutputPath 'manifest.sha256.json'
    $manifestJson = (($manifestObj | ConvertTo-Json -Depth 8) -replace "`r`n", "`n") + "`n"
    Save-Utf8NoBomLfText -Path $manifestPath -Text $manifestJson
    $manifestSha256 = Get-FileSha256Hex -Path $manifestPath

    Write-Host "Offline delivery bundle staged at: $resolvedOutputPath"
    Write-Host "Manifest file: $manifestPath ($($sortedRecords.Count) files)"
    Write-Host "OUT-OF-BAND MANIFEST SHA-256 (record separately before transfer): $manifestSha256"
    Write-Host "Verify after transfer:"
    Write-Host "  pwsh -NoProfile -File `"$verifierDestPath`" -BundlePath `"$resolvedOutputPath`" -ExpectedManifestSha256 $manifestSha256"

    [pscustomobject]@{
        OutputPath     = $resolvedOutputPath
        ManifestPath   = $manifestPath
        ManifestSha256 = $manifestSha256
        FileCount      = $sortedRecords.Count
        Pins           = [pscustomobject]$pins
    }
}
finally {
    if (Test-Path -LiteralPath $tempWorkRoot) {
        Remove-Item -LiteralPath $tempWorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
