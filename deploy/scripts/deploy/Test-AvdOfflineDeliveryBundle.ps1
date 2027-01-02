# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft. MIT.
#Requires -Version 7.2

<#
.SYNOPSIS
Verifies an offline avd-toolkit / avd-inspect delivery bundle against manifest.sha256.json and optional out-of-band digest.

.DESCRIPTION
Self-contained PowerShell 7+ verifier using only built-in .NET System.Text.Json and SHA256 APIs.
Rejects symlinks/reparse points on the bundle root, manifest, and every directory and file inside the bundle.
Verifies optional -ExpectedManifestSha256 before parsing JSON, enforces strict manifest schema and path safety,
rejects NTFS case-collision duplicate paths, verifies exact byte length and SHA-256 for every listed file,
rejects unlisted extra files unless -AllowExtraFiles is set, and optionally runs offline gh attestation verify
against attestations/trusted_root.jsonl and *.intoto.jsonl when -VerifySigstore is specified.

.PARAMETER BundlePath
Path to the transferred offline delivery bundle root directory.

.PARAMETER ManifestPath
Optional override path to manifest.sha256.json. Defaults to <BundlePath>/manifest.sha256.json.

.PARAMETER ExpectedManifestSha256
Optional 64-character hex SHA-256 digest recorded out-of-band before transfer; verified before parsing manifest.sha256.json.

.PARAMETER AllowExtraFiles
Permits extra regular files inside BundlePath that are not listed in manifest.sha256.json (symlinks/reparse points remain forbidden).

.PARAMETER VerifySigstore
Requires attestations/trusted_root.jsonl and *.intoto.jsonl bundles and runs offline gh attestation verify against pinned avd-ops workflows.

.PARAMETER PassThru
Returns a structured verification summary object on success.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$BundlePath,

    [Parameter()]
    [string]$ManifestPath = '',

    [Parameter()]
    [string]$ExpectedManifestSha256 = '',

    [Parameter()]
    [switch]$AllowExtraFiles,

    [Parameter()]
    [switch]$VerifySigstore,

    [Parameter()]
    [switch]$PassThru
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

$script:ValidCategories = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(
        'release-asset', 'release-checksum', 'git-bundle', 'az-module',
        'sigstore-attestation', 'sigstore-trusted-root', 'offline-portal', 'verifier-script'
    ),
    [System.StringComparer]::Ordinal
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

function Test-Sha256HexEqual {
    param(
        [Parameter(Mandatory)][string]$ActualHex,
        [Parameter(Mandatory)][string]$ExpectedHex
    )
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $aBytes = $utf8.GetBytes($ActualHex.ToLowerInvariant())
    $eBytes = $utf8.GetBytes($ExpectedHex.ToLowerInvariant())
    if ($aBytes.Length -ne $eBytes.Length) {
        return $false
    }
    return [System.Security.Cryptography.CryptographicOperations]::FixedTimeEquals($aBytes, $eBytes)
}

function ConvertFrom-JsonElementStrict {
    param(
        [Parameter(Mandatory)][System.Text.Json.JsonElement]$Element,
        [int]$Depth = 1,
        [int]$MaxDepth = 12
    )
    if ($Depth -gt $MaxDepth) {
        throw "Manifest JSON nesting depth exceeds maximum ($MaxDepth)."
    }
    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $dict = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $seenCaseInsensitive = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($prop in $Element.EnumerateObject()) {
                $key = $prop.Name
                if (-not $seenCaseInsensitive.Add($key)) {
                    throw "Duplicate JSON key detected in manifest (case-insensitive): '$key'."
                }
                if ($script:ReservedJsonKeys.Contains($key)) {
                    throw "Disallowed reserved JSON key detected in manifest: '$key'."
                }
                $dict[$key] = ConvertFrom-JsonElementStrict -Element $prop.Value -Depth ($Depth + 1) -MaxDepth $MaxDepth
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
            throw 'Manifest JSON contains non-integer number.'
        }
        ([System.Text.Json.JsonValueKind]::True) { return $true }
        ([System.Text.Json.JsonValueKind]::False) { return $false }
        ([System.Text.Json.JsonValueKind]::Null) { return $null }
        default { throw "Unsupported JSON value kind in manifest: $($Element.ValueKind)" }
    }
}

function Assert-ValidManifestRelativePath {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$RelPath)
    if ([string]::IsNullOrWhiteSpace($RelPath)) {
        throw 'Manifest file entry contains an empty relative path.'
    }
    if ($RelPath.StartsWith('/') -or $RelPath.Contains('\') -or $RelPath.Contains(':')) {
        throw "Manifest entry uses non-relative or disallowed path syntax: '$RelPath'."
    }
    foreach ($ch in $RelPath.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "Manifest entry path contains disallowed control character: '$RelPath'."
        }
    }
    $segments = $RelPath.Split('/')
    foreach ($seg in $segments) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..') {
            throw "Manifest entry path contains empty or traversal segment: '$RelPath'."
        }
        if ($seg -match '[ .]\z') {
            throw "Manifest entry path segment has trailing dot or space: '$RelPath'."
        }
        $baseName = ($seg -split '\.')[0]
        if ($script:ReservedWindowsNames.Contains($baseName)) {
            throw "Manifest entry path contains reserved Windows device name '$baseName': '$RelPath'."
        }
    }
}

# --- Main Verification ---

# 1. Validate BundlePath and ManifestPath safety (no reparse points)
$resolvedBundlePath = Assert-SafeLocalPath -Path $BundlePath -Purpose 'BundlePath'
Assert-NoReparsePointInSubtree -TargetPath $resolvedBundlePath
if (-not (Test-Path -LiteralPath $resolvedBundlePath -PathType Container)) {
    throw "BundlePath does not exist or is not a directory: '$resolvedBundlePath'."
}
$bundleItem = Get-Item -LiteralPath $resolvedBundlePath -Force
if ($bundleItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "Refusing symlink/reparse point BundlePath: '$resolvedBundlePath'."
}

$rawManifestPath = if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    Join-Path $resolvedBundlePath 'manifest.sha256.json'
}
else {
    $ManifestPath
}
$resolvedManifestPath = Assert-SafeLocalPath -Path $rawManifestPath -Purpose 'ManifestPath'
$bundlePrefixCheck = $resolvedBundlePath.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
$cmpManifestMode = if ($IsWindows) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
if (-not $resolvedManifestPath.StartsWith($bundlePrefixCheck, $cmpManifestMode)) {
    throw "ManifestPath '$resolvedManifestPath' must reside inside BundlePath '$resolvedBundlePath'."
}
Assert-NoReparsePointInSubtree -BasePath $resolvedBundlePath -TargetPath $resolvedManifestPath
if (-not (Test-Path -LiteralPath $resolvedManifestPath -PathType Leaf)) {
    throw "ManifestPath does not exist or is not a regular file: '$resolvedManifestPath'."
}
$manifestItem = Get-Item -LiteralPath $resolvedManifestPath -Force
if ($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "Refusing symlink/reparse point ManifestPath: '$resolvedManifestPath'."
}

# 2. Enforce manifest size limit & verify out-of-band SHA-256 BEFORE parsing JSON
$maxManifestBytes = 67108864
$manifestBytes = [System.IO.File]::ReadAllBytes($resolvedManifestPath)
if ($manifestBytes.Length -le 0 -or $manifestBytes.Length -gt $maxManifestBytes) {
    throw "Manifest file size ($($manifestBytes.Length) bytes) is outside allowed range (1..$maxManifestBytes)."
}

$actualManifestSha256 = ([System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($manifestBytes))).ToLowerInvariant()
if (-not [string]::IsNullOrWhiteSpace($ExpectedManifestSha256)) {
    $trimmedExpected = $ExpectedManifestSha256.Trim()
    if ($trimmedExpected -cnotmatch '\A[0-9a-fA-F]{64}\z') {
        throw 'ExpectedManifestSha256 must be a 64-character hexadecimal string.'
    }
    if (-not (Test-Sha256HexEqual -ActualHex $actualManifestSha256 -ExpectedHex $trimmedExpected)) {
        throw "Manifest SHA-256 mismatch! Expected $($trimmedExpected.ToLowerInvariant()), got $actualManifestSha256."
    }
}

# 3. Strict JsonDocument parse (MaxDepth=12, Disallow comments, AllowTrailingCommas=false, reject BOM)
if ($manifestBytes.Length -ge 3 -and $manifestBytes[0] -eq 0xEF -and $manifestBytes[1] -eq 0xBB -and $manifestBytes[2] -eq 0xBF) {
    throw "Disallowed UTF-8 BOM in manifest '$resolvedManifestPath'."
}
$utf8Strict = [System.Text.UTF8Encoding]::new($false, $true)
$manifestText = $utf8Strict.GetString($manifestBytes)

$docOpts = [System.Text.Json.JsonDocumentOptions]::new()
$docOpts.MaxDepth = 12
$docOpts.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
$docOpts.AllowTrailingCommas = $false

$manifestDoc = $null
$manifestObj = $null
try {
    $manifestDoc = [System.Text.Json.JsonDocument]::Parse($manifestText, $docOpts)
    $manifestObj = ConvertFrom-JsonElementStrict -Element $manifestDoc.RootElement -Depth 1 -MaxDepth 12
}
finally {
    if ($null -ne $manifestDoc) { $manifestDoc.Dispose() }
}

if ($manifestObj -isnot [System.Collections.IDictionary]) {
    throw 'Manifest root must be a JSON object.'
}
$schema = if ($manifestObj.Contains('schema')) { [string]$manifestObj['schema'] } else { '' }
if ($schema -cne 'avd-offline-delivery-manifest/v1') {
    throw "Invalid manifest schema '$schema' (expected 'avd-offline-delivery-manifest/v1')."
}
if (-not $manifestObj.Contains('pins') -or $manifestObj['pins'] -isnot [System.Collections.IDictionary]) {
    throw "Manifest missing 'pins' object."
}
$pinsDict = $manifestObj['pins']
if (-not $manifestObj.Contains('files') -or $null -eq $manifestObj['files'] -or ($manifestObj['files'] -is [string]) -or ($manifestObj['files'] -is [System.Collections.IDictionary]) -or ($manifestObj['files'] -isnot [System.Collections.IEnumerable])) {
    throw "Manifest missing 'files' array."
}
$filesList = @($manifestObj['files'])
if ($filesList.Count -le 0) {
    throw 'Manifest files array must contain at least one entry.'
}

# 4. Walk entire BundlePath first to fail on any reparse point anywhere in the bundle tree
$actualFiles = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$walkQueue = [System.Collections.Generic.Queue[string]]::new()
$walkQueue.Enqueue($resolvedBundlePath)
while ($walkQueue.Count -gt 0) {
    $curDir = $walkQueue.Dequeue()
    foreach ($child in (Get-ChildItem -LiteralPath $curDir -Force)) {
        if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing symlink/reparse point inside bundle: '$($child.FullName)'."
        }
        if ($child.PSIsContainer) {
            $walkQueue.Enqueue($child.FullName)
            continue
        }
        $rel = [System.IO.Path]::GetRelativePath($resolvedBundlePath, $child.FullName).Replace('\', '/')
        if ($actualFiles.ContainsKey($rel)) {
            throw "Case-collision duplicate file detected inside bundle: '$rel'."
        }
        $actualFiles[$rel] = $child.FullName
    }
}

# 5. Verify every manifest entry (no duplicates case-insensitively, exact size & SHA-256)
$seenManifestPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$bundlePrefix = $resolvedBundlePath.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
$cmpMode = if ($IsWindows) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }

foreach ($entry in $filesList) {
    if ($entry -isnot [System.Collections.IDictionary]) {
        throw 'Manifest files[] contains a non-object entry.'
    }
    foreach ($reqKey in @('path', 'category', 'source', 'version', 'size', 'sha256')) {
        if (-not $entry.Contains($reqKey)) {
            throw "Manifest entry missing required key '$reqKey'."
        }
    }
    $relPath = [string]$entry['path']
    Assert-ValidManifestRelativePath -RelPath $relPath

    if ($relPath -ieq 'manifest.sha256.json') {
        throw 'Manifest must not list manifest.sha256.json as a file entry.'
    }
    if (-not $seenManifestPaths.Add($relPath)) {
        throw "Duplicate manifest path detected (case-insensitive): '$relPath'."
    }

    $cat = [string]$entry['category']
    if (-not $script:ValidCategories.Contains($cat)) {
        throw "Manifest entry '$relPath' has invalid category '$cat'."
    }

    $rawSize = $entry['size']
    $isValidInt = ($rawSize -is [int]) -or ($rawSize -is [long]) -or (
        ($rawSize -is [decimal]) -and $rawSize -eq [Math]::Truncate($rawSize) -and $rawSize -ge 0 -and $rawSize -le [long]::MaxValue
    )
    if (-not $isValidInt -or [long]$rawSize -lt 0) {
        throw "Manifest entry '$relPath' has invalid non-negative integer size."
    }
    $expectedSize = [long]$rawSize

    $expectedSha = [string]$entry['sha256']
    if ($expectedSha -cnotmatch '\A[0-9a-fA-F]{64}\z') {
        throw "Manifest entry '$relPath' has invalid sha256 digest '$expectedSha'."
    }

    $targetFull = [System.IO.Path]::GetFullPath((Join-Path $resolvedBundlePath ($relPath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))))
    if (-not $targetFull.StartsWith($bundlePrefix, $cmpMode)) {
        throw "Manifest entry '$relPath' resolves outside BundlePath."
    }
    Assert-NoReparsePointInSubtree -BasePath $resolvedBundlePath -TargetPath $targetFull

    if (-not (Test-Path -LiteralPath $targetFull -PathType Leaf)) {
        throw "Missing bundle file listed in manifest: '$relPath'."
    }
    $leafItem = Get-Item -LiteralPath $targetFull -Force
    if ($leafItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing symlink/reparse point bundle file: '$relPath'."
    }

    $fi = [System.IO.FileInfo]::new($targetFull)
    if ($fi.Length -ne $expectedSize) {
        throw "Size mismatch for '$relPath': expected $expectedSize bytes, got $($fi.Length) bytes."
    }
    $actualSha = Get-FileSha256Hex -Path $targetFull
    if (-not (Test-Sha256HexEqual -ActualHex $actualSha -ExpectedHex $expectedSha)) {
        throw "SHA-256 mismatch for '$relPath': expected $($expectedSha.ToLowerInvariant()), got $actualSha."
    }
}

# 6. Reject unlisted files inside BundlePath unless -AllowExtraFiles is passed
if (-not $AllowExtraFiles) {
    foreach ($relActual in $actualFiles.Keys) {
        if ($actualFiles[$relActual].Equals($resolvedManifestPath, $cmpMode)) {
            continue
        }
        if ($relActual -ieq 'manifest.sha256.json') {
            continue
        }
        if (-not $seenManifestPaths.Contains($relActual)) {
            throw "Unlisted extra file found in bundle (pass -AllowExtraFiles only if intentional): '$relActual'."
        }
    }
}

# 7. Optional offline Sigstore provenance verification
if ($VerifySigstore) {
    $trustedRootRel = 'attestations/trusted_root.jsonl'
    if (-not $seenManifestPaths.Contains($trustedRootRel)) {
        throw "Cannot verify Sigstore provenance: '$trustedRootRel' is missing from manifest."
    }
    $trustedRootFull = Join-Path $resolvedBundlePath ($trustedRootRel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
    if (-not (Test-Path -LiteralPath $trustedRootFull -PathType Leaf)) {
        throw "Cannot verify Sigstore provenance: '$trustedRootFull' not found."
    }
    $trBytes = [System.IO.File]::ReadAllBytes($trustedRootFull)
    if ($trBytes.Length -eq 0) {
        throw "Cannot verify Sigstore provenance: '$trustedRootFull' is empty."
    }
    if ($trBytes.Length -ge 3 -and $trBytes[0] -eq 0xEF -and $trBytes[1] -eq 0xBB -and $trBytes[2] -eq 0xBF) {
        throw "Cannot verify Sigstore provenance: '$trustedRootFull' contains a disallowed UTF-8 BOM."
    }

    $ghCmd = Get-Command -Name 'gh' -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $inspectTag = if ($pinsDict.Contains('avdInspectTag') -and $null -ne $pinsDict['avdInspectTag']) { [string]$pinsDict['avdInspectTag'] } else { '' }
    $toolkitTag = if ($pinsDict.Contains('avdToolkitTag') -and $null -ne $pinsDict['avdToolkitTag']) { [string]$pinsDict['avdToolkitTag'] } else { '' }

    $inspectZips = @($seenManifestPaths | Where-Object { $_ -like 'releases/avd-inspect/*.zip' })
    $toolkitZips = @($seenManifestPaths | Where-Object { $_ -like 'releases/avd-toolkit/*.zip' })
    if ($inspectZips.Count -eq 0 -and $toolkitZips.Count -eq 0) {
        throw 'Cannot verify Sigstore provenance: no release archive ZIP files found in bundle manifest.'
    }

    foreach ($izRel in $inspectZips) {
        if ([string]::IsNullOrWhiteSpace($inspectTag)) {
            throw "Cannot verify Sigstore provenance for '$izRel': manifest pins.avdInspectTag is missing."
        }
        $bundleRel = "$izRel.intoto.jsonl"
        if (-not $seenManifestPaths.Contains($bundleRel)) {
            throw "Missing Sigstore attestation bundle '$bundleRel' for '$izRel'."
        }
        $zipFull = Join-Path $resolvedBundlePath ($izRel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        $bundleFull = Join-Path $resolvedBundlePath ($bundleRel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        $verifyArgs = [System.Collections.Generic.List[string]]::new([string[]]@(
            'attestation', 'verify', $zipFull,
            '-R', 'avd-ops/avd-inspect',
            '--signer-workflow', 'avd-ops/avd-inspect/.github/workflows/release-inspect.yml',
            '--source-ref', "refs/tags/$inspectTag",
            '--bundle', $bundleFull,
            '--custom-trusted-root', $trustedRootFull,
            '--deny-self-hosted-runners'
        ))
        $out = & $ghCmd.Source @verifyArgs 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Offline Sigstore verification failed for '$izRel': $($out | Out-String)"
        }
    }

    foreach ($tzRel in $toolkitZips) {
        if ([string]::IsNullOrWhiteSpace($toolkitTag)) {
            throw "Cannot verify Sigstore provenance for '$tzRel': manifest pins.avdToolkitTag is missing."
        }
        $bundleRel = "$tzRel.intoto.jsonl"
        if (-not $seenManifestPaths.Contains($bundleRel)) {
            throw "Missing Sigstore attestation bundle '$bundleRel' for '$tzRel'."
        }
        $zipFull = Join-Path $resolvedBundlePath ($tzRel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        $bundleFull = Join-Path $resolvedBundlePath ($bundleRel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        $zipLeaf = Split-Path -Leaf $tzRel
        $signerWorkflow = if ($zipLeaf -like 'avd-toolkit-standards-*.zip') {
            'avd-ops/avd-toolkit/.github/workflows/release-standards.yml'
        }
        elseif ($zipLeaf -like 'avd-toolkit-deploy-*.zip') {
            'avd-ops/avd-toolkit/.github/workflows/release-deploy.yml'
        }
        else {
            throw "Unrecognized avd-toolkit release archive '$zipLeaf' under releases/avd-toolkit/."
        }
        $verifyArgs = [System.Collections.Generic.List[string]]::new([string[]]@(
            'attestation', 'verify', $zipFull,
            '-R', 'avd-ops/avd-toolkit',
            '--signer-workflow', $signerWorkflow,
            '--source-ref', "refs/tags/$toolkitTag",
            '--bundle', $bundleFull,
            '--custom-trusted-root', $trustedRootFull,
            '--deny-self-hosted-runners'
        ))
        $out = & $ghCmd.Source @verifyArgs 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Offline Sigstore verification failed for '$tzRel': $($out | Out-String)"
        }
    }
}

# 8. Emit verification summary and Phase 1 / Phase 3 offline integration guidance
$fedBundleRel = @($seenManifestPaths | Where-Object { $_ -like 'repos/federalavd-*.bundle' } | Select-Object -First 1)
$mlzBundleRel = @($seenManifestPaths | Where-Object { $_ -like 'repos/missionlz-*.bundle' } | Select-Object -First 1)
$fedBundleCmdPath = if ($fedBundleRel.Count -gt 0) { Join-Path $resolvedBundlePath $fedBundleRel[0] } else { Join-Path $resolvedBundlePath 'repos/federalavd-<shortSha8>.bundle' }
$mlzBundleCmdPath = if ($mlzBundleRel.Count -gt 0) { Join-Path $resolvedBundlePath $mlzBundleRel[0] } else { '' }
$azModulesLocalDir = Join-Path $resolvedBundlePath 'az-modules'

Write-Host "PASS: Verified $($seenManifestPaths.Count) file(s) in offline bundle '$resolvedBundlePath'."
Write-Host "Manifest SHA-256: $actualManifestSha256"
if ([string]::IsNullOrWhiteSpace($ExpectedManifestSha256)) {
    Write-Host "REMINDER: Confirm Manifest SHA-256 ($actualManifestSha256) against your out-of-band transfer record before trusting bundle contents."
}
Write-Host ''
Write-Host 'Next steps (Phase 1 / Phase 3 -OfflineOnly flow):'
Write-Host "  1. Prepend bundled Az modules: `$env:PSModulePath = `"$azModulesLocalDir$([System.IO.Path]::PathSeparator)`$env:PSModulePath`""
Write-Host "  2. Unpack pinned FederalAVD git bundle: git clone `"$fedBundleCmdPath`" ./FederalAVD"
if (-not [string]::IsNullOrWhiteSpace($mlzBundleCmdPath)) {
    Write-Host "     Unpack pinned MissionLZ git bundle:  git clone `"$mlzBundleCmdPath`" ./missionlz"
}
Write-Host '  3. Run offline deploy estimation (zero network git calls, optional -ApprovedMirrorUrl <exact-https-mirror-url>):'
Write-Host '     pwsh -NoProfile -File ./scripts/deploy/Invoke-FederalAvdDeploy.ps1 -ConfigFile ./deploy-config.json -FederalAvdPath ./FederalAVD -OfflineOnly -EstimateOnly'
Write-Host '  4. Run avd-inspect validator offline without -AutoInstallModules:'
Write-Host '     pwsh -NoProfile -File ./avd_deployment_validator.ps1 -Mode Preflight'

if ($PassThru) {
    $pinsOut = [ordered]@{}
    foreach ($k in $pinsDict.Keys) {
        $pinsOut[$k] = $pinsDict[$k]
    }
    [pscustomobject]@{
        IsValid           = $true
        BundlePath        = $resolvedBundlePath
        ManifestPath      = $resolvedManifestPath
        ManifestSha256    = $actualManifestSha256
        VerifiedFileCount = $seenManifestPaths.Count
        Pins              = [pscustomobject]$pinsOut
    }
}
