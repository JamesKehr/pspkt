param(
    [string]$CaseId,[string]$Role,[string]$RunDirectory,[string]$Nonce,
    [string]$InstructionPath,[string]$InstructionSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($Role -cne 'BootstrapScriptComponent' -or
    @('Bootstrap.AmbientTypeCollisionReject','Bootstrap.ExtraPublicExportReject','Bootstrap.RetainedImageDigestBinding') -cnotcontains $CaseId -or
    $InstructionSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'The fixed bootstrap script invocation is not admitted.'
}
$instructionBytes = [IO.File]::ReadAllBytes($InstructionPath)
if ($instructionBytes.Length -eq 0 -or $instructionBytes.Length -gt 262144) {
    throw 'The bootstrap instruction size is not admitted.'
}
$hasher = [Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($hasher.ComputeHash($instructionBytes)).Replace('-','').ToLowerInvariant() }
finally { $hasher.Dispose() }
if ($digest -cne $InstructionSha256) { throw 'The bootstrap instruction digest differs.' }
$instruction = Microsoft.PowerShell.Utility\ConvertFrom-Json `
    -InputObject ([Text.UTF8Encoding]::new($false,$true).GetString($instructionBytes)) -ErrorAction Stop
if ($instruction.HostSourceSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'The pinned host source digest is malformed.' }
$hostBytes = [IO.File]::ReadAllBytes($instruction.HostSourcePath)
if ($hostBytes.Length -eq 0 -or $hostBytes.Length -gt 262144) { throw 'The pinned host source size is not admitted.' }
$hasher = [Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($hasher.ComputeHash($hostBytes)).Replace('-','').ToLowerInvariant() }
finally { $hasher.Dispose() }
if ($digest -cne $instruction.HostSourceSha256) { throw 'The pinned host source digest differs.' }
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput(
    [Text.UTF8Encoding]::new($false,$true).GetString($hostBytes),[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'The pinned host source does not parse.' }
$names = @(
    'Assert-PspktContainmentMetadataCommandsAbsent','Invoke-PspktContainmentMetadataAdmission',
    'Read-PspktContainmentHostPinnedBytes','Write-PspktContainmentHostProgress','Get-PspktContainmentHostJobFailureFacts',
    'Write-PspktContainmentHostFailureDiagnostic','Invoke-PspktContainmentQualificationHost','Invoke-PspktContainmentQualificationHostEntry'
)
$declarations = [Collections.Generic.List[string]]::new()
foreach ($name in $names) {
    $selected = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
    })
    if ($selected.Count -ne 1) { throw 'An exact pinned host declaration is missing or duplicated.' }
    $declarations.Add($selected[0].Extent.Text)
}
$declarations.Add('Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()')
$scope = $null
try {
    $scope = Microsoft.PowerShell.Core\New-Module -Name ('PspktBootstrap_' + [Guid]::NewGuid().ToString('N')) `
        -ScriptBlock ([ScriptBlock]::Create(($declarations -join "`r`n")))
    & $scope {
        param($caseId,$role,$runDirectory,$nonce,$instructionPath,$instructionSha256)
        Invoke-PspktContainmentQualificationHostEntry -CaseId $caseId -Role $role -RunDirectory $runDirectory `
            -Nonce $nonce -InstructionPath $instructionPath -InstructionSha256 $instructionSha256
    } $CaseId $Role $RunDirectory $Nonce $InstructionPath $InstructionSha256
}
finally { $scope = $null }
