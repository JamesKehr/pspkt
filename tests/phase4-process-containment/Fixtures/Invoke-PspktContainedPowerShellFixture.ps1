param([string]$CaseId,[string]$Role,[string]$RunDirectory,[string]$Nonce,[string]$SupportImagePath,[string]$SupportImageSha256,[string]$NamedValue,[string]$QuotedValue,[string]$EmptyValue,[string]$TrailingValue,[string]$ExpiryEventName)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (($Role -cne 'Root' -and $Role -cne 'Descendant') -or
    $CaseId -ceq 'Preflight.HostConfiguration') {
    throw 'The fixture case and role are not admitted.'
}

$image = [IO.File]::ReadAllBytes($SupportImagePath)
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $actualHash = [BitConverter]::ToString($hasher.ComputeHash($image)).Replace('-','').ToLowerInvariant()
}
finally {
    $hasher.Dispose()
}
if ($actualHash -cne $SupportImageSha256 -or $SupportImageSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'The retained fixture-support image differs from the admitted digest.'
}
if ($PSVersionTable.PSEdition -eq 'Core') {
    $stream = [IO.MemoryStream]::new($image,$false)
    try {
        $assembly = [System.Runtime.Loader.AssemblyLoadContext]::Default.LoadFromStream($stream)
    }
    finally {
        $stream.Dispose()
    }
}
else {
    $assembly = [Reflection.Assembly]::Load($image)
}
$fixtureType = $assembly.GetType('Pspkt.Certification.ProcessContainment.Qualification.FixtureNative',$true,$false)
if ($fixtureType.Assembly -ne $assembly) {
    throw 'The fixture-support type did not bind to its retained image.'
}
$policyScopes = @(Microsoft.PowerShell.Security\Get-ExecutionPolicy -List)
$policy = (@($policyScopes | ForEach-Object {
    $_.Scope.ToString() + '=' + $_.ExecutionPolicy.ToString()
}) -join ';') + ';Effective=' + (Microsoft.PowerShell.Security\Get-ExecutionPolicy).ToString()
$fixtureType::RunFixture(
    $CaseId,$Role,$RunDirectory,$Nonce,$SupportImagePath,$SupportImageSha256,
    $NamedValue,$QuotedValue,$EmptyValue,$TrailingValue,$ExpiryEventName,
    [string[]]@($args),$policy)
