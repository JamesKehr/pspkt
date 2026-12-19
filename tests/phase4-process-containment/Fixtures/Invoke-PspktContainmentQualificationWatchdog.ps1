Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-PspktContainmentQualificationCustody {
    param(
        [Reflection.Assembly]$LabAssembly,
        [int]$ActiveLimit,
        [string]$ExecutablePath,
        [string]$ScriptPath,
        [string[]]$AfterFileTokens,
        [string]$RunDirectory,
        [string]$EnvironmentBlock,
        [bool]$Preflight,
        [string]$ExecutableIdentity,
        [string]$ExecutableSha256,
        [string]$ScriptSha256,
        [long]$ExecutionDeadlineQpc
    )
    if ($null -eq $LabAssembly -or ($ActiveLimit -ne 4 -and $ActiveLimit -ne 6) -or
        $ExecutionDeadlineQpc -le [Diagnostics.Stopwatch]::GetTimestamp()) {
        throw 'A retained laboratory image and the exact host-job capacity are required.'
    }
    $nativeType = $LabAssembly.GetType(
        'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLabNative',$true,$false)
    if (-not [object]::ReferenceEquals($nativeType.Assembly,$LabAssembly)) {
        throw 'The watchdog native type resolved outside its retained laboratory image.'
    }
    $job = $nativeType::CreateJob($ActiveLimit)
    try {
        $heldHost = $nativeType::StartHost($job,$ExecutablePath,$ScriptPath,$AfterFileTokens,
            $RunDirectory,$EnvironmentBlock,$Preflight,$ExecutableIdentity,
            $ExecutableSha256,$ScriptSha256,$ExecutionDeadlineQpc)
        return [pscustomobject]@{
            Job=$job
            Host=$heldHost
            NativeType=$nativeType
            CreatedQpc=[Diagnostics.Stopwatch]::GetTimestamp()
            QuiescenceVerified=$false
        }
    }
    catch {
        $primaryFailure = $_.Exception
        $cleanupDeadline = [Diagnostics.Stopwatch]::GetTimestamp() +
            [long]([Diagnostics.Stopwatch]::Frequency * 5)
        $cleanupErrors = [Collections.Generic.List[string]]::new()
        try { $job.TerminateOwned([uint32]0xE0530003) }
        catch { $cleanupErrors.Add($_.Exception.Message) }
        while ([Diagnostics.Stopwatch]::GetTimestamp() -lt $cleanupDeadline) {
            try {
                if ($job.GetProcessIds().Length -eq 0) { break }
            }
            catch { $cleanupErrors.Add($_.Exception.Message); break }
            [Threading.Thread]::Sleep(25)
        }
        try { $job.CloseWhenEmpty($cleanupDeadline) }
        catch {
            $cleanupErrors.Add($_.Exception.Message)
            $nativeType::PreserveUnretiredCustody($job)
        }
        if ($cleanupErrors.Count -gt 0) {
            throw [IO.InvalidDataException]::new(
                ('Watchdog.CleanupIncomplete:' + ($cleanupErrors -join '|')),$primaryFailure)
        }
        throw
    }
}

function Assert-PspktContainmentQualificationRetired {
    param(
        [object]$Custody,
        [long]$CleanupDeadlineQpc
    )
    if ($null -eq $Custody -or $null -eq $Custody.Host -or $null -eq $Custody.Job -or
        $CleanupDeadlineQpc -le [Diagnostics.Stopwatch]::GetTimestamp()) {
        throw 'A live exact host and one unexpired shared cleanup deadline are required.'
    }
    $failures = [Collections.Generic.List[string]]::new()
    try {
        $Custody.Host.AwaitExitAndEof($CleanupDeadlineQpc)
        $Custody.Host.RetireAfterExitAndEof()
    }
    catch { $failures.Add('Host:' + $_.Exception.Message) }
    try { $Custody.Job.CloseWhenEmpty($CleanupDeadlineQpc) }
    catch { $failures.Add('Job:' + $_.Exception.Message) }
    if (-not $Custody.Host.ResourcesRetired -or -not $Custody.Job.IsRetired) {
        $failures.Add('Retirement predicates are incomplete.')
    }
    if ($failures.Count -gt 0) {
        $Custody.NativeType::PreserveUnretiredCustody($Custody.Host)
        $Custody.NativeType::PreserveUnretiredCustody($Custody.Job)
        throw ('Watchdog.CleanupIncomplete:' + ($failures -join '|'))
    }
    $Custody.QuiescenceVerified = $true
}
