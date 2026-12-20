param(
    [string]$CaseId,[string]$Role,[string]$RunDirectory,[string]$Nonce,
    [string]$InstructionPath,[string]$InstructionSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-PspktContainmentMetadataCommandsAbsent {
    foreach ($name in @('Assert-PspktContainedFreshTypes','Assert-PspktContainedExports','Import-PspktContainedPreparedImage')) {
        $commands = @()
        try {
            $commands = @(Microsoft.PowerShell.Core\Get-Command -ListImported -Name $name `
                -CommandType Function,Alias,Cmdlet -ErrorAction Stop)
        }
        catch {
            if ($_.Exception -isnot [System.Management.Automation.CommandNotFoundException] -or
                $_.FullyQualifiedErrorId -cne 'CommandNotFoundException,Microsoft.PowerShell.Commands.GetCommandCommand' -or
                [string]$_.TargetObject -cne $name) {
                throw
            }
        }
        if ($commands.Count -ne 0) {
            throw ('A metadata admission command is present in the caller session: ' + $name)
        }
    }
}

function Invoke-PspktContainmentMetadataAdmission {
    param(
        [byte[]]$ValidatorBytes,
        [string]$ExpectedValidatorSha256,
        [byte[]]$ImageBytes,
        [string]$ExpectedSha256,
        [string]$ExpectedAssemblyFullName,
        [string[]]$ExpectedPublicSignatures,
        [string[]]$ExpectedTypeNames,
        [ValidateSet('Import','Fresh','Verify')][string]$Operation = 'Import',
        [Reflection.Assembly]$LoadedAssembly
    )
    Assert-PspktContainmentMetadataCommandsAbsent
    $metadataModule = $null
    try {
        if ($null -eq $ValidatorBytes -or $ValidatorBytes.Length -eq 0 -or
            $ExpectedValidatorSha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw 'The retained validator bytes or admitted digest are malformed.'
        }
        $retainedValidatorBytes = [byte[]]$ValidatorBytes.Clone()
        $hasher = [Security.Cryptography.SHA256]::Create()
        try {
            $validatorHash = [BitConverter]::ToString($hasher.ComputeHash($retainedValidatorBytes)).Replace('-','').ToLowerInvariant()
        }
        finally { $hasher.Dispose() }
        if ($validatorHash -cne $ExpectedValidatorSha256) {
            throw 'The retained validator source digest differs.'
        }
        $source = [Text.UTF8Encoding]::new($false,$true).GetString($retainedValidatorBytes)
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$parseErrors)
        if ($parseErrors.Count -ne 0) { throw 'The retained validator source does not parse.' }
        $definitions = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
        },$true))
        $names = @('Assert-PspktContainedFreshTypes','Assert-PspktContainedExports','Import-PspktContainedPreparedImage')
        $parameterNames = @(
            'ExpectedTypeNames',
            'Assembly,ExpectedPublicSignatures',
            'ImageBytes,ExpectedSha256,ExpectedAssemblyFullName,ExpectedPublicSignatures,ExpectedTypeNames'
        )
        $declarations = [Collections.Generic.List[string]]::new()
        foreach ($name in $names) {
            $selected = @($definitions | Where-Object { $_.Name -ceq $name })
            if ($selected.Count -ne 1 -or -not $ast.EndBlock.Statements.Contains($selected[0])) {
                throw ('An exact top-level metadata function declaration is missing or duplicated: ' + $name)
            }
            $index = [Array]::IndexOf($names,$name)
            $parameters = @($selected[0].Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
            if (($parameters -join ',') -cne $parameterNames[$index]) {
                throw ('An exact metadata function parameter inventory differs: ' + $name)
            }
            $declarations.Add($selected[0].Extent.Text)
        }
        $declarations.Add('Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()')
        $moduleBlock = [ScriptBlock]::Create(($declarations -join "`r`n"))
        $metadataModule = Microsoft.PowerShell.Core\New-Module `
            -Name ('PspktContainedMetadata_' + [Guid]::NewGuid().ToString('N')) -ScriptBlock $moduleBlock
        $assembly = & $metadataModule {
            param($bytes,$sha256,$fullName,$signatures,$typeNames,$operation,$loaded)
            if ($operation -ceq 'Fresh') {
                Assert-PspktContainedFreshTypes -ExpectedTypeNames $typeNames
                return
            }
            if ($operation -ceq 'Verify') {
                if ($null -eq $loaded -or $loaded.FullName -cne $fullName) {
                    throw 'The retained shipping assembly identity differs.'
                }
                Assert-PspktContainedExports -Assembly $loaded -ExpectedPublicSignatures $signatures
                $actualNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                foreach ($type in $loaded.GetTypes()) { [void]$actualNames.Add($type.FullName) }
                if ($null -eq $typeNames -or $typeNames.Count -eq 0 -or -not $actualNames.SetEquals($typeNames)) {
                    throw 'The retained shipping assembly full type inventory differs.'
                }
                return
            }
            Import-PspktContainedPreparedImage -ImageBytes $bytes -ExpectedSha256 $sha256 `
                -ExpectedAssemblyFullName $fullName -ExpectedPublicSignatures $signatures -ExpectedTypeNames $typeNames
        } $ImageBytes $ExpectedSha256 $ExpectedAssemblyFullName $ExpectedPublicSignatures $ExpectedTypeNames $Operation $LoadedAssembly
        return $assembly
    }
    finally {
        $metadataModule = $null
        Assert-PspktContainmentMetadataCommandsAbsent
    }
}

    function Read-PspktContainmentHostPinnedBytes {
        param([string]$Path,[string]$ExpectedSha256,[int]$MaximumLength)
        if ($ExpectedSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'A canonical retained-file digest is required.' }
        $stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            if ($stream.Length -le 0 -or $stream.Length -gt $MaximumLength) { throw 'A retained host input exceeds its admitted bound.' }
            $bytes = [byte[]]::new([int]$stream.Length)
            $offset = 0
            while ($offset -lt $bytes.Length) {
                $read = $stream.Read($bytes,$offset,$bytes.Length - $offset)
                if ($read -eq 0) { throw 'The retained host input read was incomplete.' }
                $offset += $read
            }
            $hasher = [Security.Cryptography.SHA256]::Create()
            try { $actual = [BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
            finally { $hasher.Dispose() }
            if ($actual -cne $ExpectedSha256) { throw 'A retained host input digest differs.' }
            return ,$bytes
        }
        finally { $stream.Dispose() }
    }

    function Write-PspktContainmentHostProgress {
        param(
            [string]$RunDirectory,
            [ValidateSet('Entry','BeforePermit','PermitReturned','CaseReturned','BeforeResultPublication')]
            [string]$Phase
        )
        try {
            if (-not [IO.Path]::IsPathRooted($RunDirectory)) { return }
            $attributes = [IO.File]::GetAttributes($RunDirectory)
            if (($attributes -band [IO.FileAttributes]::Directory) -eq 0 -or
                ($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return }
            $path = Join-Path $RunDirectory 'host-progress.v1.jsonl'
            $mode = [IO.FileMode]::CreateNew
            if ($Phase -cne 'Entry') {
                $attributes = [IO.File]::GetAttributes($path)
                if (($attributes -band ([IO.FileAttributes]::Directory -bor
                    [IO.FileAttributes]::ReparsePoint)) -ne 0) { return }
                $mode = [IO.FileMode]::Open
            }
            $record = [ordered]@{
                Phase=$Phase; Qpc=[Diagnostics.Stopwatch]::GetTimestamp()
                Utc=[DateTime]::UtcNow.ToString('o')
            }
            $text = Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $record -Compress
            $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($text + "`n")
            $writer = [IO.File]::Open($path,$mode,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            try {
                if ($writer.Length -gt 4096 - $bytes.Length) { return }
                $writer.Position = $writer.Length
                $writer.Write($bytes,0,$bytes.Length)
                $writer.Flush()
            }
            finally { $writer.Dispose() }
        }
        catch {}
    }

    function Get-PspktContainmentHostJobFailureFacts {
        $facts = [ordered]@{
            Phase='PostFailureReadOnlySnapshot'; Pid=$PID
            Qpc=[Diagnostics.Stopwatch]::GetTimestamp(); Status='Unavailable'
            AssemblyFullName=$null; Mvid=$null; Queries=@(); ReaderRepeat=$null
        }
        try {
            $types = @(
                foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) {
                    $candidate = $assembly.GetType(
                        'Pspkt.Certification.ProcessContainment.Qualification.ComponentControls',$false,$false)
                    if ($null -ne $candidate) { $candidate }
                }
            )
            if ($types.Count -ne 1) {
                $facts.Status = 'ComponentTypeUnavailable'
                return [pscustomobject]$facts
            }
            $componentType = $types[0]
            $query = $componentType.GetMethod('QueryInformationJobObject',
                [Reflection.BindingFlags]'Static,NonPublic')
            $reader = $componentType.GetMethod('ReadBlockerPid',
                [Reflection.BindingFlags]'Static,NonPublic')
            $expectedTypes = @([IntPtr],[int],[IntPtr],[int],[int].MakeByRefType())
            if ($null -eq $query -or $query.ReturnType -ne [bool] -or
                $query.GetParameters().Count -ne 5 -or $null -eq $reader -or
                $reader.ReturnType -ne [uint32] -or $reader.GetParameters().Count -ne 0) {
                throw 'The post-failure query binding signature differs.'
            }
            $parameters = $query.GetParameters()
            for ($index = 0; $index -lt $expectedTypes.Count; $index++) {
                if ($parameters[$index].ParameterType -ne $expectedTypes[$index]) {
                    throw 'The post-failure query parameter type differs.'
                }
            }
            if (-not $parameters[4].IsOut -or [IntPtr]::Size -ne 8) {
                throw 'The post-failure query ABI differs.'
            }
            $facts.AssemblyFullName = $componentType.Assembly.FullName
            $facts.Mvid = $componentType.Assembly.ManifestModule.ModuleVersionId.ToString('D')
            $rows = [Collections.Generic.List[object]]::new()
            foreach ($sample in @(@(3,16),@(3,64),@(9,144),@(1,48))) {
                $row = [ordered]@{
                    InformationClass=$sample[0]; Capacity=$sample[1]
                    Qpc=[Diagnostics.Stopwatch]::GetTimestamp(); Status='Unavailable'
                    Success=$null; FailureError=$null
                    ErrorProvenance='BestEffortReflectionInvokedThreadLastError'
                    ReturnedLength=$null; RawHex=$null
                }
                $buffer = [IntPtr]::Zero
                try {
                    $bytes = [byte[]]::new([int]$sample[1])
                    $buffer = [Runtime.InteropServices.Marshal]::AllocHGlobal($bytes.Length)
                    [Runtime.InteropServices.Marshal]::Copy($bytes,0,$buffer,$bytes.Length)
                    $arguments = [object[]]@([IntPtr]::Zero,[int]$sample[0],$buffer,[int]$sample[1],[int]0)
                    $success = $query.Invoke($null,$arguments)
                    $nativeError = $null
                    if (-not $success) {
                        $nativeError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
                    }
                    $row.Success = [bool]$success
                    $row.FailureError = $nativeError
                    $row.ReturnedLength = [int]$arguments[4]
                    [Runtime.InteropServices.Marshal]::Copy($buffer,$bytes,0,$bytes.Length)
                    $row.RawHex = [BitConverter]::ToString($bytes)
                    if ($sample[0] -eq 3) {
                        $assigned = [BitConverter]::ToUInt32($bytes,0)
                        $listed = [BitConverter]::ToUInt32($bytes,4)
                        $readable = [Math]::Min([long]$listed,[long](($bytes.Length - 8) / 8))
                        $processes = [Collections.Generic.List[object]]::new()
                        for ($position = 0; $position -lt $readable; $position++) {
                            $processId = [BitConverter]::ToUInt64($bytes,8 + 8 * $position)
                            $processRecord = [ordered]@{
                                Pid=$processId; IsHostPid=($processId -eq $PID)
                                Name=$null; LookupStatus='NotRepresentable'
                                NameProvenance='SampledNameOnlyNotProcessIdentity'
                            }
                            $process = $null
                            try {
                                if ($processId -gt 0 -and $processId -le [int]::MaxValue) {
                                    $process = [Diagnostics.Process]::GetProcessById([int]$processId)
                                    $name = [string]$process.ProcessName
                                    if ($name.Length -gt 128) { $name = $name.Substring(0,128) }
                                    $processRecord.Name = $name
                                    $processRecord.LookupStatus = 'Observed'
                                }
                            }
                            catch {
                                $processRecord.LookupStatus = $_.Exception.GetType().FullName
                            }
                            finally { if ($null -ne $process) { $process.Dispose() } }
                            $processes.Add([pscustomobject]$processRecord)
                        }
                        $row.Add('Assigned',$assigned)
                        $row.Add('Listed',$listed)
                        $row.Add('ListedFitsBuffer',([long]$listed -le $readable))
                        $row.Add('Processes',$processes.ToArray())
                    }
                    elseif ($sample[0] -eq 9) {
                        $row.Add('LimitFlags',[BitConverter]::ToUInt32($bytes,16))
                        $row.Add('ActiveProcessLimit',[BitConverter]::ToUInt32($bytes,40))
                    }
                    else {
                        $row.Add('TotalProcesses',[BitConverter]::ToUInt32($bytes,36))
                        $row.Add('ActiveProcesses',[BitConverter]::ToUInt32($bytes,40))
                    }
                    $row.Status = 'Observed'
                }
                catch { $row.Status = 'QueryUnavailable' }
                finally {
                    if ($buffer -ne [IntPtr]::Zero) {
                        [Runtime.InteropServices.Marshal]::FreeHGlobal($buffer)
                    }
                }
                $rows.Add([pscustomobject]$row)
            }
            $facts.Queries = $rows.ToArray()
            try {
                $value = $reader.Invoke($null,$null)
                $facts.ReaderRepeat = [pscustomobject]@{Outcome='Returned';Pid=[uint32]$value}
            }
            catch {
                $message = [string]$_.Exception.ToString()
                if ($message.Length -gt 2048) { $message = $message.Substring(0,2048) }
                $facts.ReaderRepeat = [pscustomobject]@{Outcome='Rejected';Exception=$message}
            }
            $facts.Status = 'CapturedPostFailureContext'
        }
        catch { $facts.Status = 'SnapshotUnavailable' }
        return [pscustomobject]$facts
    }

    function Write-PspktContainmentHostFailureDiagnostic {
        param(
            [Management.Automation.ErrorRecord]$Failure,
            [string]$CaseId,[string]$Role,[string]$RunDirectory,[string]$Nonce
        )
        if (-not [IO.Path]::IsPathRooted($RunDirectory)) { return }
        $attributes = [IO.File]::GetAttributes($RunDirectory)
        if (($attributes -band [IO.FileAttributes]::Directory) -eq 0 -or
            ($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return }
        $record = [ordered]@{
            Version=1; Pid=$PID; Utc=[DateTime]::UtcNow.ToString('o')
            Truncated=$false
        }
        $fields = @(
            @('CaseId',[string]$CaseId,128),@('Role',[string]$Role,64),
            @('Nonce',[string]$Nonce,32),@('SourcePath',[string]$PSCommandPath,512),
            @('ExceptionType',[string]$Failure.Exception.GetType().FullName,256),
            @('ExceptionText',[string]$Failure.Exception.ToString(),4096),
            @('ScriptStackTrace',[string]$Failure.ScriptStackTrace,2048),
            @('PositionMessage',$(if ($null -eq $Failure.InvocationInfo) { '' }
                else { [string]$Failure.InvocationInfo.PositionMessage }),1024)
        )
        foreach ($field in $fields) {
            $value = [string]$field[1]
            if ($value.Length -gt [int]$field[2]) {
                $value = $value.Substring(0,[int]$field[2])
                $record.Truncated = $true
            }
            $record.Add([string]$field[0],$value)
        }
        $text = Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $record -Compress
        $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($text)
        if ($bytes.Length -gt 65536) { return }
        if ($Role -ceq 'PureComponent') {
            $snapshotStatus = 'Unavailable'
            try {
                $candidate = [ordered]@{}
                foreach ($name in $record.Keys) { $candidate.Add($name,$record[$name]) }
                $candidate.Add('PostFailureJobFacts',(Get-PspktContainmentHostJobFailureFacts))
                $candidateText = Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $candidate -Depth 10 -Compress
                $candidateBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($candidateText)
                if ($candidateBytes.Length -le 65536) {
                    $bytes = $candidateBytes
                    $snapshotStatus = $null
                }
                else { $snapshotStatus = 'OmittedOversize' }
            }
            catch {}
            if ($null -ne $snapshotStatus) {
                try {
                    $record.Add('PostFailureJobFactsStatus',$snapshotStatus)
                    $fallbackText = Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $record -Compress
                    $fallbackBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($fallbackText)
                    if ($fallbackBytes.Length -le 65536) { $bytes = $fallbackBytes }
                }
                catch {}
            }
        }
        $path = Join-Path $RunDirectory 'host-error.v1.json'
        $writer = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        try { $writer.Write($bytes,0,$bytes.Length); $writer.Flush() }
        finally { $writer.Dispose() }
    }

    function Invoke-PspktContainmentQualificationHostEntry {
        param([string]$CaseId,[string]$Role,[string]$RunDirectory,[string]$Nonce,
            [string]$InstructionPath,[string]$InstructionSha256)
        Write-PspktContainmentHostProgress -RunDirectory $RunDirectory -Phase Entry
        try {
            Invoke-PspktContainmentQualificationHost @PSBoundParameters
        }
        catch {
            $originalError = $_
            try {
                Write-PspktContainmentHostFailureDiagnostic -Failure $originalError `
                    -CaseId $CaseId -Role $Role -RunDirectory $RunDirectory -Nonce $Nonce
            }
            catch {}
            throw
        }
    }

    function Invoke-PspktContainmentQualificationHost {
        param([string]$CaseId,[string]$Role,[string]$RunDirectory,[string]$Nonce,[string]$InstructionPath,[string]$InstructionSha256)
        $instructionBytes = Read-PspktContainmentHostPinnedBytes $InstructionPath $InstructionSha256 262144
        $instruction = Microsoft.PowerShell.Utility\ConvertFrom-Json `
            -InputObject ([Text.UTF8Encoding]::new($false,$true).GetString($instructionBytes)) -ErrorAction Stop
        if ($instruction.Version -ne 1 -or $instruction.CaseId -cne $CaseId -or $instruction.Role -cne $Role -or
            $instruction.RunDirectory -cne $RunDirectory -or $instruction.Nonce -cne $Nonce -or
            $Nonce -cnotmatch '^[0-9a-f]{32}$' -or
            $instruction.SourceReviewApprovalSha256 -cnotmatch '^[0-9a-f]{64}$' -or
            $instruction.SourceManifestSha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw 'The pinned host instruction does not bind its exact source-approved invocation.'
        }
        $expectedNames = @(switch -CaseSensitive ($Role) {
            'ProductionHost' { @('fixture-support.dll','production.dll'); break }
            'ControlHost' { @('control-fixture.dll','fixture-support.dll'); break }
            'ShippingRunComponent' { @('fixture-support.dll','production.dll','shipping-run-driver.dll'); break }
            'PureComponent' { @('component.dll'); break }
            'LabComponent' { @('lab.dll'); break }
            'BootstrapScriptComponent' { @('component.dll','fixture-support.dll'); break }
            default { throw 'The fixed qualification-host role is unknown.' }
        })
        $expectedKind = switch -CaseSensitive ($Role) {
            'ProductionHost' { 1; break }; 'ControlHost' { 2; break }; 'ShippingRunComponent' { 3; break }
            'PureComponent' { 4; break }; 'LabComponent' { 5; break }; 'BootstrapScriptComponent' { 6; break }
        }
        if ($instruction.Kind -ne $expectedKind -or $instruction.Images.Count -ne $expectedNames.Count) {
            throw 'The fixed host kind or complete image set differs.'
        }
        $validatorBytes = Read-PspktContainmentHostPinnedBytes $instruction.ValidatorPath $instruction.ValidatorSha256 262144
        $images = @{}
        $assemblies = @{}
        $retainedBytes = @{}
        for ($index = 0; $index -lt $expectedNames.Count; $index++) {
            $image = $instruction.Images[$index]
            if ($image.Name -cne $expectedNames[$index] -or $images.ContainsKey([string]$image.Name)) {
                throw 'The exact host image order differs or is duplicated.'
            }
            $images.Add([string]$image.Name,$image)
            $bytes = Read-PspktContainmentHostPinnedBytes $image.Path $image.Sha256 16777216
            $retainedBytes.Add([string]$image.Name,$bytes)
            $operation = if ($Role -ceq 'ShippingRunComponent' -and $image.Name -cne 'fixture-support.dll') { 'Fresh' } else { 'Import' }
            $loaded = Invoke-PspktContainmentMetadataAdmission -ValidatorBytes $validatorBytes `
                -ExpectedValidatorSha256 $instruction.ValidatorSha256 -ImageBytes $bytes `
                -ExpectedSha256 $image.Sha256 -ExpectedAssemblyFullName $image.FullName `
                -ExpectedPublicSignatures ([string[]]$image.PublicSignatures) -ExpectedTypeNames ([string[]]$image.Types) `
                -Operation $operation
            if ($operation -ceq 'Import') { $assemblies.Add([string]$image.Name,$loaded) }
        }
        $binding = $null
        $cancellation = $null
        $cancellationWitness = $null
        $cancellationWitnessCompleted = $false
        $cancellationDeadline = [long]0
        try {
            if ($Role -ceq 'ShippingRunComponent') {
                $bindingType = $assemblies['fixture-support.dll'].GetType(
                    'Pspkt.Certification.ProcessContainment.Qualification.ShippingAssemblyBinding',$true,$false)
                $production = $images['production.dll']
                $driver = $images['shipping-run-driver.dll']
                $binding = $bindingType::LoadShippingPair(
                    $retainedBytes['production.dll'],[int]$production.Length,$production.Sha256,$production.FullName,$production.Mvid,
                    [string[]]$production.References,$retainedBytes['shipping-run-driver.dll'],[int]$driver.Length,
                    $driver.Sha256,$driver.FullName,$driver.Mvid,[string[]]$driver.References)
                $assemblies.Add('production.dll',$binding.ProductionAssembly)
                $assemblies.Add('shipping-run-driver.dll',$binding.DriverAssembly)
                foreach ($name in @('production.dll','shipping-run-driver.dll')) {
                    Invoke-PspktContainmentMetadataAdmission -ValidatorBytes $validatorBytes `
                        -ExpectedValidatorSha256 $instruction.ValidatorSha256 -ExpectedAssemblyFullName $images[$name].FullName `
                        -ExpectedPublicSignatures ([string[]]$images[$name].PublicSignatures) `
                        -ExpectedTypeNames ([string[]]$images[$name].Types) `
                        -Operation Verify -LoadedAssembly $assemblies[$name]
                }
            }
            foreach ($name in $expectedNames) {
                $loaded = $assemblies[$name]
                if ($loaded.ManifestModule.ModuleVersionId.ToString('D') -cne $images[$name].Mvid) {
                    throw 'A retained host image MVID differs from the admitted preparation.'
                }
                $actualReferences = [string[]]@($loaded.GetReferencedAssemblies() | ForEach-Object { $_.FullName })
                $expectedReferences = [string[]]$images[$name].References
                [Array]::Sort($actualReferences,[StringComparer]::Ordinal)
                [Array]::Sort($expectedReferences,[StringComparer]::Ordinal)
                if (($actualReferences -join '|') -cne ($expectedReferences -join '|')) {
                    throw 'A retained host image reference set differs from the admitted preparation.'
                }
            }
            if ($expectedKind -le 3 -or $expectedKind -eq 6) {
                $gateway = $assemblies['fixture-support.dll'].GetType(
                    'Pspkt.Certification.ProcessContainment.Qualification.FixtureNative',$true,$false)
            }
            elseif ($expectedKind -eq 4) {
                $gateway = $assemblies['component.dll'].GetType(
                    'Pspkt.Certification.ProcessContainment.Qualification.ComponentControls',$true,$false)
            }
            else {
                $gateway = $assemblies['lab.dll'].GetType(
                    'Pspkt.Certification.ProcessContainment.Qualification.LabComponents',$true,$false)
            }
            $digests = [string[]]@($expectedNames | ForEach-Object { $images[$_].Sha256 })
            Write-PspktContainmentHostProgress -RunDirectory $RunDirectory -Phase BeforePermit
            if ($expectedKind -eq 5) {
                $permitRecords = $gateway::ReceiveComponentPermit([byte]$expectedKind,$CaseId,$Role,$RunDirectory,$Nonce,
                    $instruction.SourceManifestSha256,[string[]]$expectedNames,$digests,[long]$instruction.ComponentDeadlineQpc)
            }
            else {
                $permitRecords = $gateway::ReceiveHostPermit([byte]$expectedKind,$CaseId,$Role,$RunDirectory,$Nonce,
                    $instruction.SourceManifestSha256,[string[]]$expectedNames,$digests,[long]$instruction.ComponentDeadlineQpc)
            }
            Write-PspktContainmentHostProgress -RunDirectory $RunDirectory -Phase PermitReturned
            $result = $null
            $componentRecords = @()
            if ($expectedKind -eq 6) {
                $rejected = $false
                try {
                    switch -CaseSensitive ($CaseId) {
                        'Bootstrap.AmbientTypeCollisionReject' {
                            Invoke-PspktContainmentMetadataAdmission -ValidatorBytes $validatorBytes `
                                -ExpectedValidatorSha256 $instruction.ValidatorSha256 -Operation Fresh `
                                -ExpectedTypeNames ([string[]]$instruction.ProductionTypeNames)
                            break
                        }
                        'Bootstrap.ExtraPublicExportReject' {
                            Invoke-PspktContainmentMetadataAdmission -ValidatorBytes $validatorBytes `
                                -ExpectedValidatorSha256 $instruction.ValidatorSha256 -Operation Verify `
                                -LoadedAssembly $assemblies['component.dll'] -ExpectedAssemblyFullName $images['component.dll'].FullName `
                                -ExpectedTypeNames ([string[]]$images['component.dll'].Types) `
                                -ExpectedPublicSignatures ([string[]]$instruction.ProductionPublicSignatures)
                            break
                        }
                        'Bootstrap.RetainedImageDigestBinding' {
                            $expectedDigest = [string]$images['component.dll'].Sha256
                            $changedPrefix = if ($expectedDigest[0] -ceq '0') { '1' } else { '0' }
                            Invoke-PspktContainmentMetadataAdmission -ValidatorBytes $validatorBytes `
                                -ExpectedValidatorSha256 $instruction.ValidatorSha256 `
                                -ImageBytes $retainedBytes['component.dll'] -ExpectedSha256 ($changedPrefix + $expectedDigest.Substring(1)) `
                                -ExpectedAssemblyFullName $images['component.dll'].FullName `
                                -ExpectedPublicSignatures ([string[]]$images['component.dll'].PublicSignatures) `
                                -ExpectedTypeNames ([string[]]$images['component.dll'].Types)
                            break
                        }
                        default { throw 'The bootstrap script case is unknown.' }
                    }
                }
                catch {
                    $expectedMessage = switch -CaseSensitive ($CaseId) {
                        'Bootstrap.AmbientTypeCollisionReject' { 'An admitted full type name is already loaded:'; break }
                        'Bootstrap.ExtraPublicExportReject' { 'The retained assembly public surface differs'; break }
                        'Bootstrap.RetainedImageDigestBinding' { 'The retained prepared image digest differs'; break }
                        default { throw }
                    }
                    if (-not $_.Exception.Message.Contains($expectedMessage)) { throw }
                    $rejected = $true
                }
                Assert-PspktContainmentMetadataCommandsAbsent
                if (-not $rejected) { throw 'The actual bootstrap admission accepted its fixed negative stimulus.' }
                $componentRecords = @('BootstrapRejectionObserved|' + $CaseId + '|CallerCommandsAbsent')
            }
            elseif ($expectedKind -ge 4) {
                $componentRecords = if ($expectedKind -eq 4) { $gateway::RunFixedComponent($CaseId,$RunDirectory) }
                    else { $gateway::RunFixedLabComponent($CaseId,$RunDirectory) }
            }
            else {
                $productionName = if ($expectedKind -eq 2) { 'control-fixture.dll' } else { 'production.dll' }
                $requestType = $assemblies[$productionName].GetType(
                    'Pspkt.Certification.ProcessContainment.ContainedPowerShellRequest',$true,$false)
                $requestValues = [object[]]::new(10)
                $requestInput = $instruction.Request
                $requestValues[0]=[string]$requestInput.ExecutablePath
                $requestValues[1]=[string]$requestInput.ExpectedExecutableSha256
                $requestValues[2]=[string]$requestInput.ExpectedExecutableIdentity
                $requestValues[3]=[string]$requestInput.ExpectedPackageFullName
                $requestValues[4]=[string]$requestInput.ScriptPath
                $requestValues[5]=[string]$requestInput.ExpectedScriptSha256
                $requestValues[6]=[string[]]$requestInput.ScriptArgumentTokens
                $requestValues[7]=[string]$requestInput.WorkingDirectory
                $requestValues[8]=[string]$requestInput.ScratchParent
                $requestValues[9]=[int]$requestInput.ExecutionTimeoutMilliseconds
                $request = $requestType.GetConstructors()[0].Invoke($requestValues)
                if ($expectedKind -eq 3) {
                    $componentRecords = @($binding.RunFixedBindingRejections()) +
                        @($binding.DriverEntry.Invoke($null,[object[]]@($CaseId,$request,[long]$instruction.ComponentDeadlineQpc)))
                }
                else {
                    $cancellation = [Threading.CancellationTokenSource]::new()
                    if ([int]$instruction.CancellationAfterMilliseconds -ne 0) {
                        throw 'A timer-based cancellation stimulus is not admitted.'
                    }
                    if ($CaseId -ceq 'PowerShell.Cancellation') {
                        $cancellationDeadline = [Diagnostics.Stopwatch]::GetTimestamp() +
                            [long]([Diagnostics.Stopwatch]::Frequency * [int]$requestInput.ExecutionTimeoutMilliseconds / 1000)
                        $cancellationWitness = $gateway::StartReadinessCancellation(
                            $cancellation,$RunDirectory,$Nonce,$cancellationDeadline)
                    }
                    if ($expectedKind -eq 1) {
                        $entry = $assemblies[$productionName].GetType(
                            'Pspkt.Certification.ProcessContainment.ContainedPowerShellRunner',$true,$false)
                        $result = $entry::Run($request,$cancellation.Token)
                    }
                    else {
                        $entry = $assemblies[$productionName].GetType(
                            'Pspkt.Certification.ProcessContainment.Qualification.QualificationControls',$true,$false)
                        $result = $entry::RunFixedControl($CaseId,$request,$cancellation.Token)
                    }
                    if ($null -ne $cancellationWitness) {
                        $permitRecords = [string[]]@($permitRecords) +
                            [string[]]@($gateway::CompleteReadinessCancellation($cancellationWitness,$cancellationDeadline))
                        $cancellationWitnessCompleted = $true
                    }
                }
            }
            Write-PspktContainmentHostProgress -RunDirectory $RunDirectory -Phase CaseReturned
            $record = [ordered]@{
                Version=1; CaseId=$CaseId; Role=$Role; Nonce=$Nonce
                SourceManifestSha256=$instruction.SourceManifestSha256
                Classification=$(if ($expectedKind -eq 2) { 'ControlSourceOnly' } elseif ($expectedKind -eq 1) { 'ProductionRun' } else { 'ComponentObservation' })
                PermitRecords=[string[]]$permitRecords
                ComponentRecords=[string[]]$componentRecords
                Result=$result
            }
            $text = $record | Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 12 -Compress
            $outputBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($text)
            if ($outputBytes.Length -gt 262144) { throw 'The bounded host result is overlong.' }
            $path = Join-Path $RunDirectory 'host-result.v1.json'
            $pending = $path + '.pending'
            Write-PspktContainmentHostProgress -RunDirectory $RunDirectory -Phase BeforeResultPublication
            $writer = [IO.File]::Open($pending,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $writer.Write($outputBytes,0,$outputBytes.Length); $writer.Flush() }
            finally { $writer.Dispose() }
            [IO.File]::Move($pending,$path)
        }
        finally {
            if ($null -ne $cancellation -and
                ($null -eq $cancellationWitness -or $cancellationWitnessCompleted)) { $cancellation.Dispose() }
            if ($null -ne $binding) { $binding.RetireShippingBinding() }
        }
    }

    if ($PSBoundParameters.Count -ne 0) {
        Invoke-PspktContainmentQualificationHostEntry @PSBoundParameters
    }
