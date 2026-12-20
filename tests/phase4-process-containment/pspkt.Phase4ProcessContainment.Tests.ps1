param([string]$ColdPairProductionFullName,[string]$ColdPairFixtureSupportFullName,
    [hashtable]$PreparationCapture,[type]$ManagedJsonComparisonType,
    [hashtable]$ManagedComparisonCapture)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    if ($null -ne $PreparationCapture -and
        ($null -eq $ManagedJsonComparisonType -or $null -eq $ManagedComparisonCapture)) {
        throw 'The formal G21 managed preparation requires the admitted laboratory comparer.'
    }
    if ($null -ne $ManagedComparisonCapture) {
        if ($null -eq $ManagedJsonComparisonType -or $ManagedComparisonCapture.Count -ne 1 -or
            -not $ManagedComparisonCapture.ContainsKey('Marker') -or
            $null -eq $ManagedComparisonCapture.Marker) {
            throw 'The G21 comparer capture marker or explicit type is missing or already populated.'
        }
        $ManagedComparisonCapture['MarkerEcho']=$ManagedComparisonCapture.Marker
    } elseif ($null -ne $ManagedJsonComparisonType) {
        throw 'The explicit G21 comparer requires its separate capture handoff.'
    }
    $script:constructorSourcePath=Join-Path $PSScriptRoot 'Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1'
    $script:constructorSourceText=[IO.File]::ReadAllText($script:constructorSourcePath)
    $constructorTokens=$null
    $constructorErrors=$null
    $script:constructorSourceAst=[Management.Automation.Language.Parser]::ParseInput(
        $script:constructorSourceText,$script:constructorSourcePath,[ref]$constructorTokens,[ref]$constructorErrors)
    if($constructorErrors.Count -ne 0){throw 'The production constructor source does not parse.'}
    $currentOrchestration=@($script:constructorSourceAst.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $_.Name -ceq 'Invoke-PspktContainmentG21QualificationOrchestration'
    })
    if ($currentOrchestration.Count -ne 1) { throw 'The sole current G21 constructor owner is missing.' }
    $script:constructorOrchestrationAst=$currentOrchestration[0]
    function Get-TestDriveConstructorSourceSpan {
        param([int]$ArgumentCount)
        $arrayExpression='[object[]]::new('+[string]$ArgumentCount+')'
        $starts=@($script:constructorOrchestrationAst.FindAll({
            param($statement)
            $statement -is [Management.Automation.Language.AssignmentStatementAst] -and
                $statement.Left.Extent.Text -ceq '$arguments' -and
                $statement.Right.Extent.Text -ceq $arrayExpression
        },$true))
        if($starts.Count -ne 1){throw 'The exact production constructor argument array is missing or duplicated.'}
        $start=$starts[0].Extent.StartOffset
        $ends=@($script:constructorOrchestrationAst.FindAll({
            param($statement)
            $statement -is [Management.Automation.Language.AssignmentStatementAst] -and
                $statement.Extent.StartOffset -gt $start -and
                $statement.Left.Extent.Text -ceq '$inputs' -and
                $statement.Right.Extent.Text -ceq '$inputsType.GetConstructors()[0].Invoke($arguments)'
        },$true)|Sort-Object { $_.Extent.StartOffset }|Select-Object -First 1)
        if($ends.Count -ne 1){throw 'The exact production input constructor assignment is missing.'}
        $end=$ends[0].Extent.EndOffset
        $loops=@($script:constructorOrchestrationAst.FindAll({
            param($statement)
            $statement -is [Management.Automation.Language.ForStatementAst] -and
                $statement.Extent.StartOffset -gt $start -and $statement.Extent.EndOffset -lt $end -and
                $statement.Extent.Text.Contains('$arguments[')
        },$true))
        if($loops.Count -gt 1){throw 'The production constructor normalization span is ambiguous.'}
        [pscustomobject]@{
            Construction=$script:constructorSourceText.Substring($start,$end-$start)
            Normalization=($loops|ForEach-Object {$_.Extent.Text}) -join "`r`n"
        }
    }
}

Describe 'Phase 4 production constructor bridge normalization' -Tag 'Precheck' {
    It 'unwraps explicit PSObject strings before reflection for <ArgumentCount> arguments' -TestCases @(
        @{ArgumentCount=16;WrappedIndex=14},@{ArgumentCount=28;WrappedIndex=8}
    ) {
        param($ArgumentCount,$WrappedIndex)
        $span=Get-TestDriveConstructorSourceSpan $ArgumentCount
        $arguments=[object[]]::new($ArgumentCount)
        $arguments[$WrappedIndex]=[psobject]::AsPSObject('constructor-wrapped-value')
        & ([scriptblock]::Create($span.Normalization))
        $constructor=[regex].GetConstructor([type[]]@([string]))
        $observed=$constructor.Invoke([object[]]@($arguments[$WrappedIndex]))
        $observed.ToString()|Should -BeExactly 'constructor-wrapped-value'
    }

    It 'unwraps pipeline strings before reflection for <ArgumentCount> arguments' -TestCases @(
        @{ArgumentCount=16;WrappedIndex=14},@{ArgumentCount=28;WrappedIndex=8}
    ) {
        param($ArgumentCount,$WrappedIndex)
        $span=Get-TestDriveConstructorSourceSpan $ArgumentCount
        $arguments=[object[]]::new($ArgumentCount)
        $arguments[$WrappedIndex]=Write-Output 'constructor-pipeline-value'
        & ([scriptblock]::Create($span.Normalization))
        $constructor=[regex].GetConstructor([type[]]@([string]))
        $observed=$constructor.Invoke([object[]]@($arguments[$WrappedIndex]))
        $observed.ToString()|Should -BeExactly 'constructor-pipeline-value'
    }

    It 'preserves typed arrays Int64 and nulls for <ArgumentCount> arguments' -TestCases @(
        @{ArgumentCount=16},@{ArgumentCount=28}
    ) {
        param($ArgumentCount)
        $span=Get-TestDriveConstructorSourceSpan $ArgumentCount
        $arguments=[object[]]::new($ArgumentCount)
        $arguments[0]=[psobject]::AsPSObject([string[]]@('one','two'))
        $arguments[1]=[psobject]::AsPSObject([long]9876543210)
        $arguments[2]=[string[]]@()
        & ([scriptblock]::Create($span.Normalization))
        $arguments[0].GetType()|Should -Be ([string[]])
        ($arguments[0] -join ',')|Should -BeExactly 'one,two'
        $arguments[1].GetType()|Should -Be ([long])
        $arguments[1]|Should -Be ([long]9876543210)
        $arguments[2].GetType()|Should -Be ([string[]])
        $arguments[2].Length|Should -Be 0
        for($index=3;$index -lt $ArgumentCount;$index++){
            ($null -eq $arguments[$index])|Should -BeTrue
        }
    }

    It 'does not coerce incompatible objects for <ArgumentCount> arguments' -TestCases @(
        @{ArgumentCount=16},@{ArgumentCount=28}
    ) {
        param($ArgumentCount)
        $span=Get-TestDriveConstructorSourceSpan $ArgumentCount
        $arguments=[object[]]::new($ArgumentCount)
        $arguments[0]=[psobject]::AsPSObject([pscustomobject]@{NotAString=1})
        & ([scriptblock]::Create($span.Normalization))
        $constructor=[regex].GetConstructor([type[]]@([string]))
        { $constructor.Invoke([object[]]@($arguments[0])) }|Should -Throw
    }
}

Describe 'Phase 4 process containment request' -Tag 'Precheck' {
    BeforeAll {
        $repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
        $referenceSourcePath=Join-Path $repositoryRoot `
            'certification\process-containment\validators\Invoke-PspktPhase4ProcessContainmentValidators.ps1'
        $referenceTokens=$null
        $referenceErrors=$null
        $referenceAst=[Management.Automation.Language.Parser]::ParseFile(
            $referenceSourcePath,[ref]$referenceTokens,[ref]$referenceErrors)
        $referenceDefinitions=@($referenceAst.EndBlock.Statements | Where-Object {
            $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $_.Name -ceq 'Get-PspktContainedLabCompilerReferences'
        })
        if ($referenceErrors.Count -ne 0 -or $referenceDefinitions.Count -ne 1) {
            throw 'The exact laboratory compiler-reference implementation is missing or malformed.'
        }
        . ([scriptblock]::Create($referenceDefinitions[0].Extent.Text))
        $productionSourceNames = @(
            'Pspkt.Certification.ContainedPowerShellRequest.cs',
            'Pspkt.Certification.ContainedPowerShellRunner.cs',
            'Pspkt.Certification.ContainedPowerShellResult.cs',
            'Pspkt.Certification.ContainedPowerShellOutcome.cs',
            'Pspkt.Certification.ContainedPowerShellFailure.cs',
            'Launch\Pspkt.Certification.ContainedCommandLine.cs',
            'Launch\Pspkt.Certification.ContainedLaunchOwner.cs',
            'Launch\Pspkt.Certification.ContainedEnvironment.cs',
            'Launch\Pspkt.Certification.ContainedImageAdmission.cs',
            'Launch\Pspkt.Certification.ContainedOwnerPurpose.cs',
            'Streams\Pspkt.Certification.ContainedOutputPipe.cs',
            'Interop\Pspkt.Certification.ContainedNativeMethods.cs',
            'Interop\Pspkt.Certification.ContainedKernelHandle.cs'
        )
        $sourcePaths = [string[]]@(
            foreach ($name in $productionSourceNames) {
                Join-Path $repositoryRoot ('certification\process-containment\lib\' + $name)
            }

            Join-Path $PSScriptRoot 'Fixtures\Pspkt.Certification.ContainmentComponentControls.cs'
        )
        $assemblyDirectory = Join-Path $TestDrive 'request-assembly'
        [void][IO.Directory]::CreateDirectory($assemblyDirectory)
        $assemblyPath = Join-Path $assemblyDirectory 'Request.Development.dll'
        function Compile-ContainmentDevelopmentAssembly {
            param([string[]]$Paths,[string]$OutputPath,[string[]]$AdditionalReferences = @(),
                [switch]$Laboratory)
            $sourceTexts = [string[]]@($Paths | ForEach-Object {
                [Text.UTF8Encoding]::new($false,$true).GetString([IO.File]::ReadAllBytes($_))
            })
            $referencePins=[Collections.Generic.List[IO.FileStream]]::new()
            $labProvenance=$null
            try {
                if ($Laboratory) {
                    if ($AdditionalReferences.Count -ne 0) {
                        throw 'Laboratory compilation accepts only its exact observed automation reference.'
                    }
                    $labProvenance=Get-PspktContainedLabCompilerReferences -RetainedStreams $referencePins
                    $AdditionalReferences=[string[]]@($labProvenance.ExplicitSmaReference)
                }
                if ($PSVersionTable.PSEdition -ceq 'Desktop') {
                    $parameters = [CodeDom.Compiler.CompilerParameters]::new()
                    $parameters.GenerateExecutable = $false
                    $parameters.GenerateInMemory = $false
                    $parameters.OutputAssembly = $OutputPath
                    $parameters.TreatWarningsAsErrors = $true
                    $parameters.CompilerOptions = '/langversion:5 /platform:x64 /optimize+'
                    $parameters.TempFiles = [CodeDom.Compiler.TempFileCollection]::new([IO.Path]::GetDirectoryName($OutputPath),$false)
                    [void]$parameters.ReferencedAssemblies.Add('System.dll')
                    [void]$parameters.ReferencedAssemblies.Add('System.Core.dll')
                    foreach ($reference in $AdditionalReferences) {
                        [void]$parameters.ReferencedAssemblies.Add($reference)
                    }
                    $provider = [Microsoft.CSharp.CSharpCodeProvider]::new()
                    try {
                        $compiled = $provider.CompileAssemblyFromSource($parameters,$sourceTexts)
                        if ($compiled.Errors.HasErrors) {
                            throw (($compiled.Errors | ForEach-Object { $_.ToString() }) -join "`n")
                        }
                    }
                    finally { $provider.Dispose(); $parameters.TempFiles.Delete() }
                    $compiledAssembly=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes($OutputPath))
                } else {
                    $compilerArguments = @{
                        Path = $Paths
                        OutputAssembly = $OutputPath
                        CompilerOptions = @('/langversion:5','/warnaserror','/platform:x64','/define:PSPKT_CORE')
                    }
                    if ($AdditionalReferences.Count -ne 0) {
                        if ($Laboratory) {
                            $referencePaths=[string[]]$labProvenance.CoreFrameworkReferences
                        } else {
                            $referencePaths = @(Get-ChildItem -LiteralPath (Join-Path $PSHOME 'ref') -Filter '*.dll' -File |
                                ForEach-Object { $_.FullName })
                        }
                        if ($referencePaths.Count -eq 0) { throw 'The existing Core reference-assembly inventory is missing.' }
                        $compilerArguments.ReferencedAssemblies = [string[]]@($referencePaths + $AdditionalReferences)
                    }
                    Add-Type @compilerArguments
                    $stream = [IO.MemoryStream]::new([IO.File]::ReadAllBytes($OutputPath),$false)
                    try { $compiledAssembly=[System.Runtime.Loader.AssemblyLoadContext]::Default.LoadFromStream($stream) }
                    finally { $stream.Dispose() }
                }
                if ($Laboratory -and $null -ne $ManagedComparisonCapture) {
                    $ManagedComparisonCapture['DevelopmentReferences']=$labProvenance
                }
                return $compiledAssembly
            }
            finally { foreach ($referencePin in $referencePins) { $referencePin.Dispose() } }
        }
        $assembly = Compile-ContainmentDevelopmentAssembly -Paths $sourcePaths -OutputPath $assemblyPath
        $bindingAssembly = Compile-ContainmentDevelopmentAssembly `
            -Paths @((Join-Path $PSScriptRoot 'Fixtures\Pspkt.Certification.ContainmentShippingAssemblyBinding.cs')) `
            -OutputPath (Join-Path $assemblyDirectory 'Binding.Development.dll')
        $script:bindingType = $bindingAssembly.GetType('Pspkt.Certification.ProcessContainment.Qualification.ShippingAssemblyBinding',$true)
        $script:driverAssembly = Compile-ContainmentDevelopmentAssembly `
            -Paths @((Join-Path $PSScriptRoot 'Fixtures\Pspkt.Certification.ContainmentShippingRunDriver.cs')) `
            -OutputPath (Join-Path $assemblyDirectory 'Shipping.Driver.Development.dll') `
            -AdditionalReferences @($assemblyPath)
        $labSourceNames = @(
            'Pspkt.Certification.ContainmentQualificationLab.cs',
            'Pspkt.Certification.ContainmentQualificationLabNative.cs',
            'Pspkt.Certification.ContainmentSnapshotNative.cs',
            'Pspkt.Certification.ContainmentLabComponentControls.cs',
            'Pspkt.Certification.ContainmentJsonComparison.cs'
        )
        $labAssembly = Compile-ContainmentDevelopmentAssembly `
            -Paths @($labSourceNames | ForEach-Object { Join-Path $PSScriptRoot ('Fixtures\' + $_) }) `
            -OutputPath (Join-Path $assemblyDirectory 'Lab.Development.dll') -Laboratory
        $script:labType = $labAssembly.GetType(
            'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLab',$true)
        $script:labNativeType = $labAssembly.GetType(
            'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLabNative',$true)
        $script:currentHostExecutable = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $script:currentHostExecutableSha256 = (Get-FileHash `
            -LiteralPath $script:currentHostExecutable -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($null -ne $PreparationCapture) {
            if ($PreparationCapture.Count -ne 1 -or
                -not $PreparationCapture.ContainsKey('Marker') -or
                $null -eq $PreparationCapture.Marker) {
                throw 'The supplied preparation capture marker is missing or already populated.'
            }
            $PreparationCapture['MarkerEcho'] = $PreparationCapture['Marker']
            $PreparationCapture['DevelopmentLabAssembly'] = $labAssembly
            $PreparationCapture['DevelopmentLabAssemblyFullName'] = $labAssembly.FullName
            $PreparationCapture['DevelopmentLabAssemblyMvid'] =
                $labAssembly.ManifestModule.ModuleVersionId.ToString('D')
        }
        $script:requestType = $assembly.GetType('Pspkt.Certification.ProcessContainment.ContainedPowerShellRequest',$true)
        $script:requestConstructor = $script:requestType.GetConstructors()[0]
        $script:componentType = $assembly.GetType('Pspkt.Certification.ProcessContainment.Qualification.ComponentControls',$true)
        function New-TestDrivePermitEnvironment {
            param([string]$Scenario)
            $directory = Join-Path $TestDrive 'permit-environment'
            $core = $Scenario.StartsWith('Core', [StringComparison]::Ordinal)
            $leaf = if ($core) { 'pwsh.exe' } else { 'powershell.exe' }
            $executable = Join-Path ([IO.Path]::GetDirectoryName($script:currentHostExecutable)) $leaf
            $variables = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
            foreach ($name in @('ProgramData','ProgramFiles','SystemDrive','SystemRoot','WINDIR')) {
                $variables.Add($name, (Join-Path $TestDrive $name))
            }
            $variables.Add('APPDATA', (Join-Path $directory 'appdata\roaming'))
            $variables.Add('LOCALAPPDATA', (Join-Path $directory 'appdata\local'))
            $variables.Add('TEMP', (Join-Path $directory 'temp'))
            $variables.Add('TMP', (Join-Path $directory 'temp'))
            $variables.Add('PSMODULEPATH', (Join-Path $TestDrive 'modules'))
            $variables.Add('psexecutionpolicypreference', 'Bypass')
            $variables.Add('pathext', '.CPL')
            if ($core -and $Scenario -cne 'CoreTwelveWithoutPathRejected') {
                $path = [IO.Path]::GetDirectoryName($executable) + ';'
                if ($Scenario -ceq 'CoreWrongPathRejected') { $path = $directory + ';' }
                $variables.Add('pAtH', $path)
            }
            return [pscustomobject]@{Variables=$variables;Directory=$directory;Executable=$executable}
        }
        $script:testScriptPath = Join-Path $PSScriptRoot 'pspkt.Phase4ProcessContainment.Tests.ps1'
        $validatorPath = Join-Path $repositoryRoot 'certification\process-containment\validators\Invoke-PspktPhase4ProcessContainmentValidators.ps1'
        $script:validatorBytes = [IO.File]::ReadAllBytes($validatorPath)
        $script:validatorHash = (Get-FileHash -LiteralPath $validatorPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $hostSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Fixtures\Invoke-PspktContainmentQualificationHost.ps1'))
        $tokens = $null
        $parseErrors = $null
        $hostAst = [System.Management.Automation.Language.Parser]::ParseInput($hostSource,[ref]$tokens,[ref]$parseErrors)
        if ($parseErrors.Count -ne 0) { throw 'The development bootstrap source does not parse.' }
        $definitions = @($hostAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
        },$true))
        $declarations = @(
            foreach ($name in @('Assert-PspktContainmentMetadataCommandsAbsent','Invoke-PspktContainmentMetadataAdmission')) {
                $selected = @($definitions | Where-Object { $_.Name -ceq $name })
                if ($selected.Count -ne 1) { throw 'An exact development bootstrap declaration is missing.' }
                $selected[0].Extent.Text
            }
            'Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()'
        )
        $script:bootstrapModule = Microsoft.PowerShell.Core\New-Module `
            -Name ('PspktContainmentDevelopment_' + [Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([ScriptBlock]::Create(($declarations -join "`r`n")))
        $orchestrationPath = Join-Path $PSScriptRoot 'Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1'
        $tokens=$null
        $parseErrors=$null
        $orchestrationAst=[System.Management.Automation.Language.Parser]::ParseFile($orchestrationPath,[ref]$tokens,[ref]$parseErrors)
        if($parseErrors.Count -ne 0) { throw 'The tested orchestration source does not parse.' }
        $script:policyAdmissionControllerAst=$orchestrationAst
        $script:policyAdmissionCallSites=@($orchestrationAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst] -and
            $node.GetCommandName() -ceq 'Invoke-PspktContainmentPreparationAdmission'
        },$true))
        $requestDeclarations=@(
            foreach($name in @('Assert-PspktContainmentFields','New-PspktContainmentRequest')) {
                $selected=@($orchestrationAst.EndBlock.Statements|Where-Object{
                    $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
                })
                if($selected.Count -ne 1) { throw 'An exact request-builder declaration is missing.' }
                $selected[0].Extent.Text
            }
            'Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()'
        )
        $script:requestBuilderModule=Microsoft.PowerShell.Core\New-Module `
            -Name ('PspktRequestBuilder_'+[Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([ScriptBlock]::Create(($requestDeclarations -join "`r`n")))
        $routeDefinition = @($orchestrationAst.EndBlock.Statements | Where-Object {
            $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $_.Name -cin @('Get-PspktContainmentCaseRoute','Get-PspktContainmentNativeSequence')
        })
        if ($routeDefinition.Count -ne 2) { throw 'The actual controller route or sequence declaration is missing.' }
        $script:routeModule = Microsoft.PowerShell.Core\New-Module `
            -Name ('PspktRoute_' + [Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([ScriptBlock]::Create(($routeDefinition.Extent.Text -join "`r`n") + "`r`n" +
                'Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()'))
        $terminalDeclarations = @(
            foreach ($name in @('Assert-PspktContainmentPinnedPath',
                'Read-PspktContainmentPinnedInput','Read-PspktContainmentPinnedJson',
                'Assert-PspktContainmentFields',
                'Invoke-PspktContainmentReadPriorLiveEvidence',
                'Assert-PspktContainmentSameJsonValue',
                'Assert-PspktContainmentOriginalJsonValue',
                'Initialize-PspktContainmentJsonComparison',
                'Get-PspktContainmentJsonComparisonState',
                'Assert-PspktContainmentDevelopmentRecords',
                'Assert-PspktContainmentGenerationBudget',
                'Assert-PspktContainmentNativeReservation',
                'Assert-PspktContainmentHistoricalPrefix','Get-PspktContainmentCaseRoute',
                'Get-PspktContainmentNativeSequence',
                'Select-PspktContainmentPriorLiveEvidence','Assert-PspktContainmentLedger',
                'Get-PspktContainmentLabCleanupFact',
                'New-PspktContainmentTerminalOutcome','Write-PspktContainmentImmutableJson')) {
                $selected = @($orchestrationAst.EndBlock.Statements | Where-Object {
                    $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                    $_.Name -ceq $name
                })
                if ($selected.Count -ne 1) {
                    throw ('The actual terminal producer function is missing: ' + $name)
                }
                $selected[0].Extent.Text
            }
            'Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()'
        )
        $script:terminalModule = Microsoft.PowerShell.Core\New-Module `
            -Name ('PspktTerminal_' + [Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([ScriptBlock]::Create(($terminalDeclarations -join "`r`n")))
        $registryCaptureAdapter = @'
function Read-PspktContainmentModuleRegistryCapture {
    param([Microsoft.Win32.RegistryHive]$Hive,[string]$SubKeyPath)
    $user = $Hive -eq [Microsoft.Win32.RegistryHive]::CurrentUser
    $raw = if ($user) { $script:moduleScenario.UserRaw } else { $script:moduleScenario.MachineRaw }
    $complete = if ($user) { $script:moduleScenario.UserComplete } else {
        $script:moduleScenario.MachineComplete
    }
    return [pscustomobject]@{
        Hive=$Hive.ToString();View='Registry64';SubKeyPath=$SubKeyPath
        ValueName='PSModulePath';Present=($null -ne $raw)
        Kind=$(if ($null -eq $raw) { $null } else { 'ExpandString' })
        RawValue=$raw;ReadComplete=$complete
    }
}
'@
        $configurationCaptureAdapter = @'
function Read-PspktContainmentModuleConfigurationCapture {
    param([string]$Path)
    if ($Path -ceq $script:moduleScenario.UserConfigPath) {
        $override=$script:moduleScenario.UserConfigOverride
        $complete=$script:moduleScenario.UserConfigComplete
    }
    elseif ($Path -ceq $script:moduleScenario.SystemConfigPath) {
        $override=$script:moduleScenario.SystemConfigOverride
        $complete=$script:moduleScenario.SystemConfigComplete
    }
    else { throw 'A nonclosed TestDrive configuration path was requested.' }
    return [pscustomobject]@{
        Path=$Path;Present=($null -ne $override);Bytes=[byte[]]@()
        Sha256=$null;OverrideValue=$override;ReadComplete=$complete
    }
}
'@
        $moduleAdmissionDeclarations = @(
            foreach ($name in @('Invoke-PspktContainmentSupportedModuleInputs',
                'Assert-PspktContainmentSourceDerivedPreflightExpectation',
                'Get-PspktContainmentObservedChildPolicyScopes',
                'Invoke-PspktContainmentPreparationAdmission')) {
                $selected = @($orchestrationAst.EndBlock.Statements | Where-Object {
                    $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                    $_.Name -ceq $name
                })
                if ($selected.Count -ne 1) {
                    throw ('The actual module admission caller is missing: ' + $name)
                }
                $selected[0].Extent.Text
            }
            $registryCaptureAdapter
            $configurationCaptureAdapter
            'Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()'
        )
        $script:moduleAdmissionScope = Microsoft.PowerShell.Core\New-Module `
            -Name ('PspktModuleAdmission_' + [Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([ScriptBlock]::Create(($moduleAdmissionDeclarations -join "`r`n")))

        function New-ContainmentTestRequest {
            param(
                [string]$ExecutableSha256 = ('a' * 64),
                [string]$ScriptSha256 = ('b' * 64),
                [string[]]$ArgumentTokens = @('value'),
                [hashtable]$Overrides = @{}
            )
            $hostLeaf = if ($PSVersionTable.PSEdition -ceq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' }
            $arguments = [object[]]::new(10)
            $arguments[0] = [string](Join-Path $PSHOME $hostLeaf)
            $arguments[1] = $ExecutableSha256
            $arguments[2] = '1:' + ('0' * 31) + '1'
            $arguments[3] = 'NoPackage'
            $arguments[4] = [string]$script:testScriptPath
            $arguments[5] = $ScriptSha256
            $arguments[6] = [string[]]$ArgumentTokens
            $arguments[7] = [string]$TestDrive
            $arguments[8] = [string]$TestDrive
            $arguments[9] = [int]10000
            foreach ($index in $Overrides.Keys) {
                $value = $Overrides[$index]
                if ($null -eq $value) { $arguments[$index] = $null }
                elseif ($index -eq 6) { $arguments[$index] = [string[]]$value }
                elseif ($index -eq 9) { $arguments[$index] = [int]$value }
                else { $arguments[$index] = [string]$value }
            }
            return $script:requestConstructor.Invoke($arguments)
        }
        function New-TestDriveCaptureHelper {
            $ownedDirectory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($ownedDirectory)
            $path = Join-Path $ownedDirectory 'conhost.exe'
            [IO.File]::WriteAllBytes($path,[Text.UTF8Encoding]::new($false).GetBytes(
                'helper test bytes: ' + [Guid]::NewGuid().ToString('N')))
            return [pscustomobject]@{
                Path=$path
                Sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
        function New-TestDriveModuleAdmission {
            param([string]$Edition,[string]$Mutation)
            $documents = [Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
            $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
            $windows = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
            $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
            $systemDrive = [IO.Path]::GetPathRoot($windows).Substring(0,2)
            $desktopExecutable = Join-Path $windows 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $coreExecutable = if ($PSVersionTable.PSEdition -ceq 'Core') {
                [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
            } else { Join-Path $programFiles 'PowerShell\7\pwsh.exe' }
            if ($Mutation -ceq 'core-syswow64') {
                $coreExecutable=Join-Path $windows 'SysWOW64\pwsh.exe'
            }
            if ($Mutation -ceq 'core-dedup') {
                $coreExecutable=Join-Path $windows 'system32\WindowsPowerShell\v1.0\pwsh.exe'
            }
            $windowsAllUsers = Join-Path $programFiles 'WindowsPowerShell\Modules'
            $desktopHome = Join-Path $windows 'system32\WindowsPowerShell\v1.0\Modules'
            $machineRaw = '%ProgramFiles%\WindowsPowerShell\Modules;%SystemRoot%\system32\WindowsPowerShell\v1.0\Modules'
            $expected = if ($Edition -ceq 'Core') {
                @(
                    (Join-Path $documents 'PowerShell\Modules')
                    (Join-Path $programFiles 'PowerShell\Modules')
                    (Join-Path ([IO.Path]::GetDirectoryName($coreExecutable)).ToLowerInvariant() 'Modules')
                    ''
                    $windowsAllUsers
                    $desktopHome
                ) -join ';'
            } else {
                @(
                    (Join-Path $documents 'WindowsPowerShell\Modules')
                    $windowsAllUsers
                    $desktopHome
                ) -join ';'
            }
            if ($Mutation -ceq 'core-one-root') {
                $machineRaw='%SystemRoot%\system32\WindowsPowerShell\v1.0\Modules'
                $expected=@(
                    (Join-Path $documents 'PowerShell\Modules')
                    (Join-Path $programFiles 'PowerShell\Modules')
                    (Join-Path ([IO.Path]::GetDirectoryName($coreExecutable)).ToLowerInvariant() 'Modules')
                    ''
                    $desktopHome
                ) -join ';'
            }
            if ($Mutation -ceq 'desktop-one-root') {
                $machineRaw='%SystemRoot%\system32\WindowsPowerShell\v1.0\Modules'
            }
            if ($Mutation -ceq 'undeclared-expansion') {
                $machineRaw='%UNDECLARED%\WindowsPowerShell\Modules'
            }
            if ($Mutation -ceq 'machine-anchor') {
                $machineRaw='%SystemRoot%\Unapproved\Modules'
            }
            $executable = if ($Edition -ceq 'Core') { $coreExecutable } else {
                $desktopExecutable
            }
            $userConfiguration = Join-Path (Join-Path $documents `
                $(if ($Edition -ceq 'Core') { 'PowerShell' } else { 'WindowsPowerShell' })) `
                'powershell.config.json'
            $systemConfiguration = Join-Path ([IO.Path]::GetDirectoryName($executable)) `
                'powershell.config.json'
            $scenario = [pscustomobject]@{
                UserRaw=$null;MachineRaw=$machineRaw
                UserComplete=$true;MachineComplete=$true
                UserConfigOverride=$null;SystemConfigOverride=$null
                UserConfigComplete=$true;SystemConfigComplete=$true
                UserConfigPath=$userConfiguration;SystemConfigPath=$systemConfiguration
            }
            switch ($Mutation) {
                'user-empty' { $scenario.UserRaw='' }
                'user-config-empty' { $scenario.UserConfigOverride='' }
                'system-config-empty' { $scenario.SystemConfigOverride='' }
                'incomplete-registry' { $scenario.UserComplete=$false }
                'incomplete-configuration' { $scenario.UserConfigComplete=$false }
            }
            $runDirectory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($runDirectory)
            $environment = $script:labNativeType::BuildLabEnvironment(
                $systemDrive,$windows,$windows,$programData,$programFiles,$runDirectory)
            if ($Mutation -ceq 'incoming-empty' -or $Mutation -ceq 'incoming-value') {
                $incoming = if ($Mutation -ceq 'incoming-empty') { '' } else {
                    Join-Path $TestDrive 'unexpected-modules'
                }
                $environment = $environment.Substring(0,$environment.Length - 1) +
                    'PSModulePath=' + $incoming + "`0`0"
            }
            $preparation = [pscustomobject]@{
                HostExecutable=[pscustomobject]@{Path=$executable}
                DesktopExecutable=[pscustomobject]@{Path=$desktopExecutable}
                ExpectedChildModulePath=$expected
            }
            return [pscustomobject]@{
                Edition=$Edition;Scenario=$scenario;Preparation=$preparation
                DesktopExecutable=$desktopExecutable;CoreExecutable=$coreExecutable
                ExpectedModulePath=$expected;Policy='MachinePolicy=Undefined;UserPolicy=Undefined;Process=Bypass;CurrentUser=Restricted;LocalMachine=Restricted;Effective=Bypass'
                Scopes=[string[]]@('Undefined','Undefined','Bypass','Restricted','Restricted')
                EnvironmentBlock=$environment
            }
        }
        function Invoke-TestDriveModuleActor {
            param([object]$Fixture,[string]$Actor)
            return (& $script:moduleAdmissionScope {
                param($fixture,$actor,$labType,$labAssembly)
                $script:moduleScenario = $fixture.Scenario
                if ($actor -ceq 'SourceDerived') {
                    Assert-PspktContainmentSourceDerivedPreflightExpectation `
                        $fixture.Preparation $labType $fixture.Edition $fixture.Policy
                }
                elseif ($actor -cin @('PreparationAdmission','ObservedPolicyAdmission')) {
                    $scopes=$fixture.Scopes
                    if ($actor -ceq 'ObservedPolicyAdmission') {
                        $scopes=Get-PspktContainmentObservedChildPolicyScopes `
                            -ObservedPolicyScopes $fixture.Scopes -ObservedEffectivePolicy 'Bypass'
                    }
                    Invoke-PspktContainmentPreparationAdmission `
                        $labAssembly ($fixture.Edition -ceq 'Core') `
                        $fixture.DesktopExecutable `
                        $(if ($fixture.Edition -ceq 'Core') {
                            $fixture.CoreExecutable
                        } else { $null }) `
                        $fixture.EnvironmentBlock $fixture.ExpectedModulePath `
                        $scopes 'Bypass' 'Bypass'
                }
                else { throw 'A nonclosed TestDrive module actor was requested.' }
            } $Fixture $Actor $script:labType $script:labType.Assembly)
        }
        function New-TestDriveConfigurationReceipt {
            param([string]$Edition,[string]$Mutation)
            $desktopModules = 'C:\Users\AdminUser\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
            $coreModules = 'C:\Users\AdminUser\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;c:\program files\powershell\7\Modules;;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
            $modulePath = if ($Edition -ceq 'Desktop') { $desktopModules } else { $coreModules }
            $names = [string[]]@('APPDATA','LOCALAPPDATA','PSExecutionPolicyPreference',
                'PSModulePath','ProgramData','ProgramFiles','SystemDrive','SystemRoot',
                'TEMP','TMP','WINDIR','PATHEXT')
            $values = [string[]]@('C:\Capture\appdata\roaming','C:\Capture\appdata\local',
                'Bypass',$modulePath,'C:\ProgramData','C:\Program Files','C:','C:\Windows',
                'C:\Capture\temp','C:\Capture\temp','C:\Windows','.CPL')
            if ($Edition -ceq 'Core') {
                $names=[string[]]@($names+'PATH')
                $values=[string[]]@($values+'C:\Program Files\PowerShell\7;')
            }
            $environment = @(
                for ($index = 0; $index -lt $names.Count; $index++) {
                    $name = $names[$index]
                    if ($Edition -ceq 'Desktop') {
                        if ($name -ceq 'PSModulePath') { $name='PSMODULEPATH' }
                        if ($name -ceq 'PATHEXT') { $name='PathEXT' }
                    }
                    [pscustomobject]@{name=$name;value=$values[$index]}
                }
            )
            switch ($Mutation) {
                'core-old-twelve' { $names=[string[]]$names[0..11];$values=[string[]]$values[0..11] }
                'old-eleven-expected' { $names=[string[]]$names[0..10];$values=[string[]]$values[0..10] }
                'expected-reordered' { $names[0]='LOCALAPPDATA';$names[1]='APPDATA' }
                'expected-duplicate' { $names[11]='TEMP' }
                'expected-missing-pathext' { $names[11]='UNKNOWN' }
                'missing-pathext' { $environment=@($environment | Where-Object name -cnotin @('PATHEXT','PathEXT')) }
                'unknown-key' { $environment[0].name='UNKNOWN' }
                'thirteenth-key' { $environment += [pscustomobject]@{name='UNKNOWN';value='unexpected'} }
                'duplicate-case' { $environment[0].name='pathext';$environment[0].value='.CPL' }
                'raw-key-case' { $environment[7].name='Systemroot' }
                'temp-value' { $environment[8].value='C:\Different\temp' }
                'pathext-lower' { $environment[11].value='.cpl' }
                'pathext-leading-separator' { $environment[11].value=';.CPL' }
                'pathext-extra-extension' { $environment[11].value='.COM;.CPL' }
                'desktop-registry-case' {
                    $environment[3].value=$desktopModules.Replace('\system32\','\System32\')
                }
                'core-no-empty' { $environment[3].value=$coreModules.Replace(';;',';') }
                'core-two-empty' { $environment[3].value=$coreModules.Replace(';;',';;;') }
                'core-empty-position' {
                    $environment[3].value=$coreModules.Replace('Modules;;C:\Program Files',
                        'Modules;C:\Program Files').Replace(
                            'Documents\PowerShell\Modules;','Documents\PowerShell\Modules;;')
                }
                'core-home-case' {
                    $environment[3].value=$coreModules.Replace('c:\program files\powershell\7',
                        'C:\Program Files\PowerShell\7')
                }
                'engine-name-case' {
                    $environment[2].name='psexecutionpolicypreference'
                    $environment[3].name='psmodulepath';$environment[11].name='pathext'
                }
            }
            $writerNames = [string[]]@($environment | ForEach-Object name)
            [Array]::Sort($writerNames,[StringComparer]::Ordinal)
            $environment = @(
                foreach ($name in $writerNames) {
                    $environment | Where-Object name -ceq $name
                }
            )
            if ($Mutation -ceq 'writer-order') { [array]::Reverse($environment) }
            $argv = [string[]]@('-NoProfile','-NoLogo','-NonInteractive','-ExecutionPolicy',
                'Bypass','-File','C:\Capture\fixture.ps1','literal value','')
            $policy = 'MachinePolicy=Undefined;UserPolicy=Undefined;Process=Bypass;CurrentUser=Restricted;LocalMachine=Restricted;Effective=Bypass'
            $executable = if ($Edition -ceq 'Desktop') {
                'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
            } else { 'C:\Program Files\PowerShell\7\pwsh.exe' }
            $receipt = [ordered]@{
                version=1;caseId='Preflight.HostConfiguration';role='Preflight'
                nonce='fd72d97ff5d847e7bdccb55d84a1305c';pid=6160
                creation=[long]134382158887050857;stdoutSlot=0;stderrSlot=0;parentPid=42
                detail='configuration';'raw-argv'=[string[]]@($executable)+$argv
                environment=$environment;policy=$policy;package='NoPackage'
            }
            switch ($Mutation) {
                'raw-argv-value' { $receipt['raw-argv'][8]='changed literal' }
                'raw-argv-count' { $receipt['raw-argv']=[string[]]$receipt['raw-argv'][0..8] }
                'generation-pid' { $receipt.pid=6161 }
                'generation-creation' { $receipt.creation=[long]134382158887050858 }
                'policy' { $receipt.policy=$policy.Replace('Process=Bypass','Process=Restricted') }
                'package' { $receipt.package='UnexpectedPackage' }
            }
            return [pscustomobject]@{
                Bytes=[Text.UTF8Encoding]::new($false).GetBytes(
                    (ConvertTo-Json -InputObject $receipt -Depth 8 -Compress))
                Names=$names;Values=$values;Argv=$argv;Policy=$policy;Executable=$executable
            }
        }
        function Invoke-TestDriveConfigurationReceipt {
            param([object]$Fixture)
            return $script:labType::RequireFixtureConfiguration(
                $Fixture.Bytes,'Preflight.HostConfiguration','Preflight',
                'fd72d97ff5d847e7bdccb55d84a1305c',[uint32]6160,
                [long]134382158887050857,[string[]]$Fixture.Argv,
                [string[]]$Fixture.Names,[string[]]$Fixture.Values,$Fixture.Policy,'NoPackage')
        }
        function New-TestDriveCallerInventoryInputs {
            param([string]$Caller,[string]$Mutation)
            $runDirectory=Join-Path $TestDrive ('caller-inventory-'+[Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($runDirectory)
            $executableLeaf=if ($Mutation -ceq 'desktop-path') { 'powershell.exe' } else { 'pwsh.exe' }
            $executablePath=Join-Path $runDirectory $executableLeaf
            $scriptPath=Join-Path $runDirectory 'fixture.ps1'
            $instructionPath=Join-Path $runDirectory 'instruction.json'
            $supportPath=Join-Path $runDirectory 'component.dll'
            foreach ($path in @($executablePath,$scriptPath,$instructionPath,$supportPath)) {
                [IO.File]::WriteAllText($path,'managed caller inventory fixture',
                    [Text.UTF8Encoding]::new($false))
            }
            $executableSha256=(Get-FileHash -LiteralPath $executablePath -Algorithm SHA256).Hash.ToLowerInvariant()
            $scriptSha256=(Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $instructionSha256=(Get-FileHash -LiteralPath $instructionPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $supportSha256=(Get-FileHash -LiteralPath $supportPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $windows=[Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
            $programFiles=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
            $programData=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
            $documents=[Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
            $systemDrive=[IO.Path]::GetPathRoot($windows).Substring(0,2)
            $modulePath=@(
                (Join-Path $documents 'WindowsPowerShell\Modules')
                (Join-Path $programFiles 'WindowsPowerShell\Modules')
                (Join-Path $windows 'system32\WindowsPowerShell\v1.0\Modules')
            ) -join ';'
            $names=[string[]]@('APPDATA','LOCALAPPDATA','PSExecutionPolicyPreference',
                'PSModulePath','ProgramData','ProgramFiles','SystemDrive','SystemRoot',
                'TEMP','TMP','WINDIR','PATHEXT')
            $values=[string[]]@(
                (Join-Path $runDirectory 'appdata\roaming')
                (Join-Path $runDirectory 'appdata\local')
                'Bypass'
                $modulePath
                $programData
                $programFiles
                $systemDrive
                $windows
                (Join-Path $runDirectory 'temp')
                (Join-Path $runDirectory 'temp')
                $windows
                '.CPL'
            )
            $environmentBlock=$script:labNativeType::BuildLabEnvironment(
                $systemDrive,$windows,$windows,$programData,$programFiles,$runDirectory)
            $names=[string[]]@($names+'PATH')
            $values=[string[]]@($values+([IO.Path]::GetDirectoryName($executablePath)+';'))
            switch ($Mutation) {
                'wrong-path' { $values[12]=Join-Path $runDirectory 'wrong;' }
                'path-without-separator' { $values[12]=[IO.Path]::GetDirectoryName($executablePath) }
                'reordered' {
                    $names[0]='LOCALAPPDATA';$names[1]='APPDATA'
                    $firstValue=$values[0];$values[0]=$values[1];$values[1]=$firstValue
                }
                'duplicate' { $names[11]='TEMP';$values[11]=Join-Path $runDirectory 'temp' }
                'missing-pathext' { $names=[string[]]$names[0..10];$values=[string[]]$values[0..10] }
            }
            $policy=if ($Mutation -ceq 'before-launch') {
                'MachinePolicy=Undefined;UserPolicy=Undefined;Process=Bypass;CurrentUser=Undefined;LocalMachine=Bypass;Effective=Bypass'
            } else { 'inventory-sentinel' }
            if ($Mutation -ceq 'before-launch' -and $Caller -ceq 'Preflight') {
                [void][IO.Directory]::CreateDirectory((Join-Path $runDirectory 'temp'))
            }
            $identity='1:00000000000000000000000000000001'
            if ($Caller -ceq 'Preflight') {
                $inputsType=$script:labType.Assembly.GetType(
                    'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLab+LabPreflightInputs',$true)
                $arguments=[object[]]::new(16)
                $arguments[0]=$runDirectory;$arguments[1]='a'*32
                $arguments[2]=$executablePath;$arguments[3]=$identity;$arguments[4]=$executableSha256
                $arguments[5]=$scriptPath;$arguments[6]=$scriptSha256
                $arguments[7]=$supportPath;$arguments[8]=$supportSha256
                $arguments[9]=$identity;$arguments[10]=$supportSha256
                $arguments[11]=$environmentBlock;$arguments[12]=$names;$arguments[13]=$values
                $arguments[14]=$policy;$arguments[15]='NoPackage'
            }
            elseif ($Caller -ceq 'Component') {
                $inputsType=$script:labType.Assembly.GetType(
                    'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLab+LabCaseInputs',$true)
                $arguments=[object[]]::new(28)
                $arguments[0]='Request.RequiredFieldsReject';$arguments[1]=$runDirectory
                $arguments[2]='a'*32;$arguments[3]=$executablePath;$arguments[4]=$identity
                $arguments[5]=$executableSha256;$arguments[6]=$scriptPath
                $arguments[7]=$scriptSha256;$arguments[8]=$instructionPath
                $arguments[9]=$instructionSha256;$arguments[10]='b'*64;$arguments[11]='c'*64
                $arguments[12]=$identity;$arguments[13]=$supportSha256
                $arguments[14]=$environmentBlock;$arguments[15]='NoPackage';$arguments[16]='NoPackage'
                $arguments[17]=$names;$arguments[18]=$values;$arguments[19]=$policy
                $arguments[20]=[string[]]@('component.dll')
                $arguments[21]=[string[]]@($supportSha256);$arguments[22]=[string[]]@()
                $arguments[23]=[long]([Diagnostics.Stopwatch]::GetTimestamp()+
                    [Diagnostics.Stopwatch]::Frequency*15)
            }
            else { throw 'A nonclosed caller inventory actor was requested.' }
            $constructors=@($inputsType.GetConstructors())
            if ($constructors.Count -ne 1) {
                throw 'The caller inventory input type must have exactly one public constructor.'
            }
            $constructor=$constructors[0]
            $parameters=$constructor.GetParameters()
            if ($parameters.Length -ne $arguments.Length) {
                throw 'The caller inventory public constructor parameter count differs.'
            }
            $normalizedArguments=[object[]]::new($arguments.Length)
            for ($index=0;$index -lt $arguments.Length;$index++) {
                if ($null -eq $arguments[$index]) {
                    $normalizedArguments[$index]=$null
                } else {
                    $normalizedArguments[$index]=[System.Management.Automation.LanguagePrimitives]::ConvertTo(
                        $arguments[$index],$parameters[$index].ParameterType)
                }
            }
            return [pscustomobject]@{
                Caller=$Caller;Inputs=$constructor.Invoke($normalizedArguments)
            }
        }
        function Invoke-TestDriveCallerInventory {
            param([object]$Fixture)
            if ($Fixture.Caller -ceq 'Preflight') {
                return $script:labType::RunPreflight($Fixture.Inputs)
            }
            if ($Fixture.Caller -ceq 'Component') {
                return $script:labType::RunComponent($Fixture.Inputs)
            }
            throw 'A nonclosed caller inventory actor was requested.'
        }
        function New-TestDriveLabFailure {
            param([string]$Phase='Preflight',[bool]$CleanupComplete=$true,[Exception]$Inner=$null)
            $type=$script:labType.Assembly.GetType(
                'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLab+LabQualificationFailureException',$true)
            $constructor=$type.GetConstructor([Reflection.BindingFlags]'Instance,NonPublic',$null,
                [type[]]@([string],[bool],[string],[Exception]),$null)
            $arguments=[object[]]::new(4)
            $arguments[0]=$Phase;$arguments[1]=$CleanupComplete
            $arguments[2]='Observed qualification failure';$arguments[3]=$Inner
            return $constructor.Invoke($arguments)
        }
        function Get-TestDriveLabCleanupFact {
            param([object]$Record,[string]$Phase='Preflight')
            $type=$script:labType.Assembly.GetType(
                'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLab+LabQualificationFailureException',$true)
            return (& $script:terminalModule {
                param($type,$record,$phase)
                Get-PspktContainmentLabCleanupFact $type $record $phase
            } $type $Record $Phase)
        }
        function New-TestDrivePriorOutcome {
            param([string]$Edition,[string]$CaseId,[uint32]$KocStatus=0,
                [string]$SourceManifestSha256=('b'*64),
                [string]$SourceReviewApprovalSha256=('c'*64),
                [string]$HostExecutableSha256=('a'*64),
                [string]$PrimaryFailure,
                [switch]$IncompleteCleanup,[string]$RecordSuffix='')
            $classification = if ($CaseId -ceq 'PowerShell.Basic') {
                'ProductionRun'
            } else { 'ControlSourceOnly' }
            $learned = if ($CaseId -ceq 'PowerShell.Basic') { $null } else { $KocStatus }
            $record = $script:labType::FormatPrerequisiteRecord(
                $CaseId,$classification,$HostExecutableSha256,
                ($CaseId -ceq 'PowerShell.Basic'),$learned) + $RecordSuffix
            $caseResult = [pscustomobject]@{
                CaseId=$CaseId;Classification=$classification
                HostExecutableSha256=$HostExecutableSha256
                PrerequisiteRecord=$record
            }
            $selectedPairs = [pscustomobject]@{Basic=$null;Calibration=$null}
            $preflightResult = if ($IncompleteCleanup) {
                [pscustomobject]@{CleanupComplete=$false}
            } else { $null }
            $outcome = & $script:terminalModule {
                param($edition,$caseId,$source,$approval,$hostHash,$selected,
                    $preflight,$case,$failure)
                New-PspktContainmentTerminalOutcome -Edition $edition -Mode Live `
                    -CaseId $caseId -SourceManifestSha256 $source `
                    -SourceReviewApprovalSha256 $approval `
                    -PreparationRecordSha256 ('d'*64) -LedgerChargeSha256 ('e'*64) `
                    -HostExecutableSha256 $hostHash -PrerequisiteEvidence $selected `
                    -PreflightResult $preflight -Admission $null -CaseResult $case `
                    -PrimaryFailure $failure -DesktopExecutableSha256 ('a'*64)
            } $Edition $CaseId $SourceManifestSha256 $SourceReviewApprovalSha256 `
                $HostExecutableSha256 $selectedPairs $preflightResult $caseResult $PrimaryFailure
            $path = Join-Path $TestDrive (
                'prior-' + $Edition + '-' + $CaseId + '-' + [Guid]::NewGuid().ToString('N') + '.json')
            $digest = & $script:terminalModule {
                param($destination,$terminal)
                Write-PspktContainmentImmutableJson $destination $terminal
            } $path $outcome
            return [pscustomobject]@{
                Path=$path;Sha256=$digest;Outcome=$outcome;PrerequisiteRecord=$record
            }
        }
        function Invoke-TestDrivePriorEvidence {
            param([string]$CaseId,[string]$Edition,
                [object]$Basic,[object]$Calibration,
                [string]$SourceManifestSha256=('b'*64),
                [string]$SourceReviewApprovalSha256=('c'*64),
                [string]$HostExecutableSha256=('a'*64))
            $pairs = [pscustomobject]@{Basic=$Basic;Calibration=$Calibration}
            return (& $script:terminalModule {
                param($labType,$caseId,$edition,$source,$approval,$hostHash,$pairs)
                Invoke-PspktContainmentReadPriorLiveEvidence -LabType $labType `
                    -CaseId $caseId -Edition $edition -SourceManifestSha256 $source `
                    -SourceReviewApprovalSha256 $approval `
                    -HostExecutableSha256 $hostHash -PrerequisiteEvidence $pairs
            } $script:labType $CaseId $Edition $SourceManifestSha256 `
                $SourceReviewApprovalSha256 $HostExecutableSha256 $pairs)
        }
        function New-TestDriveLedgerOutcome {
            param([string]$Edition,[string]$Mode,[string]$CaseId)
            $classification = if ($Mode -ceq 'Component') { 'ComponentObservation' } elseif (
                $CaseId.StartsWith('Control.',[StringComparison]::Ordinal)) {
                'ControlSourceOnly'
            } else { 'ProductionRun' }
            $caseResult = if ($Mode -ceq 'Preflight') { $null } else {
                [pscustomobject]@{
                    CaseId=$CaseId;Classification=$classification
                    HostExecutableSha256=('a'*64);PrerequisiteRecord=$null
                }
            }
            $preflight = if ($Mode -ceq 'Preflight') {
                [pscustomobject]@{CleanupComplete=$true}
            } else { $null }
            $admission = if ($Mode -ceq 'Preflight') {
                [pscustomobject]@{Observed='TestDrive'}
            } else { $null }
            $outcome = & $script:terminalModule {
                param($edition,$mode,$id,$preflight,$admission,$case)
                New-PspktContainmentTerminalOutcome -Edition $edition -Mode $mode `
                    -CaseId $id -SourceManifestSha256 ('b'*64) `
                    -SourceReviewApprovalSha256 ('c'*64) `
                    -PreparationRecordSha256 ('d'*64) -LedgerChargeSha256 ('e'*64) `
                    -HostExecutableSha256 ('a'*64) `
                    -PrerequisiteEvidence ([pscustomobject]@{Basic=$null;Calibration=$null}) `
                    -PreflightResult $preflight -Admission $admission -CaseResult $case `
                    -PrimaryFailure $null -DesktopExecutableSha256 ('a'*64)
            } $Edition $Mode $CaseId $preflight $admission $caseResult
            $path = Join-Path $TestDrive (
                'ledger-' + $Edition + '-' + $CaseId + '-' + [Guid]::NewGuid().ToString('N') + '.json')
            $digest = & $script:terminalModule {
                param($destination,$record)
                Write-PspktContainmentImmutableJson $destination $record
            } $path $outcome
            return [pscustomobject]@{Path=$path;Sha256=$digest;Outcome=$outcome}
        }
        $comparisonNames=@('Assert-PspktContainmentFields',
            'Assert-PspktContainmentOriginalJsonValue','Assert-PspktContainmentSameJsonValue',
            'Initialize-PspktContainmentJsonComparison','Get-PspktContainmentJsonComparisonState')
        $comparisonDeclarations=@(
            'Set-StrictMode -Version Latest'
            '$ErrorActionPreference=''Stop'''
            foreach ($name in $comparisonNames) {
                $selected=@($orchestrationAst.EndBlock.Statements | Where-Object {
                    $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
                })
                if ($selected.Count -ne 1) { throw ('The actual comparison dependency is missing: '+$name) }
                $selected[0].Extent.Text
            }
        ) -join "`r`n"
        $script:comparisonOriginalModule=New-Module -Name ('ComparisonOriginal_'+[Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([scriptblock]::Create($comparisonDeclarations))
        $script:comparisonSutModule=New-Module -Name ('ComparisonManaged_'+[Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([scriptblock]::Create($comparisonDeclarations))
        $script:comparisonDevelopmentType=$labAssembly.GetType(
            'Pspkt.Certification.ProcessContainment.Qualification.ContainmentJsonComparison',$true)
        & $script:comparisonSutModule {
            param($type)
            Initialize-PspktContainmentJsonComparison $type
        } $script:comparisonDevelopmentType
        function Get-JsonComparisonFixtureOutcome {
            param([object]$Module,[object]$Expected,[object]$Actual,[int]$Depth=0)
            try {
                $output=@(& $Module {
                    param($expected,$actual,$depth)
                    Assert-PspktContainmentSameJsonValue $expected $actual 'comparison fixture' $depth
                } $Expected $Actual $Depth)
                return [pscustomobject]@{ErrorType=$null;Message=$null;OutputCount=$output.Count}
            }
            catch {
                return [pscustomobject]@{
                    ErrorType=$_.Exception.GetType().FullName;Message=$_.Exception.Message;OutputCount=0
                }
            }
        }
        function Assert-JsonComparisonFixtureParity {
            param([object]$Expected,[object]$Actual,[int]$Depth=0)
            $original=Get-JsonComparisonFixtureOutcome $script:comparisonOriginalModule $Expected $Actual $Depth
            $managed=Get-JsonComparisonFixtureOutcome $script:comparisonSutModule $Expected $Actual $Depth
            $managed.ErrorType | Should -BeExactly $original.ErrorType
            $managed.Message | Should -BeExactly $original.Message
            $managed.OutputCount | Should -Be $original.OutputCount
            return $managed
        }
        function New-JsonGetterComparisonFixture {
            param([ValidateSet('Throws','ReplacesSibling','MutatesArray')][string]$Mode)
            $trace=[Collections.Generic.List[string]]::new()
            $graphs=[Collections.Generic.List[object]]::new()
            foreach ($side in @('expected','actual')) {
                $packet=[object[]]@($null,'before')
                $value=[pscustomobject]@{}
                $getter={
                    $trace.Add($side)
                    if ($Mode -ceq 'Throws') { throw 'Controlled comparison getter failure.' }
                    if ($Mode -ceq 'ReplacesSibling') {
                        $this.PSObject.Properties.Remove('Later')
                        $this.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Later','after'))
                    }
                    if ($Mode -ceq 'MutatesArray') { $packet[1]='after' }
                    return 'first'
                }.GetNewClosure()
                $value.PSObject.Properties.Add([Management.Automation.PSScriptProperty]::new('First',$getter))
                if ($Mode -ceq 'ReplacesSibling') {
                    $value.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new('Later','before'))
                }
                if ($Mode -ceq 'MutatesArray') {
                    $packet[0]=$value
                    $graphs.Add($packet)
                } else { $graphs.Add($value) }
            }
            return [pscustomobject]@{Expected=$graphs[0];Actual=$graphs[1];Trace=$trace}
        }
        function New-JsonExoticComparisonFixture {
            param([ValidateSet('Variable','Alias','Code','Adapted')][string]$Kind)
            if ($Kind -ceq 'Adapted') { return [Uri]::new('https://example.invalid/') }
            $value=[pscustomobject]@{Base='stable'}
            if ($Kind -ceq 'Variable') {
                $variable=[Management.Automation.PSVariable]::new('Variable','stable')
                $value.PSObject.Properties.Add([Management.Automation.PSVariableProperty]::new($variable))
            } elseif ($Kind -ceq 'Alias') {
                $value.PSObject.Properties.Add([Management.Automation.PSAliasProperty]::new('Alias','Base'))
            } else {
                $mode=(Get-TypeData -TypeName System.IO.FileInfo).Members['Mode']
                if ($null -eq $mode.GetCodeReference) { throw 'The built-in CodeProperty fixture is unavailable.' }
                $value.PSObject.Properties.Add([Management.Automation.PSCodeProperty]::new('Code',$mode.GetCodeReference))
            }
            return $value
        }
        $currentDeclarations=@(
            'Set-StrictMode -Version Latest'
            '$ErrorActionPreference=''Stop'''
            $orchestrationAst.EndBlock.Statements |
                Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] } |
                ForEach-Object { $_.Extent.Text }
        ) -join "`r`n"
        $script:currentG21Module=New-Module -Name ('CurrentG21_'+[Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([scriptblock]::Create($currentDeclarations))
        if ($null -ne $ManagedJsonComparisonType) {
            & $script:currentG21Module {
                param($type)
                Initialize-PspktContainmentJsonComparison $type
                [void](Assert-PspktContainmentHistoricalG16GenerationRecord)
            } $ManagedJsonComparisonType
            $initial=& $script:currentG21Module { Get-PspktContainmentJsonComparisonState }
            if (-not [object]::ReferenceEquals($initial.ComparerType,$ManagedJsonComparisonType) -or
                $initial.Calls -le 0 -or $initial.Matched -le 0 -or $initial.Mismatch -ne 0 -or
                $initial.RequiresPowerShell -ne 0) {
                throw 'The current G21 module did not use its explicit prepared type for the real G16 witness.'
            }
            $ManagedComparisonCapture['Current']=[pscustomobject]@{
                ComparerType=$initial.ComparerType;AssemblyFullName=$initial.AssemblyFullName
                AssemblyMvid=$initial.AssemblyMvid
                InitialWitness=($initial | Select-Object Calls,Matched,Mismatch,RequiresPowerShell,StringCalls)
                FinalCounters=$null
            }
        }
        $script:currentG21Generation=& $script:currentG21Module { Assert-PspktContainmentG21GenerationRecord }
        $script:currentG21Baseline=& $script:currentG21Module {
            Read-PspktContainmentPinnedJson `
                'Q:\copilot-session-state\pspkt-phase4-s5\successor-g21\initial-development-ledger.v1.json' `
                'dd1c7b67ef92584a8e72afc9e2b396c9c96957cffa103917129b2d544204d254' 1048576
        }
        $script:comparisonInventoryRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
        $script:comparisonReviewedSources=@(
            @(
                Get-ChildItem -LiteralPath (Join-Path $script:comparisonInventoryRoot 'certification\process-containment') -File -Recurse
                Get-ChildItem -LiteralPath $PSScriptRoot -File -Recurse
            ) | Sort-Object FullName | ForEach-Object {
                [pscustomobject]@{
                    Path=$_.FullName.Substring($script:comparisonInventoryRoot.Length+1)
                    Sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                }
            }
        )
        $script:comparisonRuntimeSources=@($script:comparisonReviewedSources | Where-Object {
            $_.Path.EndsWith('.cs',[StringComparison]::Ordinal) -or
            ($_.Path.EndsWith('.ps1',[StringComparison]::Ordinal) -and $_.Path -cne
                'tests\phase4-process-containment\pspkt.Phase4ProcessContainment.Tests.ps1' -and $_.Path -cne
                'certification\process-containment\lib\Pspkt.Certification.ProcessContainmentContract.ps1')
        })
        $script:comparisonCompileSources=& $script:currentG21Module {
            param($root,$reviewed)
            Get-PspktContainmentG21CurrentCompileSources $root $reviewed
        } $script:comparisonInventoryRoot $script:comparisonReviewedSources
        $testTokens=$null;$testErrors=$null
        $testAst=[Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot 'pspkt.Phase4ProcessContainment.Tests.ps1'),
            [ref]$testTokens,[ref]$testErrors)
        if ($testErrors.Count -ne 0) { throw 'The actual comparer test source does not parse.' }
        $topSetup=@($testAst.EndBlock.Statements | Where-Object {
            $_ -is [Management.Automation.Language.PipelineAst] -and
            $_.PipelineElements[0] -is [Management.Automation.Language.CommandAst] -and
            $_.PipelineElements[0].GetCommandName() -ceq 'BeforeAll'
        })
        if ($topSetup.Count -ne 1) { throw 'The actual formal capability guard is ambiguous.' }
        $setupBody=$topSetup[0].PipelineElements[0].CommandElements[-1].ScriptBlock
        if ($setupBody.EndBlock.Statements[0] -isnot [Management.Automation.Language.IfStatementAst] -or
            $setupBody.EndBlock.Statements[1] -isnot [Management.Automation.Language.IfStatementAst]) {
            throw 'The actual formal capability guard is not the first setup boundary.'
        }
        $script:comparisonFormalGuard=[scriptblock]::Create(
            'param($PreparationCapture,$ManagedJsonComparisonType,$ManagedComparisonCapture)'+"`r`n"+
            'Set-StrictMode -Version Latest'+"`r`n"+
            $setupBody.EndBlock.Statements[0].Extent.Text+"`r`n"+
            $setupBody.EndBlock.Statements[1].Extent.Text)
        $script:comparisonAfterAllSources=@($testAst.FindAll({
            param($node)
            $node -is [Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -ceq 'AfterAll'
        },$true) | ForEach-Object { $_.CommandElements[-1].ScriptBlock.Extent.Text })
    }

    AfterAll {
        if ($null -ne $ManagedComparisonCapture) {
            $ManagedComparisonCapture.Current.FinalCounters=(
                & $script:currentG21Module { Get-PspktContainmentJsonComparisonState } |
                    Select-Object Calls,Matched,Mismatch,RequiresPowerShell,StringCalls)
        }
        $script:currentG21Module = $null
        $script:bootstrapModule = $null
        $script:requestBuilderModule = $null
        $script:routeModule = $null
        $script:terminalModule = $null
        $script:moduleAdmissionScope = $null
        $script:labNativeType = $null
        $script:comparisonOriginalModule = $null
        $script:comparisonSutModule = $null
        $script:comparisonDevelopmentType = $null
    }

    It 'matches nested JSON without output while preserving ordinal inventories and integer widths' {
        $expected=[pscustomobject][ordered]@{
            First=[object[]]@($null,$true,[int]7,'value')
            Second=[pscustomobject]@{Number=[long]9}
        }
        $actual=[pscustomobject][ordered]@{
            Second=[pscustomobject]@{Number=[int]9}
            First=[object[]]@($null,$true,[long]7,'value')
        }
        $result=Assert-JsonComparisonFixtureParity $expected $actual
        $result.ErrorType | Should -BeNullOrEmpty
        $result.OutputCount | Should -Be 0
        (& $script:comparisonSutModule { Get-PspktContainmentJsonComparisonState }).Matched | Should -BeGreaterThan 0
    }

    It 'reports the first ordinal inventory failure before a later value mismatch' {
        $result=Assert-JsonComparisonFixtureParity `
            ([pscustomobject]@{First='same';Second=1}) ([pscustomobject]@{first='same';Second=2})
        $result.Message | Should -BeExactly 'comparison fixture: missing property First'
        $result.ErrorType | Should -Not -BeNullOrEmpty
    }

    It 'preserves explicit root depth at the admitted boundary before null handling' {
        (Assert-JsonComparisonFixtureParity 1 1 20).ErrorType | Should -BeNullOrEmpty
        $result=Assert-JsonComparisonFixtureParity $null $null 21
        $result.Message | Should -BeExactly 'comparison fixture: JSON depth exceeds the admitted bound.'
    }

    It 'uses the original PowerShell string relation for Unicode and case differences' {
        $composed=[string][char]0x00e9
        $decomposed='e'+[char]0x0301
        $null=Assert-JsonComparisonFixtureParity $composed $decomposed
        (Assert-JsonComparisonFixtureParity 'case' 'CASE').Message |
            Should -BeExactly 'comparison fixture: string differs.'
    }

    It 'preserves explicit and pipeline PSObject roots through the managed entry point' {
        $expected=[psobject]::AsPSObject([pscustomobject]@{Value='wrapped'})
        $actual=Write-Output ([pscustomobject]@{Value='wrapped'})
        $result=Assert-JsonComparisonFixtureParity $expected $actual
        $result.ErrorType | Should -BeNullOrEmpty
        $result.OutputCount | Should -Be 0
    }

    It 'falls back before a ScriptProperty getter and preserves its first failure and trace' {
        $original=New-JsonGetterComparisonFixture Throws
        $managed=New-JsonGetterComparisonFixture Throws
        $originalResult=Get-JsonComparisonFixtureOutcome $script:comparisonOriginalModule $original.Expected $original.Actual
        $managedResult=Get-JsonComparisonFixtureOutcome $script:comparisonSutModule $managed.Expected $managed.Actual
        $managedResult.ErrorType | Should -BeExactly $originalResult.ErrorType
        $managedResult.Message | Should -BeExactly $originalResult.Message
        ($managed.Trace -join '|') | Should -BeExactly ($original.Trace -join '|')
        $managed.Trace.Count | Should -BeGreaterThan 0
    }

    It 'resolves a later property only after an earlier getter replaces it' {
        $original=New-JsonGetterComparisonFixture ReplacesSibling
        $managed=New-JsonGetterComparisonFixture ReplacesSibling
        $originalResult=Get-JsonComparisonFixtureOutcome $script:comparisonOriginalModule $original.Expected $original.Actual
        $managedResult=Get-JsonComparisonFixtureOutcome $script:comparisonSutModule $managed.Expected $managed.Actual
        $managedResult.ErrorType | Should -BeExactly $originalResult.ErrorType
        $managedResult.Message | Should -BeExactly $originalResult.Message
        ($managed.Trace -join '|') | Should -BeExactly 'expected|actual'
        $managed.Expected.Later | Should -BeExactly 'after'
        $managed.Actual.Later | Should -BeExactly 'after'
    }

    It 'reads a later array element only after an earlier getter mutates it' {
        $original=New-JsonGetterComparisonFixture MutatesArray
        $managed=New-JsonGetterComparisonFixture MutatesArray
        $originalResult=Get-JsonComparisonFixtureOutcome $script:comparisonOriginalModule $original.Expected $original.Actual
        $managedResult=Get-JsonComparisonFixtureOutcome $script:comparisonSutModule $managed.Expected $managed.Actual
        $managedResult.ErrorType | Should -BeExactly $originalResult.ErrorType
        $managedResult.Message | Should -BeExactly $originalResult.Message
        ($managed.Trace -join '|') | Should -BeExactly 'expected|actual'
        $managed.Expected[1] | Should -BeExactly 'after'
        $managed.Actual[1] | Should -BeExactly 'after'
    }

    It 'routes variable alias code and adapted properties through the original fallback' {
        foreach ($kind in @('Variable','Alias','Code','Adapted')) {
            $before=(& $script:comparisonSutModule { Get-PspktContainmentJsonComparisonState }).RequiresPowerShell
            $null=Assert-JsonComparisonFixtureParity `
                (New-JsonExoticComparisonFixture $kind) (New-JsonExoticComparisonFixture $kind)
            (& $script:comparisonSutModule { Get-PspktContainmentJsonComparisonState }).RequiresPowerShell |
                Should -Be ($before+1)
        }
    }

    It 'preserves unsupported scalar types and nonzero-bound arrays through fallback' {
        $null=Assert-JsonComparisonFixtureParity ([datetime]'2024-01-02T03:04:05Z') ([datetime]'2024-01-02T03:04:05Z')
        $null=Assert-JsonComparisonFixtureParity ([decimal]1.25) ([decimal]1.25)
        $array=[Array]::CreateInstance([object],[int[]]@(1),[int[]]@(1))
        $array.SetValue('value',1)
        $null=Assert-JsonComparisonFixtureParity $array $array
        $integerType=[type]::GetType('System.Numerics.BigInteger, System.Numerics',$false)
        if ($null -ne $integerType) {
            $integer=[Activator]::CreateInstance($integerType,[object[]]@([long]42))
            $null=Assert-JsonComparisonFixtureParity $integer $integer
        }
    }

    It 'keeps uninitialized controllers original-only with the exact current dependency closure' {
        $result=Get-JsonComparisonFixtureOutcome $script:comparisonOriginalModule `
            ([pscustomobject]@{Value='original'}) ([pscustomobject]@{Value='original'})
        $result.ErrorType | Should -BeNullOrEmpty
        $state=& $script:comparisonOriginalModule { Get-PspktContainmentJsonComparisonState }
        $state.ComparerType | Should -BeNullOrEmpty
        $state.Calls | Should -Be 0
        foreach ($name in @('Assert-PspktContainmentOriginalJsonValue',
            'Initialize-PspktContainmentJsonComparison','Get-PspktContainmentJsonComparisonState')) {
            (& $script:terminalModule {
                param($name)
                @(Get-Command -Name $name -CommandType Function -ErrorAction Stop).Count
            } $name) | Should -Be 1
        }
        & $script:currentG21Module {
            param($root,$reviewed,$runtime,$compile)
            Assert-PspktContainmentG21SourceInventory $root $reviewed $runtime $compile
        } $script:comparisonInventoryRoot $script:comparisonReviewedSources `
            $script:comparisonRuntimeSources $script:comparisonCompileSources
        { & $script:currentG21Module {
            param($root,$reviewed,$runtime,$compile)
            Assert-PspktContainmentG21SourceInventory $root $reviewed[0..34] $runtime $compile
        } $script:comparisonInventoryRoot $script:comparisonReviewedSources `
            $script:comparisonRuntimeSources $script:comparisonCompileSources } | Should -Throw '*inventory differs*'
        { & $script:currentG21Module {
            param($root,$reviewed,$runtime,$compile)
            Assert-PspktContainmentG21SourceInventory $root $reviewed $runtime $compile[0..28]
        } $script:comparisonInventoryRoot $script:comparisonReviewedSources `
            $script:comparisonRuntimeSources $script:comparisonCompileSources } | Should -Throw '*inventory differs*'
        $contractPath=Join-Path $script:comparisonInventoryRoot `
            'certification\process-containment\lib\Pspkt.Certification.ProcessContainmentContract.ps1'
        $contractSha=(Get-FileHash -LiteralPath $contractPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $contract=& $script:currentG21Module {
            param($path,$sha)
            Read-PspktContainmentG21LiteralCompilationContract $path $sha
        } $contractPath $contractSha
        $contract.Sources.Count | Should -Be 30
        $contract.Images.Count | Should -Be 6
        $contract.Images[4].Sources[-1] |
            Should -BeExactly 'tests\phase4-process-containment\Fixtures\Pspkt.Certification.ContainmentJsonComparison.cs'
    }

    It 'binds only the explicitly supplied laboratory type without resetting existing counters' {
        $before=& $script:comparisonSutModule { Get-PspktContainmentJsonComparisonState }
        [object]::ReferenceEquals($before.ComparerType,$script:comparisonDevelopmentType) | Should -BeTrue
        $before.AssemblyFullName | Should -BeExactly $script:comparisonDevelopmentType.Assembly.FullName
        $before.AssemblyMvid | Should -BeExactly $script:comparisonDevelopmentType.Assembly.ManifestModule.ModuleVersionId.ToString('D')
        @(& $script:comparisonSutModule {
            param($type)
            Initialize-PspktContainmentJsonComparison $type
        } $script:comparisonDevelopmentType).Count | Should -Be 0
        (& $script:comparisonSutModule { Get-PspktContainmentJsonComparisonState }).Calls | Should -Be $before.Calls
        $snapshot=& $script:comparisonSutModule { Get-PspktContainmentJsonComparisonState }
        $snapshot.Calls=-1
        (& $script:comparisonSutModule { Get-PspktContainmentJsonComparisonState }).Calls | Should -Be $before.Calls
        { & $script:comparisonSutModule { Initialize-PspktContainmentJsonComparison $null } } |
            Should -Throw '*requires the admitted laboratory comparer*'
        { & $script:comparisonSutModule { Initialize-PspktContainmentJsonComparison ([string]) } } |
            Should -Throw '*requires the admitted laboratory comparer*'
        { & $script:comparisonFormalGuard @{} $null $null } |
            Should -Throw '*requires the admitted laboratory comparer*'
        { & $script:comparisonFormalGuard $null $script:comparisonDevelopmentType $null } |
            Should -Throw '*requires its separate capture handoff*'
        @($script:currentG21Generation.PSObject.Properties).Count | Should -Be 26
        $script:currentG21Generation.GenerationId | Should -BeExactly 'pspkt-s5-G21-Qualification'
        $script:currentG21Baseline.attempts.Count | Should -Be 75
        { & $script:currentG21Module {
            param($record)
            [void](Assert-PspktContainmentG21DevelopmentRecords $null $record)
        } $script:currentG21Baseline } | Should -Not -Throw
        foreach ($position in @(64,65,66,69,70,71,72)) {
            $changed=ConvertFrom-Json -InputObject (
                ConvertTo-Json -InputObject $script:currentG21Baseline -Depth 40)
            $changed.attempts[$position].state='DevelopmentGreenObserved'
            { & $script:currentG21Module {
                param($record)
                [void](Assert-PspktContainmentG21DevelopmentRecords $null $record)
            } $changed } | Should -Throw
        }
        foreach ($moduleName in @('historyModule','currentG21Module')) {
            $clear='$script:'+$moduleName+' = $null'
            $hooks=@($script:comparisonAfterAllSources | Where-Object {
                $_.Contains($clear) -and $_.Contains('FinalCounters')
            })
            $hooks.Count | Should -Be 1
            $hooks[0].IndexOf('FinalCounters',[StringComparison]::Ordinal) |
                Should -BeLessThan $hooks[0].IndexOf($clear,[StringComparison]::Ordinal)
        }
        if ($null -ne $ManagedComparisonCapture) {
            [object]::ReferenceEquals($ManagedComparisonCapture.Current.ComparerType,$ManagedJsonComparisonType) |
                Should -BeTrue
            [object]::ReferenceEquals($ManagedComparisonCapture.Current.ComparerType,$script:comparisonDevelopmentType) |
                Should -BeFalse
            $ManagedComparisonCapture.Current.InitialWitness.Calls | Should -BeGreaterThan 0
            $ManagedComparisonCapture.Current.InitialWitness.Matched | Should -BeGreaterThan 0
            $ManagedComparisonCapture.Current.InitialWitness.RequiresPowerShell | Should -Be 0
        }
    }

    It 'rejects a non-hex executable digest before any filesystem admission' {
        { New-ContainmentTestRequest -ExecutableSha256 (('a' * 63) + 'g') } |
            Should -Throw '*expectedExecutableSha256*'
    }

    It 'imports the real fixture support then production image without compiler-generated type collisions' `
        -Skip:([string]::IsNullOrEmpty($ColdPairProductionFullName)) {
        $production=@([AppDomain]::CurrentDomain.GetAssemblies()|Where-Object FullName -ceq $ColdPairProductionFullName)
        $support=@([AppDomain]::CurrentDomain.GetAssemblies()|Where-Object FullName -ceq $ColdPairFixtureSupportFullName)
        $production.Count | Should -Be 1
        $support.Count | Should -Be 1
        [object]::ReferenceEquals($production[0].GetType(
            'Pspkt.Certification.ProcessContainment.ContainedPowerShellRunner',$true).Assembly,$production[0]) | Should -BeTrue
        [object]::ReferenceEquals($support[0].GetType(
            'Pspkt.Certification.ProcessContainment.Qualification.FixtureNative',$true).Assembly,$support[0]) | Should -BeTrue
    }

    It 'returns the actual compiled development lab through the existing shared Pester container' `
        -Skip:($null -eq $PreparationCapture) {
        $PreparationCapture.Count | Should -Be 5
        [object]::ReferenceEquals($PreparationCapture.Marker,
            $PreparationCapture.MarkerEcho) | Should -BeTrue
        [object]::ReferenceEquals($PreparationCapture.DevelopmentLabAssembly,
            $script:labNativeType.Assembly) | Should -BeTrue
        $PreparationCapture.DevelopmentLabAssemblyFullName |
            Should -BeExactly $script:labNativeType.Assembly.FullName
        $PreparationCapture.DevelopmentLabAssemblyMvid | Should -BeExactly `
            $script:labNativeType.Assembly.ManifestModule.ModuleVersionId.ToString('D')
    }

    It 'enforces the closed <Receiver> permit environment for <Scenario>' -TestCases @(
        @{Receiver='Component';Scenario='Core13Accepted';Accepted=$true;Failure=$null}
        @{Receiver='Component';Scenario='Desktop12Accepted';Accepted=$true;Failure=$null}
        @{Receiver='Component';Scenario='CoreTwelveWithoutPathRejected';Accepted=$false;Failure='*environment key count differs*'}
        @{Receiver='Component';Scenario='CoreWrongPathRejected';Accepted=$false;Failure='*Core host PATH differs*'}
        @{Receiver='Lab';Scenario='Core13Accepted';Accepted=$true;Failure=$null}
        @{Receiver='Lab';Scenario='Desktop12Accepted';Accepted=$true;Failure=$null}
        @{Receiver='Lab';Scenario='CoreTwelveWithoutPathRejected';Accepted=$false;Failure='*Permit.LabEnvironmentKeyCount*'}
        @{Receiver='Lab';Scenario='CoreWrongPathRejected';Accepted=$false;Failure='*Permit.LabPathMismatch*'}
    ) {
        param($Receiver,$Scenario,$Accepted,$Failure)
        $environment = New-TestDrivePermitEnvironment $Scenario
        $type = if ($Receiver -ceq 'Component') { $script:componentType } else { $script:labNativeType }
        $methodName = if ($Receiver -ceq 'Component') {
            'RequireClosedHostEnvironment'
        } else { 'RequireCurrentLabHostEnvironment' }
        $method = $type.GetMethod($methodName, [Reflection.BindingFlags]'NonPublic,Static')
        $invoke = {
            try { [void]$method.Invoke($null, [object[]]@(
                $environment.Variables, [string]$environment.Directory, [string]$environment.Executable)) }
            catch { throw $_.Exception.GetBaseException() }
        }
        if ($Accepted) { $invoke | Should -Not -Throw }
        else { $invoke | Should -Throw $Failure }
    }

    It 'enforces the actual fixture candidate permit environment for <Scenario>' `
        -Skip:([string]::IsNullOrEmpty($ColdPairFixtureSupportFullName)) -TestCases @(
        @{Scenario='Core13Accepted';Accepted=$true;Failure=$null}
        @{Scenario='Desktop12Accepted';Accepted=$true;Failure=$null}
        @{Scenario='CoreTwelveWithoutPathRejected';Accepted=$false;Failure='*exactly twelve Desktop or thirteen Core keys*'}
        @{Scenario='CoreWrongPathRejected';Accepted=$false;Failure='*Core host PATH differs*'}
    ) {
        param($Scenario,$Accepted,$Failure)
        $environment = New-TestDrivePermitEnvironment $Scenario
        $support = @([AppDomain]::CurrentDomain.GetAssemblies() |
            Where-Object FullName -ceq $ColdPairFixtureSupportFullName)[0]
        $type = $support.GetType('Pspkt.Certification.ProcessContainment.Qualification.FixtureNative', $true)
        $method = $type.GetMethod('CaptureHostEnvironment', [Reflection.BindingFlags]'NonPublic,Static')
        $invoke = {
            try { [void]$method.Invoke($null, [object[]]@(
                $environment.Variables, [string]$environment.Directory, [string]$environment.Executable)) }
            catch { throw $_.Exception.GetBaseException() }
        }
        if ($Accepted) { $invoke | Should -Not -Throw }
        else { $invoke | Should -Throw $Failure }
    }

    It 'retains census helper custody when post-acquisition package validation fails' {
        $actorType = $script:labNativeType.GetNestedType('LabActor', [Reflection.BindingFlags]::Public)
        $constructor = $actorType.GetConstructors([Reflection.BindingFlags]'NonPublic,Instance')[0]
        $actor = $constructor.Invoke([object[]]@($null, [IntPtr]::Zero, $null, [uint32]4242, [long]1, $false))
        $listDefinition = [Collections.Generic.List[object]].GetGenericTypeDefinition()
        $listType = $listDefinition.MakeGenericType([type[]]@($actorType))
        $heldActors = [Activator]::CreateInstance($listType)
        $method = $script:labType.GetMethod('AdmitHeldCensusHelper', [Reflection.BindingFlags]'NonPublic,Static')
        { [void]$method.Invoke($null, [object[]]@($heldActors, $actor)) } | Should -Throw
        $heldActors.Count | Should -Be 1
        [object]::ReferenceEquals($heldActors[0], $actor) | Should -BeTrue
    }

    It 'rejects unsupported immutable input <Name>' -TestCases @(
        @{Name='script digest';Index=5;Value=('x' * 64);Parameter='expectedScriptSha256'}
        @{Name='executable leaf';Index=0;Value='leaf';Parameter='executablePath'}
        @{Name='relative working directory';Index=7;Value='relative-directory';Parameter='workingDirectory'}
        @{Name='file identity';Index=2;Value='invalid-identity';Parameter='expectedExecutableIdentity'}
        @{Name='empty package expectation';Index=3;Value='';Parameter='expectedPackageFullName'}
        @{Name='control argument';Index=6;Value=@("bad`nargument");Parameter='scriptArgumentTokens'}
        @{Name='missing argument vector';Index=6;Value=$null;Parameter='scriptArgumentTokens'}
        @{Name='zero execution budget';Index=9;Value=0;Parameter='executionTimeoutMilliseconds'}
        @{Name='script extension';Index=4;Value='extension';Parameter='scriptPath'}
        @{Name='missing executable';Index=0;Value=$null;Parameter='executablePath'}
    ) {
        param($Name,$Index,$Value,$Parameter)
        if ($Name -ceq 'executable leaf') { $Value = [string](Join-Path $TestDrive 'not-host.exe') }
        if ($Name -ceq 'script extension') { $Value = [string](Join-Path $TestDrive 'not-script.txt') }
        $overrides = @{}
        $overrides[[int]$Index] = $Value
        { New-ContainmentTestRequest -Overrides $overrides } | Should -Throw ('*'+$Parameter+'*')
    }

    It 'serializes executable, fixed host switches and literal empty quote and trailing-backslash tokens' {
        $actual = $script:componentType::RunFixedComponent('Command.LiteralQuoteBackslashCorpus',[string]$TestDrive)
        $prefix = 'CapturedDecision|Command.LiteralQuoteBackslashCorpus|Serialized|'
        $actual.Count | Should -Be 1
        $actual[0].StartsWith($prefix,[StringComparison]::Ordinal) | Should -BeTrue
        $executable = [string](Join-Path ([IO.Path]::GetPathRoot([string]$TestDrive)) 'pwsh.exe')
        $scriptPath = [string](Join-Path $TestDrive 'fixture.ps1')
        $expected = '"' + $executable +
            '" "-NoProfile" "-NoLogo" "-NonInteractive" "-ExecutionPolicy" "Bypass" "-File" "' +
            $scriptPath + '" "" "in \"quote\"" "tail\\"'
        $actual[0].Substring($prefix.Length) | Should -BeExactly $expected
    }

    It 'rejects changed validator bytes before evaluating any selected metadata declarations' {
        {
            & $script:bootstrapModule {
                param($bytes)
                Invoke-PspktContainmentMetadataAdmission -ValidatorBytes $bytes `
                    -ExpectedValidatorSha256 ('0' * 64)
            } $script:validatorBytes
        } | Should -Throw '*validator source digest differs*'
    }

    It 'retires the private metadata scope after an image-digest rejection without leaking caller commands' {
        {
            & $script:bootstrapModule {
                param($bytes,$sha256)
                Invoke-PspktContainmentMetadataAdmission -ValidatorBytes $bytes -ExpectedValidatorSha256 $sha256 `
                    -ImageBytes ([byte[]]@(1)) -ExpectedSha256 ('0' * 64) `
                    -ExpectedAssemblyFullName 'Rejected.Image, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null' `
                    -ExpectedPublicSignatures @('Type|Rejected.Type|1') -ExpectedTypeNames @('Rejected.Type')
            } $script:validatorBytes $script:validatorHash
        } | Should -Throw '*prepared image digest differs*'
        & $script:bootstrapModule { Assert-PspktContainmentMetadataCommandsAbsent } | Should -BeNullOrEmpty
    }

    It 'defines every host function that the bootstrap component module copies call' {
        $fixtureDirectory = Join-Path $PSScriptRoot 'Fixtures'
        $sources = @{}
        foreach ($leaf in @('Invoke-PspktContainmentBootstrapComponent.ps1','Invoke-PspktContainmentQualificationHost.ps1')) {
            $tokens = $null
            $parseErrors = $null
            $sources[$leaf] = [System.Management.Automation.Language.Parser]::ParseFile(
                (Join-Path $fixtureDirectory $leaf),[ref]$tokens,[ref]$parseErrors)
            $parseErrors.Count | Should -Be 0
        }
        $namesAssignments = @($sources['Invoke-PspktContainmentBootstrapComponent.ps1'].EndBlock.Statements | Where-Object {
            $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$names'
        })
        $namesAssignments.Count | Should -Be 1
        $names = [string[]]@($namesAssignments[0].Right.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.StringConstantExpressionAst]
        },$true) | ForEach-Object { $_.Value })
        $hostFunctions = @{}
        foreach ($statement in $sources['Invoke-PspktContainmentQualificationHost.ps1'].EndBlock.Statements) {
            if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
                $hostFunctions[$statement.Name] = $statement
            }
        }
        $declarations = [Collections.Generic.List[string]]::new()
        $calledHostFunctions = [Collections.Generic.List[string]]::new()
        foreach ($name in $names) {
            $hostFunctions.ContainsKey($name) | Should -BeTrue
            $declarations.Add($hostFunctions[$name].Extent.Text)
            foreach ($command in $hostFunctions[$name].FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst]
            },$true)) {
                $commandName = $command.GetCommandName()
                if ($null -ne $commandName -and $hostFunctions.ContainsKey($commandName) -and
                    -not $calledHostFunctions.Contains($commandName)) {
                    $calledHostFunctions.Add($commandName)
                }
            }
        }
        $calledHostFunctions.Count | Should -BeGreaterThan 0
        $declarations.Add('Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()')
        $moduleName = 'PspktBootstrapClosure_' + [Guid]::NewGuid().ToString('N')
        $module = Microsoft.PowerShell.Core\New-Module -Name $moduleName `
            -ScriptBlock ([ScriptBlock]::Create(($declarations -join "`r`n")))
        $missing = @(& $module {
            param($required,$owner)
            foreach ($commandName in $required) {
                $resolved = Microsoft.PowerShell.Core\Get-Command -Name $commandName -CommandType Function -ErrorAction SilentlyContinue
                if ($null -eq $resolved -or $resolved.ModuleName -cne $owner) { $commandName }
            }
        } ([string[]]$calledHostFunctions.ToArray()) $moduleName)
        ($missing -join ',') | Should -BeExactly ''
    }

    Context 'G24 native-path snapshot retirement and host-callable native coverage' {
        BeforeAll {
            if (-not ('PspktG24NativeProbeMethods' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PspktG24NativeProbeMethods
{
    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    public static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr handle);

    [DllImport("shell32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CommandLineToArgvW(string commandLine, out int argumentCount);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    public static extern IntPtr LocalFree(IntPtr allocation);
}
'@
            }
            $script:snapshotNativeType = $script:labType.Assembly.GetType(
                'Pspkt.Certification.ProcessContainment.Qualification.ContainmentSnapshotNative',$true)
            $script:labComponentsType = $script:labType.Assembly.GetType(
                'Pspkt.Certification.ProcessContainment.Qualification.LabComponents',$true)
            $script:componentProcessRights = [uint32](0x400 -bor 0x40 -bor 0x100000)
            $script:actorProcessRights = [uint32](0x400 -bor 0x100000 -bor 0x40)
        }

        It 'retires a current-process PSS snapshot taken through the exact component-rights handle' {
            $prior = $script:snapshotNativeType::UnretiredSnapshotCount
            $process = [PspktG24NativeProbeMethods]::OpenProcess($script:componentProcessRights,$false,[uint32]$PID)
            $process | Should -Not -Be ([IntPtr]::Zero)
            try {
                $parent = $script:snapshotNativeType::ReadParentProcessId($process,[uint32]$PID)
            }
            finally { [void][PspktG24NativeProbeMethods]::CloseHandle($process) }
            $parent | Should -BeGreaterThan 0
            $script:snapshotNativeType::UnretiredSnapshotCount | Should -Be $prior
        }

        It 'verifies a held child parent through the exact actor-rights handle and retires the snapshot' {
            $prior = $script:snapshotNativeType::UnretiredSnapshotCount
            $startInfo = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32\PING.EXE'),'-n 30 127.0.0.1')
            $startInfo.UseShellExecute = $false
            $startInfo.CreateNoWindow = $true
            # The started Process object retains the creating handle; termination uses only that handle.
            $child = [Diagnostics.Process]::Start($startInfo)
            try {
                $process = [PspktG24NativeProbeMethods]::OpenProcess($script:actorProcessRights,$false,[uint32]$child.Id)
                $process | Should -Not -Be ([IntPtr]::Zero)
                try {
                    $parent = $script:snapshotNativeType::RequireParentProcessId($process,[uint32]$child.Id,[uint32]$PID)
                }
                finally { [void][PspktG24NativeProbeMethods]::CloseHandle($process) }
            }
            finally {
                try { if (-not $child.HasExited) { $child.Kill() } } catch [InvalidOperationException] { }
                [void]$child.WaitForExit(5000)
                $child.Dispose()
            }
            $parent | Should -Be ([uint32]$PID)
            $script:snapshotNativeType::UnretiredSnapshotCount | Should -Be $prior
        }

        It 'runs the documented snapshot and known-pipe lab component body in the current process' {
            $prior = $script:snapshotNativeType::UnretiredSnapshotCount
            $script:labNativeType::RunDocumentedSnapshotAndPipeComponent() |
                Should -BeExactly 'Snapshot.PssNoneParentAndPipeSameDifferent'
            $script:snapshotNativeType::UnretiredSnapshotCount | Should -Be $prior
        }

        It 'returns the exact ledger lab-component vectors' {
            $method = $script:labComponentsType.GetMethod('RunLedgerVectors',[Reflection.BindingFlags]'NonPublic,Static')
            $records = [string[]]$method.Invoke($null,[object[]]@('Ledger.SkipDuplicateMissingReject'))
            ($records -join "`n") | Should -BeExactly (@(
                'Ledger.SkipDuplicateMissingReject|complete|Accepted|Ledger.ExactComplete',
                'Ledger.SkipDuplicateMissingReject|missing|InvalidDataException|Ledger.MissingCharge',
                'Ledger.SkipDuplicateMissingReject|skip|InvalidDataException|Ledger.SkippedOrReordered',
                'Ledger.SkipDuplicateMissingReject|duplicate|InvalidDataException|Ledger.DuplicateCharge',
                'Ledger.SkipDuplicateMissingReject|unknown|InvalidDataException|Ledger.UnknownCase',
                'Ledger.SkipDuplicateMissingReject|order|InvalidDataException|Ledger.SkippedOrReordered'
            ) -join "`n")
        }

        It 'returns the exact receipt lab-component vectors in an owned directory' {
            $directory = Join-Path $TestDrive 'g24-receipt-vectors'
            [void][IO.Directory]::CreateDirectory($directory)
            $method = $script:labComponentsType.GetMethod('RunReceiptVectors',[Reflection.BindingFlags]'NonPublic,Static')
            $records = [string[]]$method.Invoke($null,[object[]]@('Receipt.SharingOnlyPending',[string]$directory))
            ($records -join "`n") | Should -BeExactly (@(
                'Receipt.SharingOnlyPending|sharing-violation|Pending|Receipt.SharingPending',
                'Receipt.SharingOnlyPending|closed-writer|Accepted|Receipt.ExactBytes',
                'Receipt.SharingOnlyPending|missing-record|FileNotFoundException|Receipt.NoFalsePending'
            ) -join "`n")
        }

        It 'runs the scratch ownership and sharing-refusal component' {
            $directory = Join-Path $TestDrive 'g24-scratch-component'
            [void][IO.Directory]::CreateDirectory($directory)
            $records = [string[]]$script:componentType::RunFixedComponent('Scratch.OwnedPathAndSharingRefusal',[string]$directory)
            ($records -join "`n") |
                Should -BeExactly 'Scratch.OwnedPathAndSharingRefusal|ParentRejected|SharingObserved|OtherErrorRejected|FileRetired'
        }

        It 'quotes the fixed live descendant tokens so CommandLineToArgvW returns them exactly' {
            $support = Compile-ContainmentDevelopmentAssembly -Paths @(
                (Join-Path $PSScriptRoot 'Fixtures\Pspkt.Certification.ContainmentFixtureNative.cs'),
                (Join-Path $PSScriptRoot 'Fixtures\Pspkt.Certification.ContainmentShippingAssemblyBinding.cs')
            ) -OutputPath (Join-Path $TestDrive 'request-assembly\FixtureSupport.Quote.Development.dll')
            $fixtureType = $support.GetType('Pspkt.Certification.ProcessContainment.Qualification.FixtureNative',$true)
            $quote = $fixtureType.GetMethod('QuoteCommandArgument',[Reflection.BindingFlags]'NonPublic,Static')
            $alpha = [string][char]0x3b1
            $tokens = [string[]]@(
                (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'),
                '-File','Q:\a b\Invoke-PspktContainedPowerShellFixture.ps1','alpha',
                ('in "quote" with ' + $alpha),'','value with trailing space-path\',
                'Local\PspktContainedExpiry-0123456789abcdef0123456789abcdef-Descendant',
                ('tail-' + $alpha),'a\\"b','\\','x\'
            )
            $command = (@($tokens | ForEach-Object { [string]$quote.Invoke($null,[object[]]@([string]$_)) })) -join ' '
            $count = 0
            $argv = [PspktG24NativeProbeMethods]::CommandLineToArgvW($command,[ref]$count)
            $argv | Should -Not -Be ([IntPtr]::Zero)
            try {
                $parsed = [string[]]@(for ($index = 0; $index -lt $count; $index++) {
                    [Runtime.InteropServices.Marshal]::PtrToStringUni(
                        [Runtime.InteropServices.Marshal]::ReadIntPtr($argv,$index * [IntPtr]::Size))
                })
            }
            finally { [void][PspktG24NativeProbeMethods]::LocalFree($argv) }
            $parsed.Count | Should -Be $tokens.Count
            for ($index = 0; $index -lt $tokens.Count; $index++) {
                $parsed[$index] | Should -BeExactly $tokens[$index]
            }
        }
    }

    Context 'G25 Live root-binder corpus and source encoding' {
        It 'builds the lab exact root-binder corpus for every token-bearing Live case' {
            $caseIds = @('PowerShell.Basic','PowerShell.DescendantCapacity','PowerShell.RetainedWriter',
                'PowerShell.StdoutOverflow','PowerShell.StderrOverflow','PowerShell.Cancellation',
                'PowerShell.Timeout','PowerShell.NonzeroExit','Control.CloseCalibration',
                'PowerShell.ParentLossEnabled','Control.ParentLossEnabled','Control.ParentLossDisabled')
            $directory = [string]$TestDrive
            $nonce = 'e' * 32
            $supportPath = [string](Join-Path $TestDrive 'fixture-support.dll')
            $supportSha = 'd' * 64
            $preparation = [pscustomobject]@{
                FixtureScript=[pscustomobject]@{Path=[string](Join-Path $TestDrive 'fixture.ps1');Sha256=('b' * 64)}
                ExpectedFixturePackage='NoPackage'
            }
            $pin = [pscustomobject]@{Path=[string](Join-Path $TestDrive 'pwsh.exe');Sha256=('a' * 64);Identity='1:00000000000000000000000000000001'}
            $images = @{'fixture-support.dll'=[pscustomobject]@{Path=$supportPath;Sha256=$supportSha}}
            $inputsType = $script:labType.Assembly.GetType(
                'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLab+LabCaseInputs',$true)
            $corpusCheck = $script:labType.GetMethod('RequireFixedRootTokens',[Reflection.BindingFlags]'NonPublic,Static')
            $corpusCheck | Should -Not -BeNullOrEmpty
            $failures = @(foreach ($caseId in $caseIds) {
                $kind = if ($caseId.StartsWith('Control.',[StringComparison]::Ordinal)) { 2 } else { 1 }
                $request = & $script:requestBuilderModule {
                    param($requestedId,$requestedKind,$preparationRecord,$hostPin,$runDirectory,$requestNonce,$imageSet)
                    New-PspktContainmentRequest $requestedId $requestedKind $preparationRecord $hostPin $runDirectory $requestNonce $imageSet
                } $caseId $kind $preparation $pin $directory $nonce $images
                $inputArguments = [object[]]::new(28)
                $inputArguments[0] = [string]$caseId
                $inputArguments[1] = $directory
                $inputArguments[2] = $nonce
                $inputArguments[20] = [string[]]@('fixture-support.dll')
                $inputArguments[21] = [string[]]@($supportSha)
                $inputs = $inputsType.GetConstructors()[0].Invoke($inputArguments)
                $checkArguments = [object[]]::new(3)
                $checkArguments[0] = $inputs
                $checkArguments[1] = [string[]]$request.ScriptArgumentTokens
                $checkArguments[2] = $supportPath
                try { [void]$corpusCheck.Invoke($null,$checkArguments) }
                catch { $caseId + ': ' + $_.Exception.GetBaseException().Message }
            })
            ($failures -join '; ') | Should -BeExactly ''
        }

        It 'keeps every PowerShell source of the candidate ASCII-only unless it carries a UTF-8 BOM' {
            $candidateRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
            $latin1 = [Text.Encoding]::GetEncoding(28591)
            $offenders = @(foreach ($file in @(Get-ChildItem -LiteralPath $candidateRoot -Recurse -File -Force |
                Where-Object { $_.Extension -in @('.ps1','.psm1','.psd1') })) {
                $bytes = [IO.File]::ReadAllBytes($file.FullName)
                $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
                if (-not $hasBom) {
                    $nonAscii = [regex]::Matches($latin1.GetString($bytes),'[\x80-\xFF]').Count
                    if ($nonAscii -gt 0) { $file.FullName.Substring($candidateRoot.Length + 1) + ' (' + $nonAscii + ')' }
                }
            })
            ($offenders -join '; ') | Should -BeExactly ''
        }
    }

    It 'rejects a changed retained shipping image before loading production or registering a resolver' {
        {
            $script:bindingType::LoadShippingPair(
                [byte[]]@(1),1,('0' * 64),
                'Rejected.Production, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null',
                '11111111-1111-1111-1111-111111111111',[string[]]@(),
                [byte[]]@(2),1,('0' * 64),
                'Rejected.Driver, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null',
                '22222222-2222-2222-2222-222222222222',[string[]]@())
        } | Should -Throw '*retained image digest differs*'
    }

    It 'binds the independently compiled shipping driver request parameter to its exact production dependency' {
        $driverType = $script:driverAssembly.GetType('Pspkt.Certification.ProcessContainment.Qualification.ShippingRunDriver',$true)
        $entry = $driverType.GetMethod('RunFixedShipping',[Reflection.BindingFlags]'Public,Static,DeclaredOnly')
        $parameters = $entry.GetParameters()
        $parameters.Count | Should -Be 3
        [object]::ReferenceEquals($parameters[1].ParameterType,$script:requestType) | Should -BeTrue
        [object]::ReferenceEquals($parameters[1].ParameterType.Assembly,$script:requestType.Assembly) | Should -BeTrue
        @($script:driverAssembly.GetTypes() | Where-Object {
            $_.FullName -ceq 'Pspkt.Certification.ProcessContainment.ContainedPowerShellRequest'
        }).Count | Should -Be 0
    }

    It 'rejects captured identity stimulus <ComponentId> through the production decision' -TestCases @(
        @{ComponentId='Mapping.ZeroMatchesReject';Expected='InvalidDataException'}
        @{ComponentId='Mapping.MultipleMatchesReject';Expected='InvalidDataException'}
        @{ComponentId='Mapping.TruncatedNameReject';Expected='InvalidDataException'}
        @{ComponentId='Mapping.QueryExhaustionReject';Expected='InvalidDataException'}
        @{ComponentId='Mapping.DeviceOpenErrorReject';Expected='Win32Exception|5'}
        @{ComponentId='Package.CapturedMismatchReject';Expected='InvalidDataException'}
    ) {
        param($ComponentId,$Expected)
        $records = $script:componentType::RunFixedComponent($ComponentId,[string]$TestDrive)
        $records.Count | Should -Be 1
        $records[0] | Should -BeExactly ('CapturedDecision|' + $ComponentId + '|' + $Expected)
    }

    It 'rejects omitted command token <ComponentId> through actual exact-command admission' -TestCases @(
        @{ComponentId='Command.MissingExecutableTokenReject'}
        @{ComponentId='Command.MissingNoProfileReject'}
    ) {
        param($ComponentId)
        $records = $script:componentType::RunFixedComponent($ComponentId,[string]$TestDrive)
        $records.Count | Should -Be 1
        $records[0] | Should -BeExactly ('CapturedDecision|' + $ComponentId + '|ArgumentException|command')
    }

    It 'rejects fixed request stimulus <ComponentId> at its intended constructor parameter' -TestCases @(
        @{ComponentId='Request.RequiredFieldsReject';Parameter='executablePath'}
        @{ComponentId='Request.HashCanonicalityReject';Parameter='expectedExecutableSha256'}
        @{ComponentId='Request.ExecutableLeafReject';Parameter='executablePath'}
        @{ComponentId='Request.ArgumentBoundsReject';Parameter='scriptArgumentTokens'}
        @{ComponentId='Request.TimeoutBoundsReject';Parameter='executionTimeoutMilliseconds'}
    ) {
        param($ComponentId,$Parameter)
        $records = $script:componentType::RunFixedComponent($ComponentId,[string]$TestDrive)
        $records.Count | Should -Be 1
        $records[0] | Should -BeExactly ('CapturedDecision|' + $ComponentId + '|ArgumentException|' + $Parameter)
    }

    It 'rejects a fifth cumulative job birth while accepting the active population boundary' {
        $records = $script:componentType::RunFixedComponent('Job.CumulativeGenerationCeiling',[string]$TestDrive)
        $records.Count | Should -Be 1
        $records[0] | Should -BeExactly 'CapturedDecision|Job.CumulativeGenerationCeiling|BoundaryAccepted|CumulativeRejected'
    }

    It 'preserves the first primary failure while cleanup incompleteness controls the outcome' {
        $records = $script:componentType::RunFixedComponent('Outcome.PrimaryAndCleanupIncomplete',[string]$TestDrive)
        $records.Count | Should -Be 1
        $records[0] | Should -BeExactly 'CapturedDecision|Outcome.PrimaryAndCleanupIncomplete|PrimaryPreserved|CleanupIncomplete|TimedOut|Succeeded'
    }

    It 'binds the pinned host request builder for <CaseId> without assigning the automatic Host variable' -TestCases @(
        @{CaseId='PowerShell.Basic';Kind=1;TokenCount=23}
        @{CaseId='Admission.ScriptPinMismatchReject';Kind=3;TokenCount=0}
    ) {
        param($CaseId,$Kind,$TokenCount)
        $scriptPath=[string](Join-Path $TestDrive 'fixture.ps1')
        $executablePath=[string](Join-Path ([IO.Path]::GetPathRoot([string]$TestDrive)) 'pwsh.exe')
        $identity='1:00000000000000000000000000000001'
        $preparation=[pscustomobject]@{
            FixtureScript=[pscustomobject]@{Path=$scriptPath;Sha256=('b'*64)}
            ExpectedFixturePackage='NoPackage'
            ShippingStimuli=@([pscustomobject]@{
                CaseId='Admission.ScriptPinMismatchReject';ScriptPath=$scriptPath
                ScriptSha256=('c'*64);ExecutableIdentity=$identity
            })
        }
        $pin=[pscustomobject]@{Path=$executablePath;Sha256=('a'*64);Identity=$identity}
        $images=@{'fixture-support.dll'=[pscustomobject]@{
            Path=[string](Join-Path $TestDrive 'fixture-support.dll');Sha256=('d'*64)
        }}
        $request=& $script:requestBuilderModule {
            param($caseId,$kind,$preparation,$pin,$directory,$images)
            New-PspktContainmentRequest $caseId $kind $preparation $pin $directory ('e'*32) $images
        } $CaseId $Kind $preparation $pin ([string]$TestDrive) $images
        $request.ExecutablePath | Should -BeExactly $executablePath
        $request.ExpectedExecutableIdentity | Should -BeExactly $identity
        $request.ScriptArgumentTokens.Count | Should -Be $TokenCount
        $request.ExpectedScriptSha256 | Should -BeExactly $(if($Kind -eq 3){'c'*64}else{'b'*64})
    }

    It 'accepts the actual pure package rejection oracle without native calls' {
        { $script:labType::RequirePackageIdentityRejectedReturn(
            7,'PackageIdentityMismatch') } | Should -Not -Throw
    }

    It 'binds the actual shipping request to the compiled validator directly and after serialization <CaseId>' -TestCases @(
        @{CaseId='Admission.ReparseReject'}
        @{CaseId='Admission.ScriptPinMismatchReject'}
        @{CaseId='Admission.ExecutableFileIdMismatchReject'}
        @{CaseId='Admission.SingleOwnerGuard'}
    ) {
        param($CaseId)
        $directory=Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $hostDirectory=Join-Path $directory 'host'
        [void][IO.Directory]::CreateDirectory($hostDirectory)
        $hostPath=Join-Path $hostDirectory 'powershell.exe'
        [IO.File]::WriteAllText($hostPath,'Managed fixture only; never executed.')
        $fixture=Join-Path $directory 'Invoke-PspktContainedPowerShellFixture.ps1'
        [IO.File]::WriteAllText($fixture,'Managed fixture only; never executed.')
        $scriptSha=(Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
        $hostSha=(Get-FileHash -LiteralPath $hostPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $identity='1:00000000000000000000000000000001'
        $stimulusSha=$scriptSha
        $stimulusIdentity=$identity
        if ($CaseId -cin @('Admission.ScriptPinMismatchReject','Admission.SingleOwnerGuard')) {
            $stimulusSha=$(if ($scriptSha[0] -ceq '0') {'1'} else {'0'})+$scriptSha.Substring(1)
        }
        if ($CaseId -ceq 'Admission.ExecutableFileIdMismatchReject') {
            $stimulusIdentity='2:00000000000000000000000000000002'
        }
        if ($CaseId -ceq 'Admission.ReparseReject') {
            [void](New-Item -ItemType Junction -Path (Join-Path $directory 'reparse-host') -Target $hostDirectory)
        }
        $preparation=[pscustomobject]@{
            FixtureScript=[pscustomobject]@{Path=$fixture;Sha256=$scriptSha}
            ExpectedFixturePackage='NoPackage'
            ShippingStimuli=@([pscustomobject]@{
                CaseId=$CaseId;ScriptPath=$fixture;ScriptSha256=$stimulusSha;ExecutableIdentity=$stimulusIdentity
            })
        }
        $pin=[pscustomobject]@{Path=$hostPath;Sha256=$hostSha;Identity=$identity}
        $request=& $script:requestBuilderModule {
            param($caseId,$preparation,$pin,$directory)
            New-PspktContainmentRequest $caseId 3 $preparation $pin $directory ('e'*32) @{
                'fixture-support.dll'=[pscustomobject]@{Path=$pin.Path;Sha256=$pin.Sha256}
            }
        } $CaseId $preparation $pin $directory
        foreach ($name in @('ExecutablePath','ExpectedExecutableSha256','ExpectedExecutableIdentity',
            'ExpectedPackageFullName','ScriptPath','ExpectedScriptSha256','WorkingDirectory','ScratchParent')) {
            $request[$name].GetType() | Should -Be ([string])
        }
        $request.ScriptArgumentTokens.GetType() | Should -Be ([string[]])
        $request.ExecutionTimeoutMilliseconds | Should -BeGreaterThan 0
        $inputType=$script:labType.Assembly.GetType($script:labType.FullName+'+LabCaseInputs',$true)
        $constructor=$inputType.GetConstructors([Reflection.BindingFlags]'Public,NonPublic,Instance')[0]
        $parameters=$constructor.GetParameters()
        $strings=[string[]]::new($parameters.Length)
        for ($index=0;$index -lt $parameters.Length;$index++) {
            $strings[$index]='unused'
            switch ($parameters[$index].Name) {
                'caseId' { $strings[$index]=$CaseId }
                'runDirectory' { $strings[$index]=$directory }
                'hostExecutablePath' { $strings[$index]=$hostPath }
                'hostExecutableIdentity' { $strings[$index]=$identity }
                'hostExecutableSha256' { $strings[$index]=$hostSha }
                'expectedHostPackage' { $strings[$index]='NoPackage' }
                'expectedFixturePackage' { $strings[$index]='NoPackage' }
            }
        }
        $arguments=[object[]]::new($parameters.Length)
        [Array]::Copy($strings,0,$arguments,0,$parameters.Length)
        for ($index=0;$index -lt $parameters.Length;$index++) {
            if ($parameters[$index].ParameterType -eq [string[]]) { $arguments[$index]=[string[]]::new(0) }
            elseif ($parameters[$index].ParameterType -eq [long]) { $arguments[$index]=[long]0 }
        }
        $inputs=$constructor.Invoke($arguments)
        $method=$script:labType.GetMethod('RequireShippingStimulus',[Reflection.BindingFlags]'Static,NonPublic')
        $reader=$script:labType.GetMethod('ReadJsonObject',[Reflection.BindingFlags]'Static,NonPublic')
        $dictionary=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        foreach ($key in $request.Keys) { $dictionary.Add([string]$key,$request[$key]) }
        $jsonPath=Join-Path $directory 'request.v1.json'
        [void](& $script:terminalModule {
            param($path,$request)
            Write-PspktContainmentImmutableJson $path $request
        } $jsonPath $request)
        $readerArguments=[object[]]::new(1)
        $readerArguments[0]=[IO.File]::ReadAllBytes($jsonPath)
        $serialized=$reader.Invoke($null,$readerArguments)
        foreach ($candidate in @($dictionary,$serialized)) {
            $retained=[Collections.Generic.List[IO.FileStream]]::new()
            $invoke=[object[]]::new(3)
            $invoke[0]=$inputs;$invoke[1]=$candidate;$invoke[2]=$retained
            try { { [void]$method.Invoke($null,$invoke) } | Should -Not -Throw }
            finally { foreach ($stream in $retained) { $stream.Dispose() } }
        }
        if ($CaseId -ceq 'Admission.ReparseReject') {
            $dictionary['ScriptPath']=[string]([IO.Path]::Combine($directory,'reparse-fixture.ps1'))
            $retained=[Collections.Generic.List[IO.FileStream]]::new()
            $invoke=[object[]]::new(3)
            $invoke[0]=$inputs;$invoke[1]=$dictionary;$invoke[2]=$retained
            { [void]$method.Invoke($null,$invoke) } | Should -Throw '*Shipping.RequestInputShapeAmbiguous*'
            $dictionary['ScriptPath']=[string]$request.ScriptPath
            $dictionary['ExecutablePath']=[psobject]::AsPSObject([string]$request.ExecutablePath)
            { [void]$method.Invoke($null,$invoke) } | Should -Throw '*Result.InvalidStringProperty:ExecutablePath*'
            [IO.Directory]::Delete((Join-Path $directory 'reparse-host'),$false)
        }
    }

    It 'rejects the old reason or wrong outcome through the actual pure package oracle <Name>' -TestCases @(
        @{Name='old reason';Outcome=7;Reason='IdentityAdmissionFailed'}
        @{Name='wrong outcome';Outcome=0;Reason='PackageIdentityMismatch'}
    ) {
        param($Name,$Outcome,$Reason)
        { $script:labType::RequirePackageIdentityRejectedReturn(
            [int]$Outcome,[string]$Reason) } | Should -Throw
    }

    It 'captures held current-host and distinct helper file IDs without launching a process' {
        $helper = New-TestDriveCaptureHelper
        $facts = $script:labNativeType::CaptureCurrentHostPreparationFacts(
            $script:currentHostExecutable,$script:currentHostExecutableSha256,
            $helper.Path,$helper.Sha256)
        $facts.HostExecutablePath | Should -BeExactly $script:currentHostExecutable
        $facts.HostExecutableSha256 | Should -BeExactly $script:currentHostExecutableSha256
        $facts.HelperImagePath | Should -BeExactly $helper.Path
        $facts.HelperImageSha256 | Should -BeExactly $helper.Sha256
        $facts.HostExecutableIdentity | Should -Match '^[0-9]+:[0-9a-f]{32}$'
        $facts.HelperImageIdentity | Should -Match '^[0-9]+:[0-9a-f]{32}$'
        $facts.HelperImageIdentity | Should -Not -BeExactly $facts.HostExecutableIdentity
        [string]::IsNullOrEmpty($facts.ObservedCurrentHostPackageFullName) |
            Should -BeFalse
    }

    It 'rejects stale helper bytes but accepts the newly hashed held file without assuming a File ID change' {
        $helper = New-TestDriveCaptureHelper
        [void]$script:labNativeType::CaptureCurrentHostPreparationFacts(
            $script:currentHostExecutable,$script:currentHostExecutableSha256,
            $helper.Path,$helper.Sha256)
        [IO.File]::WriteAllBytes($helper.Path,[Text.UTF8Encoding]::new($false).GetBytes(
            'changed helper bytes: ' + [Guid]::NewGuid().ToString('N')))
        { $script:labNativeType::CaptureCurrentHostPreparationFacts(
            $script:currentHostExecutable,$script:currentHostExecutableSha256,
            $helper.Path,$helper.Sha256) } | Should -Throw '*ImageDigestMismatch*'
        $newSha = (Get-FileHash -LiteralPath $helper.Path -Algorithm SHA256).Hash.ToLowerInvariant()
        $facts = $script:labNativeType::CaptureCurrentHostPreparationFacts(
            $script:currentHostExecutable,$script:currentHostExecutableSha256,
            $helper.Path,$newSha)
        $facts.HelperImageSha256 | Should -BeExactly $newSha
        $facts.HelperImageIdentity | Should -Match '^[0-9]+:[0-9a-f]{32}$'
    }

    It 'rejects a wrong actual file digest for <Source>' -TestCases @(
        @{Source='host'}
        @{Source='helper'}
    ) {
        param($Source)
        $helper = New-TestDriveCaptureHelper
        $hostSha = $script:currentHostExecutableSha256
        $helperSha = $helper.Sha256
        if ($Source -ceq 'host') {
            $hostSha = $(if ($hostSha[0] -eq 'a') { 'b' } else { 'a' }) + $hostSha.Substring(1)
        } else {
            $helperSha = $(if ($helperSha[0] -eq 'a') { 'b' } else { 'a' }) + $helperSha.Substring(1)
        }
        { $script:labNativeType::CaptureCurrentHostPreparationFacts(
            $script:currentHostExecutable,$hostSha,$helper.Path,$helperSha) } |
            Should -Throw '*ImageDigestMismatch*'
    }

    It 'rejects a copied valid PowerShell image that is not this running host' {
        $helper = New-TestDriveCaptureHelper
        $otherDirectory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($otherDirectory)
        $otherHost = Join-Path $otherDirectory ([IO.Path]::GetFileName($script:currentHostExecutable))
        [IO.File]::Copy($script:currentHostExecutable,$otherHost)
        (Get-FileHash -LiteralPath $otherHost -Algorithm SHA256).Hash.ToLowerInvariant() |
            Should -BeExactly $script:currentHostExecutableSha256
        { $script:labNativeType::CaptureCurrentHostPreparationFacts(
            $otherHost,$script:currentHostExecutableSha256,$helper.Path,$helper.Sha256) } |
            Should -Throw '*Image*Mismatch*'
    }

    It 'rejects an owned helper path whose ancestor is a junction without following it' {
        $helper = New-TestDriveCaptureHelper
        $junction = Join-Path $TestDrive ('helper-junction-' + [Guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Junction -Path $junction `
            -Target ([IO.Path]::GetDirectoryName($helper.Path)))
        try {
            $throughJunction = Join-Path $junction 'conhost.exe'
            { $script:labNativeType::CaptureCurrentHostPreparationFacts(
                $script:currentHostExecutable,$script:currentHostExecutableSha256,
                $throughJunction,$helper.Sha256) } | Should -Throw '*Path.ReparseOrWrongLeaf*'
        }
        finally {
            $ownedRoot = [IO.Path]::GetFullPath([string]$TestDrive).TrimEnd('\') + '\'
            if (-not ([IO.Path]::GetFullPath($junction)).StartsWith(
                    $ownedRoot,[StringComparison]::OrdinalIgnoreCase) -or
                ([IO.File]::GetAttributes($junction) -band
                    [IO.FileAttributes]::ReparsePoint) -eq 0) {
                throw 'The owned helper junction cannot be retired as a nonrecursive link.'
            }
            [IO.Directory]::Delete($junction,$false)
        }
    }

    It 'admits actual evidence from all 20 pure component decisions without case IDs in the owned path' {
        $owned = Join-Path $TestDrive 'pure-evidence'
        [void][IO.Directory]::CreateDirectory($owned)
        $componentIds = @(& $script:routeModule {
            (Get-PspktContainmentCaseRoute 'Component' 'Request.RequiredFieldsReject').Order
        })
        $observed = 0
        foreach ($componentId in $componentIds) {
            $route = & $script:routeModule {
                param($id)
                Get-PspktContainmentCaseRoute 'Component' $id
            } $componentId
            if ($route.Kind -ne 4) { continue }
            $owned.Contains($componentId) | Should -BeFalse
            $records = [string[]]$script:componentType::RunFixedComponent($componentId,$owned)
            { $script:labType::RequirePureComponentEvidence($componentId,$records) } |
                Should -Not -Throw
            $observed++
        }
        $observed | Should -Be 20
    }

    It 'rejects raw, wrong-ID, later-token or multiple pure component evidence <Mutation>' -TestCases @(
        @{Mutation='old-raw-command'}
        @{Mutation='wrong-id'}
        @{Mutation='later-token'}
        @{Mutation='later-path'}
        @{Mutation='multiple'}
        @{Mutation='empty'}
    ) {
        param($Mutation)
        $owned = Join-Path $TestDrive 'pure-negative'
        [void][IO.Directory]::CreateDirectory($owned)
        $caseId = 'Request.RequiredFieldsReject'
        $records = [string[]]$script:componentType::RunFixedComponent($caseId,$owned)
        switch ($Mutation) {
            'old-raw-command' {
                $caseId='Command.LiteralQuoteBackslashCorpus'
                $structured = [string[]]$script:componentType::RunFixedComponent($caseId,$owned)
                $prefix='CapturedDecision|Command.LiteralQuoteBackslashCorpus|Serialized|'
                $records=[string[]]@($structured[0].Substring($prefix.Length))
            }
            'wrong-id' { $records=[string[]]@($records[0].Replace(
                'Request.RequiredFieldsReject','Request.HashCanonicalityReject')) }
            'later-token' {
                $records=[string[]]@(
                    'CapturedDecision|Request.HashCanonicalityReject|payload|Request.RequiredFieldsReject')
            }
            'later-path' {
                $records=[string[]]@(
                    'CapturedDecision|Request.HashCanonicalityReject|Serialized|' +
                    (Join-Path $owned $caseId))
            }
            'multiple' { $records=[string[]]@($records[0],$records[0]) }
            'empty' { $records=[string[]]@('') }
        }
        { $script:labType::RequirePureComponentEvidence($caseId,$records) } | Should -Throw
    }

    It 'reads actual formatted Basic and calibrated prior outcomes across a fresh lab without RunLive <Edition>' -TestCases @(
        @{Edition='Desktop'}
        @{Edition='Core'}
    ) {
        param($Edition)
        $basic = New-TestDrivePriorOutcome -Edition $Edition -CaseId 'PowerShell.Basic'
        $basic.Outcome.PrerequisiteRecord | Should -BeExactly $basic.PrerequisiteRecord
        $basic.Outcome.HostExecutableSha256 | Should -BeExactly ('a'*64)
        foreach ($learnedStatus in @([uint32]0,[uint32]37)) {
            $calibration = New-TestDrivePriorOutcome -Edition $Edition `
                -CaseId 'Control.CloseCalibration' -KocStatus $learnedStatus
            $observed = Invoke-TestDrivePriorEvidence -CaseId 'Control.ParentLossEnabled' `
                -Edition $Edition `
                -Basic ([pscustomobject]@{OutcomePath=$basic.Path;OutcomeSha256=$basic.Sha256}) `
                -Calibration ([pscustomobject]@{
                    OutcomePath=$calibration.Path;OutcomeSha256=$calibration.Sha256
                })
            $observed | Should -Be $learnedStatus
        }
        $timeout = Invoke-TestDrivePriorEvidence -CaseId 'PowerShell.Timeout' `
            -Edition $Edition `
            -Basic ([pscustomobject]@{OutcomePath=$basic.Path;OutcomeSha256=$basic.Sha256})
        $timeout | Should -BeNullOrEmpty
    }

    It 'retains genuinely null optional pairs through the actual controller bridge for <CaseId>' -TestCases @(
        @{CaseId='PowerShell.Basic'}
        @{CaseId='Request.RequiredFieldsReject'}
    ) {
        param($CaseId)
        $actual = Invoke-TestDrivePriorEvidence -CaseId $CaseId -Edition Desktop
        $actual | Should -BeNullOrEmpty
    }

    It 'passes calibration alone as an exact unsigned status through the shared bridge <Status>' -TestCases @(
        @{Status=[uint32]0}
        @{Status=[uint32]37}
    ) {
        param($Status)
        $calibration = New-TestDrivePriorOutcome -Edition Desktop `
            -CaseId 'Control.CloseCalibration' -KocStatus $Status
        $actual = Invoke-TestDrivePriorEvidence -CaseId 'Control.ParentLossDisabled' `
            -Edition Desktop -Calibration ([pscustomobject]@{
                OutcomePath=$calibration.Path;OutcomeSha256=$calibration.Sha256
            })
        $actual | Should -Be $Status
    }

    It 'accepts parsed JSON pair strings without changing absent calibration to an empty string' {
        $basic = New-TestDrivePriorOutcome -Edition Desktop -CaseId 'PowerShell.Basic'
        $json = ConvertTo-Json -InputObject ([pscustomobject]@{
            OutcomePath=$basic.Path;OutcomeSha256=$basic.Sha256
        }) -Compress
        $parsed = ConvertFrom-Json -InputObject $json
        $actual = Invoke-TestDrivePriorEvidence -CaseId 'PowerShell.Timeout' `
            -Edition Desktop -Basic $parsed
        $actual | Should -BeNullOrEmpty
    }

    It 'rejects a one-sided selected <Pair> through the actual shared bridge' -TestCases @(
        @{Pair='Basic'}
        @{Pair='Calibration'}
    ) {
        param($Pair)
        $calibration = $null
        $basic = $null
        if ($Pair -ceq 'Basic') {
            $basic = [pscustomobject]@{OutcomePath=$null;OutcomeSha256=('a'*64)}
        } else {
            $calibration = [pscustomobject]@{OutcomePath=$null;OutcomeSha256=('a'*64)}
        }
        $caseId = if ($Pair -ceq 'Basic') { 'PowerShell.Timeout' } else {
            'Control.ParentLossEnabled'
        }
        { Invoke-TestDrivePriorEvidence -CaseId $caseId -Edition Desktop `
            -Basic $basic -Calibration $calibration } | Should -Throw
    }

    It 'constructs real <Caller> inputs from the production argument span with <Wrapper> strings' -TestCases @(
        @{Caller='Preflight';ArgumentCount=16;Wrapper='Pipeline'}
        @{Caller='Component';ArgumentCount=28;Wrapper='Pipeline'}
        @{Caller='Preflight';ArgumentCount=16;Wrapper='ExplicitPSObject'}
        @{Caller='Component';ArgumentCount=28;Wrapper='ExplicitPSObject'}
    ) {
        param($Caller,$ArgumentCount,$Wrapper)
        $span=Get-TestDriveConstructorSourceSpan $ArgumentCount
        $labAssembly=$script:labType.Assembly
        $OwnedRunDirectory=[string](Join-Path $TestDrive 'constructor-inputs')
        $RequestedCaseId=[string]'Request.RequiredFieldsReject'
        $nonce=Write-Output ('e'*32)
        $hostScript=[pscustomobject]@{Path='C:\fixture\host.ps1';Sha256=('a'*64)}
        $preparation=[pscustomobject]@{
            HostExecutable=[pscustomobject]@{Path='C:\fixture\powershell.exe';Identity='host-identity'
                Sha256=('b'*64);PackageFullName='NoPackage'}
            Helper=[pscustomobject]@{Identity='helper-identity';Sha256=('c'*64)}
            ExpectedFixturePackage='NoPackage'
        }
        $environment=[pscustomobject]@{Block="A=B`0`0";Names=[string[]]@('A');Values=[string[]]@('B')}
        $images=@{
            'fixture-support.dll'=[pscustomobject]@{Path='C:\fixture\support.dll';Sha256=('d'*64)}
            'component.dll'=[pscustomobject]@{Sha256=('f'*64)}
        }
        $instructionPath=Join-Path $TestDrive 'instruction.v1.json'
        $instructionSha=Write-Output ('a'*64)
        $ApprovalSha=[string]('b'*64)
        $ManifestSha=[string]('c'*64)
        $policy=Write-Output 'constructor-policy'
        if($Wrapper -ceq 'ExplicitPSObject'){
            $nonce=[psobject]::AsPSObject(('e'*32))
            $instructionPath=[psobject]::AsPSObject($instructionPath)
            $instructionSha=[psobject]::AsPSObject(('a'*64))
            $policy=[psobject]::AsPSObject('constructor-policy')
        }
        $route=[pscustomobject]@{ImageNames=[string[]]@('component.dll')}
        $ledger=[pscustomobject]@{PriorCharges=[string[]]@('prior')}
        $deadline=[long]9876543210
        $basicOutcomePath=$null
        $basicOutcomeSha256=$null
        $calibrationOutcomePath=$null
        $calibrationOutcomeSha256=$null
        $capture=@{Inputs=$null}
        & ([scriptblock]::Create($span.Construction+"`r`n"+'$capture.Inputs=$inputs'))
        $observed=$capture.Inputs
        $observed.RunDirectory|Should -BeExactly $OwnedRunDirectory
        $observed.Nonce|Should -BeExactly ('e'*32)
        $observed.ExpectedPolicy|Should -BeExactly 'constructor-policy'
        $observed.ExpectedEnvironmentNames.GetType()|Should -Be ([string[]])
        ($observed.ExpectedEnvironmentValues -join ',')|Should -BeExactly 'B'
        if($Caller -ceq 'Component'){
            $observed.CaseId|Should -BeExactly $RequestedCaseId
            $observed.InstructionPath|Should -BeExactly $instructionPath
            $observed.ComponentDeadlineQpc.GetType()|Should -Be ([long])
            $observed.ComponentDeadlineQpc|Should -Be $deadline
            ($observed.ImageNames -join ',')|Should -BeExactly 'component.dll'
            ($null -eq $observed.BasicOutcomePath)|Should -BeTrue
            ($null -eq $observed.BasicOutcomeSha256)|Should -BeTrue
            ($null -eq $observed.CalibrationOutcomePath)|Should -BeTrue
            ($null -eq $observed.CalibrationOutcomeSha256)|Should -BeTrue
        }
    }

    It 'keeps the laboratory live input contract at 28 arguments with four prior receipt pins' {
        $inputsType = $script:labType.Assembly.GetType(
            'Pspkt.Certification.ProcessContainment.Qualification.ContainmentQualificationLab+LabCaseInputs',$true)
        $parameters = $inputsType.GetConstructors()[0].GetParameters()
        $parameters.Count | Should -Be 28
        (@($parameters[24..27] | ForEach-Object Name) -join ',') |
            Should -BeExactly 'basicOutcomePath,basicOutcomeSha256,calibrationOutcomePath,calibrationOutcomeSha256'
    }

    It 'validates a supplied prior pair on a pure component without treating it as prerequisite credit' {
        $basic = New-TestDrivePriorOutcome -Edition Desktop -CaseId 'PowerShell.Basic'
        $observed = Invoke-TestDrivePriorEvidence -CaseId 'Request.RequiredFieldsReject' `
            -Edition Desktop `
            -Basic ([pscustomobject]@{OutcomePath=$basic.Path;OutcomeSha256=$basic.Sha256})
        $observed | Should -BeNullOrEmpty
        { Invoke-TestDrivePriorEvidence -CaseId 'Request.RequiredFieldsReject' `
            -Edition Desktop -Basic ([pscustomobject]@{
                OutcomePath=$basic.Path;OutcomeSha256=$null
            }) } | Should -Throw
    }

    It 'rejects reserved learned KOC statuses without excluding zero <Status>' -TestCases @(
        @{Status=[uint32]::Parse('E0530001',
            [Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture)}
        @{Status=[uint32]::Parse('E0530005',
            [Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture)}
    ) {
        param($Status)
        { $script:labType::FormatPrerequisiteRecord(
            'Control.CloseCalibration','ControlSourceOnly',('a'*64),
            $false,[uint32]$Status) } | Should -Throw
    }

    It 'rejects changed or missing actual prior outcome evidence <Mutation>' -TestCases @(
        @{Mutation='missing-basic'}
        @{Mutation='missing-calibration'}
        @{Mutation='incomplete-pair'}
        @{Mutation='wrong-source'}
        @{Mutation='wrong-approval'}
        @{Mutation='wrong-host'}
        @{Mutation='wrong-edition'}
        @{Mutation='wrong-case'}
        @{Mutation='failed-status'}
        @{Mutation='incomplete-cleanup'}
        @{Mutation='raw-hash'}
        @{Mutation='grammar'}
    ) {
        param($Mutation)
        $basic = $null
        $calibration = $null
        if ($Mutation -cnotin @('missing-basic','missing-calibration','incomplete-pair')) {
            $priorArgs = @{
                Edition='Desktop';CaseId='PowerShell.Basic'
            }
            switch ($Mutation) {
                'wrong-source' { $priorArgs.SourceManifestSha256='f'*64 }
                'wrong-approval' { $priorArgs.SourceReviewApprovalSha256='f'*64 }
                'wrong-host' { $priorArgs.HostExecutableSha256='f'*64 }
                'wrong-edition' { $priorArgs.Edition='Core' }
                'wrong-case' { $priorArgs.CaseId='Control.CloseCalibration' }
                'failed-status' { $priorArgs.PrimaryFailure='captured failure' }
                'incomplete-cleanup' { $priorArgs.IncompleteCleanup=$true }
                'grammar' { $priorArgs.RecordSuffix='|extra' }
            }
            $basic = New-TestDrivePriorOutcome @priorArgs
        }
        $caseId = if ($Mutation -ceq 'missing-calibration') {
            'Control.ParentLossEnabled'
        } else { 'PowerShell.Timeout' }
        $path = if ($null -ne $basic) { $basic.Path } else { $null }
        $digest = if ($null -ne $basic) { $basic.Sha256 } else { $null }
        if ($Mutation -ceq 'raw-hash') { $digest='f'*64 }
        if ($Mutation -ceq 'incomplete-pair') { $digest='a'*64 }
        $basicPair = if ($null -eq $path -and $null -eq $digest) { $null } else {
            [pscustomobject]@{OutcomePath=$path;OutcomeSha256=$digest}
        }
        { Invoke-TestDrivePriorEvidence -CaseId $caseId -Edition Desktop `
            -Basic $basicPair } | Should -Throw
    }

    It 'preserves failed cleanup and null prerequisite on an unrelated actual terminal outcome' {
        $unrelated = [pscustomobject]@{
            CaseId='PowerShell.NonzeroExit'
            Classification='ProductionRun'
            HostExecutableSha256=('a'*64)
            PrerequisiteRecord=$null
        }
        $terminal = & $script:terminalModule {
            param($case)
            New-PspktContainmentTerminalOutcome -Edition Desktop -Mode Live `
                -CaseId 'PowerShell.NonzeroExit' -SourceManifestSha256 ('b'*64) `
                -SourceReviewApprovalSha256 ('c'*64) -PreparationRecordSha256 ('d'*64) `
                -LedgerChargeSha256 ('e'*64) -HostExecutableSha256 ('a'*64) `
                -PrerequisiteEvidence ([pscustomobject]@{Basic=$null;Calibration=$null}) `
                -PreflightResult ([pscustomobject]@{CleanupComplete=$false}) `
                -Admission $null -CaseResult $case -PrimaryFailure 'held cleanup failed' `
                -DesktopExecutableSha256 ('a'*64)
        } $unrelated
        $path = Join-Path $TestDrive 'failed-unrelated-terminal.json'
        [void](& $script:terminalModule {
            param($destination,$record)
            Write-PspktContainmentImmutableJson $destination $record
        } $path $terminal)
        $published = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $published.Status | Should -BeExactly 'Failed'
        $published.CleanupComplete | Should -BeFalse
        $published.PrerequisiteRecord | Should -BeNullOrEmpty
        $published.HostExecutableSha256 | Should -BeExactly ('a'*64)
    }

    It 'routes all 46 actual controller live and component IDs through the compiled lab image oracle' {
        $liveOrder = @(& $script:routeModule {
            (Get-PspktContainmentCaseRoute 'Live' 'PowerShell.Basic').Order
        })
        $componentOrder = @(& $script:routeModule {
            (Get-PspktContainmentCaseRoute 'Component' 'Request.RequiredFieldsReject').Order
        })
        $liveOrder.Count | Should -Be 14
        $componentOrder.Count | Should -Be 32
        foreach ($mode in @('Live','Component')) {
            $ids = if ($mode -ceq 'Live') { $liveOrder } else { $componentOrder }
            foreach ($caseId in $ids) {
                $route = & $script:routeModule {
                    param($selectedMode,$selectedCase)
                    Get-PspktContainmentCaseRoute $selectedMode $selectedCase
                } $mode $caseId
                { $script:labType::RequirePermitImageBinding([int]$route.Kind,
                    [string]$route.Role,[string]$caseId,[string[]]$route.ImageNames) } |
                    Should -Not -Throw
            }
        }
    }

    It 'keeps each edition and mode prefix compatible with the compiled laboratory charge oracle' {
        $sequence = & $script:routeModule { Get-PspktContainmentNativeSequence }
        for ($position = 2; $position -lt $sequence.Count; $position++) {
            $current = $sequence[$position]
            $prior = [string[]]@($sequence[0..($position-1)] | Where-Object {
                $_.Edition -ceq $current.Edition -and $_.Mode -ceq $current.Mode
            } | ForEach-Object CaseId)
            $order = [string[]](& $script:routeModule {
                param($mode,$caseId)
                (Get-PspktContainmentCaseRoute $mode $caseId).Order
            } $current.Mode $current.CaseId)
            $script:labType::RequireNextLedgerCharge($order,$prior,$current.CaseId,$order.Length) |
                Should -BeExactly $current.CaseId
        }
        $component = [string[]](& $script:routeModule {
            (Get-PspktContainmentCaseRoute 'Component' 'Request.RequiredFieldsReject').Order
        })
        { $script:labType::RequireNextLedgerCharge($component,$component,$component[0],32) } |
            Should -Throw
    }

    It 'rejects a wrong control image order or kind and role at the actual lab permit oracle <Name>' -TestCases @(
        @{Name='reversed control order';Kind=2;Role='ControlHost';CaseId='Control.SetupFailure'
            Images=@('fixture-support.dll','control-fixture.dll')}
        @{Name='wrong live kind';Kind=1;Role='ProductionHost';CaseId='Control.SetupFailure'
            Images=@('fixture-support.dll','production.dll')}
        @{Name='wrong component role';Kind=4;Role='LabComponent';CaseId='Request.RequiredFieldsReject'
            Images=@('component.dll')}
    ) {
        param($Name,$Kind,$Role,$CaseId,$Images)
        { $script:labType::RequirePermitImageBinding([int]$Kind,[string]$Role,
            [string]$CaseId,[string[]]$Images) } | Should -Throw
    }

    It 'admits actual <Actor> module facts with genuine absent overrides for <Edition>' -TestCases @(
        @{Actor='SourceDerived';Edition='Desktop'}
        @{Actor='SourceDerived';Edition='Core'}
        @{Actor='PreparationAdmission';Edition='Desktop'}
        @{Actor='PreparationAdmission';Edition='Core'}
    ) {
        param($Actor,$Edition)
        $fixture = New-TestDriveModuleAdmission -Edition $Edition
        $fixture.EnvironmentBlock.EndsWith("`0`0",[StringComparison]::Ordinal) | Should -BeTrue
        $fixture.EnvironmentBlock.Contains('PSModulePath=') | Should -BeFalse
        if ($Actor -ceq 'SourceDerived') {
            { Invoke-TestDriveModuleActor $fixture $Actor } | Should -Not -Throw
            $fixture.Preparation.ExpectedChildModulePath |
                Should -BeExactly $fixture.ExpectedModulePath
        } else {
            $admission = Invoke-TestDriveModuleActor $fixture $Actor
            $admission.ExpectedModulePath | Should -BeExactly $fixture.ExpectedModulePath
            $admission.Classification | Should -BeExactly 'PreparationAdmissionDecisionObserved'
            $admission.NativeQualificationEligible | Should -BeFalse
            $admission.UserRegistry.RawValue | Should -BeNullOrEmpty
            $admission.UserConfiguration.OverrideValue | Should -BeNullOrEmpty
            $admission.SystemConfiguration.OverrideValue | Should -BeNullOrEmpty
        }
    }

    It 'rejects present empty overrides or incomplete captures in actual <Actor> <Mutation>' -TestCases @(
        @{Actor='SourceDerived';Mutation='user-empty'}
        @{Actor='PreparationAdmission';Mutation='user-empty'}
        @{Actor='SourceDerived';Mutation='user-config-empty'}
        @{Actor='PreparationAdmission';Mutation='user-config-empty'}
        @{Actor='SourceDerived';Mutation='system-config-empty'}
        @{Actor='PreparationAdmission';Mutation='system-config-empty'}
        @{Actor='SourceDerived';Mutation='incomplete-registry'}
        @{Actor='PreparationAdmission';Mutation='incomplete-registry'}
        @{Actor='SourceDerived';Mutation='incomplete-configuration'}
        @{Actor='PreparationAdmission';Mutation='incomplete-configuration'}
    ) {
        param($Actor,$Mutation)
        $fixture = New-TestDriveModuleAdmission -Edition Desktop -Mutation $Mutation
        { Invoke-TestDriveModuleActor $fixture $Actor } | Should -Throw
    }

    It 'rejects an explicit incoming PSModulePath in the actual preparation admission <Mutation>' -TestCases @(
        @{Mutation='incoming-empty'}
        @{Mutation='incoming-value'}
    ) {
        param($Mutation)
        $fixture = New-TestDriveModuleAdmission -Edition Desktop -Mutation $Mutation
        { Invoke-TestDriveModuleActor $fixture 'PreparationAdmission' } | Should -Throw
    }

    It 'models startup module roots through the actual bridge <Edition> <Mutation>' -TestCases @(
        @{Edition='Core';Mutation='core-one-root';Failure=$null}
        @{Edition='Desktop';Mutation='desktop-one-root';Failure='Module.DesktopMachineRootsUnsupported'}
        @{Edition='Core';Mutation='core-syswow64';Failure='Module.CorePsHomeUnsupported'}
        @{Edition='Core';Mutation='core-dedup';Failure='Module.CoreDedupUnsupported'}
        @{Edition='Core';Mutation='undeclared-expansion';Failure='Module.MachineExpansionUnsupported'}
        @{Edition='Core';Mutation='machine-anchor';Failure='Module.MachineRootsUnsupported'}
    ) {
        param($Edition,$Mutation,$Failure)
        $fixture = New-TestDriveModuleAdmission -Edition $Edition -Mutation $Mutation
        if ($null -eq $Failure) {
            $accepted = Invoke-TestDriveModuleActor $fixture 'PreparationAdmission'
            $accepted.ExpectedModulePath | Should -BeExactly $fixture.ExpectedModulePath
            $accepted.ExpectedModulePath | Should -Match 'Modules;;'
        } else {
            { Invoke-TestDriveModuleActor $fixture 'PreparationAdmission' } |
                Should -Throw ('*'+$Failure+'*')
        }
    }

    It 'admits the recorded six-scope preflight shape through the actual adapter and admission for <Edition>' -TestCases @(
        @{Edition='Desktop'}
        @{Edition='Core'}
    ) {
        param($Edition)
        $fixture=New-TestDriveModuleAdmission -Edition $Edition
        $fixture.Scopes=[string[]]@('Undefined','Undefined','Bypass','Undefined','Bypass','Bypass')
        $admission=Invoke-TestDriveModuleActor $fixture 'ObservedPolicyAdmission'
        $admission.ChildPolicyScopes.Count | Should -Be 5
        ($admission.ChildPolicyScopes -join ',') |
            Should -BeExactly 'Undefined,Undefined,Bypass,Undefined,Bypass'
        $admission.EffectiveChildPolicy | Should -BeExactly 'Bypass'
        $admission.ChildProcessPolicyPreference | Should -BeExactly 'Bypass'
        $admission.ExpectedModulePath | Should -BeExactly $fixture.ExpectedModulePath
        $admission.NativeQualificationEligible | Should -BeFalse
    }

    It 'keeps the actual admission guard closed to an unadapted six-scope child observation' {
        $fixture=New-TestDriveModuleAdmission -Edition Desktop
        $fixture.Scopes=[string[]]@('Undefined','Undefined','Bypass','Undefined','Bypass','Bypass')
        $failure=$null
        try { [void](Invoke-TestDriveModuleActor $fixture 'PreparationAdmission') }
        catch { $failure=$_.Exception.GetBaseException() }
        $failure | Should -Not -BeNullOrEmpty
        $failure.Message | Should -BeExactly `
            'A retained laboratory assembly and all five child policy scopes are required.'
    }

    It 'rejects a malformed observed policy inventory through the real adapter <Mutation>' -TestCases @(
        @{Mutation='five-values'}
        @{Mutation='seven-values'}
        @{Mutation='effective-mismatch'}
        @{Mutation='null-entry'}
        @{Mutation='missing-effective'}
    ) {
        param($Mutation)
        $scopes=[string[]]@('Undefined','Undefined','Bypass','Undefined','Bypass','Bypass')
        $effective='Bypass'
        $adapterScopes=$scopes
        switch ($Mutation) {
            'five-values' { $scopes=[string[]]$scopes[0..4] }
            'seven-values' { $scopes=[string[]]@($scopes+'Bypass') }
            'effective-mismatch' { $scopes[5]='Restricted' }
            'null-entry' {
                $nullScopes=[object[]]::new($scopes.Length)
                for ($scopeIndex=0;$scopeIndex -lt $scopes.Length;$scopeIndex++) {
                    $nullScopes[$scopeIndex]=$scopes[$scopeIndex]
                }
                $nullScopes[3]=$null
                $adapterScopes=$nullScopes
            }
            'missing-effective' { $effective=$null }
        }
        if ($Mutation -cne 'null-entry') { $adapterScopes=$scopes }
        $failure=$null
        if ($Mutation -ceq 'null-entry') {
            $adapterScopes.GetType() | Should -Be ([object[]])
            [object]::ReferenceEquals($adapterScopes[3],$null) | Should -BeTrue
            $adapterScopes.Length | Should -Be 6
        }
        try {
            [void](& $script:moduleAdmissionScope {
                param($observedScopes,$observedEffective)
                Get-PspktContainmentObservedChildPolicyScopes `
                    -ObservedPolicyScopes $observedScopes `
                    -ObservedEffectivePolicy $observedEffective
            } $adapterScopes $effective)
        }
        catch { $failure=$_.Exception.GetBaseException() }
        $failure | Should -Not -BeNullOrEmpty
        $failure.Message | Should -BeExactly 'Policy.ObservedScopeInventoryMismatch'
    }

    It 'routes each required orchestrator admission caller through the observed-policy adapter' {
        $requiredOrchestrators=@(
            'Invoke-PspktContainmentQualificationOrchestration',
            'Invoke-PspktContainmentG18QualificationOrchestration',
            'Invoke-PspktContainmentG19QualificationOrchestration',
            'Invoke-PspktContainmentG20QualificationOrchestration',
            'Invoke-PspktContainmentG21QualificationOrchestration',
            'Invoke-PspktContainmentG22QualificationOrchestration',
            'Invoke-PspktContainmentG23QualificationOrchestration',
            'Invoke-PspktContainmentG24QualificationOrchestration',
            'Invoke-PspktContainmentG25QualificationOrchestration'
        )
        $observedCalls=[Collections.Generic.List[object]]::new()
        foreach ($name in $requiredOrchestrators) {
            $owners=@($script:policyAdmissionControllerAst.EndBlock.Statements | Where-Object {
                $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and
                $_.Name -ceq $name
            })
            $owners.Count | Should -Be 1
            $calls=@($owners[0].FindAll({
                param($node)
                $node -is [Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -ceq 'Invoke-PspktContainmentPreparationAdmission'
            },$true))
            $calls.Count | Should -Be 3
            foreach ($call in $calls) {
                $owner=$call.Parent
                while ($null -ne $owner -and
                    $owner -isnot [Management.Automation.Language.FunctionDefinitionAst]) {
                    $owner=$owner.Parent
                }
                [object]::ReferenceEquals($owner,$owners[0]) | Should -BeTrue
                $observedCalls.Add($call)
            }
        }
        $observedCalls.Count | Should -Be $script:policyAdmissionCallSites.Count
        foreach ($call in $script:policyAdmissionCallSites) {
            $scopeIndex=-1
            for ($index=0;$index -lt $call.CommandElements.Count;$index++) {
                $element=$call.CommandElements[$index]
                if ($element -is [System.Management.Automation.Language.CommandParameterAst] -and
                    $element.ParameterName -ceq 'ChildPolicyScopes') {
                    $scopeIndex=$index+1
                    break
                }
            }
            $scopeIndex | Should -BeGreaterThan 0
            $adapters=@($call.CommandElements[$scopeIndex].FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -ceq 'Get-PspktContainmentObservedChildPolicyScopes'
            },$true))
            $adapters.Count | Should -Be 1
            $parameters=@($adapters[0].CommandElements | Where-Object {
                $_ -is [System.Management.Automation.Language.CommandParameterAst]
            } | ForEach-Object ParameterName)
            $parameters.Count | Should -Be 2
            $parameters | Should -Contain 'ObservedPolicyScopes'
            $parameters | Should -Contain 'ObservedEffectivePolicy'
        }
    }

    It 'normalizes a non-null wrapped scalar through the actual twenty-argument module bridge' {
        $fixture = New-TestDriveModuleAdmission -Edition Desktop
        $documents = [Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        $windows = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
        $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
        $inputs = [object[]]::new(20)
        $inputs[0]=$false;$inputs[1]=$true;$inputs[2]=$null
        $inputs[3]=$true;$inputs[4]=$fixture.Scenario.MachineRaw
        $inputs[5]=$true;$inputs[6]=$null;$inputs[7]=$true;$inputs[8]=$null
        $inputs[9]=$true;$inputs[10]=$null
        $inputs[11]=[psobject]::AsPSObject($documents)
        $inputs[12]=$programFiles
        $inputs[13]=[IO.Path]::GetPathRoot($windows).Substring(0,2)
        $inputs[14]=$windows;$inputs[15]=$windows;$inputs[16]=$programData
        $inputs[17]=$fixture.DesktopExecutable;$inputs[18]=$null
        $inputs[19]=[psobject]::AsPSObject($fixture.ExpectedModulePath)
        $expected = & $script:moduleAdmissionScope {
            param($type,$values)
            Invoke-PspktContainmentSupportedModuleInputs -LabType $type -InputValues $values
        } $script:labType $inputs
        $expected | Should -BeExactly $fixture.ExpectedModulePath
    }

    It 'accepts a synthetic preserved Desktop or source-derived Core startup receipt through the public oracle <Edition> <Mutation>' -TestCases @(
        @{Edition='Desktop';Mutation='none'}
        @{Edition='Core';Mutation='none'}
        @{Edition='Desktop';Mutation='engine-name-case'}
    ) {
        param($Edition,$Mutation)
        $fixture = New-TestDriveConfigurationReceipt $Edition $Mutation
        $fixture.Names.Count | Should -Be $(if ($Edition -ceq 'Core') { 13 } else { 12 })
        $fixture.Bytes.Length | Should -BeLessOrEqual 4096
        Invoke-TestDriveConfigurationReceipt $fixture | Should -BeExactly $fixture.Executable
    }

    It 'rejects a changed synthetic startup receipt at the actual public oracle <Mutation>' -TestCases @(
        @{Edition='Core';Mutation='core-old-twelve';Failure='Configuration.EnvironmentCount'}
        @{Edition='Desktop';Mutation='old-eleven-expected';Failure='Configuration.EnvironmentCount'}
        @{Edition='Desktop';Mutation='expected-reordered';Failure='Configuration.EnvironmentMissingName'}
        @{Edition='Desktop';Mutation='expected-duplicate';Failure='Configuration.EnvironmentDuplicateName'}
        @{Edition='Desktop';Mutation='expected-missing-pathext';Failure='Configuration.EnvironmentMissingName'}
        @{Edition='Desktop';Mutation='missing-pathext';Failure='Configuration.EnvironmentCount'}
        @{Edition='Desktop';Mutation='unknown-key';Failure='Configuration.EnvironmentUnknownName'}
        @{Edition='Desktop';Mutation='thirteenth-key';Failure='Configuration.EnvironmentCount'}
        @{Edition='Desktop';Mutation='duplicate-case';Failure='Configuration.EnvironmentDuplicateName'}
        @{Edition='Desktop';Mutation='raw-key-case';Failure='Configuration.EnvironmentUnknownName'}
        @{Edition='Desktop';Mutation='temp-value';Failure='Configuration.EnvironmentValueMismatch:TEMP'}
        @{Edition='Desktop';Mutation='pathext-lower';Failure='Configuration.EnvironmentValueMismatch:PATHEXT'}
        @{Edition='Desktop';Mutation='pathext-leading-separator';Failure='Configuration.EnvironmentValueMismatch:PATHEXT'}
        @{Edition='Desktop';Mutation='pathext-extra-extension';Failure='Configuration.EnvironmentValueMismatch:PATHEXT'}
        @{Edition='Desktop';Mutation='desktop-registry-case';Failure='Configuration.EnvironmentValueMismatch:PSModulePath'}
        @{Edition='Core';Mutation='core-no-empty';Failure='Configuration.EnvironmentValueMismatch:PSModulePath'}
        @{Edition='Core';Mutation='core-two-empty';Failure='Configuration.EnvironmentValueMismatch:PSModulePath'}
        @{Edition='Core';Mutation='core-empty-position';Failure='Configuration.EnvironmentValueMismatch:PSModulePath'}
        @{Edition='Core';Mutation='core-home-case';Failure='Configuration.EnvironmentValueMismatch:PSModulePath'}
        @{Edition='Desktop';Mutation='writer-order';Failure='Configuration.EnvironmentWriterOrder'}
        @{Edition='Desktop';Mutation='raw-argv-value';Failure='Configuration.RawArgvMismatch'}
        @{Edition='Desktop';Mutation='raw-argv-count';Failure='Configuration.RawArgvCountMismatch'}
        @{Edition='Desktop';Mutation='generation-pid';Failure='Configuration.GenerationMismatch'}
        @{Edition='Desktop';Mutation='generation-creation';Failure='Configuration.GenerationMismatch'}
        @{Edition='Desktop';Mutation='policy';Failure='Configuration.PolicyScopeMismatch'}
        @{Edition='Desktop';Mutation='package';Failure='Configuration.PackageMismatch'}
    ) {
        param($Edition,$Mutation,$Failure)
        $fixture = New-TestDriveConfigurationReceipt $Edition $Mutation
        { Invoke-TestDriveConfigurationReceipt $fixture } | Should -Throw ('*'+$Failure+'*')
    }

    It 'rejects the caller inventory or its managed safety sentinel exactly in <Caller> <Mutation>' -TestCases @(
        @{Caller='Preflight';Mutation='wrong-path';ExpectedFailure='Preflight.EnvironmentKeySetMismatch'}
        @{Caller='Preflight';Mutation='path-without-separator';ExpectedFailure='Preflight.EnvironmentKeySetMismatch'}
        @{Caller='Preflight';Mutation='desktop-path';ExpectedFailure='Preflight.EnvironmentKeySetMismatch'}
        @{Caller='Preflight';Mutation='none';ExpectedFailure='Preflight.PolicyScopeInventoryIncomplete'}
        @{Caller='Component';Mutation='none';ExpectedFailure='Case.PolicyScopeInventoryIncomplete'}
        @{Caller='Preflight';Mutation='reordered';ExpectedFailure='Preflight.EnvironmentKeySetMismatch'}
        @{Caller='Component';Mutation='reordered';ExpectedFailure='Case.EnvironmentOrderOrValueMismatch'}
        @{Caller='Preflight';Mutation='duplicate';ExpectedFailure='Configuration.EnvironmentDuplicateName'}
        @{Caller='Component';Mutation='duplicate';ExpectedFailure='Configuration.EnvironmentDuplicateName'}
        @{Caller='Preflight';Mutation='missing-pathext';ExpectedFailure='Preflight.EnvironmentKeySetMismatch'}
        @{Caller='Component';Mutation='missing-pathext';ExpectedFailure='Case.IncompleteEnvironmentInventory'}
    ) {
        param($Caller,$Mutation,$ExpectedFailure)
        $fixture=New-TestDriveCallerInventoryInputs $Caller $Mutation
        $failure=$null
        try { [void](Invoke-TestDriveCallerInventory $fixture) }
        catch { $failure=$_.Exception.GetBaseException() }
        $failure | Should -Not -BeNullOrEmpty
        $failure.GetType().FullName | Should -BeExactly 'System.IO.InvalidDataException'
        $failure.Message | Should -BeExactly $ExpectedFailure
    }

    It 'retains verified cleanup on an actual prelaunch laboratory failure <Caller>' -TestCases @(
        @{Caller='Preflight';Phase='Preflight'}
        @{Caller='Component';Phase='Case'}
    ) {
        param($Caller,$Phase)
        $fixture=New-TestDriveCallerInventoryInputs $Caller 'before-launch'
        $caught=$null
        try { [void](Invoke-TestDriveCallerInventory $fixture) } catch { $caught=$_ }
        $caught | Should -Not -BeNullOrEmpty
        Get-TestDriveLabCleanupFact $caught $Phase | Should -BeTrue
        $typed=$caught.Exception.InnerException
        $typed.Phase | Should -BeExactly $Phase
        $typed.CleanupComplete | Should -BeTrue
        $typed.GetBaseException().GetType() | Should -Be ([IO.InvalidDataException])
        $typed.Message | Should -BeLike ($Phase+'.Failed:*')
        if ($Caller -ceq 'Preflight') {
            $typed.GetBaseException().Message | Should -BeExactly 'Preflight.OwnedPathsNotFresh'
            [IO.Directory]::Exists((Join-Path $fixture.Inputs.RunDirectory 'temp')) | Should -BeTrue
        }
    }

    It 'attributes an ordinary failure after verified cleanup without losing its inner cause <Phase>' -TestCases @(
        @{Phase='Preflight'}
        @{Phase='Case'}
    ) {
        param($Phase)
        $primary=[IO.InvalidDataException]::new('Observed facts are incomplete.')
        $method=$script:labType.GetMethod('ToVerifiedCleanupFailure',[Reflection.BindingFlags]'Static,NonPublic')
        $arguments=[object[]]::new(2);$arguments[0]=$Phase;$arguments[1]=$primary
        $failure=$method.Invoke($null,$arguments)
        $failure.Phase | Should -BeExactly $Phase
        $failure.CleanupComplete | Should -BeTrue
        $failure.Message | Should -BeExactly $primary.Message
        [object]::ReferenceEquals($failure.InnerException,$primary) | Should -BeTrue
    }

    It 'keeps catastrophic failure cleanup unknown through <Wrapping>' -TestCases @(
        @{Wrapping='Direct'}
        @{Wrapping='PrimaryWrapper'}
    ) {
        param($Wrapping)
        $cause=[OutOfMemoryException]::new('Injected allocation failure.')
        $failure=if ($Wrapping -ceq 'Direct') { $cause } else {
            [IO.InvalidDataException]::new('Preflight.Failed:allocation',$cause)
        }
        $method=$script:labType.GetMethod('ToVerifiedCleanupFailure',[Reflection.BindingFlags]'Static,NonPublic')
        $arguments=[object[]]::new(2);$arguments[0]='Preflight';$arguments[1]=$failure
        $method.Invoke($null,$arguments) | Should -BeNullOrEmpty
    }

    It 'preserves an existing typed incomplete-cleanup failure instead of upgrading it' {
        $failure=New-TestDriveLabFailure 'Case' $false
        $method=$script:labType.GetMethod('ToVerifiedCleanupFailure',[Reflection.BindingFlags]'Static,NonPublic')
        $arguments=[object[]]::new(2);$arguments[0]='Case';$arguments[1]=$failure
        $observed=$method.Invoke($null,$arguments)
        [object]::ReferenceEquals($observed,$failure) | Should -BeTrue
        $observed.CleanupComplete | Should -BeFalse
    }

    It 'requires exact typed cleanup evidence through the bounded wrapper chain <Scenario>' -TestCases @(
        @{Scenario='Direct';Expected=$true}
        @{Scenario='OneWrapper';Expected=$true}
        @{Scenario='TwoWrappers';Expected=$true}
        @{Scenario='ThreeWrappers';Expected=$true}
        @{Scenario='TooDeep';Expected=$false}
        @{Scenario='UnknownWrapper';Expected=$false}
        @{Scenario='PlainPrefix';Expected=$false}
        @{Scenario='WrongPhase';Expected=$false}
        @{Scenario='CleanupIncomplete';Expected=$false}
        @{Scenario='ExtendedPropertySpoof';Expected=$false}
        @{Scenario='FakeRecord';Expected=$false}
    ) {
        param($Scenario,$Expected)
        $failure=New-TestDriveLabFailure
        switch ($Scenario) {
            'OneWrapper' { $failure=[Management.Automation.MethodInvocationException]::new('wrapper',$failure) }
            'TwoWrappers' {
                $failure=[Reflection.TargetInvocationException]::new('wrapper',$failure)
                $failure=[Management.Automation.MethodInvocationException]::new('wrapper',$failure)
            }
            'ThreeWrappers' {
                for ($index=0;$index -lt 3;$index++) { $failure=[Reflection.TargetInvocationException]::new('wrapper',$failure) }
            }
            'TooDeep' {
                for ($index=0;$index -lt 4;$index++) { $failure=[Reflection.TargetInvocationException]::new('wrapper',$failure) }
            }
            'UnknownWrapper' { $failure=[InvalidOperationException]::new('unknown wrapper',$failure) }
            'PlainPrefix' { $failure=[IO.InvalidDataException]::new('Preflight.Failed:cleanup complete') }
            'WrongPhase' { $failure=New-TestDriveLabFailure 'Case' $true }
            'CleanupIncomplete' { $failure=New-TestDriveLabFailure 'Preflight' $false }
            'ExtendedPropertySpoof' {
                $failure=New-TestDriveLabFailure 'Preflight' $false
                $failure|Add-Member -NotePropertyName CleanupComplete -NotePropertyValue $true -Force
            }
        }
        $record=if ($Scenario -ceq 'FakeRecord') {
            [pscustomobject]@{Exception=[pscustomobject]@{Phase='Preflight';CleanupComplete=$true}}
        } else {
            [Management.Automation.ErrorRecord]::new($failure,'InjectedLabFailure',
                [Management.Automation.ErrorCategory]::NotSpecified,$null)
        }
        Get-TestDriveLabCleanupFact $record | Should -Be $Expected
    }

    It 'keeps failed qualification noneligible while publishing only a genuine Boolean cleanup fact <Fact>' -TestCases @(
        @{Fact='True';Expected=$true}
        @{Fact='Null';Expected=$false}
        @{Fact='String';Expected=$false}
        @{Fact='Number';Expected=$false}
        @{Fact='Object';Expected=$false}
    ) {
        param($Fact,$Expected)
        $value=switch ($Fact) {
            'True' { $true }
            'Null' { $null }
            'String' { 'True' }
            'Number' { 1 }
            'Object' { [pscustomobject]@{CleanupComplete=$true} }
        }
        $outcome=& $script:terminalModule {
            param($fact)
            New-PspktContainmentTerminalOutcome -Edition Desktop -Mode Preflight `
                -CaseId 'Preflight.HostConfiguration' -SourceManifestSha256 ('b'*64) `
                -SourceReviewApprovalSha256 ('c'*64) -PreparationRecordSha256 ('d'*64) `
                -LedgerChargeSha256 ('e'*64) -HostExecutableSha256 ('a'*64) `
                -PrerequisiteEvidence ([pscustomobject]@{Basic=$null;Calibration=$null}) `
                -PreflightResult $null -Admission $null -CaseResult $null `
                -PrimaryFailure 'Observed primary failure' -DesktopExecutableSha256 ('a'*64) `
                -LabCleanupFact $fact
        } $value
        $outcome.Status | Should -BeExactly 'Failed'
        $outcome.Classification | Should -BeExactly 'ChargedQualificationFailure'
        $outcome.EligibleForNativeCases | Should -BeFalse
        $outcome.CleanupComplete | Should -Be $Expected
    }

    It 'admits exact first and last G21 native reservations under the successor authority' -TestCases @(
        @{NativeCount=0;RequestedMode='Preflight';Edition='Desktop';RequestedId='Preflight.HostConfiguration'}
        @{NativeCount=93;RequestedMode='Live';Edition='Core';RequestedId='Control.ParentLossDisabled'}
    ) {
        param($NativeCount,$RequestedMode,$Edition,$RequestedId)
        { & $script:currentG21Module {
            param($nativeCount,$mode,$edition,$id)
            $budget=[pscustomobject]@{DevelopmentCount=79;NativeCount=$nativeCount;TotalCount=(79+$nativeCount)}
            Assert-PspktContainmentG21NativeReservation $budget $mode $edition $id
        } $NativeCount $RequestedMode $Edition $RequestedId } | Should -Not -Throw
    }

    It 'rejects stale G20 authority and invalid G21 native reservations' {
        $observed=& $script:currentG21Module {
            $generation=Assert-PspktContainmentG21GenerationRecord
            [pscustomobject]@{
                Generation=$generation
                Authorization=(Read-PspktContainmentPinnedJson `
                    $generation.AuthorizationPath $generation.AuthorizationSha256 262144)
            }
        }
        $observed.Generation.Budget.ChargedValidationAttempts | Should -Be 200
        $observed.Generation.Budget.DevelopmentAttemptCeiling | Should -Be 79
        $observed.Authorization.CumulativeChargedExecutionCeiling | Should -Be 200
        $observed.Authorization.ValidationRoundCeiling | Should -Be 198
        $observed.Authorization.DevelopmentAttemptCeiling | Should -Be 79
        $observed.Authorization.SourceChangesAuthorized | Should -BeTrue
        foreach ($property in @('CumulativeChargedExecutionCeiling',
            'ValidationRoundCeiling','DevelopmentAttemptCeiling')) {
            $changed=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $observed.Authorization -Depth 40)
            $changed.$property--
            { & $script:currentG21Module {
                param($expected,$actual)
                Assert-PspktContainmentSameJsonValue $expected $actual 'G21.ExecutionAuthorizationMismatch'
            } $observed.Authorization $changed } | Should -Throw '*G21.ExecutionAuthorizationMismatch*'
        }
        $changed=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $observed.Authorization -Depth 40)
        $changed.SourceChangesAuthorized=$false
        { & $script:currentG21Module {
            param($expected,$actual)
            Assert-PspktContainmentSameJsonValue $expected $actual 'G21.ExecutionAuthorizationMismatch'
        } $observed.Authorization $changed } | Should -Throw '*G21.ExecutionAuthorizationMismatch*'
        { & $script:currentG21Module {
            Assert-PspktContainmentG21GenerationRecord `
                'Q:\copilot-session-state\pspkt-phase4-s5\successor-g20\generation.v1.json' `
                '5f068bf8cfcbe90a57664bd3b9c5de43bfbfc7c7a324fbf8651584a276a4f48c'
        } } | Should -Throw '*G21.GenerationRecordPinMismatch*'
        { & $script:currentG21Module {
            $budget=[pscustomobject]@{DevelopmentCount=79;NativeCount=0;TotalCount=79}
            Assert-PspktContainmentG21NativeReservation $budget 'Preflight' 'Core' 'Preflight.HostConfiguration'
        } } | Should -Throw '*G15.NativeSequenceMismatch*'
        { & $script:currentG21Module {
            $budget=[pscustomobject]@{DevelopmentCount=79;NativeCount=94;TotalCount=173}
            Assert-PspktContainmentG21NativeReservation $budget 'Live' 'Core' 'Control.ParentLossDisabled'
        } } | Should -Throw '*G2.NativeCeilingExhausted*'
        { & $script:currentG21Module {
            $budget=[pscustomobject]@{DevelopmentCount=80;NativeCount=0;TotalCount=80}
            Assert-PspktContainmentG21NativeReservation $budget 'Preflight' 'Desktop' 'Preflight.HostConfiguration'
        } } | Should -Throw '*G2.DevelopmentCeilingExceeded*'
        $fresh=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $script:currentG21Baseline -Depth 40)
        foreach ($identity in @(
            @{Id='G21.Candidate.Desktop.01';Edition='Desktop'},
            @{Id='G21.Candidate.Core.01';Edition='Core'},
            @{Id='G21.Managed.VM.Desktop.01';Edition='Desktop'},
            @{Id='G21.Managed.VM.Core.01';Edition='Core'}
        )) {
            $fresh.attempts+=@([pscustomobject]@{
                id=$identity.Id;edition=$identity.Edition;kind='trusted-preparation'
                directory='Q:\copilot-session-state\pspkt-phase4-s5\pure-metadata-fixture-not-executed'
                state='FixtureNotExecuted'
            })
        }
        $fresh.Desktop.preparation=49
        $fresh.Core.preparation=30
        { & $script:currentG21Module {
            param($record)
            [void](Assert-PspktContainmentG21DevelopmentRecords $null $record)
        } $fresh } | Should -Not -Throw
        $changed=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $fresh -Depth 40)
        $changed.attempts[75].id='G21.Candidate.Core.01'
        { & $script:currentG21Module {
            param($record)
            [void](Assert-PspktContainmentG21DevelopmentRecords $null $record)
        } $changed } | Should -Throw '*G21.FreshPreparationSlotMismatch*'
        $fresh.attempts+=@($fresh.attempts[75])
        $fresh.Desktop.preparation=50
        { & $script:currentG21Module {
            param($record)
            [void](Assert-PspktContainmentG21DevelopmentRecords $null $record)
        } $fresh } | Should -Throw '*G2.DevelopmentCeilingExceeded*'
    }
}

Describe 'Phase 4 historical G16 qualification history admission' -Tag 'Precheck' {
    BeforeAll {
        $controllerPath = Join-Path $PSScriptRoot 'Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1'
        $tokens = $null
        $errors = $null
        $controllerAst = [Management.Automation.Language.Parser]::ParseFile(
            $controllerPath,[ref]$tokens,[ref]$errors)
        if ($errors.Count -ne 0) { throw 'The actual controller source does not parse.' }
        $preparationOwner=@($controllerAst.EndBlock.Statements | Where-Object {
            $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $_.Name -ceq 'Invoke-PspktContainmentG21QualificationOrchestration'
        })
        if ($preparationOwner.Count -ne 1) { throw 'The current G21 preparation schema owner is missing.' }
        $preparationShapeCommands = @($preparationOwner[0].FindAll({
            param($node)
            $node -is [Management.Automation.Language.CommandAst] -and
            $node.GetCommandName() -ceq 'Assert-PspktContainmentFields' -and
            $node.CommandElements.Count -eq 4 -and
            $node.CommandElements[1].Extent.Text -ceq '$preparation' -and
            $node.CommandElements[3].Extent.Text -ceq "'Operator-pinned preparation'"
        },$true))
        if ($preparationShapeCommands.Count -ne 1) {
            throw 'The exact operator preparation schema statement is missing.'
        }
        $script:preparationShapeStatement=$preparationShapeCommands[0].Extent.Text
        $declarations = @(
            $controllerAst.EndBlock.Statements |
                Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] } |
                ForEach-Object {
                    if ($_.Name -ceq 'Read-PspktContainmentPinnedInput') {
                        $_.Extent.Text.Replace('function Read-PspktContainmentPinnedInput {',
                            'function Read-HistoryOriginalPinnedInput {')
                    } elseif ($_.Name -ceq 'Convert-PspktContainmentCapturedHistoryJson') {
                        $_.Extent.Text.Replace('function Convert-PspktContainmentCapturedHistoryJson {',
                            'function Convert-HistoryOriginalCapturedJson {')
                    } else { $_.Extent.Text }
                }
            @'
$script:historyNativeSemanticParses=0
function Convert-PspktContainmentCapturedHistoryJson {
    param([Collections.Generic.Dictionary[string,object]]$Captured,[object]$Pin)
    if ($Pin.Path -cne 'Q:\copilot-session-state\pspkt-phase4-s5\successor-g16\closed-g15-native-charge-history.v1.json') {
        $script:historyNativeSemanticParses++
    }
    Convert-HistoryOriginalCapturedJson $Captured $Pin
}
'@
            @'
function Read-PspktContainmentPinnedInput {
    param([string]$Path,[string]$Sha256,[int]$MaximumLength)
    [void]$script:historyReadLog.Add($Path)
    if ($script:historyPinnedInputs.ContainsKey($Path)) {
        $mapped=$script:historyPinnedInputs[$Path]
        if ($Path -cne $mapped.AuthorityPath -or $Sha256 -cne $mapped.AuthoritySha256) {
            throw 'The TestDrive IO mapping received a different authority pin.'
        }
        return ,(Read-HistoryOriginalPinnedInput $mapped.FixturePath `
            $mapped.FixtureSha256 $MaximumLength)
    }
    return ,(Read-HistoryOriginalPinnedInput $Path $Sha256 $MaximumLength)
}
'@
            '$script:historyPinnedInputs=@{}'
            '$script:historyReadLog=[Collections.Generic.List[string]]::new()'
            @'
function Set-HistoryMissingPinnedInput {
    param([string]$Path,[string]$Sha256)
    $script:historyPinnedInputs[$Path]=[pscustomobject]@{
        AuthorityPath=$Path;AuthoritySha256=$Sha256
        FixturePath=$script:historyMissingInputPath;FixtureSha256=('0'*64)
    }
}
'@
            @'
function Assert-PspktContainmentGenerationRecord {
    param([string]$Path,[string]$Sha256)
    Assert-PspktContainmentHistoricalG16GenerationRecord @PSBoundParameters
}
function Assert-PspktContainmentDevelopmentRecords {
    param([object]$Baseline,[object]$Development)
    Assert-PspktContainmentHistoricalG16DevelopmentRecords $Baseline $Development
}
function Assert-PspktContainmentPriorLedgerPrefix {
    param([object]$Generation,[object]$Development)
    Assert-PspktContainmentHistoricalG16PriorLedgerPrefix $Generation $Development
}
'@
            'Microsoft.PowerShell.Core\Export-ModuleMember -Function @() -Alias @() -Variable @() -Cmdlet @()'
        )
        $script:historyModule = New-Module -Name ('ContainmentHistory_' + [Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([ScriptBlock]::Create(($declarations -join "`r`n")))
        & $script:historyModule {
            param($path)
            $script:historyMissingInputPath=$path
        } (Join-Path $TestDrive ('missing-pin-'+[Guid]::NewGuid().ToString('N')+'.json'))
        $script:managedExpectedTestCount = 329
        $script:generationPath = 'Q:\copilot-session-state\pspkt-phase4-s5\successor-g16\generation.v1.json'
        $script:generationSha256 = 'e180f73b032e3364987ab5a61328ccaf9d0187b8e6453d22b468c1c015a11d81'
        if ($null -ne $ManagedJsonComparisonType) {
            & $script:historyModule {
                param($type)
                Initialize-PspktContainmentJsonComparison $type
            } $ManagedJsonComparisonType
        }
        $script:approvedGeneration = & $script:historyModule {
            Assert-PspktContainmentGenerationRecord
        }
        if ($null -ne $ManagedJsonComparisonType) {
            $initial=& $script:historyModule { Get-PspktContainmentJsonComparisonState }
            if (-not [object]::ReferenceEquals($initial.ComparerType,$ManagedJsonComparisonType) -or
                $initial.Calls -le 0 -or $initial.Matched -le 0 -or $initial.Mismatch -ne 0 -or
                $initial.RequiresPowerShell -ne 0) {
                throw 'The history module did not use its explicit prepared type for the real G16 witness.'
            }
            $ManagedComparisonCapture['History']=[pscustomobject]@{
                ComparerType=$initial.ComparerType;AssemblyFullName=$initial.AssemblyFullName
                AssemblyMvid=$initial.AssemblyMvid
                InitialWitness=($initial | Select-Object Calls,Matched,Mismatch,RequiresPowerShell,StringCalls)
                FinalCounters=$null
            }
        }
        $script:g15Generation = & $script:historyModule {
            param($generation)
            Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
        } $script:approvedGeneration
        $script:priorGeneration = & $script:historyModule {
            param($generation)
            Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
        } $script:g15Generation
        $script:g13Generation = & $script:historyModule {
            param($generation)
            Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
        } $script:priorGeneration
        $script:g12Generation = & $script:historyModule {
            param($generation)
            Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
        } $script:g13Generation
        $script:g11Generation = & $script:historyModule {
            param($generation)
            Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
        } $script:g12Generation
        $script:g10Generation = & $script:historyModule {
            param($generation)
            Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
        } $script:g11Generation
        $script:g9Generation = & $script:historyModule {
            param($generation)
            Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
        } $script:g10Generation
        $script:historyGenerationPins=@(
            [pscustomobject]@{Name='Generation';Path=$script:generationPath;Sha256=$script:generationSha256}
            [pscustomobject]@{Name='RecoveryAuthorization'
                Path=$script:approvedGeneration.AuthorizationPath
                Sha256=$script:approvedGeneration.AuthorizationSha256}
            [pscustomobject]@{Name='PlanApproval'
                Path=$script:approvedGeneration.Paths.PlanApprovalPath
                Sha256=$script:approvedGeneration.Paths.PlanApprovalSha256}
            [pscustomobject]@{Name='PriorGeneration'
                Path=$script:approvedGeneration.PriorGenerationPath
                Sha256=$script:approvedGeneration.PriorGenerationSha256}
            [pscustomobject]@{Name='PriorLedger'
                Path=$script:approvedGeneration.PriorDevelopmentLedger.Path
                Sha256=$script:approvedGeneration.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='G14Generation'
                Path=$script:g15Generation.PriorGenerationPath
                Sha256=$script:g15Generation.PriorGenerationSha256}
            [pscustomobject]@{Name='G14Ledger'
                Path=$script:g15Generation.PriorDevelopmentLedger.Path
                Sha256=$script:g15Generation.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='NativeChargeHistory'
                Path=$script:approvedGeneration.NativeChargeHistory.Path
                Sha256=$script:approvedGeneration.NativeChargeHistory.Sha256}
            [pscustomobject]@{Name='SealedBaselineGeneration'
                Path=$script:approvedGeneration.SealedBaseline.GenerationPath
                Sha256=$script:approvedGeneration.SealedBaseline.GenerationSha256}
            [pscustomobject]@{Name='SealedBaselineLedger'
                Path=$script:approvedGeneration.SealedBaseline.LedgerPath
                Sha256=$script:approvedGeneration.SealedBaseline.LedgerSha256}
            [pscustomobject]@{Name='G13Ledger'
                Path=$script:priorGeneration.PriorDevelopmentLedger.Path
                Sha256=$script:priorGeneration.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='G13Generation'
                Path=$script:priorGeneration.PriorGenerationPath
                Sha256=$script:priorGeneration.PriorGenerationSha256}
            [pscustomobject]@{Name='G12Ledger'
                Path=$script:g13Generation.PriorDevelopmentLedger.Path
                Sha256=$script:g13Generation.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='G12Generation'
                Path=$script:g13Generation.PriorGenerationPath
                Sha256=$script:g13Generation.PriorGenerationSha256}
            [pscustomobject]@{Name='G11Ledger'
                Path=$script:g12Generation.PriorDevelopmentLedger.Path
                Sha256=$script:g12Generation.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='G11Generation'
                Path=$script:g12Generation.PriorGenerationPath
                Sha256=$script:g12Generation.PriorGenerationSha256}
            [pscustomobject]@{Name='G10Ledger'
                Path=$script:g11Generation.PriorDevelopmentLedger.Path
                Sha256=$script:g11Generation.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='G10Generation'
                Path=$script:g11Generation.PriorGenerationPath
                Sha256=$script:g11Generation.PriorGenerationSha256}
            [pscustomobject]@{Name='G9Ledger'
                Path=$script:g10Generation.PriorDevelopmentLedger.Path
                Sha256=$script:g10Generation.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='G9Generation'
                Path=$script:g10Generation.PriorGenerationPath
                Sha256=$script:g10Generation.PriorGenerationSha256}
            [pscustomobject]@{Name='G8Ledger'
                Path=$script:g9Generation.PriorDevelopmentLedger.Path
                Sha256=$script:g9Generation.PriorDevelopmentLedger.Sha256}
            [pscustomobject]@{Name='SupersededBoundary'
                Path=$script:approvedGeneration.SupersededBoundary.Path
                Sha256=$script:approvedGeneration.SupersededBoundary.Sha256}
            [pscustomobject]@{Name='SupplementalDiagnostics'
                Path=$script:approvedGeneration.SupplementalDiagnostics.Path
                Sha256=$script:approvedGeneration.SupplementalDiagnostics.Sha256}
        )
        $closure=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:approvedGeneration.SupersededBoundary.Path))
        $extraPins=@(
            [pscustomobject]@{Path=$script:g15Generation.AuthorizationPath;Sha256=$script:g15Generation.AuthorizationSha256}
            [pscustomobject]@{Path=$script:g15Generation.Paths.PlanApprovalPath;Sha256=$script:g15Generation.Paths.PlanApprovalSha256}
            [pscustomobject]@{Path=$script:g15Generation.SupersededBoundary.Path;Sha256=$script:g15Generation.SupersededBoundary.Sha256}
        )+@($closure.Inputs)
        foreach ($pin in $extraPins) {
            if (@($script:historyGenerationPins | Where-Object Path -CEQ $pin.Path).Count -eq 0) {
                $script:historyGenerationPins += [pscustomobject]@{
                    Name=('NativeClosure.'+$script:historyGenerationPins.Count)
                    Path=$pin.Path;Sha256=$pin.Sha256
                }
            }
        }

        function Copy-HistoryTestRecord {
            param([object]$Record)
            return ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $Record -Depth 20 -Compress)
        }
        function Reset-HistoryNativeSemanticSeal {
            & $script:historyModule {
                Microsoft.PowerShell.Utility\Remove-Variable -Name PspktValidatedNativeHistorySeal `
                    -Scope Script -ErrorAction Ignore
                $script:historyNativeSemanticParses=0
            }
        }
        function Invoke-HistoryNativeSemanticCheck {
            $boundary=ConvertFrom-Json -InputObject (
                [IO.File]::ReadAllText($script:approvedGeneration.SupersededBoundary.Path))
            & $script:historyModule {
                param($generation,$prior,$boundary)
                Assert-PspktContainmentNativeChargeHistory $generation $prior $boundary
            } $script:approvedGeneration $script:g15Generation $boundary
        }
        function Get-HistoryContractSource {
            param([object]$Contract,[string]$RelativePath)
            $sources = if ($null -ne $Contract -and
                $null -ne $Contract.PSObject.Properties['Sources']) {
                $Contract.Sources
            } else { $null }
            if ($sources -isnot [array] -or $sources.Count -ne 29) {
                throw ('The TestDrive retained contract has a nonarray or non29 Sources value: ' +
                    $(if ($null -eq $sources) { 'null' } else {
                        $sources.GetType().FullName + '/' + @($sources).Count
                    }))
            }
            $matching = @($sources | Where-Object {
                $_ -is [pscustomobject] -and $_.Path -ceq $RelativePath
            })
            if ($matching.Count -ne 1) {
                throw ('The TestDrive retained contract lacks one parsed source record: ' +
                    $RelativePath)
            }
            return $matching[0]
        }
        $script:historyProductionSources = [string[]]@(
            'certification\process-containment\lib\Pspkt.Certification.ContainedPowerShellRunner.cs',
            'certification\process-containment\lib\Pspkt.Certification.ContainedPowerShellRequest.cs',
            'certification\process-containment\lib\Pspkt.Certification.ContainedPowerShellResult.cs',
            'certification\process-containment\lib\Pspkt.Certification.ContainedPowerShellOutcome.cs',
            'certification\process-containment\lib\Pspkt.Certification.ContainedPowerShellFailure.cs',
            'certification\process-containment\lib\Launch\Pspkt.Certification.ContainedLaunchOwner.cs',
            'certification\process-containment\lib\Launch\Pspkt.Certification.ContainedCommandLine.cs',
            'certification\process-containment\lib\Launch\Pspkt.Certification.ContainedEnvironment.cs',
            'certification\process-containment\lib\Launch\Pspkt.Certification.ContainedImageAdmission.cs',
            'certification\process-containment\lib\Launch\Pspkt.Certification.ContainedOwnerPurpose.cs',
            'certification\process-containment\lib\Streams\Pspkt.Certification.ContainedOutputPipe.cs',
            'certification\process-containment\lib\Interop\Pspkt.Certification.ContainedNativeMethods.cs',
            'certification\process-containment\lib\Interop\Pspkt.Certification.ContainedKernelHandle.cs'
        )
        $script:historyFixtureSources = [string[]]@(
            'Pspkt.Certification.ContainmentFixtureNative.cs',
            'Pspkt.Certification.ContainmentShippingAssemblyBinding.cs',
            'Pspkt.Certification.ContainmentQualificationControls.cs',
            'Pspkt.Certification.ContainmentComponentControls.cs',
            'Pspkt.Certification.ContainmentQualificationLab.cs',
            'Pspkt.Certification.ContainmentQualificationLabNative.cs',
            'Pspkt.Certification.ContainmentSnapshotNative.cs',
            'Pspkt.Certification.ContainmentLabComponentControls.cs',
            'Pspkt.Certification.ContainmentShippingRunDriver.cs'
        ) | ForEach-Object { 'tests\phase4-process-containment\Fixtures\' + $_ }
        $script:historyFixtureScripts = [string[]]@(
            'Invoke-PspktContainedPowerShellFixture.ps1',
            'Invoke-PspktContainmentHostPreflight.ps1',
            'Invoke-PspktContainmentQualificationHost.ps1',
            'Invoke-PspktContainmentQualificationWatchdog.ps1',
            'Invoke-PspktContainmentQualificationOrchestration.ps1',
            'Invoke-PspktContainmentBootstrapComponent.ps1'
        ) | ForEach-Object { 'tests\phase4-process-containment\Fixtures\' + $_ }
        $script:historyTestSource = 'tests\phase4-process-containment\pspkt.Phase4ProcessContainment.Tests.ps1'
        $script:historyValidatorSource = 'certification\process-containment\validators\Invoke-PspktPhase4ProcessContainmentValidators.ps1'
        $script:historyNonruntimeSources = [string[]]@(
            'certification\process-containment\.gitattributes',
            'certification\process-containment\lib\.gitattributes',
            'tests\phase4-process-containment\.gitattributes',
            'certification\process-containment\README.md',
            'certification\process-containment\lib\Pspkt.Certification.ProcessContainmentContract.ps1',
            $script:historyTestSource
        )
        function New-HistorySourceInventory {
            param([string]$OwnedRoot)
            $all = [string[]]@($script:historyProductionSources + $script:historyFixtureSources +
                $script:historyFixtureScripts + @($script:historyValidatorSource) +
                $script:historyNonruntimeSources)
            $all = [string[]]@($all | Select-Object -Unique)
            [Array]::Sort($all,[StringComparer]::Ordinal)
            if ($all.Count -ne 35) { throw 'The TestDrive source fixture must describe 35 distinct sources.' }
            $reviewed = @(
                foreach ($relative in $all) {
                    $path = Join-Path $OwnedRoot $relative
                    if ($path.Length -gt 240) {
                        throw 'An owned history source fixture exceeds the 240-character path bound.'
                    }
                    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
                    [IO.File]::WriteAllText($path,('pinned source: ' + $relative),
                        [Text.UTF8Encoding]::new($false))
                    [pscustomobject]@{
                        Path=$relative
                        Sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
                    }
                }
            )
            $runtime = @($reviewed | Where-Object { $script:historyNonruntimeSources -cnotcontains $_.Path })
            $compile = @($reviewed | Where-Object {
                $_.Path -cne $script:historyValidatorSource -and
                ($runtime.Path -ccontains $_.Path -or $_.Path -ceq $script:historyTestSource)
            } | ForEach-Object {
                [pscustomobject]@{
                    Path=$_.Path;Sha256=$_.Sha256
                    Length=[IO.File]::ReadAllBytes((Join-Path $OwnedRoot $_.Path)).Length
                }
            })
            if ($runtime.Count -ne 29 -or $compile.Count -ne 29) {
                throw 'The TestDrive runtime and compile source inventories must each contain 29 pins.'
            }
            $images = @(
                [pscustomobject]@{Name='production.dll';Sources=[string[]]$script:historyProductionSources}
                [pscustomobject]@{Name='fixture-support.dll';Sources=[string[]]$script:historyFixtureSources[0..1]}
                [pscustomobject]@{Name='control-fixture.dll';Sources=[string[]]@($script:historyProductionSources + @($script:historyFixtureSources[2]))}
                [pscustomobject]@{Name='component.dll';Sources=[string[]]@($script:historyProductionSources + @($script:historyFixtureSources[3]))}
                [pscustomobject]@{Name='lab.dll';Sources=[string[]]@(
                    'tests\phase4-process-containment\Fixtures\Pspkt.Certification.ContainmentQualificationLab.cs',
                    'tests\phase4-process-containment\Fixtures\Pspkt.Certification.ContainmentQualificationLabNative.cs',
                    'tests\phase4-process-containment\Fixtures\Pspkt.Certification.ContainmentSnapshotNative.cs',
                    'tests\phase4-process-containment\Fixtures\Pspkt.Certification.ContainmentLabComponentControls.cs'
                )}
                [pscustomobject]@{Name='shipping-run-driver.dll';Sources=[string[]]@($script:historyFixtureSources[8])}
            )
            return [pscustomobject]@{
                Root=$OwnedRoot;Reviewed=$reviewed;Runtime=$runtime;Compile=$compile
                Images=$images
                TestSha256=@($reviewed | Where-Object Path -ceq $script:historyTestSource)[0].Sha256
            }
        }
        function New-HistoryG3PrefixAttempts {
            $ids=@('G2.Candidate.Desktop.01','G2.Candidate.Desktop.02','G2.Candidate.Core.01',
                'G2.Managed.Workstation.Desktop.01','G2.Managed.Workstation.Desktop.02',
                'G2.Managed.Workstation.Core.01','G2.Managed.VM.Desktop.01')
            $editions=@('Desktop','Desktop','Core','Desktop','Desktop','Core','Desktop')
            $states=@('CompilationFailed','CompilationPassedPendingSourceReview',
                'CompilationPassedPendingSourceReview','Reserved','DevelopmentGreenObserved',
                'DevelopmentGreenObserved','DevelopmentFailed')
            return @(
                for ($index=0;$index -lt 7;$index++) {
                    $attempt=[pscustomobject]@{
                        id=$ids[$index];edition=$editions[$index];kind='trusted-preparation'
                        scope=$(if($index -lt 3){
                            'Complete six-image compilation candidate; not source approval, component or live qualification'
                        }else{
                            'managed source-development test, not complete six-image preparation or component/live qualification'
                        })
                        directory=(Join-Path $TestDrive ('g2-prefix-'+$index));state=$states[$index]
                    }
                    if ($index -ne 3) {
                        $attempt | Add-Member -NotePropertyName exitCode -NotePropertyValue `
                            $(if($index -in @(0,6)){1}else{0})
                    }
                    if ($index -eq 6) {
                        $attempt | Add-Member -NotePropertyName VMName -NotePropertyValue 'skill-vm-02'
                        $attempt | Add-Member -NotePropertyName VMId `
                            -NotePropertyValue '682423f4-4e1d-49d3-97ae-fc4329b4400b'
                    }
                    $attempt
                }
            )
        }
        function New-HistoryG4PrefixAttempts {
            $attempts=@(New-HistoryG3PrefixAttempts)
            foreach ($context in @('Workstation','VM')) {
                foreach ($edition in @('Desktop','Core')) {
                    $attempt=[pscustomobject]@{
                        id=('G3.Managed.'+$context+'.'+$edition+'.01');edition=$edition
                        kind='trusted-preparation';state='DevelopmentGreenObserved'
                        scope='managed source-development test, not complete six-image preparation or component/live qualification'
                        directory=(Join-Path $TestDrive ('g3-prefix-'+$context+'-'+$edition))
                        exitCode=0
                    }
                    if ($context -ceq 'VM') {
                        $attempt | Add-Member -NotePropertyName VMName -NotePropertyValue 'skill-vm-02'
                        $attempt | Add-Member -NotePropertyName VMId `
                            -NotePropertyValue '682423f4-4e1d-49d3-97ae-fc4329b4400b'
                    }
                    $attempts += $attempt
                }
            }
            return $attempts
        }
        function New-HistoryG5PrefixAttempts {
            $attempts=@(New-HistoryG4PrefixAttempts)
            $attempts += [pscustomobject]@{
                id='G4.Managed.Workstation.Desktop.01';edition='Desktop';kind='trusted-preparation'
                scope='managed source-development test, not complete six-image preparation or component/live qualification'
                directory=(Join-Path $TestDrive 'g4-failed');state='Reserved'
                processId=26396;creationTime=[long]134382984625548065;exitCode=1
            }
            return $attempts
        }
        function New-HistoryG6PrefixAttempts {
            $attempts=@(New-HistoryG5PrefixAttempts)
            $attempts += [pscustomobject]@{
                id='G5.Managed.Workstation.Desktop.01';edition='Desktop';kind='trusted-preparation'
                scope='managed source-development test, not complete six-image preparation or component/live qualification'
                directory=(Join-Path $TestDrive 'g5-failed');state='Reserved'
                processId=24764;creationTime=[long]134383018075932042;exitCode=1
            }
            return $attempts
        }
        function New-HistoryG7PrefixAttempts {
            $attempts=@(New-HistoryG6PrefixAttempts)
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G6.Managed.Workstation.'+$edition+'.01');edition=$edition
                    kind='trusted-preparation'
                    scope='managed source-development test, not complete six-image preparation or component/live qualification'
                    directory=(Join-Path $TestDrive ('g6-ws-'+$edition));state='DevelopmentGreenObserved'
                    processId=1;creationTime=[long]1;exitCode=0
                }
            }
            $attempts += [pscustomobject]@{
                id='G6.Managed.VM.Desktop.01';edition='Desktop';kind='trusted-preparation'
                scope='managed source-development test, not complete six-image preparation or component/live qualification'
                directory=(Join-Path $TestDrive 'g6-vm-desktop-timeout');state='Reserved'
                VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
            }
            return $attempts
        }
        function New-HistoryG8PrefixAttempts {
            $attempts=@(New-HistoryG7PrefixAttempts)
            foreach ($context in @('Workstation','VM')) {
                foreach ($edition in @('Desktop','Core')) {
                    $attempt=[pscustomobject]@{
                        id=('G7.Managed.'+$context+'.'+$edition+'.01');edition=$edition
                        kind='trusted-preparation';state='DevelopmentGreenObserved'
                        scope='managed source-development test, not complete six-image preparation or component/live qualification'
                        directory=(Join-Path $TestDrive ('g7-'+$context+'-'+$edition));exitCode=0
                    }
                    if ($context -ceq 'VM') {
                        $attempt|Add-Member -NotePropertyName VMName -NotePropertyValue 'skill-vm-02'
                        $attempt|Add-Member -NotePropertyName VMId -NotePropertyValue '682423f4-4e1d-49d3-97ae-fc4329b4400b'
                    }
                    $attempts+=$attempt
                }
            }
            return $attempts
        }
        function New-HistoryG9PrefixAttempts {
            $attempts=@(New-HistoryG8PrefixAttempts)
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G8.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                    state='CompilationPassedPendingSourceReview'
                    directory=(Join-Path $TestDrive ('g8-candidate-'+$edition));exitCode=0
                }
            }
            $attempts += [pscustomobject]@{
                id='G8.Managed.Workstation.Desktop.01';edition='Desktop';kind='trusted-preparation'
                state='CleanupIncomplete';directory=(Join-Path $TestDrive 'g8-failed-Desktop')
                processId=30848;creationTime=[long]134383901970882513;exitCode=1
            }
            foreach ($context in @('Workstation','VM')) {
                foreach ($edition in @('Desktop','Core')) {
                    $suffix=if ($context -ceq 'Workstation' -and $edition -ceq 'Desktop') {'.02'} else {'.01'}
                    $attempt=[pscustomobject]@{
                        id=('G8.Managed.'+$context+'.'+$edition+$suffix);edition=$edition
                        kind='trusted-preparation';state='DevelopmentGreenObserved'
                        directory=(Join-Path $TestDrive ('g8-'+$context+'-'+$edition));exitCode=0
                    }
                    if ($context -ceq 'VM') {
                        $attempt|Add-Member -NotePropertyName VMName -NotePropertyValue 'skill-vm-02'
                        $attempt|Add-Member -NotePropertyName VMId -NotePropertyValue '682423f4-4e1d-49d3-97ae-fc4329b4400b'
                    }
                    $attempts+=$attempt
                }
            }
            return $attempts
        }
        function New-HistoryG10PrefixAttempts {
            $attempts = @(New-HistoryG9PrefixAttempts)
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G9.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                    state='CompilationPassedPendingSourceReview'
                    directory=(Join-Path $TestDrive ('g9-candidate-'+$edition));exitCode=0
                }
            }
            foreach ($context in @('Workstation','VM')) {
                foreach ($edition in @('Desktop','Core')) {
                    $attempt = [pscustomobject]@{
                        id=('G9.Managed.'+$context+'.'+$edition+'.01');edition=$edition
                        kind='trusted-preparation';state='DevelopmentGreenObserved'
                        directory=(Join-Path $TestDrive ('g9-'+$context+'-'+$edition));exitCode=0
                    }
                    if ($context -ceq 'VM') {
                        $attempt | Add-Member -NotePropertyName VMName -NotePropertyValue 'skill-vm-02'
                        $attempt | Add-Member -NotePropertyName VMId -NotePropertyValue '682423f4-4e1d-49d3-97ae-fc4329b4400b'
                    }
                    $attempts += $attempt
                }
            }
            return $attempts
        }
        function New-HistoryG11PrefixAttempts {
            $attempts = @(New-HistoryG10PrefixAttempts)
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G10.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                    state='CompilationPassedPendingSourceReview'
                    directory=(Join-Path $TestDrive ('g10-candidate-'+$edition));exitCode=0
                }
            }
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G10.Managed.VM.'+$edition+'.01');edition=$edition
                    kind='trusted-preparation';state='DevelopmentGreenObserved'
                    directory=(Join-Path $TestDrive ('g10-vm-'+$edition));exitCode=0
                    VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
                }
            }
            return $attempts
        }
        function New-HistoryG13PrefixAttempts {
            $attempts = @(New-HistoryG11PrefixAttempts)
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G11.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                    state='CompilationPassedPendingSourceReview'
                    directory=(Join-Path $TestDrive ('g11-candidate-'+$edition));exitCode=0
                }
            }
            $attempts += [pscustomobject]@{
                id='G11.Managed.VM.Desktop.01';edition='Desktop';kind='trusted-preparation'
                state='DevelopmentDeadlineExceeded';directory=(Join-Path $TestDrive 'g11-failed-desktop')
                exitCode=-1;VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
            }
            $attempts += [pscustomobject]@{
                id='G11.Diagnostic.ManagedVM.Desktop.01';edition='Desktop';kind='trusted-preparation'
                state='DiagnosticExitedNonzeroObserved';directory=(Join-Path $TestDrive 'g11-diagnostic-desktop')
                exitCode=1;VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
            }
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G12.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                    state='CompilationPassedPendingSourceReview'
                    directory=(Join-Path $TestDrive ('g12-candidate-'+$edition));exitCode=0
                }
            }
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G12.Managed.VM.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    state='DevelopmentGreenObserved';directory=(Join-Path $TestDrive ('g12-vm-'+$edition))
                    exitCode=0;VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
                }
            }
            return $attempts
        }
        function New-HistoryG14PrefixAttempts {
            $attempts = @(New-HistoryG13PrefixAttempts)
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G13.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                    state='CompilationPassedPendingSourceReview'
                    directory=(Join-Path $TestDrive ('g13-candidate-'+$edition));exitCode=0
                }
            }
            $attempts += [pscustomobject]@{
                id='G13.Managed.VM.Desktop.01';edition='Desktop';kind='trusted-preparation'
                state='CleanupIncomplete';directory=(Join-Path $TestDrive 'g13-failed-desktop')
                exitCode=1;VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
            }
            $attempts += [object[]](Copy-HistoryTestRecord ([object[]]$script:approvedGeneration.SupplementalDiagnostics.Rows))
            return $attempts
        }
        function New-HistoryG15PrefixAttempts {
            $attempts = @(New-HistoryG14PrefixAttempts)
            foreach ($edition in @('Desktop','Core')) {
                $attempts += [pscustomobject]@{
                    id=('G14.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                    state='CompilationPassedPendingSourceReview'
                    directory=(Join-Path $TestDrive ('g14-candidate-'+$edition));exitCode=0
                }
            }
            $attempts += [pscustomobject]@{
                id='G14.Managed.VM.Desktop.01';edition='Desktop';kind='trusted-preparation'
                state='CleanupIncomplete';directory=(Join-Path $TestDrive 'g14-failed-desktop')
                exitCode=1;VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
            }
            $attempts += [pscustomobject]@{
                id='G14.Diagnostic.PS51History.01';edition='Desktop';kind='trusted-preparation'
                state='DiagnosticFailedNotQualification';directory=(Join-Path $TestDrive 'g14-failed-diagnostic')
                exitCode=1;accepted=$false;QualificationPassed=$false
            }
            return $attempts
        }
        function Set-HistoryPriorLedger {
            param([object[]]$PrefixAttempts)
            $priorPath=Join-Path $TestDrive ('prior-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g3Path=Join-Path $TestDrive ('g3-baseline-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g8Path=Join-Path $TestDrive ('g8-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g9Path=Join-Path $TestDrive ('g9-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g10Path=Join-Path $TestDrive ('g10-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g11Path=Join-Path $TestDrive ('g11-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g12Path=Join-Path $TestDrive ('g12-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g13Path=Join-Path $TestDrive ('g13-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $g14Path=Join-Path $TestDrive ('g14-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
            $priorRecord=[pscustomobject]@{
                schemaVersion=1;scope='successor-g15-stage5-qualification'
                authorizationPath=$script:approvedGeneration.PriorGenerationPath
                authorizationSha256=$script:approvedGeneration.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=36;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=23;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..58]))
            }
            $g14Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g14-stage5-qualification'
                authorizationPath=$script:g15Generation.PriorGenerationPath
                authorizationSha256=$script:g15Generation.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=34;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=21;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..54]))
            }
            $g13Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g13-stage5-qualification'
                authorizationPath=$script:priorGeneration.PriorGenerationPath
                authorizationSha256=$script:priorGeneration.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=29;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=19;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..47]))
            }
            $g12Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g12-stage5-qualification'
                authorizationPath=$script:g13Generation.PriorGenerationPath
                authorizationSha256=$script:g13Generation.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=27;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=18;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..44]))
            }
            $g11Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g11-stage5-qualification'
                authorizationPath=$script:g12Generation.PriorGenerationPath
                authorizationSha256=$script:g12Generation.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=25;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=16;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..40]))
            }
            $g10Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g10-stage5-qualification'
                authorizationPath=$script:g11Generation.PriorGenerationPath
                authorizationSha256=$script:g11Generation.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=22;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=15;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..36]))
            }
            $g9Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g9-blocker2-typed-cleanup'
                authorizationPath=$script:g10Generation.PriorGenerationPath
                authorizationSha256=$script:g10Generation.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=20;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=13;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..32]))
            }
            $g8Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g8-blocker1-core-path-recovery'
                authorizationPath=$script:g9Generation.PriorGenerationPath
                authorizationSha256=$script:g9Generation.PriorGenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=17;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=10;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..26]))
            }
            $g3Record=[pscustomobject]@{
                schemaVersion=1;scope='successor-g3-blocker1-recovery'
                authorizationPath=$script:approvedGeneration.SealedBaseline.GenerationPath
                authorizationSha256=$script:approvedGeneration.SealedBaseline.GenerationSha256
                sourceApproved=$false;liveEligible=$false
                Desktop=[pscustomobject]@{preparation=7;componentHostExecutions=0;liveCaseAttempts=0}
                Core=[pscustomobject]@{preparation=4;componentHostExecutions=0;liveCaseAttempts=0}
                attempts=[object[]](Copy-HistoryTestRecord ([object[]]$PrefixAttempts[0..10]))
            }
            [void](Write-HistoryTestJson $priorPath $priorRecord)
            [void](Write-HistoryTestJson $g3Path $g3Record)
            [void](Write-HistoryTestJson $g8Path $g8Record)
            [void](Write-HistoryTestJson $g9Path $g9Record)
            [void](Write-HistoryTestJson $g10Path $g10Record)
            [void](Write-HistoryTestJson $g11Path $g11Record)
            [void](Write-HistoryTestJson $g12Path $g12Record)
            [void](Write-HistoryTestJson $g13Path $g13Record)
            [void](Write-HistoryTestJson $g14Path $g14Record)
            $diagnosticPath = Join-Path $TestDrive ('diagnostics-'+[Guid]::NewGuid().ToString('N')+'.jsonl')
            $lines = @(foreach ($row in $script:approvedGeneration.SupplementalDiagnostics.Rows) {
                $row.rawReservationLine
                $row.rawOutcomeLine
            })
            [IO.File]::WriteAllText($diagnosticPath,($lines -join "`n")+"`n",[Text.UTF8Encoding]::new($false))
            $fixtures=[pscustomobject]@{
                PriorPath=$priorPath;G3Path=$g3Path;G8Path=$g8Path;G9Path=$g9Path;G10Path=$g10Path;G11Path=$g11Path;G12Path=$g12Path;G13Path=$g13Path
                DiagnosticPath=$diagnosticPath;G14Path=$g14Path
            }
            Select-HistoryPriorLedger $fixtures
            return $fixtures
        }
        function Select-HistoryPriorLedger {
            param([object]$Fixtures)
            Set-HistoryPinnedInput $script:approvedGeneration.PriorDevelopmentLedger.Path `
                $script:approvedGeneration.PriorDevelopmentLedger.Sha256 $Fixtures.PriorPath
            Set-HistoryPinnedInput $script:approvedGeneration.SealedBaseline.LedgerPath `
                $script:approvedGeneration.SealedBaseline.LedgerSha256 $Fixtures.G3Path
            Set-HistoryPinnedInput $script:g15Generation.PriorDevelopmentLedger.Path `
                $script:g15Generation.PriorDevelopmentLedger.Sha256 $Fixtures.G14Path
            Set-HistoryPinnedInput $script:priorGeneration.PriorDevelopmentLedger.Path `
                $script:priorGeneration.PriorDevelopmentLedger.Sha256 $Fixtures.G13Path
            Set-HistoryPinnedInput $script:g13Generation.PriorDevelopmentLedger.Path `
                $script:g13Generation.PriorDevelopmentLedger.Sha256 $Fixtures.G12Path
            Set-HistoryPinnedInput $script:g12Generation.PriorDevelopmentLedger.Path `
                $script:g12Generation.PriorDevelopmentLedger.Sha256 $Fixtures.G11Path
            Set-HistoryPinnedInput $script:g11Generation.PriorDevelopmentLedger.Path `
                $script:g11Generation.PriorDevelopmentLedger.Sha256 $Fixtures.G10Path
            Set-HistoryPinnedInput $script:g10Generation.PriorDevelopmentLedger.Path `
                $script:g10Generation.PriorDevelopmentLedger.Sha256 $Fixtures.G9Path
            Set-HistoryPinnedInput $script:g9Generation.PriorDevelopmentLedger.Path `
                $script:g9Generation.PriorDevelopmentLedger.Sha256 $Fixtures.G8Path
            Set-HistoryPinnedInput $script:approvedGeneration.SupplementalDiagnostics.Path `
                $script:approvedGeneration.SupplementalDiagnostics.Sha256 $Fixtures.DiagnosticPath
        }
        function New-HistoryTestRecord {
            param([int]$SuffixCount=0,[switch]$EmptyAttempts)
            $prefix=@()
            if (-not $EmptyAttempts) {
                $prefix=@(New-HistoryG15PrefixAttempts)
                foreach ($edition in @('Desktop','Core')) {
                    $prefix += [pscustomobject]@{
                        id=('G15.Candidate.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                        scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                        state='CompilationPassedPendingSourceReview'
                        directory=(Join-Path $TestDrive ('g15-candidate-'+$edition));exitCode=0
                    }
                }
                foreach ($edition in @('Desktop','Core')) {
                    $prefix += [pscustomobject]@{
                        id=('G15.Managed.VM.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                        state='DevelopmentGreenObserved';directory=(Join-Path $TestDrive ('g15-vm-'+$edition))
                        exitCode=0;VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
                    }
                }
            }
            $attempts = @($prefix)
            if (-not $EmptyAttempts) {
                for ($index = 0; $index -lt $SuffixCount; $index++) {
                    $edition = if ($index % 2 -eq 0) { 'Desktop' } else { 'Core' }
                    $editionIndex = [int][Math]::Floor($index / 2)
                    $attempts += [pscustomobject]@{
                        id = 'G16.Development.Shared.' + $editionIndex
                        edition = $edition
                        kind = 'trusted-preparation'
                        state = $(if ($index -eq 0) { 'Reserved' } else { 'DevelopmentGreenObserved' })
                        directory = Join-Path $TestDrive ('development-' + $index)
                    }
                }
            }
            $record=[pscustomobject]@{
                schemaVersion = 1
                scope = 'successor-g16-stage5-qualification'
                authorizationPath = $script:generationPath
                authorizationSha256 = $script:generationSha256
                sourceApproved = $false
                liveEligible = $false
                Desktop = [pscustomobject]@{
                    preparation=@($attempts | Where-Object edition -ceq 'Desktop').Count
                    componentHostExecutions=0;liveCaseAttempts=0
                }
                Core = [pscustomobject]@{
                    preparation=@($attempts | Where-Object edition -ceq 'Core').Count
                    componentHostExecutions=0;liveCaseAttempts=0
                }
                attempts = $attempts
            }
            if (-not $EmptyAttempts) { [void](Set-HistoryPriorLedger $prefix) }
            return $record
        }
        function New-HistoryTestRows {
            param([object]$Development)
            return @(
                for ($index = 0; $index -lt $Development.attempts.Count; $index++) {
                    [pscustomobject]@{
                        Mode = 'HistoricalDevelopmentPreparation'
                        OriginalIndex = $index
                        OriginalAttempt = $Development.attempts[$index]
                    }
                }
            )
        }
        function New-HistoryBudgetInputs {
            param([int]$DevelopmentCount,[int]$NativeCount)
            if ($DevelopmentCount -lt 59) { throw 'A G16 budget fixture must preserve all fifty-nine prior development charges.' }
            $development = New-HistoryTestRecord -SuffixCount ($DevelopmentCount-59)
            $historical = New-HistoryTestRows $development
            $genesis = [pscustomobject]@{
                Entries=$historical;CandidateProofs=@(
                    [pscustomobject]@{SourceManifestSha256=('a'*64)}
                    [pscustomobject]@{SourceManifestSha256=('b'*64)}
                )
            }
            $entries = @($historical)
            $sequence = & $script:historyModule { Get-PspktContainmentNativeSequence }
            for ($index = 0; $index -lt $NativeCount; $index++) {
                $requested = $sequence[[Math]::Min($index,$sequence.Count-1)]
                $edition = $requested.Edition
                $manifestSha256 = if ($edition -ceq 'Desktop') { 'a'*64 } else { 'b'*64 }
                $path = Join-Path $TestDrive ('g13-outcome-'+[Guid]::NewGuid().ToString('N')+'.json')
                $classification = if ($requested.Mode -ceq 'Preflight') {
                    'TrustedHostConfigurationPreflightPassed'
                } elseif ($requested.Mode -ceq 'Component') { 'ComponentObservation' }
                elseif ($requested.CaseId -ceq 'PowerShell.ParentLossEnabled') { 'ProductionOwnerLossObserved' }
                elseif ($requested.CaseId.StartsWith('Control.',[StringComparison]::Ordinal)) { 'ControlSourceOnly' }
                else { 'ProductionRun' }
                $outcome = [pscustomobject]@{
                    Version=1;Mode=$requested.Mode;CaseId=$requested.CaseId
                    Edition=$edition;SourceManifestSha256=$manifestSha256
                    SourceReviewApprovalSha256=('d'*64);LedgerChargeSha256=('f'*64)
                    HostExecutableSha256=('e'*64)
                    Classification=$classification
                    EligibleForNativeCases=($requested.Mode -ceq 'Preflight');CleanupComplete=$true;Status='Passed'
                    Admission=[pscustomobject]@{Observed='SyntheticTestDriveOnly'}
                    PreflightObservations=[pscustomobject]@{CleanupComplete=$true}
                    CaseEvidence=[pscustomobject]@{
                        CaseId=$requested.CaseId;Classification=$classification;HostExecutableSha256=('e'*64)
                    }
                    PrerequisiteRecord=$(if ($requested.CaseId -cin @('PowerShell.Basic','Control.CloseCalibration')) {
                        'BoundedTestDrivePrerequisite'
                    } else { $null })
                }
                $entries += [pscustomobject]@{
                    Edition=$edition;Mode=$requested.Mode;CaseId=$requested.CaseId
                    SourceManifestSha256=$manifestSha256;OutcomePath=$path
                    OutcomeSha256=(Write-HistoryTestJson $path $outcome)
                }
            }
            return [pscustomobject]@{
                Development=$development;Genesis=$genesis
                Ledger=[pscustomobject]@{Version=2;GenesisSha256=('c'*64);Entries=$entries}
            }
        }
        function Invoke-HistoryLedger {
            param([object]$Fixture,[string]$Edition,[string]$Mode='Preflight',
                [string]$CaseId='Preflight.HostConfiguration')
            return (& $script:historyModule {
                param($fixture,$edition,$mode,$caseId)
                $manifestSha256=if($edition -ceq 'Desktop'){'a'*64}else{'b'*64}
                Assert-PspktContainmentLedger $fixture.Ledger $edition $manifestSha256 `
                    $mode $caseId $null $null ('c'*64) $fixture.Genesis `
                    $fixture.Development ('d'*64) ('e'*64) ('f'*64)
            } $Fixture $Edition $Mode $CaseId)
        }
        function New-HistoryTestImages {
            $names = @('production.dll','fixture-support.dll','control-fixture.dll',
                'component.dll','lab.dll','shipping-run-driver.dll')
            return @(
                foreach ($name in $names) {
                    [pscustomobject]@{
                        Name=$name;Sha256=('a'*64);Length=123
                        FullName='Fixture, Version=1.0.0.0'
                        Mvid='11111111-1111-1111-1111-111111111111'
                        References=@('System');Types=@('<PrivateImplementationDetails>','Fixture.Type')
                        ExportedTypes=@('Fixture.Type');PublicSignatures=@('Fixture.Type.Method()')
                        SourcePaths=@('Fixtures\fixture.cs')
                    }
                }
            )
        }
        function Write-HistoryTestJson {
            param([string]$Path,[object]$Record)
            [IO.File]::WriteAllText($Path,(ConvertTo-Json -InputObject $Record -Depth 20 -Compress),
                [Text.UTF8Encoding]::new($false))
            return (Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant()
        }
        function Set-HistoryPinnedInput {
            param([string]$AuthorityPath,[string]$AuthoritySha256,[string]$FixturePath)
            $fixtureSha256 = (Get-FileHash -LiteralPath $FixturePath -Algorithm SHA256).Hash.ToLowerInvariant()
            & $script:historyModule {
                param($authorityPath,$authoritySha256,$fixturePath,$fixtureSha256)
                $script:historyPinnedInputs[$authorityPath]=[pscustomobject]@{
                    AuthorityPath=$authorityPath;AuthoritySha256=$authoritySha256
                    FixturePath=$fixturePath;FixtureSha256=$fixtureSha256
                }
            } $AuthorityPath $AuthoritySha256 $FixturePath $fixtureSha256
        }
        function Clear-HistoryPinnedInputs {
            & $script:historyModule { $script:historyPinnedInputs=@{} }
        }
        function Clear-HistoryReadLog {
            & $script:historyModule { $script:historyReadLog.Clear() }
        }
        function Invoke-HistoryPreparationShape {
            param([object]$Preparation)
            & $script:historyModule {
                param($preparation,$statement)
                & ([ScriptBlock]::Create($statement))
            } $Preparation $script:preparationShapeStatement
        }
        function New-HistoryFreshCandidateInputs {
            param([object]$Inventory,[object]$Development,[string]$OwnedDirectory)
            $candidateRows = @(
                foreach ($edition in @('Desktop','Core')) {
                    $attemptDirectory = Join-Path $OwnedDirectory ('fresh-' + $edition)
                    $imagesDirectory = Join-Path $attemptDirectory 'images'
                    [void][IO.Directory]::CreateDirectory($imagesDirectory)
                    $images = @(
                        foreach ($definition in $Inventory.Images) {
                            $imagePath = Join-Path $imagesDirectory $definition.Name
                            $imageBytes = [Text.UTF8Encoding]::new($false).GetBytes(
                                'fresh candidate image: ' + $edition + ':' + $definition.Name)
                            [IO.File]::WriteAllBytes($imagePath,$imageBytes)
                            [pscustomobject]@{
                                Name=$definition.Name
                                Sha256=(Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash.ToLowerInvariant()
                                Length=$imageBytes.Length
                                FullName='TestDrive.Candidate, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null'
                                Mvid=[Guid]::NewGuid().ToString('D')
                                References=@('System')
                                Types=@('TestDrive.CandidateType')
                                ExportedTypes=@('TestDrive.CandidateType')
                                PublicSignatures=@('TestDrive.CandidateType.Observe()')
                                SourcePaths=[string[]]$definition.Sources
                            }
                        }
                    )
                    $historicalCompileSources = [object[]]@(
                        foreach ($currentSource in $Inventory.Compile) {
                            $retainedSource = Copy-HistoryTestRecord $currentSource
                            if ($retainedSource -isnot [pscustomobject]) {
                                throw 'A TestDrive retained compilation source is not one parsed record.'
                            }
                            $retainedSource
                        }
                    )
                    if ($historicalCompileSources.Count -ne 29) {
                        throw 'The TestDrive retained compilation contract does not contain 29 separate records.'
                    }
                    $historicalIndex = 0
                    foreach ($source in $historicalCompileSources) {
                        if (-not ([string]$source.Path).EndsWith('.cs',[StringComparison]::Ordinal)) {
                            $historicalPath = Join-Path $attemptDirectory (
                                'historical-ps-' + $historicalIndex + '.txt')
                            $historicalBytes = [Text.UTF8Encoding]::new($false).GetBytes(
                                'original compile-time PS bytes: ' + $source.Path)
                            [IO.File]::WriteAllBytes($historicalPath,$historicalBytes)
                            $source.Sha256 = (Get-FileHash -LiteralPath $historicalPath `
                                -Algorithm SHA256).Hash.ToLowerInvariant()
                            $source.Length = $historicalBytes.Length
                            $historicalIndex++
                        }
                    }
                    if ($historicalIndex -ne 7) {
                        throw 'The TestDrive retained compilation contract requires seven historical PS pins.'
                    }
                    $contract = [ordered]@{
                        SchemaVersion=1;Classification='SourceCandidatePendingExactReview'
                        ProductionNamespace='Pspkt.Certification.ProcessContainment'
                        ProductionPublicTypes=@('ContainedPowerShellFailure','ContainedPowerShellOutcome',
                            'ContainedPowerShellRequest','ContainedPowerShellResult','ContainedPowerShellRunner')
                        Sources=[object[]]$historicalCompileSources
                        Images=[object[]]$Inventory.Images
                        SourceApproved=$false;LiveEligible=$false
                    }
                    $contractPath = Join-Path $attemptDirectory 'compilation-contract.ps1'
                    $contractText = "@'`r`n" +
                        (ConvertTo-Json -InputObject $contract -Depth 20 -Compress) +
                        "`r`n'@ | Microsoft.PowerShell.Utility\ConvertFrom-Json`r`n"
                    [IO.File]::WriteAllText($contractPath,$contractText,
                        [Text.UTF8Encoding]::new($false))
                    $contractSha = (Get-FileHash -LiteralPath $contractPath -Algorithm SHA256).Hash.ToLowerInvariant()
                    $manifest = [ordered]@{
                        SchemaVersion=1;Classification='CompiledCandidateNotSourceApproved'
                        Edition=$edition;Images=$images;SourceApproved=$false;LiveEligible=$false
                    }
                    $manifestPath = Join-Path $imagesDirectory 'source-manifest.v1.json'
                    $manifestSha = Write-HistoryTestJson $manifestPath $manifest
                    $compilation = [ordered]@{
                        SchemaVersion=1;Classification='CompiledCandidateNotSourceApproved'
                        Edition=$edition;Images=$images;SourceApproved=$false;LiveEligible=$false
                        ContractSha256=$contractSha
                    }
                    $recordPath = Join-Path $imagesDirectory 'compilation-record.v1.json'
                    $recordSha = Write-HistoryTestJson $recordPath $compilation
                    $attemptId = if ($edition -ceq 'Desktop') {
                        'G16.Candidate.Desktop.01'
                    } else { 'G16.Candidate.Core.01' }
                    $Development.attempts += [pscustomobject]@{
                        id=$attemptId;edition=$edition;kind='trusted-preparation'
                        state='CompilationPassedPendingSourceReview';directory=$attemptDirectory
                        scope='Complete six-image compilation candidate; not source approval, component or live qualification'
                        exitCode=0;compilationRecordPath=$recordPath
                        compilationRecordSha256=$recordSha
                        compilationContractPath=$contractPath
                        compilationContractSha256=$contractSha
                    }
                    $Development.$edition.preparation++
                    [pscustomobject]@{
                        Edition=$edition;ImagesDirectory=$imagesDirectory;Images=$images
                        ManifestPath=$manifestPath;ManifestSha256=$manifestSha
                        Proof=[pscustomobject]@{
                            Edition=$edition;AttemptId=$attemptId
                            CompilationRecordPath=$recordPath;CompilationRecordSha256=$recordSha
                            SourceManifestSha256=$manifestSha
                            CompilationContractPath=$contractPath
                            CompilationContractSha256=$contractSha
                        }
                    }
                }
            )
            return $candidateRows
        }
        function Set-HistoryManagedResultMutation {
            param([object]$Result,[string]$Mutation,[object[]]$Sources,
                [object[]]$Candidates,[string]$OwnedDirectory)
            switch ($Mutation) {
                'failed' {
                    $Result.failed=1;$Result.passed=$script:managedExpectedTestCount - 1
                    $Result.result='Failed'
                }
                'incomplete' { $Result.total=$script:managedExpectedTestCount + 1 }
                'test-digest' { $Result.TestSourceSha256='d'*64 }
                'source-pins' {
                    $Result.SourcePins = Copy-HistoryTestRecord $Sources
                    $Result.SourcePins[1].Sha256='d'*64
                }
                'stale-directory' {
                    $Result.CandidateImageDirectory=Join-Path $OwnedDirectory 'Source15'
                }
                'missing-directory' {
                    [void]$Result.PSObject.Properties.Remove('CandidateImageDirectory')
                }
                'wrong-edition-image' {
                    $Result.ColdPairImages[0].Sha256=$Candidates[1].Images[1].Sha256
                }
                'cold-digest' { $Result.ColdPairImages[0].Sha256='f'*64 }
                'cold-mvid' { $Result.ColdPairImages[0].Mvid=[Guid]::Empty.ToString('D') }
                'cold-swap' { [array]::Reverse($Result.ColdPairImages) }
                'cold-missing' { $Result.ColdPairImages=@($Result.ColdPairImages[0]) }
            }
        }
        function New-HistoryManagedInputs {
            param([string]$Mutation,[switch]$Independent,[switch]$OwnSources)
            if ($Mutation -ceq '' -and -not $Independent -and
                $null -ne $script:sharedManagedInputs) {
                Select-HistoryPriorLedger $script:sharedManagedInputs.PriorLedgerFixtures
                return $script:sharedManagedInputs
            }
            if ($Mutation -cne '' -and -not $Independent -and
                -not $OwnSources -and $null -ne $script:sharedManagedInputs) {
                return (New-HistoryMutatedManagedInputs $Mutation)
            }
            $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($directory)
            $development = New-HistoryTestRecord
            $inventory = if ($OwnSources -or $null -eq $script:sharedSourceInventory) {
                New-HistorySourceInventory (Join-Path $directory 'sources')
            } else { $script:sharedSourceInventory }
            $sources = $inventory.Reviewed
            $candidates = New-HistoryFreshCandidateInputs $inventory $development $directory
            $prior=Set-HistoryPriorLedger ([object[]]$development.attempts[0..58])
            $proofs = @($candidates | ForEach-Object { $_.Proof })
            $rows = @()
            foreach ($edition in @('Desktop','Core')) {
                $candidate = @($candidates | Where-Object Edition -ceq $edition)[0]
                $attemptDirectory = Join-Path $directory $edition
                [void][IO.Directory]::CreateDirectory($attemptDirectory)
                $development.attempts += [pscustomobject]@{
                    id=('G16.Managed.VM.'+$edition+'.01');edition=$edition;kind='trusted-preparation'
                    state='DevelopmentGreenObserved';directory=$attemptDirectory;exitCode=0
                    VMName='skill-vm-02';VMId='682423f4-4e1d-49d3-97ae-fc4329b4400b'
                }
                $development.$edition.preparation++
                $result = [pscustomobject]@{
                    scope='managed-development-tests-not-prepared-capsule-or-live-qualification'
                    hostEdition=$edition;pesterVersion='5.7.1';passed=$script:managedExpectedTestCount;failed=0
                    result='Passed';total=$script:managedExpectedTestCount
                    failureMessages=@();setupFailureMessages=@();skipped=0
                    experimentalCreateProcessCalls=$null;evidenceCeiling='Managed development only'
                    liveQualificationEligible=$false;TestSourceSha256=$inventory.TestSha256
                    SourcePins=$sources;CandidateImageDirectory=$candidate.ImagesDirectory
                    ColdPairImages=@(
                        [pscustomobject]@{
                            Name=$candidate.Images[1].Name;Sha256=$candidate.Images[1].Sha256
                            Mvid=$candidate.Images[1].Mvid
                        }
                        [pscustomobject]@{
                            Name=$candidate.Images[0].Name;Sha256=$candidate.Images[0].Sha256
                            Mvid=$candidate.Images[0].Mvid
                        }
                    )
                }
                if ($edition -eq 'Desktop') {
                    Set-HistoryManagedResultMutation $result $Mutation $sources $candidates $directory
                }
                $resultPath = Join-Path $attemptDirectory 'result.json'
                $rows += [pscustomobject]@{
                    Edition=$edition;OriginalIndex=($development.attempts.Count - 1)
                    ResultPath=$resultPath;ResultSha256=(Write-HistoryTestJson $resultPath $result)
                    ExpectedTestCount=$script:managedExpectedTestCount
                    TestSourceSha256=$inventory.TestSha256
                }
            }
            if ($Mutation -eq 'later-charge') {
                $development.attempts += [pscustomobject]@{
                    id='Development.Later';edition='Desktop';kind='trusted-preparation'
                    state='Reserved';directory=(Join-Path $directory 'later')
                }
                $development.Desktop.preparation++
            }
            $bindings = @(
                foreach ($edition in @('Desktop','Core')) {
                    $candidate = @($candidates | Where-Object Edition -ceq $edition)[0]
                    $reviewers = @(
                        foreach ($family in @('GPT','Grok')) {
                            $receiptPath = Join-Path $directory ($edition + '-' + $family + '-review.json')
                            $receipt = [pscustomobject]@{
                                Version=1;Edition=$edition
                                SourceManifestSha256=$candidate.ManifestSha256
                                ReviewerFamily=$family;ReviewedSources=$sources
                                ReviewedImages=$candidate.Images;ManagedValidation=$rows
                                Verdict='CODE_REVIEW_READY'
                            }
                            [pscustomobject]@{
                                Family=$family;Verdict='CODE_REVIEW_READY'
                                ReceiptPath=$receiptPath
                                ReceiptSha256=(Write-HistoryTestJson $receiptPath $receipt)
                            }
                        }
                    )
                    $approvalPath = Join-Path $directory ($edition + '-approval.json')
                    $approval = [pscustomobject]@{
                        SchemaVersion=1;Classification='ExactSourceAndImagesReviewed'
                        SourceManifestSha256=$candidate.ManifestSha256;Edition=$edition
                        Sources=$sources;Images=$candidate.Images;Reviewers=$reviewers
                        ManagedValidation=$rows;Approved=$true
                    }
                    $approvalSha = Write-HistoryTestJson $approvalPath $approval
                    $preparationPath = Join-Path $directory ($edition + '-preparation.json')
                    $pinByPath = @{}
                    foreach ($source in $inventory.Runtime) { $pinByPath[[string]$source.Path] = $source }
                    $scriptPins = @{}
                    foreach ($property in @(
                        @{Name='HostScript';Leaf='Invoke-PspktContainmentQualificationHost.ps1'}
                        @{Name='BootstrapScript';Leaf='Invoke-PspktContainmentBootstrapComponent.ps1'}
                        @{Name='PreflightScript';Leaf='Invoke-PspktContainmentHostPreflight.ps1'}
                        @{Name='FixtureScript';Leaf='Invoke-PspktContainedPowerShellFixture.ps1'}
                        @{Name='WatchdogScript';Leaf='Invoke-PspktContainmentQualificationWatchdog.ps1'}
                        @{Name='Validator';Leaf='Invoke-PspktPhase4ProcessContainmentValidators.ps1'}
                    )) {
                        $relative = if ($property.Name -ceq 'Validator') {
                            $script:historyValidatorSource
                        } else { 'tests\phase4-process-containment\Fixtures\' + $property.Leaf }
                        $scriptPins[$property.Name] = [pscustomobject]@{
                            Path=(Join-Path $inventory.Root $relative)
                            Sha256=$pinByPath[$relative].Sha256
                        }
                    }
                    $preparation = [pscustomobject]@{
                        Version=1;RepositoryRoot=$inventory.Root;Sources=$inventory.Runtime
                        Edition=$edition;SourceManifestSha256=$candidate.ManifestSha256
                        SourceReviewApprovalSha256=$approvalSha
                        ImageDirectory=$candidate.ImagesDirectory
                        HostExecutable=[pscustomobject]@{
                            Path=$(if ($edition -ceq 'Desktop') {
                                'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                            } else { 'C:\Program Files\PowerShell\7\pwsh.exe' })
                            Sha256=$script:approvedGeneration.StartupProfiles.$edition.HostExecutableSha256
                            Identity='1:00000000000000000000000000000001'
                        }
                        DesktopExecutable=[pscustomobject]@{
                            Path='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                            Sha256=$script:approvedGeneration.StartupProfiles.Desktop.HostExecutableSha256
                            Identity='1:00000000000000000000000000000001'
                        }
                        Helper=[pscustomobject]@{
                            Path='C:\Windows\System32\conhost.exe';Sha256=('e'*64)
                            Identity='1:00000000000000000000000000000002'
                        }
                        HostScript=$scriptPins.HostScript
                        BootstrapScript=$scriptPins.BootstrapScript
                        PreflightScript=$scriptPins.PreflightScript
                        FixtureScript=$scriptPins.FixtureScript
                        WatchdogScript=$scriptPins.WatchdogScript
                        Validator=$scriptPins.Validator
                        System=[pscustomobject]@{
                            SystemDrive='C:';SystemRoot='C:\Windows';WINDIR='C:\Windows'
                            ProgramData='C:\ProgramData';ProgramFiles='C:\Program Files'
                        }
                        ExpectedChildModulePath=$(if ($edition -ceq 'Desktop') {
                            'C:\Users\AdminUser\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
                        } else {
                            'C:\Users\AdminUser\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;c:\program files\powershell\7\Modules;;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
                        })
                        ExpectedPolicy=[pscustomobject]@{
                            MachinePolicy='Undefined';UserPolicy='Undefined';Process='Bypass'
                            CurrentUser='Restricted';LocalMachine='Restricted';Effective='Bypass'
                        }
                        ExpectedFixturePackage='NoPackage';RejectedPackageFullName='RejectedPackage'
                        ShippingStimuli=@();DesktopEligibilityPath=$null
                        DesktopEligibilitySha256=$null;EligibilityPath=$null;EligibilitySha256=$null
                        StartupModel=(Copy-HistoryTestRecord $script:approvedGeneration.StartupProfiles.$edition)
                    }
                    [pscustomobject]@{
                        Edition=$edition;SourceReviewApprovalPath=$approvalPath
                        SourceReviewApprovalSha256=$approvalSha
                        SourceManifestPath=$candidate.ManifestPath
                        SourceManifestSha256=$candidate.ManifestSha256
                        PreparationRecordPath=$preparationPath
                        PreparationRecordSha256=(Write-HistoryTestJson $preparationPath $preparation)
                    }
                }
            )
            Select-HistoryPriorLedger $prior
            return [pscustomobject]@{
                Development=$development;Rows=$rows;Bindings=$bindings
                CandidateProofs=$proofs;Inventory=$inventory;Candidates=$candidates
                PriorLedgerFixtures=$prior
            }
        }
        function New-HistoryMutatedManagedInputs {
            param([string]$Mutation)
            $inputs = Copy-HistoryTestRecord $script:sharedManagedInputs
            $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($directory)
            if ($Mutation -ceq 'later-charge') {
                $inputs.Development.attempts += [pscustomobject]@{
                    id='Development.Later';edition='Desktop';kind='trusted-preparation'
                    state='Reserved';directory=(Join-Path $directory 'later')
                }
                $inputs.Development.Desktop.preparation++
                Select-HistoryPriorLedger $inputs.PriorLedgerFixtures
                return $inputs
            }
            $desktopAttempt = $inputs.Development.attempts[[int]$inputs.Rows[0].OriginalIndex]
            $desktopAttempt.directory = Join-Path $directory 'Desktop'
            [void][IO.Directory]::CreateDirectory($desktopAttempt.directory)
            $originalResult = $script:sharedManagedInputs.Rows[0].ResultPath
            $result = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($originalResult))
            Set-HistoryManagedResultMutation $result $Mutation $inputs.Inventory.Reviewed `
                $inputs.Candidates $directory
            $inputs.Rows[0].ResultPath = Join-Path $desktopAttempt.directory 'result.json'
            $inputs.Rows[0].ResultSha256 = Write-HistoryTestJson `
                $inputs.Rows[0].ResultPath $result
            foreach ($binding in $inputs.Bindings) {
                $approval = ConvertFrom-Json -InputObject (
                    [IO.File]::ReadAllText($binding.SourceReviewApprovalPath))
                $approval.ManagedValidation = $inputs.Rows
                foreach ($reviewer in $approval.Reviewers) {
                    $receipt = ConvertFrom-Json -InputObject (
                        [IO.File]::ReadAllText($reviewer.ReceiptPath))
                    $receipt.ManagedValidation = $inputs.Rows
                    $receiptPath = Join-Path $directory (
                        $binding.Edition + '-' + $reviewer.Family + '-review.json')
                    $reviewer.ReceiptSha256 = Write-HistoryTestJson $receiptPath $receipt
                    $reviewer.ReceiptPath = $receiptPath
                }
                $approvalPath = Join-Path $directory ($binding.Edition + '-approval.json')
                $approvalSha = Write-HistoryTestJson $approvalPath $approval
                $preparation = ConvertFrom-Json -InputObject (
                    [IO.File]::ReadAllText($binding.PreparationRecordPath))
                $preparation.SourceReviewApprovalSha256 = $approvalSha
                $preparationPath = Join-Path $directory ($binding.Edition + '-preparation.json')
                $binding.PreparationRecordSha256 = Write-HistoryTestJson $preparationPath $preparation
                $binding.PreparationRecordPath = $preparationPath
                $binding.SourceReviewApprovalPath = $approvalPath
                $binding.SourceReviewApprovalSha256 = $approvalSha
            }
            Select-HistoryPriorLedger $inputs.PriorLedgerFixtures
            return $inputs
        }
        function Update-HistoryCurrentScriptProof {
            param([object]$Inputs,[string]$RelativeScript)
            if ($script:historyFixtureScripts -cnotcontains $RelativeScript) {
                throw 'Only one closed current fixture-script pin may be revised in TestDrive.'
            }
            $currentPath = Join-Path $Inputs.Inventory.Root $RelativeScript
            [IO.File]::AppendAllText($currentPath,'current reviewed script revision',
                [Text.UTF8Encoding]::new($false))
            $currentSha = (Get-FileHash -LiteralPath $currentPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $currentLength = [IO.File]::ReadAllBytes($currentPath).Length
            foreach ($inventoryKind in @('Reviewed','Runtime','Compile')) {
                $set = $Inputs.Inventory.PSObject.Properties[$inventoryKind].Value
                $source = @($set | Where-Object Path -ceq $RelativeScript)[0]
                $source.Sha256 = $currentSha
                if ($null -ne $source.PSObject.Properties['Length']) {
                    $source.Length = $currentLength
                }
            }
            foreach ($row in $Inputs.Rows) {
                $result = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($row.ResultPath))
                $result.SourcePins = $Inputs.Inventory.Reviewed
                $row.ResultSha256 = Write-HistoryTestJson $row.ResultPath $result
            }
            foreach ($binding in $Inputs.Bindings) {
                $approval = ConvertFrom-Json -InputObject (
                    [IO.File]::ReadAllText($binding.SourceReviewApprovalPath))
                $approval.Sources = $Inputs.Inventory.Reviewed
                $approval.ManagedValidation = $Inputs.Rows
                foreach ($reviewer in $approval.Reviewers) {
                    $receipt = ConvertFrom-Json -InputObject (
                        [IO.File]::ReadAllText($reviewer.ReceiptPath))
                    $receipt.ReviewedSources = $Inputs.Inventory.Reviewed
                    $receipt.ManagedValidation = $Inputs.Rows
                    $reviewer.ReceiptSha256 = Write-HistoryTestJson $reviewer.ReceiptPath $receipt
                }
                $binding.SourceReviewApprovalSha256 = Write-HistoryTestJson `
                    $binding.SourceReviewApprovalPath $approval
                $preparation = ConvertFrom-Json -InputObject (
                    [IO.File]::ReadAllText($binding.PreparationRecordPath))
                $preparation.Sources = $Inputs.Inventory.Runtime
                $preparation.HostScript.Sha256 = $currentSha
                $preparation.SourceReviewApprovalSha256 = $binding.SourceReviewApprovalSha256
                $binding.PreparationRecordSha256 = Write-HistoryTestJson `
                    $binding.PreparationRecordPath $preparation
            }
        }
        function New-HistoryGenesisInputs {
            param([switch]$Independent,[switch]$OwnSources)
            $inputs = Copy-HistoryTestRecord (
                New-HistoryManagedInputs '' -Independent:$Independent -OwnSources:$OwnSources)
            $authorizationRoot = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($authorizationRoot)
            $baselinePath = $script:approvedGeneration.Predecessor.LedgerPath
            $baselineSha = $script:approvedGeneration.Predecessor.LedgerSha256
            $baselineFixturePath = Join-Path $authorizationRoot 'g1-raw-history.txt'
            [IO.File]::WriteAllText($baselineFixturePath,'G1 raw baseline bytes are not a G2 JSON quota input',
                [Text.UTF8Encoding]::new($false))
            Set-HistoryPinnedInput $baselinePath $baselineSha $baselineFixturePath
            $developmentPath = $script:approvedGeneration.Paths.DevelopmentLedgerPath
            $developmentFixturePath = Join-Path $authorizationRoot 'g2-development.json'
            $developmentSha = Write-HistoryTestJson $developmentFixturePath $inputs.Development
            Set-HistoryPinnedInput $developmentPath $developmentSha $developmentFixturePath
            $genesis = [pscustomobject]@{
                Version=3;BaselineDevelopmentLedgerPath=$baselinePath
                BaselineDevelopmentLedgerSha256=$baselineSha
                DevelopmentLedgerPath=$developmentPath
                DevelopmentLedgerSha256=$developmentSha
                Entries=(New-HistoryTestRows $inputs.Development)
                CandidateProofs=$inputs.CandidateProofs
                ManagedValidation=$inputs.Rows
                GenerationRecordPath=$script:generationPath
                GenerationRecordSha256=$script:generationSha256
            }
            Select-HistoryPriorLedger $inputs.PriorLedgerFixtures
            return [pscustomobject]@{
                Managed=$inputs;Genesis=$genesis;AuthorizationRoot=$authorizationRoot
                BaselinePath=$baselinePath
                BaselineSha256=$baselineSha;DevelopmentPath=$developmentPath
                DevelopmentSha256=$developmentSha;DevelopmentFixturePath=$developmentFixturePath
                BaselineFixturePath=$inputs.PriorLedgerFixtures.G3Path
                ControllerPath=(Join-Path $inputs.Inventory.Root `
                    'tests\phase4-process-containment\Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1')
                QualificationRoot=(Join-Path $authorizationRoot 'qualification-g2')
                SealPath=(Join-Path $authorizationRoot 'development-seal.json')
            }
        }
        function New-HistoryPredecessorInputs {
            $generation = Copy-HistoryTestRecord $script:approvedGeneration
            $directory = Join-Path $TestDrive ('predecessor-'+[Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($directory)
            $paths = @{}
            foreach ($name in @('Ledger','Seal','Genesis','InitialChain','TerminalCharge','TerminalOutcome','BoundaryRecord')) {
                $path = Join-Path $directory ($name+'.json')
                $record = if ($name -ceq 'TerminalOutcome') {
                    [pscustomobject]@{
                        Status='Passed';CleanupComplete=$true;Edition='Core';Mode='Preflight'
                        CaseId='Preflight.HostConfiguration';SourceManifestSha256=('b'*64)
                        LedgerChargeSha256=$generation.Predecessor.TerminalChargeSha256
                    }
                } elseif ($name -ceq 'TerminalCharge') {
                    $entries=@(
                        for ($index=0;$index -lt ($generation.Predecessor.Entries-1);$index++) {
                            [pscustomobject]@{HistoricalIndex=$index}
                        }
                        [pscustomobject]@{
                            Edition='Core';Mode='Preflight';CaseId='Preflight.HostConfiguration'
                            SourceManifestSha256=('b'*64)
                            OutcomePath=$generation.Predecessor.TerminalOutcomePath
                            OutcomeSha256=$null
                        }
                    )
                    [pscustomobject]@{Entries=$entries}
                } else { [pscustomobject]@{SyntheticPreservedInput=$name} }
                [void](Write-HistoryTestJson $path $record)
                Set-HistoryPinnedInput $generation.Predecessor.($name+'Path') `
                    $generation.Predecessor.($name+'Sha256') $path
                $paths[$name]=$path
            }
            $headPath = Join-Path $directory 'head.v1.txt'
            [IO.File]::WriteAllBytes($headPath,
                [Text.Encoding]::ASCII.GetBytes($generation.Predecessor.HeadContent))
            $headSha256=(Get-FileHash -LiteralPath $headPath -Algorithm SHA256).Hash.ToLowerInvariant()
            Set-HistoryPinnedInput $generation.Predecessor.HeadPath $headSha256 $headPath
            return [pscustomobject]@{
                Generation=$generation;Paths=$paths;HeadPath=$headPath;HeadSha256=$headSha256
            }
        }
        $script:sharedSourceInventory = New-HistorySourceInventory `
            (Join-Path $TestDrive 'shared-source-inventory')
        $script:sharedManagedInputs = New-HistoryManagedInputs '' -Independent
    }

    BeforeEach {
        Clear-HistoryPinnedInputs
    }

    AfterAll {
        if ($null -ne $ManagedComparisonCapture) {
            $ManagedComparisonCapture.History.FinalCounters=(
                & $script:historyModule { Get-PspktContainmentJsonComparisonState } |
                    Select-Object Calls,Matched,Mismatch,RequiresPowerShell,StringCalls)
        }
        $script:historyModule = $null
        $script:sharedManagedInputs = $null
        $script:sharedSourceInventory = $null
    }

    It 'keeps the generated compile contract and embedded validator pin current' {
        $repository = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
        $contractPath = Join-Path $repository 'certification\process-containment\lib\Pspkt.Certification.ProcessContainmentContract.ps1'
        $contract = & $contractPath
        foreach ($source in $contract.Sources) {
            $path = Join-Path $repository $source.Path
            [IO.File]::ReadAllBytes($path).Length | Should -Be $source.Length
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() |
                Should -BeExactly $source.Sha256
        }
        $tokens=$null
        $errors=$null
        $validator = [Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $repository $script:historyValidatorSource),[ref]$tokens,[ref]$errors)
        $assignment = @($validator.FindAll({
            param($node)
            $node -is [Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -ceq '$expectedContractSha256'
        },$true))
        $assignment.Count | Should -Be 1
        $literal = @($assignment[0].FindAll({
            param($node)
            $node -is [Management.Automation.Language.StringConstantExpressionAst]
        },$true))
        $literal[0].Value | Should -BeExactly `
            ((Get-FileHash -LiteralPath $contractPath -Algorithm SHA256).Hash.ToLowerInvariant())
    }

    It 'patches the prior Desktop terminal SHA before admitting the G2 Core preflight' {
        $fixture=New-HistoryBudgetInputs 59 1
        $entry=$fixture.Ledger.Entries[59]
        $sha=$entry.OutcomeSha256
        $entry.OutcomeSha256=$null
        $selected=& $script:historyModule {
            param($fixture,$entry,$sha)
            Assert-PspktContainmentLedger $fixture.Ledger 'Core' ('b'*64) 'Preflight' `
                'Preflight.HostConfiguration' $entry.OutcomePath $sha ('c'*64) `
                $fixture.Genesis $fixture.Development ('d'*64) ('e'*64) ('f'*64)
        } $fixture $entry $sha
        $selected.Entries[59].OutcomeSha256 | Should -BeExactly $sha
        $selected.DesktopPreflight.OutcomePath | Should -BeExactly $entry.OutcomePath
        $selected.PriorLiveEvidence.Basic | Should -BeNullOrEmpty
        $selected.PriorLiveEvidence.Calibration | Should -BeNullOrEmpty
    }

    It 'rejects changed or unpinned preserved tiers in the G11 development prefix <Mutation>' -TestCases @(
        @{Mutation='changed-row'}
        @{Mutation='fifteen-row-prior'}
        @{Mutation='reordered'}
        @{Mutation='prior-counters'}
        @{Mutation='prior-scope'}
        @{Mutation='prior-authorization'}
        @{Mutation='prefix-pin-sha'}
        @{Mutation='baseline-changed-row'}
        @{Mutation='failed-row-relabeled'}
        @{Mutation='failed-g11-relabeled'}
        @{Mutation='diagnostic-g11-relabeled'}
    ) {
        param($Mutation)
        $development=New-HistoryTestRecord
        { & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development } | Should -Not -Throw
        $priorFixtures=& $script:historyModule {
            param($generation)
            $g15=Read-PspktContainmentPinnedJson $generation.PriorGenerationPath `
                $generation.PriorGenerationSha256 262144
            $g14=Read-PspktContainmentPinnedJson $g15.PriorGenerationPath `
                $g15.PriorGenerationSha256 262144
            $g13=Read-PspktContainmentPinnedJson $g14.PriorGenerationPath `
                $g14.PriorGenerationSha256 262144
            $g12=Read-PspktContainmentPinnedJson $g13.PriorGenerationPath `
                $g13.PriorGenerationSha256 262144
            $g11=Read-PspktContainmentPinnedJson $g12.PriorGenerationPath `
                $g12.PriorGenerationSha256 262144
            $g10=Read-PspktContainmentPinnedJson $g11.PriorGenerationPath `
                $g11.PriorGenerationSha256 262144
            $g9=Read-PspktContainmentPinnedJson $g10.PriorGenerationPath `
                $g10.PriorGenerationSha256 262144
            [pscustomobject]@{
                PriorPath=$script:historyPinnedInputs[$generation.PriorDevelopmentLedger.Path].FixturePath
                G14Path=$script:historyPinnedInputs[$g15.PriorDevelopmentLedger.Path].FixturePath
                G3Path=$script:historyPinnedInputs[$generation.SealedBaseline.LedgerPath].FixturePath
                G9Path=$script:historyPinnedInputs[$g10.PriorDevelopmentLedger.Path].FixturePath
                G8Path=$script:historyPinnedInputs[$g9.PriorDevelopmentLedger.Path].FixturePath
                G10Path=$script:historyPinnedInputs[$g11.PriorDevelopmentLedger.Path].FixturePath
                G11Path=$script:historyPinnedInputs[$g12.PriorDevelopmentLedger.Path].FixturePath
                G12Path=$script:historyPinnedInputs[$g13.PriorDevelopmentLedger.Path].FixturePath
                G13Path=$script:historyPinnedInputs[$g14.PriorDevelopmentLedger.Path].FixturePath
                DiagnosticPath=$script:historyPinnedInputs[$generation.SupplementalDiagnostics.Path].FixturePath
            }
        } $script:approvedGeneration
        $prior=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($priorFixtures.PriorPath))
        switch ($Mutation) {
            'changed-row' { $development.attempts[3].state='DevelopmentGreenObserved' }
            'fifteen-row-prior' { $prior.attempts=@($prior.attempts[0..14]) }
            'reordered' {
                $first=$prior.attempts[0]
                $prior.attempts[0]=$prior.attempts[1];$prior.attempts[1]=$first
            }
            'prior-counters' { $prior.Desktop.preparation=10;$prior.Core.preparation=6 }
            'prior-scope' { $prior.scope='wrong-preserved-scope' }
            'prior-authorization' { $prior.authorizationSha256='f'*64 }
            'prefix-pin-sha' { [IO.File]::AppendAllText($priorFixtures.PriorPath,'changed after pin') }
            'baseline-changed-row' {
                $baseline=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($priorFixtures.G3Path))
                $baseline.attempts[3].state='DevelopmentGreenObserved'
                [void](Write-HistoryTestJson $priorFixtures.G3Path $baseline)
            }
            'failed-row-relabeled' { $development.attempts[15].state='DevelopmentGreenObserved' }
            'failed-g11-relabeled' { $development.attempts[39].state='DevelopmentGreenObserved' }
            'diagnostic-g11-relabeled' { $development.attempts[40].state='DevelopmentGreenObserved' }
        }
        if ($Mutation -cnotin @('changed-row','prefix-pin-sha','failed-row-relabeled',
            'failed-g11-relabeled','diagnostic-g11-relabeled')) {
            [void](Write-HistoryTestJson $priorFixtures.PriorPath $prior)
            Select-HistoryPriorLedger $priorFixtures
        }
        $reject={ & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development }
        if ($Mutation -ceq 'baseline-changed-row') {
            $reject | Should -Throw '*G3.PriorLedgerPrefixMismatch*'
        } elseif ($Mutation -cin @('failed-row-relabeled','failed-g11-relabeled','diagnostic-g11-relabeled')) {
            $reject | Should -Throw '*G15.PriorLedgerPrefixMismatch*'
        } else {
            $reject | Should -Throw
        }
    }

    It 'rejects relabeling a preserved G12 preparation row' {
        $development = New-HistoryTestRecord
        $development.attempts[44].state = 'Reserved'
        { & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development } | Should -Throw '*G15.PriorLedgerPrefixMismatch*'
    }

    It 'reads the complete pinned G16 development and native history closure before admission' {
        $development=New-HistoryTestRecord
        Clear-HistoryReadLog
        & $script:historyModule {
            param($record)
            [void](Assert-PspktContainmentGenerationRecord)
            [void](Assert-PspktContainmentDevelopmentRecords $null $record)
        } $development
        $reads=@(& $script:historyModule { $script:historyReadLog.ToArray() })
        $unique=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($path in $reads) { [void]$unique.Add($path) }
        $actual=[string[]]@($unique)
        $expected=[string[]]@($script:historyGenerationPins | ForEach-Object Path)
        [Array]::Sort($actual,[StringComparer]::Ordinal)
        [Array]::Sort($expected,[StringComparer]::Ordinal)
        $actual.Count | Should -Be $expected.Count
        ($actual -join "`n") | Should -BeExactly ($expected -join "`n")
    }

    It 'rejects missing pinned recovery metadata before creating any TestDrive admission artifact <Pin>' -TestCases @(
        @{Pin='Generation'}
        @{Pin='RecoveryAuthorization'}
        @{Pin='PlanApproval'}
        @{Pin='PriorGeneration'}
        @{Pin='PriorLedger'}
        @{Pin='SealedBaselineGeneration'}
        @{Pin='SealedBaselineLedger'}
        @{Pin='G8Ledger'}
        @{Pin='G9Generation'}
        @{Pin='G9Ledger'}
        @{Pin='G10Generation'}
        @{Pin='G10Ledger'}
        @{Pin='G11Generation'}
        @{Pin='G11Ledger'}
        @{Pin='G12Generation'}
        @{Pin='G12Ledger'}
        @{Pin='G13Generation'}
        @{Pin='G13Ledger'}
        @{Pin='SupersededBoundary'}
        @{Pin='SupplementalDiagnostics'}
        @{Pin='G14Generation'}
        @{Pin='G14Ledger'}
        @{Pin='NativeChargeHistory'}
    ) {
        param($Pin)
        $development=New-HistoryTestRecord
        { & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development } | Should -Not -Throw
        $selected=@($script:historyGenerationPins | Where-Object Name -ceq $Pin)[0]
        & $script:historyModule {
            param($path,$sha256)
            Set-HistoryMissingPinnedInput $path $sha256
        } $selected.Path $selected.Sha256
        $before=[string[]]@(Get-ChildItem -LiteralPath $TestDrive -File -Recurse |
            ForEach-Object FullName)
        { & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development } | Should -Throw
        $after=[string[]]@(Get-ChildItem -LiteralPath $TestDrive -File -Recurse |
            ForEach-Object FullName)
        [Array]::Sort($before,[StringComparer]::Ordinal)
        [Array]::Sort($after,[StringComparer]::Ordinal)
        ($after -join "`n") | Should -BeExactly ($before -join "`n")
    }

    It 'rejects a changed G16 execution authorization field <Field>' -TestCases @(
        @{Field='CumulativeChargedExecutionCeiling'}
        @{Field='ChargedExecutionsAlreadyUsed'}
        @{Field='PriorNativeChargesAlreadyUsed'}
        @{Field='DevelopmentAttemptCeiling'}
        @{Field='NativeAttemptCeiling'}
        @{Field='ValidationRoundCeiling'}
        @{Field='AutomaticNativeRetries'}
        @{Field='SharedReviewRoundCeiling'}
        @{Field='SourceChangesAuthorized'}
        @{Field='Approved'}
    ) {
        param($Field)
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Not -Throw
        $authorization=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:approvedGeneration.AuthorizationPath))
        if ($Field -cin @('Approved','SourceChangesAuthorized')) { $authorization.$Field=$false }
        else { $authorization.$Field=[int]$authorization.$Field+1 }
        $path=Join-Path $TestDrive ('recovery-authorization-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $authorization)
        Set-HistoryPinnedInput $script:approvedGeneration.AuthorizationPath `
            $script:approvedGeneration.AuthorizationSha256 $path
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw
    }

    It 'preserves fifty-nine prior development charges including failed and rejected diagnostic rows without native credit' {
        $baseline = New-HistoryTestRecord
        $development = Copy-HistoryTestRecord $baseline
        $accepted = & $script:historyModule {
            param($baseline,$development)
            Assert-PspktContainmentDevelopmentRecords $baseline $development
        } $baseline $development
        $accepted.attempts.Count | Should -Be 59
        $accepted.Desktop.preparation | Should -Be 36
        $accepted.Core.preparation | Should -Be 23
        $accepted.attempts[47].state | Should -BeExactly 'CleanupIncomplete'
        $accepted.attempts[53].state | Should -BeExactly 'CleanupIncomplete'
        $accepted.attempts[54].state | Should -BeExactly 'DiagnosticFailedNotQualification'
        $accepted.attempts[54].accepted | Should -BeFalse
        $accepted.attempts[54].QualificationPassed | Should -BeFalse
        foreach ($index in 48..50) {
            $accepted.attempts[$index].accepted | Should -BeFalse
        }
        $accepted.attempts[39].state | Should -BeExactly 'DevelopmentDeadlineExceeded'
        $accepted.attempts[40].state | Should -BeExactly 'DiagnosticExitedNonzeroObserved'
        $accepted.attempts[3].state | Should -BeExactly 'Reserved'
        $accepted.attempts[6].state | Should -BeExactly 'DevelopmentFailed'
        @($accepted.attempts | Where-Object {
            $null -ne $_.PSObject.Properties['CleanupComplete'] -or
            $null -ne $_.PSObject.Properties['OutcomeSha256']
        }).Count | Should -Be 0
    }

    It 'rejects changed supplemental diagnostic history <Mutation>' -TestCases @(
        @{Mutation='state'}
        @{Mutation='accepted'}
        @{Mutation='launched'}
        @{Mutation='missing-field'}
        @{Mutation='extra-field'}
        @{Mutation='order'}
        @{Mutation='missing-row'}
        @{Mutation='duplicate-row'}
        @{Mutation='failed-G13-row'}
        @{Mutation='failed-G14-row'}
        @{Mutation='failed-PS51-diagnostic'}
    ) {
        param($Mutation)
        $development = New-HistoryTestRecord
        switch ($Mutation) {
            'state' { $development.attempts[49].state='DevelopmentGreenObserved' }
            'accepted' { $development.attempts[49].accepted=$true }
            'launched' { $development.attempts[49].launched=$false }
            'missing-field' { $development.attempts[49].PSObject.Properties.Remove('exitCode') }
            'extra-field' {
                $development.attempts[49] | Add-Member -NotePropertyName QualificationAccepted -NotePropertyValue $true
            }
            'order' {
                $first=$development.attempts[48]
                $development.attempts[48]=$development.attempts[49]
                $development.attempts[49]=$first
            }
            'missing-row' {
                $development.attempts=@($development.attempts[0..49])
                $development.Core.preparation--
            }
            'duplicate-row' {
                $development.attempts+=Copy-HistoryTestRecord $development.attempts[49]
                $development.Desktop.preparation++
            }
            'failed-G13-row' { $development.attempts[47].state='DevelopmentGreenObserved' }
            'failed-G14-row' { $development.attempts[53].state='DevelopmentGreenObserved' }
            'failed-PS51-diagnostic' { $development.attempts[54].QualificationPassed=$true }
        }
        { & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development } | Should -Throw
    }

    It 'rejects altered raw diagnostic framing or line hashes <Mutation>' -TestCases @(
        @{Mutation='line'}
        @{Mutation='CRLF'}
        @{Mutation='BOM'}
        @{Mutation='missing-final-LF'}
        @{Mutation='extra-line'}
    ) {
        param($Mutation)
        $development = New-HistoryTestRecord
        $lines = @(foreach ($row in $script:approvedGeneration.SupplementalDiagnostics.Rows) {
            $row.rawReservationLine
            $row.rawOutcomeLine
        })
        $text=($lines -join "`n")+"`n"
        switch ($Mutation) {
            'line' { $text=$text.Replace('"Seq":1','"Seq":7') }
            'CRLF' { $text=$text.Replace("`n","`r`n") }
            'BOM' { $text=[char]0xFEFF+$text }
            'missing-final-LF' { $text=$text.TrimEnd([char]10) }
            'extra-line' { $text+="`n" }
        }
        $path=Join-Path $TestDrive ('altered-diagnostics-'+[Guid]::NewGuid().ToString('N')+'.jsonl')
        [IO.File]::WriteAllText($path,$text,[Text.UTF8Encoding]::new($false))
        Set-HistoryPinnedInput $script:approvedGeneration.SupplementalDiagnostics.Path `
            $script:approvedGeneration.SupplementalDiagnostics.Sha256 $path
        { & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development } | Should -Throw '*G15.SupplementalDiagnosticMismatch*'
    }

    It 'rejects clearing the failed G14 boundary <Field>' -TestCases @(
        @{Field='RecoveryPending'}
        @{Field='CleanupAccepted'}
    ) {
        param($Field)
        $development=New-HistoryTestRecord
        $boundary=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:g15Generation.SupersededBoundary.Path))
        $boundary.$Field=-not $boundary.$Field
        $path=Join-Path $TestDrive ('altered-boundary-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $boundary)
        Set-HistoryPinnedInput $script:g15Generation.SupersededBoundary.Path `
            $script:g15Generation.SupersededBoundary.Sha256 $path
        { & $script:historyModule {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $development } | Should -Throw '*G15.FailedPriorBoundaryMismatch*'
    }

    It 'reads and publishes row-embedding ledgers above256KiB while preserving the1MiB bound' {
        $development=New-HistoryTestRecord -SuffixCount 4
        foreach ($index in 59..62) {
            $development.attempts[$index] | Add-Member -NotePropertyName scope -NotePropertyValue ('x'*80000)
        }
        $path=Join-Path $TestDrive 'large-development.json'
        $sha=Write-HistoryTestJson $path $development
        ([IO.FileInfo]::new($path)).Length | Should -BeGreaterThan 262144
        $accepted=& $script:historyModule {
            param($generation,$path,$sha)
            $script:historyPinnedInputs[$generation.Paths.DevelopmentLedgerPath]=[pscustomobject]@{
                AuthorityPath=$generation.Paths.DevelopmentLedgerPath;AuthoritySha256=$sha
                FixturePath=$path;FixtureSha256=$sha
            }
            Read-PspktContainmentDevelopmentHistory $generation.Predecessor.LedgerPath `
                $generation.Predecessor.LedgerSha256 $generation.Paths.DevelopmentLedgerPath $sha
        } $script:approvedGeneration $path $sha
        $accepted.attempts.Count | Should -Be 63
        $genesis=[pscustomobject]@{
            Version=3;DevelopmentLedgerPath=$path;DevelopmentLedgerSha256=$sha
            Entries=(New-HistoryTestRows $accepted)
        }
        $published=& $script:historyModule {
            param($genesis,$root,$seal)
            Publish-PspktContainmentGenesisFiles $genesis $root $seal
        } $genesis (Join-Path $TestDrive 'large-qualification') (Join-Path $TestDrive 'large-seal.json')
        foreach ($entry in @(
            @{Path=$published.GenesisPath;Sha256=$published.GenesisSha256}
            @{Path=$published.InitialChainPath;Sha256=$published.InitialChainSha256}
        )) {
            $read=& $script:historyModule {
                param($path,$sha)
                Read-PspktContainmentPinnedJson $path $sha 1048576
            } $entry.Path $entry.Sha256
            $read.Entries.Count | Should -Be 63
        }
        $oversized=[pscustomobject]@{Entries=@();Padding=('x'*1048576)}
        { & $script:historyModule {
            param($record,$path)
            Write-PspktContainmentImmutableJson $path $record 1048576
        } $oversized (Join-Path $TestDrive 'oversized-chain.json') } | Should -Throw
        [IO.File]::Exists((Join-Path $TestDrive 'oversized-chain.json')) | Should -BeFalse
    }

    It 'rejects changed G16 development <Mutation> before qualification' -TestCases @(
        @{Mutation='counter'}
        @{Mutation='authorization'}
        @{Mutation='scope'}
    ) {
        param($Mutation)
        $baseline = New-HistoryTestRecord
        $development = Copy-HistoryTestRecord $baseline
        switch ($Mutation) {
            'counter' { $development.Desktop.preparation = 2 }
            'authorization' { $development.authorizationSha256='f'*64 }
            'scope' { $development.scope='production-only-do-not-reset-item2' }
        }
        $rows = New-HistoryTestRows $development
        {
            & $script:historyModule {
                param($development,$rows)
                Assert-PspktContainmentGenerationBudget $development $rows
            } $development $rows
        } | Should -Throw
    }

    It 'counts a G16 supplemental preparation while preserving unresolved rows' {
        $baseline = New-HistoryTestRecord
        $development = Copy-HistoryTestRecord $baseline
        $development.attempts += [pscustomobject]@{
            id='Development.CurrentValidation';edition='Desktop';kind='trusted-preparation'
            state='Reserved';directory=(Join-Path $TestDrive 'current-validation')
        }
        $development.Desktop.preparation++
        $accepted = & $script:historyModule {
            param($baseline,$development)
            Assert-PspktContainmentDevelopmentRecords $baseline $development
        } $baseline $development
        $accepted.attempts.Count | Should -Be 60
        $accepted.Desktop.preparation | Should -Be 37
        $accepted.attempts[59].state | Should -BeExactly 'Reserved'
        $accepted.attempts[12].state | Should -BeExactly 'Reserved'
        $accepted.attempts[12].exitCode | Should -Be 1
        $accepted.attempts[11].state | Should -BeExactly 'Reserved'
        $accepted.attempts[11].exitCode | Should -Be 1
        { & $script:historyModule {
            param($expected,$actual)
            Assert-PspktContainmentSameJsonValue $expected $actual 'Preserved failed G4 attempt'
        } $baseline.attempts[11] $accepted.attempts[11] } | Should -Not -Throw
        { & $script:historyModule {
            param($expected,$actual)
            Assert-PspktContainmentSameJsonValue $expected $actual 'Preserved failed G5 attempt'
        } $baseline.attempts[12] $accepted.attempts[12] } | Should -Not -Throw
        $accepted.attempts[15].state | Should -BeExactly 'Reserved'
        foreach ($name in @('exitCode','processId','creationTime','testResult')) {
            $accepted.attempts[15].PSObject.Properties[$name] | Should -BeNullOrEmpty
        }
        { & $script:historyModule {
            param($expected,$actual)
            Assert-PspktContainmentSameJsonValue $expected $actual 'Preserved G6 timeout attempt'
        } $baseline.attempts[15] $accepted.attempts[15] } | Should -Not -Throw
    }

    It 'accepts sixty-three cumulative G16 development charges while preserving the prior allocation' {
        $baseline = New-HistoryTestRecord
        $development = Copy-HistoryTestRecord $baseline
        for ($index = 0; $index -lt 4; $index++) {
            $development.attempts += [pscustomobject]@{
                id='Supplemental.Bounded.' + $index;edition='Desktop'
                kind='trusted-preparation';state='Reserved'
                directory=(Join-Path $TestDrive ('bounded-' + $index))
            }
            $development.Desktop.preparation++
        }
        $accepted = & $script:historyModule {
            param($baseline,$development)
            Assert-PspktContainmentDevelopmentRecords $baseline $development
        } $baseline $development
        $accepted.Desktop.preparation | Should -Be 40
        $accepted.attempts.Count | Should -Be 63
    }

    It 'rejects a sixty-fourth cumulative G16 development charge before evaluating native capacity' {
        $fixture = New-HistoryBudgetInputs 64 0
        { Invoke-HistoryLedger $fixture Desktop } |
            Should -Throw '*G2.DevelopmentCeilingExceeded*'
        { Invoke-HistoryLedger $fixture Desktop Component 'Request.RequiredFieldsReject' } |
            Should -Throw '*G2.DevelopmentCeilingExceeded*'
    }

    It 'admits combined G16 development sixty-three but rejects sixty-four <Total>' -TestCases @(
        @{Total=63;Accepted=$true}
        @{Total=64;Accepted=$false}
    ) {
        param($Total,$Accepted)
        $baseline = New-HistoryTestRecord
        $development = Copy-HistoryTestRecord $baseline
        $desktopAdditional = if ($Accepted) { 2 } else { 3 }
        for ($index = 0; $index -lt $desktopAdditional; $index++) {
            $development.attempts += [pscustomobject]@{
                id='Combined.Desktop.' + $index;edition='Desktop'
                kind='trusted-preparation';state='Reserved'
                directory=(Join-Path $TestDrive ('combined-desktop-' + $index))
            }
            $development.Desktop.preparation++
        }
        for ($index = 0; $index -lt 2; $index++) {
            $development.attempts += [pscustomobject]@{
                id='Combined.Core.' + $index;edition='Core'
                kind='trusted-preparation';state='Reserved'
                directory=(Join-Path $TestDrive ('combined-core-' + $index))
            }
            $development.Core.preparation++
        }
        $development.attempts.Count | Should -Be $Total
        if ($Accepted) {
            $admitted = & $script:historyModule {
                param($baseline,$development)
                Assert-PspktContainmentDevelopmentRecords $baseline $development
            } $baseline $development
            $admitted.Desktop.preparation | Should -Be 38
            $admitted.Core.preparation | Should -Be 25
        } else {
            { & $script:historyModule {
                param($baseline,$development)
                Assert-PspktContainmentDevelopmentRecords $baseline $development
            } $baseline $development } | Should -Throw
        }
    }

    It 'separates the native ceiling from total capacity after G16 <Existing> development charges' -TestCases @(
        @{Existing=59;Expected='Admit'}
        @{Existing=63;Expected='Admit'}
    ) {
        param($Existing,$Expected)
        $development = New-HistoryTestRecord -SuffixCount ($Existing-59)
        $development.attempts.Count | Should -Be $Existing
        $rows = New-HistoryTestRows $development
        $genesis = [pscustomobject]@{
            Entries=$rows;CandidateProofs=@(
                [pscustomobject]@{SourceManifestSha256=('a'*64)}
                [pscustomobject]@{SourceManifestSha256=('b'*64)}
            )
        }
        $ledger = [pscustomobject]@{
            Version=2;GenesisSha256=('c'*64);Entries=$rows
        }
        if ($Expected -ceq 'Admit') {
            $admitted = & $script:historyModule {
                param($ledger,$genesis,$development)
                Assert-PspktContainmentLedger $ledger 'Desktop' ('a'*64) `
                    'Preflight' 'Preflight.HostConfiguration' $null $null `
                    ('c'*64) $genesis $development ('d'*64) ('e'*64)
            } $ledger $genesis $development
            $admitted.Entries.Count | Should -Be $Existing
            $admitted.PriorCharges.Count | Should -Be 0
        }
    }

    It 'rejects historical prefix <Mutation> without synthesizing a terminal receipt' -TestCases @(
        @{Mutation='missing'}
        @{Mutation='duplicate'}
        @{Mutation='terminal'}
        @{Mutation='compile'}
    ) {
        param($Mutation)
        $development = New-HistoryTestRecord
        $rows = New-HistoryTestRows $development
        switch ($Mutation) {
            'missing' { $rows = @($rows[0..14]) }
            'duplicate' { $rows[15] = $rows[14] }
            'terminal' { $rows[15] | Add-Member -NotePropertyName OutcomeSha256 -NotePropertyValue ('a'*64) }
            'compile' { $rows += [pscustomobject]@{Mode='Compile'} }
        }
        {
            & $script:historyModule {
                param($development,$rows)
                Assert-PspktContainmentGenerationBudget $development $rows
            } $development $rows
        } | Should -Throw
    }

    It 'enforces G16 native sequence boundaries <DevelopmentCount> <NativeCount> <Edition>' -TestCases @(
        @{DevelopmentCount=59;NativeCount=0;Edition='Core';Mode='Preflight';CaseId='Preflight.HostConfiguration';Failure='G15.NativeSequenceMismatch'}
        @{DevelopmentCount=59;NativeCount=1;Edition='Desktop';Mode='Preflight';CaseId='Preflight.HostConfiguration';Failure='G15.NativeSequenceMismatch'}
        @{DevelopmentCount=59;NativeCount=1;Edition='Core';Mode='Preflight';CaseId='Preflight.HostConfiguration';Failure=$null}
        @{DevelopmentCount=59;NativeCount=2;Edition='Desktop';Mode='Component';CaseId='Request.RequiredFieldsReject';Failure=$null}
        @{DevelopmentCount=59;NativeCount=34;Edition='Core';Mode='Component';CaseId='Request.RequiredFieldsReject';Failure=$null}
        @{DevelopmentCount=59;NativeCount=66;Edition='Desktop';Mode='Live';CaseId='PowerShell.Basic';Failure=$null}
        @{DevelopmentCount=59;NativeCount=80;Edition='Core';Mode='Live';CaseId='PowerShell.Basic';Failure=$null}
        @{DevelopmentCount=59;NativeCount=94;Edition='Core';Mode='Live';CaseId='Control.ParentLossDisabled';Failure='G2.NativeCeilingExhausted'}
    ) {
        param($DevelopmentCount,$NativeCount,$Edition,$Mode,$CaseId,$Failure)
        $fixture = New-HistoryBudgetInputs $DevelopmentCount $NativeCount
        $budget = & $script:historyModule {
            param($candidate)
            Assert-PspktContainmentGenerationBudget $candidate.Development $candidate.Ledger.Entries
        } $fixture
        $budget.DevelopmentCount | Should -Be $DevelopmentCount
        $budget.NativeCount | Should -Be $NativeCount
        if ($null -eq $Failure) {
            $accepted = Invoke-HistoryLedger $fixture $Edition $Mode $CaseId
            $accepted.Entries.Count | Should -Be ($DevelopmentCount+$NativeCount)
            $accepted.DesktopPreflight.OutcomePath |
                Should -BeExactly $fixture.Ledger.Entries[$DevelopmentCount].OutcomePath
        } else {
            { Invoke-HistoryLedger $fixture $Edition $Mode $CaseId } | Should -Throw ('*'+$Failure+'*')
        }
    }

    It 'checks recorded G16 independent caps before total or order <DevelopmentCount> <NativeCount>' -TestCases @(
        @{DevelopmentCount=63;NativeCount=94;Failure=$null}
        @{DevelopmentCount=59;NativeCount=95;Failure='G2.NativeCeilingExceeded'}
        @{DevelopmentCount=63;NativeCount=95;Failure='G2.NativeCeilingExceeded'}
    ) {
        param($DevelopmentCount,$NativeCount,$Failure)
        $fixture = New-HistoryBudgetInputs $DevelopmentCount $NativeCount
        $read = {
            & $script:historyModule {
                param($candidate)
                Assert-PspktContainmentGenerationBudget $candidate.Development $candidate.Ledger.Entries
            } $fixture
        }
        if ($null -eq $Failure) {
            $budget = & $read
            $budget.TotalCount | Should -Be ($DevelopmentCount+$NativeCount)
            $budget.NativeCount | Should -Be 94
            $generation=& $script:historyModule { Assert-PspktContainmentGenerationRecord }
            ($budget.TotalCount+$generation.PriorNativeChargeOffset) | Should -Be 167
        } else {
            $read | Should -Throw ('*'+$Failure+'*')
        }
    }

    It 'rejects a native charge inserted inside the sealed G9 development prefix' {
        $fixture = New-HistoryBudgetInputs 59 1
        $fixture.Ledger.Entries[2]=$fixture.Ledger.Entries[59]
        { Invoke-HistoryLedger $fixture Core } | Should -Throw '*Historical charge row*'
    }

    It 'rejects premature G16 <Mode> requests with an otherwise admissible Desktop prefix' -TestCases @(
        @{Mode='Component';CaseId='Request.RequiredFieldsReject'}
        @{Mode='Live';CaseId='PowerShell.Basic'}
    ) {
        param($Mode,$CaseId)
        $fixture = New-HistoryBudgetInputs 59 0
        { Invoke-HistoryLedger $fixture Desktop } | Should -Not -Throw
        { Invoke-HistoryLedger $fixture Desktop $Mode $CaseId } |
            Should -Throw '*G15.NativeSequenceMismatch*'
        $exhausted = New-HistoryBudgetInputs 59 2
        if ($Mode -ceq 'Component') {
            { Invoke-HistoryLedger $exhausted Desktop $Mode $CaseId } | Should -Not -Throw
        } else {
            { Invoke-HistoryLedger $exhausted Desktop $Mode $CaseId } |
                Should -Throw '*G15.NativeSequenceMismatch*'
        }
    }

    It 'admits only the next closed tuple at every G15 reservation position' {
        $sequence = & $script:historyModule { Get-PspktContainmentNativeSequence }
        for ($position = 0; $position -lt $sequence.Count; $position++) {
            $budget = [pscustomobject]@{
                DevelopmentCount=59;NativeCount=$position;TotalCount=(59+$position)
            }
            $next = $sequence[$position]
            { & $script:historyModule {
                param($budget,$next)
                Assert-PspktContainmentNativeReservation $budget $next.Mode $next.Edition $next.CaseId
            } $budget $next } | Should -Not -Throw
            $wrong = $sequence[($position+1)%$sequence.Count]
            { & $script:historyModule {
                param($budget,$next)
                Assert-PspktContainmentNativeReservation $budget $next.Mode $next.Edition $next.CaseId
            } $budget $wrong } | Should -Throw '*G15.NativeSequenceMismatch*'
        }
    }

    It 'requires all Core components before the first live reservation' {
        $fixture = New-HistoryBudgetInputs 59 65
        { Invoke-HistoryLedger $fixture Desktop Live 'PowerShell.Basic' } |
            Should -Throw '*G15.NativeSequenceMismatch*'
    }

    It 'derives an empty Core component prefix after all Desktop components' {
        $fixture = New-HistoryBudgetInputs 59 34
        $accepted = Invoke-HistoryLedger $fixture Core Component 'Request.RequiredFieldsReject'
        $accepted.PriorCharges.Count | Should -Be 0
        $accepted.CurrentPreflight.Edition | Should -BeExactly 'Core'
        $accepted.DesktopPreflight.Edition | Should -BeExactly 'Desktop'
    }

    It 'selects only the current edition Basic receipt for later live cases' {
        $fixture = New-HistoryBudgetInputs 59 81
        $accepted = Invoke-HistoryLedger $fixture Core Live 'PowerShell.DescendantCapacity'
        $accepted.PriorCharges.Count | Should -Be 1
        $accepted.PriorCharges[0] | Should -BeExactly 'PowerShell.Basic'
        $expectedBasic = @($fixture.Ledger.Entries | Where-Object {
            $_.Mode -ceq 'Live' -and $_.Edition -ceq 'Core' -and $_.CaseId -ceq 'PowerShell.Basic'
        })
        $expectedBasic.Count | Should -Be 1
        $accepted.PriorLiveEvidence.Basic.OutcomePath |
            Should -BeExactly $expectedBasic[0].OutcomePath
        $accepted.PriorLiveEvidence.Basic.OutcomeSha256 |
            Should -BeExactly $expectedBasic[0].OutcomeSha256
        $accepted.PriorLiveEvidence.Calibration | Should -BeNullOrEmpty
    }

    It 'rejects substituted prior worker evidence <Mutation>' -TestCases @(
        @{Mutation='control'}
        @{Mutation='component'}
        @{Mutation='owner-loss'}
        @{Mutation='approval'}
        @{Mutation='host'}
        @{Mutation='missing-prerequisite'}
        @{Mutation='charge-link'}
        @{Mutation='cleanup-string'}
    ) {
        param($Mutation)
        $fixture = New-HistoryBudgetInputs 59 67
        $entry = $fixture.Ledger.Entries[-1]
        $outcome = Get-Content -LiteralPath $entry.OutcomePath -Raw | ConvertFrom-Json
        switch ($Mutation) {
            'control' { $outcome.Classification='ControlSourceOnly' }
            'component' { $outcome.Classification='ComponentObservation' }
            'owner-loss' { $outcome.Classification='ProductionOwnerLossObserved' }
            'approval' { $outcome.SourceReviewApprovalSha256='9'*64 }
            'host' { $outcome.HostExecutableSha256='9'*64 }
            'missing-prerequisite' { $outcome.PrerequisiteRecord=$null }
            'charge-link' { $outcome.LedgerChargeSha256='9'*64 }
            'cleanup-string' { $outcome.CleanupComplete='True' }
        }
        $outcome.CaseEvidence.Classification=$outcome.Classification
        $outcome.CaseEvidence.HostExecutableSha256=$outcome.HostExecutableSha256
        $entry.OutcomeSha256=Write-HistoryTestJson $entry.OutcomePath $outcome
        { Invoke-HistoryLedger $fixture Desktop Live 'PowerShell.DescendantCapacity' } |
            Should -Throw
    }

    It 'rejects production result evidence substituted for a control observation' {
        $fixture = New-HistoryBudgetInputs 59 76
        $entry = $fixture.Ledger.Entries[-1]
        $outcome = Get-Content -LiteralPath $entry.OutcomePath -Raw | ConvertFrom-Json
        $outcome.Classification='ProductionRun'
        $outcome.CaseEvidence.Classification='ProductionRun'
        $entry.OutcomeSha256=Write-HistoryTestJson $entry.OutcomePath $outcome
        { Invoke-HistoryLedger $fixture Desktop Live 'Control.CloseCalibration' } | Should -Throw
    }

    It 'rejects invalid captured history data <Mutation>' -TestCases @(
        @{Mutation='pin'}
        @{Mutation='UTF8'}
        @{Mutation='object'}
    ) {
        param($Mutation)
        $pin=[pscustomobject]@{Path='Q:\fixture\captured.json';Sha256=('a'*64)}
        $bytes=[Text.Encoding]::UTF8.GetBytes('{}')
        $sha=$pin.Sha256
        switch ($Mutation) {
            'pin' { $sha='b'*64 }
            'UTF8' { $bytes=[byte[]]@(255) }
            'object' { $bytes=[Text.Encoding]::UTF8.GetBytes('[1]') }
        }
        $captured=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        $captured.Add($pin.Path,[pscustomobject]@{Sha256=$sha;Bytes=$bytes})
        { & $script:historyModule {
            param($captured,$pin)
            Convert-PspktContainmentCapturedHistoryJson $captured $pin
        } $captured $pin } | Should -Throw
    }

    It 'reuses native semantics only after first-use validation while rereading every pinned input' {
        Reset-HistoryNativeSemanticSeal
        { Invoke-HistoryNativeSemanticCheck } | Should -Not -Throw
        (& $script:historyModule { $script:historyNativeSemanticParses }) | Should -Be 8
        Clear-HistoryReadLog
        { Invoke-HistoryNativeSemanticCheck } | Should -Not -Throw
        (& $script:historyModule { $script:historyNativeSemanticParses }) | Should -Be 8
        $reads=@(& $script:historyModule { $script:historyReadLog.ToArray() })
        $boundary=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:approvedGeneration.SupersededBoundary.Path))
        $expected=[string[]]@($script:approvedGeneration.NativeChargeHistory.Path)+[string[]]@($boundary.Inputs.Path)
        $reads.Count | Should -Be 26
        ($reads -join "`n") | Should -BeExactly ($expected -join "`n")
    }

    It 'rejects a missing input even after warming the native semantic seal' {
        Reset-HistoryNativeSemanticSeal
        Invoke-HistoryNativeSemanticCheck
        $history=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:approvedGeneration.NativeChargeHistory.Path))
        & $script:historyModule {
            param($pin)
            Set-HistoryMissingPinnedInput $pin.Path $pin.Sha256
        } $history.Tuples[2].Final
        { Invoke-HistoryNativeSemanticCheck } | Should -Throw
        (& $script:historyModule { $script:historyNativeSemanticParses }) | Should -Be 8
    }

    It 'never seals a failed native semantic pass for repeated invalid bytes' {
        Reset-HistoryNativeSemanticSeal
        $history=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:approvedGeneration.NativeChargeHistory.Path))
        $pin=$history.Tuples[2].Outcome
        $outcome=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($pin.Path))
        $outcome.Status='QualifiedComponent'
        $path=Join-Path $TestDrive ('unsealed-outcome-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $outcome)
        Set-HistoryPinnedInput $pin.Path $pin.Sha256 $path
        foreach ($attempt in 1..2) {
            { Invoke-HistoryNativeSemanticCheck } | Should -Throw '*G16.NativeChargeHistoryMismatch*'
        }
        (& $script:historyModule { $script:historyNativeSemanticParses }) | Should -Be 16
        (& $script:historyModule {
            $null -eq (Microsoft.PowerShell.Utility\Get-Variable -Name PspktValidatedNativeHistorySeal `
                -Scope Script -ErrorAction Ignore)
        }) | Should -BeTrue
    }

    It 'rejects changed closed G15 native history before G16 admission <Mutation>' -TestCases @(
        @{Mutation='missing-tuple'}
        @{Mutation='duplicate-tuple'}
        @{Mutation='swapped-tuples'}
        @{Mutation='offset'}
        @{Mutation='failed-credit'}
        @{Mutation='new-credit'}
        @{Mutation='fake-acceptance'}
    ) {
        param($Mutation)
        $pin=$script:approvedGeneration.NativeChargeHistory
        $history=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($pin.Path))
        switch ($Mutation) {
            'missing-tuple' { $history.Tuples=@($history.Tuples[0..1]) }
            'duplicate-tuple' { $history.Tuples[2]=Copy-HistoryTestRecord $history.Tuples[1] }
            'swapped-tuples' { [array]::Reverse($history.Tuples) }
            'offset' { $history.ResultNativeChargeOffset=13 }
            'failed-credit' { $history.Tuples[2].HistoricalCredit=1 }
            'new-credit' { $history.NewGenerationCredits=2 }
            'fake-acceptance' { $history.Tuples[2].AcceptanceKind='Ordinary' }
        }
        $path=Join-Path $TestDrive ('native-history-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $history)
        Set-HistoryPinnedInput $pin.Path $pin.Sha256 $path
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw '*G16.NativeChargeHistoryMismatch*'
    }

    It 'rejects altered charged failure evidence before G16 admission <Mutation>' -TestCases @(
        @{Mutation='status'}
        @{Mutation='cleanup'}
        @{Mutation='charge-link'}
        @{Mutation='source'}
    ) {
        param($Mutation)
        Reset-HistoryNativeSemanticSeal
        Invoke-HistoryNativeSemanticCheck
        $history=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:approvedGeneration.NativeChargeHistory.Path))
        $pin=$history.Tuples[2].Outcome
        $outcome=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($pin.Path))
        switch ($Mutation) {
            'status' { $outcome.Status='QualifiedComponent' }
            'cleanup' { $outcome.CleanupComplete=$true }
            'charge-link' { $outcome.LedgerChargeSha256='f'*64 }
            'source' { $outcome.SourceManifestSha256='f'*64 }
        }
        $path=Join-Path $TestDrive ('native-outcome-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $outcome)
        Set-HistoryPinnedInput $pin.Path $pin.Sha256 $path
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw '*G16.NativeChargeHistoryMismatch*'
    }

    It 'accepts the immutable approved G16 metadata while retaining prior development and native charges separately' {
        $accepted = & $script:historyModule { Assert-PspktContainmentGenerationRecord }
        @($accepted.PSObject.Properties).Count | Should -Be 25
        @($accepted.Predecessor.PSObject.Properties).Count | Should -Be 20
        $accepted.GenerationId | Should -BeExactly 'pspkt-s5-G16-Qualification'
        $accepted.Paths.DevelopmentLedgerPath |
            Should -BeExactly 'Q:\copilot-session-state\pspkt-phase4-s5\successor-g16\execution-ledger.v1.json'
        $accepted.Predecessor.Entries | Should -Be 35
        $accepted.Budget.DevelopmentAttemptCeiling | Should -Be 63
        $accepted.PriorNativeChargeOffset | Should -Be 10
        ($accepted.ReviewerFamilies -join ',') | Should -BeExactly 'GPT,Grok'
    }

    It 'rejects a noncanonical numeric prior-native offset in the pinned G16 generation' {
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Not -Throw
        $changed=Copy-HistoryTestRecord $script:approvedGeneration
        $changed.PriorNativeChargeOffset=5
        $path=Join-Path $TestDrive ('native-offset-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $changed)
        Set-HistoryPinnedInput $script:generationPath $script:generationSha256 $path
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw
    }

    It 'rejects every changed field in the pinned G16 generation <Section>' -TestCases @(
        @{Section='Top'}
        @{Section='Predecessor'}
        @{Section='Budget'}
        @{Section='Deadlines'}
        @{Section='Paths'}
        @{Section='StartupProfiles.Desktop'}
        @{Section='StartupProfiles.Core'}
        @{Section='SourceInventory'}
        @{Section='PriorDevelopmentLedger'}
        @{Section='SealedBaseline'}
        @{Section='PriorDevelopmentTerminal'}
        @{Section='SupersededBoundary'}
        @{Section='NativeChargeHistory'}
    ) {
        param($Section)
        $original = $script:approvedGeneration
        $selected = $original
        if ($Section -cne 'Top') {
            foreach ($part in $Section.Split('.')) { $selected=$selected.$part }
        }
        foreach ($property in @($selected.PSObject.Properties)) {
            $changed = Copy-HistoryTestRecord $original
            $target = $changed
            if ($Section -cne 'Top') {
                foreach ($part in $Section.Split('.')) { $target=$target.$part }
            }
            $target.PSObject.Properties[$property.Name].Value='changed pinned generation field'
            $path = Join-Path $TestDrive ('generation-'+[Guid]::NewGuid().ToString('N')+'.json')
            [void](Write-HistoryTestJson $path $changed)
            Set-HistoryPinnedInput $script:generationPath $script:generationSha256 $path
            { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
                Should -Throw
        }
    }

    It 'rejects a changed unsealed G14 boundary without opening its historical evidence <Field>' -TestCases @(
        @{Field='NativeAttempts'}
        @{Field='NormalizationEpisodesUsed'}
        @{Field='DevelopmentAttempts'}
        @{Field='DesktopDevelopment'}
        @{Field='CoreDevelopment'}
        @{Field='IsSeal'}
        @{Field='IsGenesis'}
        @{Field='IsFailureOrGlobalStop'}
        @{Field='ExecutionAuthorized'}
        @{Field='LatestNativeChargeSha256'}
        @{Field='ContainsFailedDevelopment'}
        @{Field='ContainsNonGreenDiagnostic'}
        @{Field='Classification'}
        @{Field='LatestNativeTerminalGeneration'}
        @{Field='FocusedPS51DiagnosticIndex'}
        @{Field='FocusedPS51DiagnosticId'}
        @{Field='FocusedPS51DiagnosticState'}
        @{Field='FocusedPS51DiagnosticResultSha256'}
        @{Field='FocusedPS51DiagnosticQualificationPassed'}
    ) {
        param($Field)
        $pin=$script:g15Generation.SupersededBoundary
        $boundary=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($pin.Path))
        if ($boundary.$Field -is [bool]) { $boundary.$Field=-not $boundary.$Field }
        elseif ($boundary.$Field -is [string]) { $boundary.$Field='f'*64 }
        else { $boundary.$Field=[int]$boundary.$Field+1 }
        $path=Join-Path $TestDrive ('superseded-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $boundary)
        Set-HistoryPinnedInput $pin.Path $pin.Sha256 $path
        Clear-HistoryReadLog
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw '*G15.FailedPriorBoundaryMismatch*'
        $actual=@(& $script:historyModule { $script:historyReadLog.ToArray() })
        foreach ($input in $boundary.Inputs) {
            if ($input.Path -cnotin @($script:g15Generation.PriorGenerationPath,
                $script:g15Generation.PriorDevelopmentLedger.Path)) {
                $actual | Should -Not -Contain $input.Path
            }
        }
    }

    It 'rejects prior G14 qualification authority using only owned TestDrive paths <Kind>' -TestCases @(
        @{Kind='qualification-directory'}
        @{Kind='qualification-file'}
        @{Kind='seal'}
        @{Kind='pending-seal'}
    ) {
        param($Kind)
        $prior=Copy-HistoryTestRecord $script:priorGeneration
        $directory=Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($directory)
        $prior.Paths.QualificationRoot=(Join-Path $directory 'qualification')+'\'
        $prior.Paths.SealPath=Join-Path $directory 'development-seal.v1.json'
        switch ($Kind) {
            'qualification-directory' {
                [void][IO.Directory]::CreateDirectory($prior.Paths.QualificationRoot)
            }

            'qualification-file' {
                [IO.File]::WriteAllText($prior.Paths.QualificationRoot.TrimEnd('\'),'Not native authority.')
            }
            'seal' { [IO.File]::WriteAllText($prior.Paths.SealPath,'Not a seal.') }
            'pending-seal' { [IO.File]::WriteAllText($prior.Paths.SealPath+'.pending','Not a seal.') }
        }
        $path=Join-Path $directory 'prior-generation.v1.json'
        [void](Write-HistoryTestJson $path $prior)
        Set-HistoryPinnedInput $script:g15Generation.PriorGenerationPath `
            $script:g15Generation.PriorGenerationSha256 $path
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw '*G15.PriorQualificationAuthorityExists*'
    }

    It 'rejects a changed prior boundary ledger pin without opening the historical ledger' {
        $pin=$script:g15Generation.SupersededBoundary
        $boundary=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($pin.Path))
        $matching=@($boundary.Inputs | Where-Object {
            $_.Path -ceq $script:priorGeneration.Paths.DevelopmentLedgerPath
        })
        $matching.Count | Should -Be 1
        $input=$matching[0]
        $input.Sha256='f'*64
        $path=Join-Path $TestDrive ('boundary-ledger-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $boundary)
        Set-HistoryPinnedInput $pin.Path $pin.Sha256 $path
        Clear-HistoryReadLog
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw '*G15.FailedPriorBoundaryMismatch*'
        $reads=@(& $script:historyModule { $script:historyReadLog.ToArray() })
        $reads | Should -Not -Contain $input.Path
    }

    It 'rejects double-counting supplemental diagnostics already inside the inherited prefix' {
        $authorization=Copy-HistoryTestRecord (
            ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($script:approvedGeneration.AuthorizationPath)))
        $authorization.ChargedExecutionsAlreadyUsed=65
        $path=Join-Path $TestDrive ('double-counted-history-'+[Guid]::NewGuid().ToString('N')+'.json')
        [void](Write-HistoryTestJson $path $authorization)
        Set-HistoryPinnedInput $script:approvedGeneration.AuthorizationPath `
            $script:approvedGeneration.AuthorizationSha256 $path
        { & $script:historyModule { Assert-PspktContainmentGenerationRecord } } |
            Should -Throw '*G16.ExecutionAuthorizationMismatch*'
    }

    It 'checks the successful predecessor without inventing a failed outcome or circular reservation hash' {
        $fixture = New-HistoryPredecessorInputs
        { & $script:historyModule {
            param($generation)
            Assert-PspktContainmentPredecessorTerminal $generation
        } $fixture.Generation } | Should -Not -Throw
        [IO.File]::ReadAllText($fixture.HeadPath) |
            Should -BeExactly $script:approvedGeneration.Predecessor.TerminalChargeSha256
    }

    It 'rejects altered predecessor evidence through actual G2 terminal checks <Mutation>' -TestCases @(
        @{Mutation='head-content';Failure='G2.PredecessorHeadMismatch'}
        @{Mutation='head-length';Failure='bound'}
        @{Mutation='file-sha';Failure='pinned operator input changed'}
        @{Mutation='outcome-status';Failure='G2.PredecessorTerminalMismatch'}
        @{Mutation='cleanup-incomplete';Failure='G2.PredecessorTerminalMismatch'}
        @{Mutation='charge-link';Failure='G2.PredecessorTerminalMismatch'}
    ) {
        param($Mutation,$Failure)
        $fixture = New-HistoryPredecessorInputs
        { & $script:historyModule {
            param($generation)
            Assert-PspktContainmentPredecessorTerminal $generation
        } $fixture.Generation } | Should -Not -Throw
        switch ($Mutation) {
            'head-content' {
                [IO.File]::WriteAllText($fixture.HeadPath,('f'*64),[Text.Encoding]::ASCII)
                Set-HistoryPinnedInput $fixture.Generation.Predecessor.HeadPath `
                    $fixture.HeadSha256 $fixture.HeadPath
            }
            'head-length' {
                [IO.File]::AppendAllText($fixture.HeadPath,"`n",[Text.Encoding]::ASCII)
                Set-HistoryPinnedInput $fixture.Generation.Predecessor.HeadPath `
                    $fixture.HeadSha256 $fixture.HeadPath
            }
            'file-sha' { [IO.File]::AppendAllText($fixture.Paths.Seal,'changed after pin') }
            'outcome-status' {
                $outcome=Get-Content -LiteralPath $fixture.Paths.TerminalOutcome -Raw|ConvertFrom-Json
                $outcome.Status='Failed'
                [void](Write-HistoryTestJson $fixture.Paths.TerminalOutcome $outcome)
                Set-HistoryPinnedInput $fixture.Generation.Predecessor.TerminalOutcomePath `
                    $fixture.Generation.Predecessor.TerminalOutcomeSha256 $fixture.Paths.TerminalOutcome
            }
            'cleanup-incomplete' {
                $outcome=Get-Content -LiteralPath $fixture.Paths.TerminalOutcome -Raw|ConvertFrom-Json
                $outcome.CleanupComplete=$false
                [void](Write-HistoryTestJson $fixture.Paths.TerminalOutcome $outcome)
                Set-HistoryPinnedInput $fixture.Generation.Predecessor.TerminalOutcomePath `
                    $fixture.Generation.Predecessor.TerminalOutcomeSha256 $fixture.Paths.TerminalOutcome
            }
            'charge-link' {
                $outcome=Get-Content -LiteralPath $fixture.Paths.TerminalOutcome -Raw|ConvertFrom-Json
                $outcome.LedgerChargeSha256='f'*64
                [void](Write-HistoryTestJson $fixture.Paths.TerminalOutcome $outcome)
                Set-HistoryPinnedInput $fixture.Generation.Predecessor.TerminalOutcomePath `
                    $fixture.Generation.Predecessor.TerminalOutcomeSha256 $fixture.Paths.TerminalOutcome
            }
        }
        { & $script:historyModule {
            param($generation)
            Assert-PspktContainmentPredecessorTerminal $generation
        } $fixture.Generation } | Should -Throw ('*'+$Failure+'*')
    }

    It 'compares parsed angle-bracket metadata independently of JSON escaping and property order' {
        $images = New-HistoryTestImages
        $json = ConvertTo-Json -InputObject $images -Depth 8 -Compress
        $escaped = $json.Replace('<','\u003c').Replace('>','\u003e')
        $parsed = ConvertFrom-Json -InputObject $escaped
        {
            & $script:historyModule {
                param($expected,$actual)
                Assert-PspktContainmentImageRecords $expected $actual 'Parsed image comparison'
            } $images $parsed
        } | Should -Not -Throw
    }

    It 'rejects image metadata <Mutation> rather than repairing proof inputs' -TestCases @(
        @{Mutation='enriched'}
        @{Mutation='scalar'}
        @{Mutation='array-order'}
    ) {
        param($Mutation)
        $images = New-HistoryTestImages
        $changed = Copy-HistoryTestRecord $images
        switch ($Mutation) {
            'enriched' { $changed[0] | Add-Member -NotePropertyName Path -NotePropertyValue 'unexpected.dll' }
            'scalar' { $changed[0].Length = 124 }
            'array-order' { [array]::Reverse($changed[0].Types) }
        }
        {
            & $script:historyModule {
                param($expected,$actual)
                Assert-PspktContainmentImageRecords $expected $actual 'Changed image comparison'
            } $images $changed
        } | Should -Throw
    }

    It 'admits complete TestDrive reviewed sources with distinct compile and runtime 29-source subsets' {
        $inventory = $script:sharedSourceInventory
        { & $script:historyModule {
            param($candidate)
            Assert-PspktContainmentSourceInventory $candidate.Root $candidate.Reviewed `
                $candidate.Runtime $candidate.Compile
        } $inventory } | Should -Not -Throw
        @($inventory.Compile | Where-Object Path -ceq $script:historyTestSource).Count | Should -Be 1
        @($inventory.Runtime | Where-Object Path -ceq $script:historyValidatorSource).Count | Should -Be 1
    }

    It 'rejects an overlong owned history-source path before writing fixture files' {
        $path=Join-Path $TestDrive ('x'*200)
        { New-HistorySourceInventory $path } | Should -Throw '*240-character path bound*'
        Test-Path -LiteralPath $path | Should -BeFalse
    }

    It 'rejects an incomplete, extra or changed actual source inventory <Mutation>' -TestCases @(
        @{Mutation='missing-reviewed'}
        @{Mutation='extra-runtime'}
        @{Mutation='digest'}
        @{Mutation='changed-csharp'}
    ) {
        param($Mutation)
        $inventory = Copy-HistoryTestRecord $script:sharedSourceInventory
        switch ($Mutation) {
            'missing-reviewed' { $inventory.Reviewed = @($inventory.Reviewed[0..33]) }
            'extra-runtime' {
                $inventory.Runtime += [pscustomobject]@{
                    Path='tests\phase4-process-containment\Fixtures\unapproved.ps1'
                    Sha256=('a'*64)
                }
            }
            'digest' { $inventory.Runtime[0].Sha256 = 'f'*64 }
            'changed-csharp' {
                $entry = @($inventory.Compile | Where-Object {
                    $_.Path -ceq $script:historyProductionSources[0]
                })[0]
                $entry.Sha256 = 'f'*64
            }
        }
        { & $script:historyModule {
            param($candidate)
            Assert-PspktContainmentSourceInventory $candidate.Root $candidate.Reviewed `
                $candidate.Runtime $candidate.Compile
        } $inventory } | Should -Throw
    }

    It 'accepts both pinned fresh six-image candidates under the actual candidate admission helper' {
        $inputs = New-HistoryManagedInputs ''
        $contract = & $script:historyModule {
            param($proof)
            Read-PspktContainmentLiteralCompilationContract `
                $proof.CompilationContractPath $proof.CompilationContractSha256
        } $inputs.CandidateProofs[0]
        $sources = $contract.Sources
        $images = $contract.Images
        if ($contract.SchemaVersion -ne 1 -or
            $contract.Classification -cne 'SourceCandidatePendingExactReview' -or
            $contract.ProductionNamespace -cne 'Pspkt.Certification.ProcessContainment' -or
            $contract.SourceApproved -isnot [bool] -or $contract.SourceApproved -ne $false -or
            $contract.LiveEligible -isnot [bool] -or $contract.LiveEligible -ne $false -or
            $sources -isnot [array] -or $sources.Count -ne 29 -or
            $images -isnot [array] -or $images.Count -ne 6 -or
            @($inputs.Candidates[0].Images).Count -ne 6) {
            throw ('TestDrive retained contract shape: sources=' +
                $(if ($null -eq $sources) { 'null' } else {
                    $sources.GetType().FullName + '/' + @($sources).Count
                }) + '; images=' +
                $(if ($null -eq $images) { 'null' } else {
                    $images.GetType().FullName + '/' + @($images).Count
                }) + '; recordImages=' + @($inputs.Candidates[0].Images).Count +
                '; schema=' + $contract.SchemaVersion +
                '; classification=' + $contract.Classification +
                '; namespace=' + $contract.ProductionNamespace +
                '; approved=' + $contract.SourceApproved +
                '; live=' + $contract.LiveEligible)
        }
        { & $script:historyModule {
            param($fixture)
            Assert-PspktContainmentFreshCandidateProofs $fixture.Development `
                $fixture.CandidateProofs $fixture.Bindings
        } $inputs } | Should -Not -Throw
    }

    It 'accepts a changed current PowerShell script only with refreshed source review and managed proof' {
        $inputs = New-HistoryManagedInputs '' -Independent -OwnSources
        $relative = $script:historyFixtureScripts[2]
        $historical = & $script:historyModule {
            param($proof)
            Read-PspktContainmentLiteralCompilationContract `
                $proof.CompilationContractPath $proof.CompilationContractSha256
        } $inputs.CandidateProofs[0]
        Update-HistoryCurrentScriptProof $inputs $relative
        $oldPin = Get-HistoryContractSource $historical $relative
        $currentPin = @($inputs.Inventory.Compile | Where-Object Path -ceq $relative)[0]
        $oldPin.Sha256 | Should -Not -BeExactly $currentPin.Sha256
        { & $script:historyModule {
            param($fixture,$controller)
            Assert-PspktContainmentSourceBindings $fixture.Bindings $controller
            Assert-PspktContainmentFreshCandidateProofs $fixture.Development `
                $fixture.CandidateProofs $fixture.Bindings
            Assert-PspktContainmentManagedValidation $fixture.Development $fixture.Rows `
                $fixture.Bindings $fixture.CandidateProofs
        } $inputs (Join-Path $inputs.Inventory.Root `
            'tests\phase4-process-containment\Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1')
        } | Should -Not -Throw
    }

    It 'rejects malformed historical scripts, changed CSharp input or changed image links <Mutation>' -TestCases @(
        @{Mutation='historical-path'}
        @{Mutation='historical-digest'}
        @{Mutation='historical-length'}
        @{Mutation='changed-csharp'}
        @{Mutation='image-link'}
    ) {
        param($Mutation)
        $inputs = if ($Mutation -ceq 'changed-csharp') {
            New-HistoryManagedInputs '' -Independent -OwnSources
        } else { Copy-HistoryTestRecord $script:sharedManagedInputs }
        $contract = & $script:historyModule {
            param($proof)
            Read-PspktContainmentLiteralCompilationContract `
                $proof.CompilationContractPath $proof.CompilationContractSha256
        } $inputs.CandidateProofs[0]
        $historical = Get-HistoryContractSource $contract $script:historyFixtureScripts[0]
        $images = Copy-HistoryTestRecord $inputs.Candidates[0].Images
        switch ($Mutation) {
            'historical-path' { $historical.Path='tests\phase4-process-containment\Fixtures\unlisted.ps1' }
            'historical-digest' { $historical.Sha256='A'*64 }
            'historical-length' { $historical.Length=0 }
            'changed-csharp' {
                $relative = $script:historyProductionSources[0]
                $path = Join-Path $inputs.Inventory.Root $relative
                [IO.File]::AppendAllText($path,'changed actual CSharp assembly input')
                $digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
                foreach ($inventoryKind in @('Reviewed','Runtime','Compile')) {
                    $set = $inputs.Inventory.PSObject.Properties[$inventoryKind].Value
                    $pin = @($set | Where-Object Path -ceq $relative)[0]
                    $pin.Sha256 = $digest
                    if ($null -ne $pin.PSObject.Properties['Length']) {
                        $pin.Length = [IO.File]::ReadAllBytes($path).Length
                    }
                }
            }
            'image-link' { $images[4].SourcePaths[0]=$script:historyProductionSources[0] }
        }
        { & $script:historyModule {
            param($contract,$fixture,$images)
            Assert-PspktContainmentCompiledCSharpBoundary $contract `
                $fixture.Inventory.Reviewed $fixture.Inventory.Runtime `
                $fixture.Inventory.Compile $images $fixture.Inventory.Root
        } $contract $inputs $images } | Should -Throw
    }

    It 'binds an alternate actual compiler attempt identifier without phase-name coupling' {
        $inputs = Copy-HistoryTestRecord $script:sharedManagedInputs
        $proof = $inputs.CandidateProofs[0]
        $attempt = @($inputs.Development.attempts | Where-Object {
            $_.id -ceq $proof.AttemptId -and $_.edition -ceq 'Desktop'
        })[0]
        $attempt.id = 'Candidate.ActualFresh.Desktop'
        $proof.AttemptId = $attempt.id
        { & $script:historyModule {
            param($fixture)
            Assert-PspktContainmentFreshCandidateProofs $fixture.Development `
                $fixture.CandidateProofs $fixture.Bindings
        } $inputs } | Should -Not -Throw
    }

    It 'rechecks both edition candidates from a single <Edition> current approval' -TestCases @(
        @{Edition='Desktop'}
        @{Edition='Core'}
    ) {
        param($Edition)
        $inputs = New-HistoryManagedInputs ''
        $current = @($inputs.Bindings | Where-Object Edition -ceq $Edition)
        { & $script:historyModule {
            param($fixture,$binding)
            Assert-PspktContainmentFreshCandidateProofs $fixture.Development `
                $fixture.CandidateProofs $binding
        } $inputs $current } | Should -Not -Throw
    }

    It 'rejects a stale, incomplete or altered fresh compilation proof <Mutation>' -TestCases @(
        @{Mutation='state'}
        @{Mutation='exit'}
        @{Mutation='path'}
        @{Mutation='record-sha'}
        @{Mutation='wrong-edition'}
        @{Mutation='metadata'}
        @{Mutation='csharp-pin'}
        @{Mutation='legacy-form'}
        @{Mutation='duplicate-id'}
        @{Mutation='noncompiler-kind'}
        @{Mutation='noncompiler-scope'}
    ) {
        param($Mutation)
        $inputs = if ($Mutation -ceq 'metadata') {
            New-HistoryManagedInputs '' -Independent
        } elseif ($Mutation -ceq 'csharp-pin') {
            New-HistoryManagedInputs '' -Independent -OwnSources
        } else {
            Copy-HistoryTestRecord $script:sharedManagedInputs
        }
        $proof = $inputs.CandidateProofs[0]
        $attempt = @($inputs.Development.attempts | Where-Object {
            $_.id -ceq $proof.AttemptId -and $_.edition -ceq 'Desktop'
        })[0]
        switch ($Mutation) {
            'state' { $attempt.state = 'Reserved' }
            'exit' { $attempt.exitCode = 7 }
            'path' { $proof.CompilationRecordPath = Join-Path $TestDrive 'wrong-record.json' }
            'record-sha' { $proof.CompilationRecordSha256 = 'f'*64 }
            'wrong-edition' { $proof.Edition = 'Core' }
            'duplicate-id' { $inputs.Development.attempts += Copy-HistoryTestRecord $attempt }
            'noncompiler-kind' { $attempt.kind = 'ordinary-development' }
            'noncompiler-scope' { $attempt.scope = 'managed source-development test' }
            'metadata' {
                $record = Get-Content -LiteralPath $proof.CompilationRecordPath -Raw |
                    ConvertFrom-Json
                $record.Images[0].Mvid = [Guid]::Empty.ToString('D')
                $sha = Write-HistoryTestJson $proof.CompilationRecordPath $record
                $proof.CompilationRecordSha256 = $sha
                $attempt.compilationRecordSha256 = $sha
            }
            'csharp-pin' {
                $path = Join-Path $inputs.Inventory.Root $script:historyProductionSources[0]
                [IO.File]::AppendAllText($path,'changed-after-compilation')
            }
            'legacy-form' {
                $inputs.CandidateProofs[0] = [pscustomobject]@{
                    Edition='Desktop';AttemptId=$proof.AttemptId
                    SourceManifestSha256=$proof.SourceManifestSha256
                    PriorSourceBundlePath=Join-Path $TestDrive 'prior.json'
                    PriorSourceBundleSha256=('a'*64)
                    CompilationRecordPath=$proof.CompilationRecordPath
                    CompilationRecordSha256=$proof.CompilationRecordSha256
                }
            }
        }
        { & $script:historyModule {
            param($fixture)
            Assert-PspktContainmentFreshCandidateProofs $fixture.Development `
                $fixture.CandidateProofs $fixture.Bindings
        } $inputs } | Should -Throw
    }

    It 'publishes initial chain and head over actual immutable bytes without native execution' {
        $development = New-HistoryTestRecord
        $genesis = [pscustomobject]@{
            Version=3;DevelopmentLedgerPath=(Join-Path $TestDrive 'history.json')
            DevelopmentLedgerSha256=('a'*64);Entries=(New-HistoryTestRows $development)
        }
        $qualification = Join-Path $TestDrive 'qualification-g2'
        $sealPath = Join-Path $TestDrive 'development-seal.json'
        $published = & $script:historyModule {
            param($genesis,$qualification,$sealPath)
            Publish-PspktContainmentGenesisFiles $genesis $qualification $sealPath
        } $genesis $qualification $sealPath
        $chain = Get-Content -LiteralPath $published.InitialChainPath -Raw | ConvertFrom-Json
        $chain.Version | Should -Be 2
        $chain.GenesisSha256 | Should -BeExactly $published.GenesisSha256
        $chain.Entries.Count | Should -Be 59
        [IO.Path]::GetFileName($published.GenesisPath) | Should -BeExactly 'development-genesis.v3.json'
        [IO.Path]::GetFileName($published.InitialChainPath) | Should -BeExactly 'chain-genesis.v3.json'
        [IO.File]::ReadAllText($published.HeadPath) | Should -BeExactly `
            ((Get-FileHash -LiteralPath $published.InitialChainPath).Hash.ToLowerInvariant())
        [IO.File]::ReadAllBytes($published.HeadPath).Length | Should -Be 64
        $published.NativeExecutionStarted | Should -BeFalse
        {
            & $script:historyModule {
                param($genesis,$qualification,$sealPath)
                Publish-PspktContainmentGenesisFiles $genesis $qualification $sealPath
            } $genesis $qualification $sealPath
        } | Should -Throw '*existing or partial*'
    }

    It 'rejects partial genesis publication before creating a chain or head' {
        $qualification = Join-Path $TestDrive 'partial-qualification'
        [void][IO.Directory]::CreateDirectory($qualification)
        [IO.File]::WriteAllText((Join-Path $qualification 'chain-genesis.v3.json.pending'),'pending')
        {
            & $script:historyModule {
                param($qualification,$sealPath)
                Publish-PspktContainmentGenesisFiles ([pscustomobject]@{Entries=@()}) $qualification $sealPath
            } $qualification (Join-Path $TestDrive 'partial-seal.json')
        } | Should -Throw '*existing or partial*'
        [IO.File]::Exists((Join-Path $qualification 'head.v1.txt')) | Should -BeFalse
        [IO.File]::Exists((Join-Path $qualification 'development-genesis.v3.json')) | Should -BeFalse
    }

    It 'refuses an occupied admission lock but reuses an unlocked lock file' {
        $sessionRoot = Join-Path $TestDrive 'admission'
        [void][IO.Directory]::CreateDirectory($sessionRoot)
        $lease = & $script:historyModule {
            param($root)
            Enter-PspktContainmentPreparationLock $root
        } $sessionRoot
        try {
            {
                & $script:historyModule {
                    param($root)
                    Enter-PspktContainmentPreparationLock $root
                } $sessionRoot
            } | Should -Throw
        }
        finally { $lease.Dispose() }
        $nextLease = & $script:historyModule {
            param($root)
            Enter-PspktContainmentPreparationLock $root
        } $sessionRoot
        $nextLease.CanWrite | Should -BeTrue
        $nextLease.Dispose()
    }

    It 'requires both pinned complete managed results from the latest charged source generation' {
        $inputs = New-HistoryManagedInputs ''
        {
            & $script:historyModule {
                param($inputs)
                Assert-PspktContainmentManagedValidation $inputs.Development $inputs.Rows `
                    $inputs.Bindings $inputs.CandidateProofs
            } $inputs
        } | Should -Not -Throw
    }

    It 'rejects a non-VM or invalid-index managed row without substituting workstation evidence <Mutation>' -TestCases @(
        @{Mutation='workstation'}
        @{Mutation='wrong-vm-id'}
        @{Mutation='wrong-vm-name'}
        @{Mutation='negative-index'}
    ) {
        param($Mutation)
        $inputs = Copy-HistoryTestRecord $script:sharedManagedInputs
        $attempt = $inputs.Development.attempts[[int]$inputs.Rows[0].OriginalIndex]
        switch ($Mutation) {
            'workstation' {
                [void]$attempt.PSObject.Properties.Remove('VMName')
                [void]$attempt.PSObject.Properties.Remove('VMId')
            }
            'wrong-vm-id' { $attempt.VMId=[Guid]::Empty.ToString('D') }
            'wrong-vm-name' { $attempt.VMName='workstation' }
            'negative-index' { $inputs.Rows[0].OriginalIndex=-1 }
        }
        { & $script:historyModule {
            param($candidate)
            Assert-PspktContainmentManagedValidation $candidate.Development $candidate.Rows `
                $candidate.Bindings $candidate.CandidateProofs
        } $inputs } | Should -Throw
    }

    It 'admits only the actual 27-field operator preparation JSON schema <Mutation>' -TestCases @(
        @{Mutation='none';Accepted=$true}
        @{Mutation='missing-startup';Accepted=$false}
        @{Mutation='extra-field';Accepted=$false}
        @{Mutation='key-case';Accepted=$false}
    ) {
        param($Mutation,$Accepted)
        $binding=$script:sharedManagedInputs.Bindings[0]
        $preparation=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($binding.PreparationRecordPath))
        switch ($Mutation) {
            'missing-startup' { [void]$preparation.PSObject.Properties.Remove('StartupModel') }
            'extra-field' { $preparation | Add-Member -NotePropertyName Unknown -NotePropertyValue 1 }
            'key-case' {
                $startup=$preparation.StartupModel
                [void]$preparation.PSObject.Properties.Remove('StartupModel')
                $preparation | Add-Member -NotePropertyName startupmodel -NotePropertyValue $startup
            }
        }
        if ($Accepted) {
            @($preparation.PSObject.Properties).Count | Should -Be 27
            { Invoke-HistoryPreparationShape $preparation } | Should -Not -Throw
        } else {
            { Invoke-HistoryPreparationShape $preparation } |
                Should -Throw '*Operator-pinned preparation*'
        }
    }

    It 'binds an operator Desktop startup profile to the actual generation without claiming workstation qualification' {
        $preparation=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:sharedManagedInputs.Bindings[0].PreparationRecordPath))
        $hostFixture=Join-Path $TestDrive 'profile-host.bin'
        $basisFixture=Join-Path $TestDrive 'profile-basis.json'
        [IO.File]::WriteAllText($hostFixture,'synthetic host IO fixture',[Text.UTF8Encoding]::new($false))
        [void](Write-HistoryTestJson $basisFixture ([pscustomobject]@{SyntheticBasis=$true}))
        Set-HistoryPinnedInput $preparation.HostExecutable.Path `
            $preparation.HostExecutable.Sha256 $hostFixture
        Set-HistoryPinnedInput $preparation.StartupModel.BasisPath `
            $preparation.StartupModel.BasisSha256 $basisFixture
        { & $script:historyModule {
            param($preparation,$generation)
            Assert-PspktContainmentStartupModel $preparation Desktop $generation
        } $preparation $script:approvedGeneration } | Should -Not -Throw
        [IO.File]::AppendAllText($basisFixture,'changed after pin')
        { & $script:historyModule {
            param($preparation,$generation)
            Assert-PspktContainmentStartupModel $preparation Desktop $generation
        } $preparation $script:approvedGeneration } |
            Should -Throw '*Startup.ModelProfileUnsupported*'
    }

    It 'rejects an unsupported operator startup profile field <Mutation>' -TestCases @(
        @{Mutation='host-sha'}
        @{Mutation='profile-version'}
        @{Mutation='basis-sha'}
        @{Mutation='profile-missing'}
        @{Mutation='edition'}
    ) {
        param($Mutation)
        $preparation=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:sharedManagedInputs.Bindings[0].PreparationRecordPath))
        $edition='Desktop'
        switch ($Mutation) {
            'host-sha' { $preparation.HostExecutable.Sha256='f'*64 }
            'profile-version' { $preparation.StartupModel.HostFileVersion='unsupported' }
            'basis-sha' { $preparation.StartupModel.BasisSha256='f'*64 }
            'profile-missing' { [void]$preparation.StartupModel.PSObject.Properties.Remove('BasisKind') }
            'edition' { $edition='Workstation' }
        }
        { & $script:historyModule {
            param($preparation,$edition,$generation)
            Assert-PspktContainmentStartupModel $preparation $edition $generation
        } $preparation $edition $script:approvedGeneration } |
            Should -Throw '*Startup.ModelProfileUnsupported*'
    }

    It 'rechecks both managed editions through a single current <Edition> approval' -TestCases @(
        @{Edition='Desktop'}
        @{Edition='Core'}
    ) {
        param($Edition)
        $inputs = New-HistoryManagedInputs ''
        $binding = @($inputs.Bindings | Where-Object { $_.Edition -ceq $Edition })
        {
            & $script:historyModule {
                param($inputs,$binding)
                Assert-PspktContainmentManagedValidation $inputs.Development $inputs.Rows `
                    $binding $inputs.CandidateProofs
            } $inputs $binding
        } | Should -Not -Throw
    }

    It 'rejects a failed opposite-edition result through a single current approval' {
        $inputs = New-HistoryManagedInputs 'failed'
        $binding = @($inputs.Bindings | Where-Object { $_.Edition -ceq 'Core' })
        {
            & $script:historyModule {
                param($inputs,$binding)
                Assert-PspktContainmentManagedValidation $inputs.Development $inputs.Rows `
                    $binding $inputs.CandidateProofs
            } $inputs $binding
        } | Should -Throw '*actual complete managed run*'
    }

    It 'rejects stale or failed managed evidence <Mutation>' -TestCases @(
        @{Mutation='failed'}
        @{Mutation='incomplete'}
        @{Mutation='test-digest'}
        @{Mutation='source-pins'}
        @{Mutation='later-charge'}
        @{Mutation='stale-directory'}
        @{Mutation='missing-directory'}
        @{Mutation='wrong-edition-image'}
        @{Mutation='cold-digest'}
        @{Mutation='cold-mvid'}
        @{Mutation='cold-swap'}
        @{Mutation='cold-missing'}
    ) {
        param($Mutation)
        $inputs = New-HistoryManagedInputs $Mutation
        {
            & $script:historyModule {
                param($inputs)
                Assert-PspktContainmentManagedValidation $inputs.Development $inputs.Rows `
                    $inputs.Bindings $inputs.CandidateProofs
            } $inputs
        } | Should -Throw
    }

    It 'rejects evidence beyond the separate prior-bundle read bound without truncation' {
        $path = Join-Path $TestDrive 'oversize-bundle.json'
        [IO.File]::WriteAllBytes($path,[byte[]]::new(1048577))
        $digest = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
        {
            & $script:historyModule {
                param($path,$digest)
                Read-PspktContainmentPinnedJson $path $digest 1048576
            } $path $digest
        } | Should -Throw '*bound*'
    }

    It 'admits complete TestDrive genesis evidence through the real prepublication decision' {
        $fixture = New-HistoryGenesisInputs
        $validatedDevelopment = & $script:historyModule {
            param($candidate)
            Read-PspktContainmentDevelopmentHistory $candidate.BaselinePath `
                $candidate.BaselineSha256 $candidate.DevelopmentPath $candidate.DevelopmentSha256
        } $fixture
        $validatedDevelopment.authorizationSha256 | Should -BeExactly `
            $script:generationSha256
        $validatedDevelopment.attempts.Count | Should -Be $fixture.Managed.Development.attempts.Count
        { & $script:historyModule {
            param($candidate,$validated)
            Assert-PspktContainmentGenesisEvidence $candidate.Genesis `
                $validated $candidate.Managed.Bindings `
                $candidate.BaselinePath $candidate.BaselineSha256 `
                $candidate.DevelopmentPath $candidate.DevelopmentSha256 `
                $candidate.ControllerPath
        } $fixture $validatedDevelopment } | Should -Not -Throw
        $fixture.Managed.Development.authorizationSha256 | Should -BeExactly `
            $script:generationSha256
        @($fixture.Genesis.PSObject.Properties).Count | Should -Be 10
        $fixture.Genesis.Version | Should -Be 3
        [IO.Directory]::Exists($fixture.QualificationRoot) | Should -BeFalse
        [IO.File]::Exists($fixture.SealPath) | Should -BeFalse
    }

    It 'rejects swapped successor and predecessor authority pins <Mutation>' -TestCases @(
        @{Mutation='generation'}
        @{Mutation='swapped'}
        @{Mutation='baseline'}
    ) {
        param($Mutation)
        $fixture = New-HistoryGenesisInputs
        if ($Mutation -ceq 'generation' -or $Mutation -ceq 'swapped') {
            $record = Copy-HistoryTestRecord $fixture.Managed.Development
            $record.authorizationSha256 = if ($Mutation -ceq 'swapped') {
                $fixture.BaselineSha256
            } else { 'f'*64 }
            {
                & $script:historyModule {
                    param($development)
                    Assert-PspktContainmentDevelopmentRecords $null $development
                } $record
            } | Should -Throw
        } else {
            {
                & $script:historyModule {
                    param($candidate)
                    Assert-PspktContainmentGenesisEvidence $candidate.Genesis `
                        $candidate.Managed.Development $candidate.Managed.Bindings `
                        $candidate.BaselinePath ('f'*64) `
                        $candidate.DevelopmentPath $candidate.DevelopmentSha256 `
                        $candidate.ControllerPath
                } $fixture
            } | Should -Throw
        }
        [IO.Directory]::Exists($fixture.QualificationRoot) | Should -BeFalse
        [IO.File]::Exists($fixture.SealPath) | Should -BeFalse
    }

    It 'rejects changed source, result, image or authorization before genesis publication <Mutation>' -TestCases @(
        @{Mutation='development-digest'}
        @{Mutation='generation-authorization'}
        @{Mutation='source-bytes'}
        @{Mutation='result-bytes'}
        @{Mutation='cold-image-bytes'}
    ) {
        param($Mutation)
        $fixture = if ($Mutation -ceq 'source-bytes') {
            New-HistoryGenesisInputs -Independent -OwnSources
        } elseif ($Mutation -cin @('result-bytes','cold-image-bytes')) {
            New-HistoryGenesisInputs -Independent
        } else { New-HistoryGenesisInputs }
        switch ($Mutation) {
            'development-digest' { $fixture.Genesis.DevelopmentLedgerSha256='f'*64 }
            'generation-authorization' { $fixture.Genesis.GenerationRecordSha256='f'*64 }
            'source-bytes' {
                [IO.File]::AppendAllText((Join-Path $fixture.Managed.Inventory.Root `
                    $script:historyProductionSources[0]),'changed-after-reviewed-pin')
            }
            'result-bytes' {
                [IO.File]::AppendAllText($fixture.Managed.Rows[1].ResultPath,'changed-after-managed-pin')
            }
            'cold-image-bytes' {
                [IO.File]::AppendAllText((Join-Path $fixture.Managed.Candidates[0].ImagesDirectory `
                    'production.dll'),'changed-after-compiled-image-pin')
            }
        }
        { & $script:historyModule {
            param($candidate)
            Assert-PspktContainmentGenesisEvidence $candidate.Genesis `
                $candidate.Managed.Development $candidate.Managed.Bindings `
                $candidate.BaselinePath $candidate.BaselineSha256 `
                $candidate.DevelopmentPath $candidate.DevelopmentSha256 `
                $candidate.ControllerPath
        } $fixture } | Should -Throw
        [IO.Directory]::Exists($fixture.QualificationRoot) | Should -BeFalse
        [IO.File]::Exists($fixture.SealPath) | Should -BeFalse
    }

    It 'rejects a changed G16 initialization generation authorization before any publication' {
        $record = [pscustomobject]@{
            Version=2
            AuthorizationPath=$script:approvedGeneration.AuthorizationPath
            AuthorizationSha256=$script:approvedGeneration.AuthorizationSha256
            GenerationRecordPath=$script:generationPath
            GenerationRecordSha256=('b'*64)
            BaselineDevelopmentLedgerPath=$script:approvedGeneration.Predecessor.LedgerPath
            BaselineDevelopmentLedgerSha256=$script:approvedGeneration.Predecessor.LedgerSha256
            DevelopmentLedgerPath=$script:approvedGeneration.Paths.DevelopmentLedgerPath
            DevelopmentLedgerSha256=('d'*64)
            SourceBindings=@([pscustomobject]@{Edition='Desktop'},[pscustomobject]@{Edition='Core'})
            CandidateProofs=@([pscustomobject]@{Edition='Desktop'},[pscustomobject]@{Edition='Core'})
            ManagedValidation=@([pscustomobject]@{Edition='Desktop'},[pscustomobject]@{Edition='Core'})
            Approved=$true
        }
        @($record.PSObject.Properties).Count | Should -Be 13
        $path = Join-Path $TestDrive 'incorrect-initialization.json'
        $sha = Write-HistoryTestJson $path $record
        {
            & $script:historyModule {
                param($path,$sha)
                Initialize-PspktContainmentGenesis $path $sha
            } $path $sha
        } | Should -Throw '*G2.GenerationRecordPinMismatch*'
        [IO.File]::Exists((Join-Path $TestDrive 'development-genesis.v3.json')) | Should -BeFalse
        [IO.File]::Exists((Join-Path $TestDrive 'head.v1.txt')) | Should -BeFalse
    }

    It 'rejects a changed sealed ledger before any qualification reservation' {
        $sessionRoot = Join-Path $TestDrive 'sealed-history'
        [void][IO.Directory]::CreateDirectory($sessionRoot)
        $genesisPath = Join-Path $sessionRoot 'genesis.json'
        $genesis = [pscustomobject]@{
            DevelopmentLedgerPath=(Join-Path $sessionRoot 'history.json')
            DevelopmentLedgerSha256=('a'*64);Entries=@([pscustomobject]@{Mode='HistoricalDevelopmentPreparation'})
        }
        $seal = [pscustomobject]@{
            Version=1;DevelopmentLedgerPath=$genesis.DevelopmentLedgerPath
            DevelopmentLedgerSha256=('b'*64);GenesisPath=$genesisPath;GenesisSha256=('c'*64)
        }
        [void][IO.Directory]::CreateDirectory((Join-Path $sessionRoot 'successor-g16'))
        [void](Write-HistoryTestJson (Join-Path $sessionRoot 'successor-g16\development-seal.v1.json') $seal)
        {
            & $script:historyModule {
                param($root,$genesis,$path)
                Assert-PspktContainmentSealedHistory $root $genesis $path ('c'*64) `
                    ([pscustomobject]@{attempts=@([pscustomobject]@{id='historical'})})
            } $sessionRoot $genesis $genesisPath
        } | Should -Throw '*sealed development history*'
    }

    It 'admits the initial Desktop preflight without converting history into compile outcomes' {
        $development = New-HistoryTestRecord
        $entries = New-HistoryTestRows $development
        $genesis = [pscustomobject]@{
            Entries=$entries;CandidateProofs=@(
                [pscustomobject]@{SourceManifestSha256=('a'*64)}
                [pscustomobject]@{SourceManifestSha256=('b'*64)}
            )
        }
        $ledger = [pscustomobject]@{Version=2;GenesisSha256=('c'*64);Entries=$entries}
        $accepted = & $script:historyModule {
            param($ledger,$genesis,$development)
            Assert-PspktContainmentLedger $ledger 'Desktop' ('a'*64) 'Preflight' `
                'Preflight.HostConfiguration' $null $null ('c'*64) $genesis $development `
                ('d'*64) ('e'*64)
        } $ledger $genesis $development
        $accepted.Entries.Count | Should -Be 59
        $accepted.PriorCharges.Count | Should -Be 0
        @($accepted.Entries | Where-Object { $null -ne $_.PSObject.Properties['OutcomeSha256'] }).Count | Should -Be 0
        {
            & $script:historyModule {
                param($ledger,$genesis,$development)
                Assert-PspktContainmentLedger $ledger 'Desktop' ('a'*64) 'Preflight' `
                    'Preflight.HostConfiguration' 'unexpected.json' ('d'*64) ('c'*64) `
                    $genesis $development ('d'*64) ('e'*64)
            } $ledger $genesis $development
        } | Should -Throw '*null previous-outcome*'
    }

    It 'stops G16 progression after a failed or incompletely cleaned Desktop receipt <Mutation>' -TestCases @(
        @{Mutation='failed'}
        @{Mutation='failed-cleanup-complete'}
        @{Mutation='incomplete-cleanup'}
    ) {
        param($Mutation)
        $fixture = New-HistoryBudgetInputs 59 1
        { Invoke-HistoryLedger $fixture Core } | Should -Not -Throw
        $entry=$fixture.Ledger.Entries[$fixture.Development.attempts.Count]
        $outcome=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($entry.OutcomePath))
        if ($Mutation -cin @('failed','failed-cleanup-complete')) { $outcome.Status='Failed' }
        else { $outcome.CleanupComplete=$false }
        $entry.OutcomeSha256=Write-HistoryTestJson $entry.OutcomePath $outcome
        { Invoke-HistoryLedger $fixture Core } | Should -Throw '*progression is closed*'
    }
}

Describe 'Phase 4 current G17 wrapper recovery admission' -Tag 'Precheck' {
    BeforeAll {
        $controllerPath=Join-Path $PSScriptRoot 'Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1'
        $tokens=$null;$errors=$null
        $ast=[Management.Automation.Language.Parser]::ParseFile($controllerPath,[ref]$tokens,[ref]$errors)
        if ($errors.Count -ne 0) { throw 'The current G17 controller does not parse.' }
        $script:g17Declarations=@($ast.EndBlock.Statements |
            Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] } |
            ForEach-Object { $_.Extent.Text }) -join "`r`n"
        $script:g17Module=New-Module -Name ('CurrentG17_'+[Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([scriptblock]::Create($script:g17Declarations))
        $script:g17Generation=& $script:g17Module { Assert-PspktContainmentGenerationRecord }
        $script:g17Snapshot=ConvertFrom-Json -InputObject (
            [IO.File]::ReadAllText($script:g17Generation.PriorDevelopmentLedger.Path))
        $script:g17Record=ConvertFrom-Json -InputObject (
            ConvertTo-Json -InputObject $script:g17Snapshot -Depth 40)
        $script:g17Record.scope='successor-g17-stage5-qualification'
        $script:g17Record.authorizationPath='Q:\copilot-session-state\pspkt-phase4-s5\successor-g17\generation.v1.json'
        $script:g17Record.authorizationSha256=(Get-FileHash -LiteralPath $script:g17Record.authorizationPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:g17ContractPath='Q:\copilot-session-state\pspkt-phase4-s5\successor-g17\candidate-desktop-01\compilation-contract.ps1'
    }

    It 'reads the actual generated contract through the production literal reader' {
        $sha=(Get-FileHash -LiteralPath $script:g17ContractPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $contract=& $script:g17Module {
            param($path,$sha)
            Read-PspktContainmentLiteralCompilationContract $path $sha
        } $script:g17ContractPath $sha
        $contract.Sources.Count | Should -Be 29
        $contract.Images.Count | Should -Be 6
        $contract.SourceApproved | Should -BeFalse
        $contract.LiveEligible | Should -BeFalse
    }

    It 'rejects the same working contract JSON with LF-only wrapper bytes' {
        $text=[IO.File]::ReadAllText($script:g17ContractPath,[Text.UTF8Encoding]::new($false,$true))
        $bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($text.Replace("`r`n","`n"))
        $negative=New-Module -Name ('G17LfNegative_'+[Guid]::NewGuid().ToString('N')) `
            -ScriptBlock ([scriptblock]::Create($script:g17Declarations))
        & $negative {
            param([byte[]]$bytes)
            $script:negativeBytes=$bytes
            function script:Read-PspktContainmentPinnedInput {
                param([string]$Path,[string]$Sha256,[int]$MaximumLength)
                $algorithm=[Security.Cryptography.SHA256]::Create()
                try { $actual=[BitConverter]::ToString($algorithm.ComputeHash($script:negativeBytes)).Replace('-','').ToLowerInvariant() }
                finally { $algorithm.Dispose() }
                if ($actual -cne $Sha256 -or $script:negativeBytes.Length -gt $MaximumLength) { throw 'Negative fixture pin differs.' }
                return ,$script:negativeBytes
            }
        } $bytes
        $algorithm=[Security.Cryptography.SHA256]::Create()
        try { $sha=[BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
        finally { $algorithm.Dispose() }
        { & $negative {
            param($sha)
            Read-PspktContainmentLiteralCompilationContract 'G17.InMemory.LfNegative' $sha
        } $sha } | Should -Throw '*literal approved wrapper*'
    }

    It 'admits exact G17 authority with its preserved failed G16 boundary' {
        @($script:g17Generation.PSObject.Properties).Count | Should -Be 25
        $script:g17Generation.GenerationId | Should -BeExactly 'pspkt-s5-G17-Qualification'
        $script:g17Generation.Budget.DevelopmentAttemptCeiling | Should -Be 66
        $script:g17Generation.Budget.ChargedValidationAttempts | Should -Be 170
        $script:g17Generation.PriorNativeChargeOffset | Should -Be 10
        $script:g17Snapshot.attempts.Count | Should -Be 62
        $script:g17Snapshot.attempts[61].state | Should -BeExactly 'CleanupIncomplete'
        { & $script:g17Module {
            param($record)
            [void](Assert-PspktContainmentDevelopmentRecords $null $record)
        } $script:g17Record } | Should -Not -Throw
    }

    It 'rejects changed current G17 preserved history <Mutation>' -TestCases @(
        @{Mutation='failed-relabel'}
        @{Mutation='reorder'}
        @{Mutation='missing'}
        @{Mutation='counter'}
    ) {
        param($Mutation)
        $record=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $script:g17Record -Depth 40)
        switch ($Mutation) {
            'failed-relabel' { $record.attempts[61].state='DevelopmentGreenObserved' }
            'reorder' {
                $first=$record.attempts[59]
                $record.attempts[59]=$record.attempts[60];$record.attempts[60]=$first
            }
            'missing' { $record.attempts=@($record.attempts[0..60]);$record.Desktop.preparation-- }
            'counter' { $record.Core.preparation++ }
        }
        { & $script:g17Module {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $record } | Should -Throw
    }

    It 'enforces the actual current G17 development boundary <Count>' -TestCases @(
        @{Count=66;Allowed=$true}
        @{Count=67;Allowed=$false}
    ) {
        param($Count,$Allowed)
        $record=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $script:g17Record -Depth 40)
        for ($index=62;$index -lt $Count;$index++) {
            $edition=if ($index % 2 -eq 0) { 'Desktop' } else { 'Core' }
            $record.attempts+= [pscustomobject]@{
                id=('G17.Test.Preparation.'+$index);edition=$edition;kind='trusted-preparation'
                state='Reserved';directory=(Join-Path $TestDrive ('g17-'+$index))
            }
            $record.$edition.preparation++
        }
        $action={ & $script:g17Module {
            param($record)
            Assert-PspktContainmentDevelopmentRecords $null $record
        } $record }
        if ($Allowed) { $action | Should -Not -Throw }
        else { $action | Should -Throw '*DevelopmentCeilingExceeded*' }
    }

    It 'uses the current G17 total ceiling at reservation <Total>' -TestCases @(
        @{Total=159;Allowed=$true}
        @{Total=160;Allowed=$false}
    ) {
        param($Total,$Allowed)
        $budget=[pscustomobject]@{DevelopmentCount=66;NativeCount=93;TotalCount=$Total}
        $action={ & $script:g17Module {
            param($budget)
            $next=(Get-PspktContainmentNativeSequence)[93]
            Assert-PspktContainmentNativeReservation $budget $next.Mode $next.Edition $next.CaseId
        } $budget }
        if ($Allowed) { $action | Should -Not -Throw }
        else { $action | Should -Throw '*TotalCeilingExhausted*' }
    }

    It 'binds the current predecessor caller to G17 before any native-head read' {
        $wrong=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $script:g17Generation -Depth 40)
        $wrong.GenerationId='wrong'
        { & $script:g17Module {
            param($generation)
            Assert-PspktContainmentPredecessorTerminal $generation
        } $wrong } | Should -Throw '*G9 predecessor authority*'
    }
}

