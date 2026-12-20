param(
    [ValidateSet('Compile')][string]$Mode,
    [string]$OutputDirectory,
    [string]$RepositoryRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-PspktContainedFreshTypes {
    param([string[]]$ExpectedTypeNames)
    if ($null -eq $ExpectedTypeNames -or $ExpectedTypeNames.Count -eq 0) {
        throw 'An explicit type-name inventory is required.'
    }
    $unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $ExpectedTypeNames) {
        if ([string]::IsNullOrEmpty($name) -or -not $unique.Add($name)) {
            throw 'The admitted type-name inventory is empty or duplicated.'
        }
    }
    foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) {
        foreach ($name in $ExpectedTypeNames) {
            if ($name.StartsWith('<',[StringComparison]::Ordinal)) { continue }
            if ($null -ne $assembly.GetType($name,$false,$false)) {
                throw ('An admitted full type name is already loaded: ' + $name)
            }
        }
    }
}

function Assert-PspktContainedExports {
    param(
        [Reflection.Assembly]$Assembly,
        [string[]]$ExpectedPublicSignatures
    )
    if ($null -eq $Assembly -or $null -eq $ExpectedPublicSignatures -or
        $ExpectedPublicSignatures.Count -eq 0) {
        throw 'A retained assembly and explicit public-signature inventory are required.'
    }
    $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($signature in $ExpectedPublicSignatures) {
        if ([string]::IsNullOrEmpty($signature) -or -not $expected.Add($signature)) {
            throw 'The admitted signature inventory is empty or duplicated.'
        }
    }
    $actual = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $instanceFlags = [Reflection.BindingFlags]'Public,Instance,DeclaredOnly'
    $memberFlags = [Reflection.BindingFlags]'Public,Instance,Static,DeclaredOnly'
    foreach ($type in $Assembly.GetExportedTypes()) {
        $productionType = $type.Namespace -ceq 'Pspkt.Certification.ProcessContainment'
        if ($productionType -and $type.IsNestedPublic) { throw 'A public nested production type is not admitted.' }
        [void]$actual.Add(('Type|' + $type.FullName + '|' + [int]$type.Attributes))
        foreach ($constructor in $type.GetConstructors($instanceFlags)) {
            $parameters = @($constructor.GetParameters() | ForEach-Object { $_.ParameterType.FullName })
            [void]$actual.Add(('Constructor|' + $type.FullName + '|' + ($parameters -join ',')))
        }
        foreach ($property in $type.GetProperties($memberFlags)) {
            $getter = $property.GetGetMethod($false)
            $setter = $property.GetSetMethod($false)
            if ($null -eq $getter -or $null -ne $setter -or $property.GetIndexParameters().Count -ne 0) {
                throw ('An unexpected public property shape is not admitted: ' + $property.Name)
            }
            [void]$actual.Add(('Property|' + $type.FullName + '|' + $property.Name + '|' +
                $property.PropertyType.FullName + '|' + $getter.IsStatic))
        }
        foreach ($field in $type.GetFields($memberFlags)) {
            if (-not $type.IsEnum -and ($productionType -or -not $field.IsLiteral)) {
                throw 'A mutable field or non-enum production field is not admitted.'
            }
            $value = ''
            if ($field.IsLiteral) {
                $value = [Convert]::ToString($field.GetRawConstantValue(),[Globalization.CultureInfo]::InvariantCulture)
            }
            [void]$actual.Add(('Field|' + $type.FullName + '|' + $field.Name + '|' +
                $field.FieldType.FullName + '|' + [int]$field.Attributes + '|' + $value))
        }
        foreach ($method in $type.GetMethods($memberFlags)) {
            if ($method.IsGenericMethod) { throw 'A public generic method is not admitted.' }
            $parameters = @($method.GetParameters() | ForEach-Object { $_.ParameterType.FullName })
            [void]$actual.Add(('Method|' + $type.FullName + '|' + $method.Name + '|' +
                $method.ReturnType.FullName + '|' + $method.IsStatic + '|' + ($parameters -join ',')))
        }
    }
    if (-not $actual.SetEquals($expected)) {
        throw 'The retained assembly public surface differs from the admitted exact inventory.'
    }
}

function Import-PspktContainedPreparedImage {
    param(
        [byte[]]$ImageBytes,
        [string]$ExpectedSha256,
        [string]$ExpectedAssemblyFullName,
        [string[]]$ExpectedPublicSignatures,
        [string[]]$ExpectedTypeNames
    )
    if ($null -eq $ImageBytes -or $ImageBytes.Length -eq 0 -or
        $ExpectedSha256 -cnotmatch '^[0-9a-f]{64}$' -or
        [string]::IsNullOrEmpty($ExpectedAssemblyFullName) -or
        $null -eq $ExpectedPublicSignatures -or $ExpectedPublicSignatures.Count -eq 0) {
        throw 'The prepared image bytes or expected identity are malformed.'
    }
    $retainedBytes = [byte[]]$ImageBytes.Clone()
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $actualHash = [BitConverter]::ToString($hasher.ComputeHash($retainedBytes)).Replace('-','').ToLowerInvariant()
    }
    finally { $hasher.Dispose() }
    if ($actualHash -cne $ExpectedSha256) { throw 'The retained prepared image digest differs.' }
    Assert-PspktContainedFreshTypes -ExpectedTypeNames $ExpectedTypeNames
    if ($PSVersionTable.PSEdition -ceq 'Desktop') {
        $assembly = [Reflection.Assembly]::Load($retainedBytes)
    }
    elseif ($PSVersionTable.PSEdition -ceq 'Core') {
        $stream = [IO.MemoryStream]::new($retainedBytes,$false)
        try { $assembly = [System.Runtime.Loader.AssemblyLoadContext]::Default.LoadFromStream($stream) }
        finally { $stream.Dispose() }
    }
    else { throw 'The current PowerShell edition is not admitted.' }
    if ($assembly.FullName -cne $ExpectedAssemblyFullName) {
        throw 'The retained prepared assembly identity differs.'
    }
    Assert-PspktContainedExports -Assembly $assembly -ExpectedPublicSignatures $ExpectedPublicSignatures
    $actualTypeNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($type in $assembly.GetTypes()) { [void]$actualTypeNames.Add($type.FullName) }
    if (-not $actualTypeNames.SetEquals($ExpectedTypeNames)) {
        throw 'The retained assembly full type inventory differs.'
    }
    foreach ($name in $ExpectedTypeNames) {
        $resolved = $assembly.GetType($name,$true,$false)
        if (-not [object]::ReferenceEquals($resolved.Assembly,$assembly)) {
            throw 'An admitted type resolved outside the retained assembly object.'
        }
    }
    return $assembly
}

function Get-PspktContainedLabCompilerReferences {
    param([Collections.Generic.List[IO.FileStream]]$RetainedStreams)
    if ($null -eq $RetainedStreams -or $PSVersionTable.PSEdition -cnotin @('Desktop','Core')) {
        throw 'Laboratory compiler references require the admitted edition and retained-file custody.'
    }
    $assembly=[Management.Automation.PSObject].Assembly
    $path=$assembly.Location
    if ([string]::IsNullOrEmpty($path) -or -not [IO.Path]::IsPathRooted($path) -or
        [IO.Path]::GetFullPath($path) -cne $path) {
        throw 'The loaded PowerShell automation assembly has no canonical compiler reference path.'
    }
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $transferred=$false
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 67108864) {
            throw 'The loaded PowerShell automation compiler reference size is unsupported.'
        }
        $identity=[Reflection.AssemblyName]::GetAssemblyName($path)
        if ($identity.Name -cne 'System.Management.Automation' -or
            $identity.FullName -cne $assembly.FullName) {
            throw 'The compiler reference differs from the loaded PowerShell automation assembly.'
        }
        $algorithm=[Security.Cryptography.SHA256]::Create()
        try { $digest=[BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
        finally { $algorithm.Dispose() }
        $frameworkReferences=[string[]]@()
        if ($PSVersionTable.PSEdition -ceq 'Core') {
            $paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $automationIdentities=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $framework=[Collections.Generic.List[string]]::new()
            $referenceDirectory=Join-Path $PSHOME 'ref'
            foreach ($reference in @(Get-ChildItem -LiteralPath $referenceDirectory -Filter '*.dll' -File)) {
                if (-not $paths.Add($reference.FullName)) { throw 'A Core framework reference path is duplicated.' }
                $referenceIdentity=[Reflection.AssemblyName]::GetAssemblyName($reference.FullName)
                if ([string]::Equals($referenceIdentity.Name,'System.Management.Automation',
                    [StringComparison]::OrdinalIgnoreCase)) {
                    [void]$automationIdentities.Add($referenceIdentity.FullName)
                    if ($automationIdentities.Count -gt 1) {
                        throw 'Core framework references contain ambiguous PowerShell automation identities.'
                    }
                    continue
                }
                $framework.Add($reference.FullName)
            }
            if ($framework.Count -eq 0) { throw 'Core framework compiler references are missing.' }
            $frameworkReferences=$framework.ToArray()
            [Array]::Sort($frameworkReferences,[StringComparer]::Ordinal)
        }
        $record=[pscustomobject]@{
            Edition=$PSVersionTable.PSEdition
            SmaImplementation=[pscustomobject]@{
                Path=$path;Length=$stream.Length;Sha256=$digest;FullName=$assembly.FullName
            }
            ExplicitSmaReference=$path
            CoreFrameworkReferences=$frameworkReferences
        }
        $RetainedStreams.Add($stream)
        $transferred=$true
        return $record
    }
    finally { if (-not $transferred) { $stream.Dispose() } }
}

function Invoke-PspktContainedCompilation {
    param(
        [string]$RepositoryRoot,
        [string]$OutputDirectory,
        [object]$AdmittedContract
    )
    $imageNames = @('production.dll','fixture-support.dll','control-fixture.dll','component.dll','lab.dll','shipping-run-driver.dll')
    if ($null -eq $AdmittedContract -or $AdmittedContract.SchemaVersion -ne 1 -or
        $AdmittedContract.Images.Count -ne $imageNames.Count -or
        [IO.Directory]::Exists($OutputDirectory) -or [IO.File]::Exists($OutputDirectory)) {
        throw 'An admitted complete contract and fresh compilation directory are required.'
    }
    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\') + '\'
    $retainedSources = @{}
    $pins = [Collections.Generic.List[IO.FileStream]]::new()
    $records = [Collections.Generic.List[object]]::new()
    $labReferenceProvenance=$null
    try {
        foreach ($source in $AdmittedContract.Sources) {
            $relative = [string]$source.Path
            if ($relative.Contains('/') -or [IO.Path]::IsPathRooted($relative) -or
                $relative.Split('\') -contains '..' -or
                $source.Sha256 -cnotmatch '^[0-9a-f]{64}$' -or $retainedSources.ContainsKey($relative)) {
                throw 'An explicit source pin is malformed or duplicated.'
            }
            $path = [IO.Path]::GetFullPath((Join-Path $root $relative))
            if (-not $path.StartsWith($root,[StringComparison]::OrdinalIgnoreCase) -or
                -not ($relative.StartsWith('certification\process-containment\',[StringComparison]::Ordinal) -or
                    $relative.StartsWith('tests\phase4-process-containment\',[StringComparison]::Ordinal))) {
                throw 'An admitted compilation source escapes the additive slice.'
            }
            $stream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $pins.Add($stream)
            if ($stream.Length -le 0 -or $stream.Length -gt 4194304) { throw 'An admitted source size is unsupported.' }
            $bytes = [byte[]]::new([int]$stream.Length)
            $offset = 0
            while ($offset -lt $bytes.Length) {
                $read = $stream.Read($bytes,$offset,$bytes.Length - $offset)
                if ($read -eq 0) { throw 'An admitted source read was incomplete.' }
                $offset += $read
            }
            $hasher = [Security.Cryptography.SHA256]::Create()
            try { $digest = [BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
            finally { $hasher.Dispose() }
            if ($digest -cne $source.Sha256) { throw ('An admitted source digest differs: ' + $relative) }
            $retainedSources.Add($relative,[Text.UTF8Encoding]::new($false,$true).GetString($bytes))
        }
        [void][IO.Directory]::CreateDirectory($OutputDirectory)
        $temporaryDirectory = Join-Path $OutputDirectory 'compiler-temp'
        [void][IO.Directory]::CreateDirectory($temporaryDirectory)
        $compilerSourcePaths = @{}
        foreach ($source in $AdmittedContract.Sources) {
            if (([string]$source.Path).EndsWith('.cs',[StringComparison]::Ordinal)) {
                $temporaryPath = Join-Path $temporaryDirectory ('source-' + $compilerSourcePaths.Count.ToString('D4') + '.cs')
                [IO.File]::WriteAllText($temporaryPath,$retainedSources[[string]$source.Path],[Text.UTF8Encoding]::new($false))
                $compilerSourcePaths.Add([string]$source.Path,$temporaryPath)
            }
        }
        for ($imageIndex = 0; $imageIndex -lt $imageNames.Count; $imageIndex++) {
            $image = $AdmittedContract.Images[$imageIndex]
            if ($image.Name -cne $imageNames[$imageIndex] -or $image.Sources.Count -eq 0) {
                throw 'The exact six-image compilation order or source inventory differs.'
            }
            $sourceTexts = [string[]]@(
                foreach ($sourceName in $image.Sources) {
                    if (-not $retainedSources.ContainsKey([string]$sourceName) -or
                        -not ([string]$sourceName).EndsWith('.cs',[StringComparison]::Ordinal)) {
                        throw 'An image references an unadmitted C# source.'
                    }
                    $retainedSources[[string]$sourceName]
                }
            )
            $outputPath = Join-Path $OutputDirectory $image.Name
            $references = [Collections.Generic.List[string]]::new()
            if ($image.Name -ceq 'shipping-run-driver.dll') {
                $references.Add((Join-Path $OutputDirectory 'production.dll'))
            }
            if ($image.Name -ceq 'lab.dll') {
                $labReferenceProvenance=Get-PspktContainedLabCompilerReferences -RetainedStreams $pins
                $references.Add($labReferenceProvenance.ExplicitSmaReference)
            }
            if ($PSVersionTable.PSEdition -ceq 'Desktop') {
                $parameters = [CodeDom.Compiler.CompilerParameters]::new()
                $parameters.GenerateExecutable = $false
                $parameters.GenerateInMemory = $false
                $parameters.TreatWarningsAsErrors = $true
                $parameters.CompilerOptions = '/langversion:5 /platform:x64 /optimize+'
                $parameters.OutputAssembly = $outputPath
                $parameters.TempFiles = [CodeDom.Compiler.TempFileCollection]::new($temporaryDirectory,$false)
                [void]$parameters.ReferencedAssemblies.Add('System.dll')
                [void]$parameters.ReferencedAssemblies.Add('System.Core.dll')
                foreach ($reference in $references) { [void]$parameters.ReferencedAssemblies.Add($reference) }
                $provider = [Microsoft.CSharp.CSharpCodeProvider]::new()
                try {
                    $compiled = $provider.CompileAssemblyFromSource($parameters,$sourceTexts)
                    if ($compiled.Errors.HasErrors) {
                        throw (($compiled.Errors | ForEach-Object { $_.ToString() }) -join "`n")
                    }
                }
                finally { $provider.Dispose(); $parameters.TempFiles.Delete() }
                $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($outputPath))
            }
            elseif ($PSVersionTable.PSEdition -ceq 'Core') {
                $arguments = @{
                    Path = [string[]]@($image.Sources | ForEach-Object { $compilerSourcePaths[[string]$_] })
                    OutputAssembly = $outputPath
                    CompilerOptions = @('/langversion:5','/warnaserror','/platform:x64','/define:PSPKT_CORE')
                }
                if ($references.Count -ne 0) {
                    if ($image.Name -ceq 'lab.dll') {
                        $frameworkReferences=[string[]]$labReferenceProvenance.CoreFrameworkReferences
                    } else {
                        $frameworkReferences = @(Get-ChildItem -LiteralPath (Join-Path $PSHOME 'ref') -Filter '*.dll' -File |
                            ForEach-Object { $_.FullName })
                    }
                    if ($frameworkReferences.Count -eq 0) { throw 'Core reference assemblies are missing.' }
                    $arguments.ReferencedAssemblies = [string[]]@($frameworkReferences + $references.ToArray())
                }
                $compilationErrors = @()
                Add-Type @arguments -ErrorAction Continue -ErrorVariable compilationErrors
                if ($compilationErrors.Count -ne 0) {
                    throw (($compilationErrors | ForEach-Object { $_.ToString() }) -join "`n")
                }
                $stream = [IO.MemoryStream]::new([IO.File]::ReadAllBytes($outputPath),$false)
                try { $assembly = [System.Runtime.Loader.AssemblyLoadContext]::Default.LoadFromStream($stream) }
                finally { $stream.Dispose() }
            }
            else { throw 'The compilation edition is not admitted.' }
            $types = [string[]]@($assembly.GetTypes() | ForEach-Object { $_.FullName })
            [Array]::Sort($types,[StringComparer]::Ordinal)
            $exportedTypes = [string[]]@($assembly.GetExportedTypes() | ForEach-Object { $_.FullName })
            [Array]::Sort($exportedTypes,[StringComparer]::Ordinal)
            if ($image.Name -ceq 'production.dll') {
                $expectedTypes = [string[]]@($AdmittedContract.ProductionPublicTypes |
                    ForEach-Object { $AdmittedContract.ProductionNamespace + '.' + $_ })
                [Array]::Sort($expectedTypes,[StringComparer]::Ordinal)
                if (($expectedTypes -join '|') -cne ($exportedTypes -join '|')) {
                    throw 'The candidate production image does not have exactly the five declared public types.'
                }
            }
            $signatures = [Collections.Generic.List[string]]::new()
            $flags = [Reflection.BindingFlags]'Public,Instance,Static,DeclaredOnly'
            foreach ($type in $assembly.GetExportedTypes()) {
                $signatures.Add(('Type|' + $type.FullName + '|' + [int]$type.Attributes))
                foreach ($constructor in $type.GetConstructors([Reflection.BindingFlags]'Public,Instance,DeclaredOnly')) {
                    $parameters = @($constructor.GetParameters() | ForEach-Object { $_.ParameterType.FullName })
                    $signatures.Add(('Constructor|' + $type.FullName + '|' + ($parameters -join ',')))
                }
                foreach ($property in $type.GetProperties($flags)) {
                    $getter = $property.GetGetMethod($false)
                    if ($null -eq $getter -or $null -ne $property.GetSetMethod($false) -or $property.GetIndexParameters().Count -ne 0) {
                        throw 'An unexpected public candidate property shape is not admitted.'
                    }
                    $signatures.Add(('Property|' + $type.FullName + '|' + $property.Name + '|' + $property.PropertyType.FullName + '|' + $getter.IsStatic))
                }
                foreach ($field in $type.GetFields($flags)) {
                    $value = ''
                    if ($field.IsLiteral) {
                        $value = [Convert]::ToString($field.GetRawConstantValue(),[Globalization.CultureInfo]::InvariantCulture)
                    }
                    $signatures.Add(('Field|' + $type.FullName + '|' + $field.Name + '|' + $field.FieldType.FullName + '|' + [int]$field.Attributes + '|' + $value))
                }
                foreach ($method in $type.GetMethods($flags)) {
                    $parameters = @($method.GetParameters() | ForEach-Object { $_.ParameterType.FullName })
                    $signatures.Add(('Method|' + $type.FullName + '|' + $method.Name + '|' + $method.ReturnType.FullName + '|' + $method.IsStatic + '|' + ($parameters -join ',')))
                }
            }
            $publicSignatures = $signatures.ToArray()
            [Array]::Sort($publicSignatures,[StringComparer]::Ordinal)
            Assert-PspktContainedExports -Assembly $assembly -ExpectedPublicSignatures $publicSignatures
            $records.Add([pscustomobject]@{
                Name = $image.Name
                Sha256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash.ToLowerInvariant()
                Length = (Get-Item -LiteralPath $outputPath).Length
                FullName = $assembly.FullName
                Mvid = $assembly.ManifestModule.ModuleVersionId.ToString('D')
                References = [string[]]@($assembly.GetReferencedAssemblies() | ForEach-Object { $_.FullName })
                Types = $types
                ExportedTypes = $exportedTypes
                PublicSignatures = $publicSignatures
                SourcePaths = [string[]]$image.Sources
            })
        }
        return [pscustomobject]@{
            SchemaVersion = 2
            Classification = 'CompiledCandidateNotSourceApproved'
            Edition = $PSVersionTable.PSEdition
            Images = $records.ToArray()
            SourceApproved = $false
            LiveEligible = $false
            ReferenceProvenance = $labReferenceProvenance
        }
    }
    finally { foreach ($pin in $pins) { $pin.Dispose() } }
}

if ($PSBoundParameters.ContainsKey('Mode')) {
    if ([string]::IsNullOrEmpty($OutputDirectory)) { throw 'Compile requires an explicit fresh output directory.' }
    if ([string]::IsNullOrEmpty($RepositoryRoot)) {
        $RepositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
    }
    $contractPath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\lib\Pspkt.Certification.ProcessContainmentContract.ps1'))
    $expectedContractSha256 = '186cf5ce69fe1baa5d6dd36b09e3a6082f724ab53ece9cf2679e12cb7d5b3cb5'
    $stream = [IO.File]::Open($contractPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 262144) { throw 'The pinned source contract size is unsupported.' }
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $actual = [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
        finally { $hasher.Dispose() }
        if ($actual -cne $expectedContractSha256) { throw 'The embedded source contract digest differs.' }
        $stream.Position = 0
        $reader = [IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
        try { $contractText = $reader.ReadToEnd() }
        finally { $reader.Dispose() }
        $contract = & ([ScriptBlock]::Create($contractText))
        $record = Invoke-PspktContainedCompilation -RepositoryRoot $RepositoryRoot `
            -OutputDirectory $OutputDirectory -AdmittedContract $contract
        $record | Add-Member -NotePropertyName ContractSha256 -NotePropertyValue $expectedContractSha256
        $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes(
            ($record | Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 20 -Compress))
        $writer = [IO.File]::Open((Join-Path $OutputDirectory 'compilation-record.v1.json'),
            [IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $writer.Write($bytes,0,$bytes.Length); $writer.Flush() }
        finally { $writer.Dispose() }
        $record
    }
    finally { $stream.Dispose() }
}
