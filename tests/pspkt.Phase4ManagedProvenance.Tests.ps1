param([string]$ReplayPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

BeforeAll {
    $controllerPath=Join-Path $PSScriptRoot 'phase4-process-containment\Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1'
    $tokens=$null;$errors=$null
    $script:managedProvenanceAst=[Management.Automation.Language.Parser]::ParseFile(
        $controllerPath,[ref]$tokens,[ref]$errors)
    if ($errors.Count) {throw 'The managed provenance source does not parse.'}
    $definitions=@(
        foreach ($name in @('Assert-PspktContainmentG21ManagedSourcePins',
            'Assert-PspktContainmentFields','Assert-PspktContainmentSameJsonValue',
            'Assert-PspktContainmentOriginalJsonValue')) {
            $selected=@($script:managedProvenanceAst.EndBlock.Statements|Where-Object {
                $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
            })
            if ($selected.Count -ne 1) {throw 'A managed provenance test declaration is missing.'}
            $selected[0].Extent.Text
        }
    )
    $script:managedProvenanceModule=New-Module -ScriptBlock ([scriptblock]::Create(
        "Set-StrictMode -Version Latest`r`n`$ErrorActionPreference='Stop'`r`n"+($definitions -join "`r`n")))
}

AfterAll {
    if ($null -ne $script:managedProvenanceModule) {Remove-Module -ModuleInfo $script:managedProvenanceModule}
}

Describe 'Phase 4 managed controller provenance' -Tag 'Precheck' {
    BeforeEach {
        & $script:managedProvenanceModule {
            $script:reviewed=@(
                for ($index=0;$index -lt 36;$index++) {
                    [pscustomobject][ordered]@{
                        Path=('certification\process-containment\lib\Source'+$index+'.cs')
                        Sha256=('a'*64)
                    }
                }
            )
            $script:reviewed[23].Path='tests\phase4-process-containment\Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1'
            $script:reviewed[23].Sha256='c'*64
            $script:managed=ConvertFrom-Json -InputObject (
                ConvertTo-Json -InputObject $script:reviewed -Depth 10 -Compress)
        }
    }

    It 'accepts exact current pins without changing either inventory' {
        & $script:managedProvenanceModule {
            $before=ConvertTo-Json -InputObject @($script:reviewed,$script:managed) -Depth 12 -Compress
            $output=@(Assert-PspktContainmentG21ManagedSourcePins $script:reviewed $script:managed)
            $after=ConvertTo-Json -InputObject @($script:reviewed,$script:managed) -Depth 12 -Compress
            if ($output.Count -ne 0 -or -not [string]::Equals($before,$after,[StringComparison]::Ordinal)) {
                throw 'An exact managed-source comparison emitted output or mutated an input.'
            }
        }
    }

    It 'accepts only the retained historical controller without mutating either inventory' {
        & $script:managedProvenanceModule {
            $script:managed[23].Sha256='b3e77a9dffb9be1bdce9628f66f9ef4f6f3d94a6ff1de94d3f85fd64bbd91fc9'
            $before=ConvertTo-Json -InputObject @($script:reviewed,$script:managed) -Depth 12 -Compress
            $output=@(Assert-PspktContainmentG21ManagedSourcePins $script:reviewed $script:managed)
            $after=ConvertTo-Json -InputObject @($script:reviewed,$script:managed) -Depth 12 -Compress
            if ($output.Count -ne 0 -or -not [string]::Equals($before,$after,[StringComparison]::Ordinal)) {
                throw 'Historical managed-source reconciliation emitted output or mutated an input.'
            }
        }
    }

    It 'rejects unapproved managed-source change <Mutation>' -TestCases @(
        @{Mutation='unknown-controller';ExpectedMessage='*neither current nor the retained historical controller*'},
        @{Mutation='reverse-controller';ExpectedMessage='*neither current nor the retained historical controller*'},
        @{Mutation='other-csharp';ExpectedMessage='*Managed result source pins*'},
        @{Mutation='other-script';ExpectedMessage='*Managed result source pins*'},
        @{Mutation='test-source';ExpectedMessage='*Managed result source pins*'},
        @{Mutation='missing-controller';ExpectedMessage='*lacks its exact controller entry*'},
        @{Mutation='duplicate-controller';ExpectedMessage='*malformed or duplicated*'},
        @{Mutation='controller-case';ExpectedMessage='*lacks its exact controller entry*'},
        @{Mutation='controller-ignorable-character';ExpectedMessage='*lacks its exact controller entry*'},
        @{Mutation='extra-field';ExpectedMessage='*exact property inventory differs*'},
        @{Mutation='wrong-count';ExpectedMessage='*must each contain 36 entries*'},
        @{Mutation='reviewed-order';ExpectedMessage='*Managed result source pins*'},
        @{Mutation='malformed-hash';ExpectedMessage='*malformed or duplicated*'},
        @{Mutation='hash-trailing-newline';ExpectedMessage='*malformed or duplicated*'}
    ) {
        param($Mutation,$ExpectedMessage)
        { & $script:managedProvenanceModule {
            param($mutation)
            $baseline='b3e77a9dffb9be1bdce9628f66f9ef4f6f3d94a6ff1de94d3f85fd64bbd91fc9'
            $script:managed[23].Sha256=$baseline
            switch ($mutation) {
                'unknown-controller' {$script:managed[23].Sha256='d'*64}
                'reverse-controller' {$script:reviewed[23].Sha256=$baseline;$script:managed[23].Sha256='c'*64}
                'other-csharp' {$script:managed[0].Sha256='e'*64}
                'other-script' {
                    $script:reviewed[0].Path='tests\phase4-process-containment\Fixtures\Invoke-PspktContainmentQualificationHost.ps1'
                    $script:managed[0].Path=$script:reviewed[0].Path
                    $script:managed[0].Sha256='e'*64
                }
                'test-source' {
                    $script:reviewed[0].Path='tests\phase4-process-containment\pspkt.Phase4ProcessContainment.Tests.ps1'
                    $script:managed[0].Path=$script:reviewed[0].Path
                    $script:managed[0].Sha256='e'*64
                }
                'missing-controller' {$script:managed[23].Path='tests\missing.ps1'}
                'duplicate-controller' {$script:managed[0].Path=$script:managed[23].Path}
                'controller-case' {$script:managed[23].Path=$script:managed[23].Path.ToUpperInvariant()}
                'controller-ignorable-character' {$script:managed[23].Path+=[char]0xAD}
                'extra-field' {$script:reviewed[23]|Add-Member -NotePropertyName Extra -NotePropertyValue 'unexpected'}
                'wrong-count' {$script:managed=@($script:managed[0..34])}
                'reviewed-order' {
                    $first=$script:reviewed[0];$script:reviewed[0]=$script:reviewed[1];$script:reviewed[1]=$first
                }
                'malformed-hash' {$script:reviewed[23].Sha256='not-a-hash'}
                'hash-trailing-newline' {$script:reviewed[23].Sha256+="`n"}
            }
            Assert-PspktContainmentG21ManagedSourcePins $script:reviewed $script:managed
        } $Mutation }|Should -Throw -ExpectedMessage $ExpectedMessage
    }

    It 'makes one final source comparison without an exception-selected fallback' {
        $helper=@($script:managedProvenanceAst.EndBlock.Statements|Where-Object {
            $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $_.Name -ceq 'Assert-PspktContainmentG21ManagedSourcePins'
        })[0]
        $comparisons=@($helper.Body.FindAll({
            param($node)
            $node -is [Management.Automation.Language.CommandAst] -and
            $node.GetCommandName() -ceq 'Assert-PspktContainmentSameJsonValue'
        },$true))
        $comparisons.Count|Should -Be 1
        $helper.Body.EndBlock.Statements[-1].Extent.Text|Should -Be $comparisons[0].Extent.Text
        @($helper.Body.FindAll({
            param($node) $node -is [Management.Automation.Language.TryStatementAst]
        },$true)).Count|Should -Be 0
    }

    It 'retains only the 47 read-only initialization functions and approved external commands' {
        $definitions=@{}
        foreach ($node in $script:managedProvenanceAst.EndBlock.Statements|Where-Object {
            $_ -is [Management.Automation.Language.FunctionDefinitionAst]
        }) {$definitions[$node.Name]=$node}
        $external=@('ForEach-Object','Where-Object','Join-Path','Get-FileHash',
            'Microsoft.PowerShell.Utility\ConvertFrom-Json','Microsoft.PowerShell.Utility\ConvertTo-Json',
            'Microsoft.PowerShell.Utility\Get-Variable','Microsoft.PowerShell.Utility\Set-Variable')
        $queue=[Collections.Generic.Queue[string]]::new()
        foreach ($name in @('Read-PspktContainmentPinnedJson','Assert-PspktContainmentFields',
            'Assert-PspktContainmentPinnedPath','Assert-PspktContainmentG21GenerationRecord',
            'Assert-PspktContainmentG21PredecessorTerminal','Read-PspktContainmentG21DevelopmentHistory',
            'Assert-PspktContainmentG21GenesisEvidence')) {$queue.Enqueue($name)}
        $closure=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        while ($queue.Count) {
            $name=$queue.Dequeue()
            if (-not $closure.Add($name)) {continue}
            $name|Should -Not -Match 'Initialize|Publish|Write|Lock|Invoke|Start|Stop'
            foreach ($command in $definitions[$name].FindAll({
                param($node) $node -is [Management.Automation.Language.CommandAst]
            },$true)) {
                $called=$command.GetCommandName()
                $called|Should -Not -BeNullOrEmpty
                if ($definitions.ContainsKey($called)) {$queue.Enqueue($called)}
                else {$called|Should -BeIn $external}
            }
        }
        $closure.Count|Should -Be 47
    }
}

if (-not [string]::IsNullOrWhiteSpace($ReplayPath)) {
    Describe 'Read-only replay exception capture' -Tag 'Precheck' {
        BeforeAll {
            $tokens=$null;$errors=$null
            $replay=[Management.Automation.Language.Parser]::ParseFile($ReplayPath,[ref]$tokens,[ref]$errors)
            if ($errors.Count) {throw 'The replay source does not parse.'}
            $outerTry=@($replay.EndBlock.Statements|Where-Object {
                $_ -is [Management.Automation.Language.TryStatementAst]
            })
            if ($outerTry.Count -ne 1) {throw 'The actual replay exception handler is missing.'}
            $script:replayCatchText=$outerTry[0].CatchClauses[0].Body.Extent.Text
        }

        It 'captures a null-command rejection and its inner exceptions' {
            $state=[pscustomobject]@{Phase='InjectedValidation'}
            $result=[ordered]@{
                Status=$null;FailedPhase=$null;ExceptionType=$null;Message=$null
                ScriptStackTrace=$null;InnerExceptions=@();PositionMessage=$null
                ErrorLine=$null;CommandName=$null;OptionalMetadataError=$null
            }
            $capture=[scriptblock]::Create(
                "try { throw [InvalidOperationException]::new('primary rejection',[Exception]::new('inner rejection')) } catch "+
                $script:replayCatchText)
            . $capture
            $result.Status|Should -Be 'ValidationRejected'
            $result.Message|Should -Be 'primary rejection'
            $result.InnerExceptions.Count|Should -Be 1
            $result.InnerExceptions[0].Message|Should -Be 'inner rejection'
            $result.CommandName|Should -BeNullOrEmpty
            $result.OptionalMetadataError|Should -BeNullOrEmpty
            $result.PositionMessage|Should -Not -BeNullOrEmpty
        }
    }
}
