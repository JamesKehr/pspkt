Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

BeforeAll {
    $controllerPath=Join-Path $PSScriptRoot 'phase4-process-containment\Fixtures\Invoke-PspktContainmentQualificationOrchestration.ps1'
    $tokens=$null
    $errors=$null
    $script:constructorSourceAst=[Management.Automation.Language.Parser]::ParseFile(
        $controllerPath,[ref]$tokens,[ref]$errors)
    if ($errors.Count -ne 0) {throw 'The historical prefix controller source does not parse.'}
}

Describe 'Phase 4 historical prefix single-pass validation' -Tag 'Precheck' {
    BeforeAll {
        $definitions=@(
            foreach ($name in @('Assert-PspktContainmentPriorLedgerPrefix',
                'Assert-PspktContainmentFields','Assert-PspktContainmentSameJsonValue',
                'Assert-PspktContainmentOriginalJsonValue',
                'Assert-PspktContainmentSupplementalDiagnosticRows')) {
                $selected=@($script:constructorSourceAst.EndBlock.Statements|Where-Object {
                    $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
                })
                if ($selected.Count -ne 1) {throw 'The historical prefix test declaration is missing.'}
                $selected[0].Extent.Text
            }
        )
        $adapters=@'
function Read-PspktContainmentPinnedJson {
    param([string]$Path,[string]$Sha256,[int]$MaximumLength)
    if ($Path -cne 'prior-ledger' -or $Sha256 -cne ('a'*64) -or $MaximumLength -ne 1048576) {
        throw 'Synthetic prior ledger pin differs.'
    }
    return $script:priorLedger
}
function Read-PspktContainmentPinnedInput {
    param([string]$Path,[string]$Sha256,[int]$MaximumLength)
    if ($Path -cne 'diagnostic-lines' -or $Sha256 -cne $script:diagnosticSha -or $MaximumLength -ne 65536) {
        throw 'Synthetic diagnostic pin differs.'
    }
    return ,$script:diagnosticBytes
}
function Assert-PspktContainmentHistoricalG16GenerationRecord {
    param([string]$Path,[string]$Sha256)
    if ($Path -cne 'g16-generation' -or $Sha256 -cne ('b'*64)) {
        throw 'Synthetic generation pin differs.'
    }
    return $script:historicalGeneration
}
function Assert-PspktContainmentHistoricalG16DevelopmentRecords {
    param([object]$Baseline,[object]$Development)
    if ($script:rejectHistoricalInput) {throw 'Synthetic pinned historical input differs.'}
    Assert-PspktContainmentHistoricalG16PriorLedgerPrefix $script:historicalGeneration $Development
    return $Development
}
function Assert-PspktContainmentHistoricalG16PriorLedgerPrefix {
    param([object]$Generation,[object]$Development)
    $script:fullWalks++
    Assert-PspktContainmentSupplementalDiagnosticRows $Generation $Development
}
'@
        $script:singlePassPrefixModule=New-Module -ScriptBlock ([scriptblock]::Create(
            "Set-StrictMode -Version Latest`r`n`$ErrorActionPreference='Stop'`r`n"+
            ($definitions -join "`r`n")+"`r`n"+$adapters))
    }

    BeforeEach {
        & $script:singlePassPrefixModule {
            $script:fullWalks=0
            $script:rejectHistoricalInput=$false
            $scope='focused-managed14-diagnostic-charge-not-compilation-not-qualification'
            $lines=@(
                for ($index=0;$index -lt 6;$index++) {
                    $edition=if($index -lt 4){'Desktop'}else{'Core'}
                    $kind=if($index%2 -eq 0){'Reservation'}else{'Outcome'}
                    ConvertTo-Json -InputObject ([ordered]@{Seq=$index+1;Kind=$kind;Edition=$edition}) -Compress
                }
            )
            $script:diagnosticBytes=[Text.Encoding]::ASCII.GetBytes(($lines -join "`n")+"`n")
            $hasher=[Security.Cryptography.SHA256]::Create()
            try {
                $script:diagnosticSha=[BitConverter]::ToString(
                    $hasher.ComputeHash($script:diagnosticBytes)).Replace('-','').ToLowerInvariant()
                $lineDigests=@(
                    foreach ($line in $lines) {
                        [BitConverter]::ToString($hasher.ComputeHash(
                            [Text.Encoding]::ASCII.GetBytes($line+"`n"))).Replace('-','').ToLowerInvariant()
                    }
                )
            } finally {$hasher.Dispose()}
            $rows=@(
                for ($index=0;$index -lt 62;$index++) {
                    [pscustomobject][ordered]@{
                        id='Test.Row.'+$index;edition=$(if($index -lt 35){'Desktop'}else{'Core'});kind='trusted-preparation'
                        state='Reserved';directory='test';Token=1;Values=@('one','two')
                    }
                }
            )
            $states=@('DiagnosticChargedCarrierFailedBeforeLaunch',
                'DiagnosticPostprocessorFailed','DiagnosticCountGateRejected')
            for ($index=0;$index -lt 3;$index++) {
                $rows[48+$index]=[pscustomobject][ordered]@{
                    id='Test.Diagnostic.'+$index;edition=$(if($index -lt 2){'Desktop'}else{'Core'});kind='trusted-preparation'
                    state=$states[$index];directory='test';scope=$scope;accepted=$false
                    rawReservationLine=$lines[2*$index];rawOutcomeLine=$lines[2*$index+1]
                }
            }
            $rows[61].id='G16.Managed.VM.Desktop.01'
            $rows[61].edition='Desktop'
            $rows[61].state='CleanupIncomplete'
            $rows[61]|Add-Member -NotePropertyName exitCode -NotePropertyValue 1
            $script:priorLedger=[pscustomobject]@{
                attempts=$rows;Desktop=[pscustomobject]@{preparation=38}
                Core=[pscustomobject]@{preparation=24}
            }
            $script:development=ConvertFrom-Json -InputObject (
                ConvertTo-Json -InputObject $script:priorLedger -Depth 20 -Compress)
            $script:historicalGeneration=[pscustomobject]@{
                SupplementalDiagnostics=[pscustomobject]@{
                    Count=3;FirstIndex=48;MaximumBytes=65536;Rows=@($rows[48..50])
                    LineSha256=$lineDigests;Path='diagnostic-lines';Sha256=$script:diagnosticSha
                }
            }
            $script:callerGeneration=[pscustomobject]@{
                PriorDevelopmentLedger=[pscustomobject]@{Path='prior-ledger';Sha256='a'*64}
                PriorGenerationPath='g16-generation';PriorGenerationSha256='b'*64
            }
        }
    }

    AfterAll {
        if ($null -ne $script:singlePassPrefixModule) {Remove-Module -ModuleInfo $script:singlePassPrefixModule}
    }

    It 'validates the historical prefix once without emitting a pipeline value' {
        $observed=& $script:singlePassPrefixModule {
            $output=@(Assert-PspktContainmentPriorLedgerPrefix $script:callerGeneration $script:development)
            [pscustomobject]@{OutputCount=$output.Count;FullWalks=$script:fullWalks}
        }
        $observed.OutputCount|Should -Be 0
        $observed.FullWalks|Should -Be 1
    }

    It 'preserves rejection of a changed prefix <Mutation>' -TestCases @(
        @{Mutation='string-case'},@{Mutation='scalar-type'},@{Mutation='null'},
        @{Mutation='ordered-array'},@{Mutation='property-case'},
        @{Mutation='property-order'},@{Mutation='missing-row'}
    ) {
        param($Mutation)
        { & $script:singlePassPrefixModule {
            param($mutation)
            $row=$script:development.attempts[0]
            switch ($mutation) {
                'string-case' {$row.id='TEST.ROW.0'}
                'scalar-type' {$row.Token='1'}
                'null' {$row.Token=$null}
                'ordered-array' {$row.Values=@('two','one')}
                'property-case' {
                    $value=$row.state
                    $row.PSObject.Properties.Remove('state')
                    $row|Add-Member -NotePropertyName State -NotePropertyValue $value
                }
                'property-order' {
                    $properties=@($row.PSObject.Properties)
                    [Array]::Reverse($properties)
                    $replacement=[ordered]@{}
                    foreach ($property in $properties) {$replacement[$property.Name]=$property.Value}
                    $script:development.attempts[0]=[pscustomobject]$replacement
                }
                'missing-row' {$script:development.attempts=@($script:development.attempts[1..61])}
            }
            Assert-PspktContainmentPriorLedgerPrefix $script:callerGeneration $script:development
        } $Mutation }|Should -Throw '*G17.PriorLedgerPrefixMismatch*'
    }

    It 'rejects an extra diagnostic scope after the compared prefix' {
        { & $script:singlePassPrefixModule {
            $script:development.attempts+=@([pscustomobject]@{
                scope='focused-managed14-diagnostic-charge-not-compilation-not-qualification'
            })
            Assert-PspktContainmentPriorLedgerPrefix $script:callerGeneration $script:development
        } }|Should -Throw '*G15.SupplementalDiagnosticMismatch*'
    }

    It 'propagates a rejected historical input before accepting the prefix' {
        { & $script:singlePassPrefixModule {
            $script:rejectHistoricalInput=$true
            Assert-PspktContainmentPriorLedgerPrefix $script:callerGeneration $script:development
        } }|Should -Throw '*Synthetic pinned historical input differs*'
    }
}

