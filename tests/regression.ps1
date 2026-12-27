# Windows PowerShell 5.1 | offline replay, no malware, no elevated session required.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [string]$Output,
    [int]$Seed=731029
)
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess){throw 'Use 64-bit Windows PowerShell 5.1.'}
$Binary=(Get-Item -LiteralPath $Binary -ErrorAction Stop).FullName
if(!$Output){$Output=Join-Path $PSScriptRoot ('test-output-'+[guid]::NewGuid().ToString('N'))}
$Output=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if(Test-Path -LiteralPath $Output){throw 'Choose a new output directory. Existing results are preserved.'}
New-Item -ItemType Directory -Path $Output | Out-Null
$harness=Join-Path $Output 'Replay.exe'
& (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe') /nologo /target:exe /platform:x64 ('/out:'+$harness) (Join-Path $PSScriptRoot 'Replay.cs')
if($LASTEXITCODE){throw 'Cannot build the offline replay harness.'}
. (Join-Path $PSScriptRoot 'fixtures.synthetic.ps1')
$Lab=New-LabContext $Seed
$results=New-Object 'Collections.Generic.List[object]'
$utf8=New-Object Text.UTF8Encoding($true)
$signal=' --donate-level 1 --label '+$Lab.Tag
$binaryHash=(Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash

function Write-LabJson($File,$Value) {
    if(Test-Path -LiteralPath $File){throw "Refusing to reuse $File"}
    [IO.File]::WriteAllText($File,(ConvertTo-Json -Depth 24 -InputObject $Value -Compress),$utf8)
}
function Read-LabJson($File) {
    Get-Content -LiteralPath $File -Encoding UTF8 -Raw | ConvertFrom-Json
}
function Assert-Lab([bool]$ok,[string]$message) {
    if(!$ok){throw $message}
}
function Get-LabCase([string]$Path) {
    $selected=@($plan.Cases|Where-Object Target -eq $Path)
    Assert-Lab ($selected.Count -eq 1) "Expected one case for $Path, found $($selected.Count)."
    $selected[0]
}
function Assert-LabPartial {
    Assert-Lab ($view.AssessmentLevel -eq 'yellow' -and $view.MaterialGaps.Count -ge 1) 'An incomplete check must be visible in the top-level assessment.'
    Assert-Lab ($view.IssueCount -eq 0) 'A collection gap by itself is not a threat finding.'
}
function Assert-LabHighEvidence($Case) {
    $high=@($analysis.Findings|Where-Object {$_.Severity -eq '高' -and $_.Target -eq $Case.Target})
    Assert-Lab ($high.Count -ge 1) 'Expected a high-priority finding in the analysis.'
    Assert-Lab ($view.AssessmentLevel -eq 'red' -and $Case.Severity -eq '高') 'A high-priority finding was downgraded.'
    foreach($finding in $high){
        Assert-Lab ($Case.EvidenceIds -contains $finding.Id) "Source finding missing from merged case: $($finding.Id)."
    }
    Assert-Lab (@($Case.Verification|Where-Object Command).Count -ge 1) 'The merged case has no structured verification command.'
}
function Assert-LabChain {
    $c=Get-LabCase $Lab.Agent
    Assert-LabHighEvidence $c
    Assert-Lab ($c.HistoricalOnly -eq $true -and !$c.Processes.Count) 'A historical alert was assigned to a live process.'
    Assert-Lab (@($c.WrittenFiles | Where-Object {$_.Path -eq $Lab.Artifact -and $_.Source}).Count -eq 1) 'Missing linked child file or source.'
    Assert-Lab (@($c.RegistryWrites | Where-Object {$_.Location -eq $Lab.Key -and $_.Source}).Count -eq 1) 'Missing linked child registry write or source.'
    Assert-Lab (@($c.NetworkEvidence | Where-Object {$_.Value -eq $Lab.Domain -and $_.Process -eq $Lab.Child}).Count -eq 1) 'Child DNS query missing.'
    Assert-Lab (@($c.NetworkEvidence | Where-Object {$_.Value -eq ($Lab.IP+':'+$Lab.Port) -and $_.Process -eq $Lab.Child}).Count -eq 1) 'Child network event missing.'
    Assert-Lab ($c.WrittenFiles.Count -eq 1) 'Files from an unrelated GUID were linked to the case.'
    Assert-Lab (!@($c.NetworkEvidence | Where-Object {$_.Value -like ('*'+$Lab.OtherDomain) -or $_.Value -like ($Lab.OtherIP+':*')}).Count) 'Unrelated process communications leaked into the chain.'
    Assert-Lab (!@($c.Persistence | Where-Object Location -eq $Lab.Key).Count) 'An ordinary registry write became a startup configuration.'
    $trace=ConvertTo-Json -InputObject $c.Timeline -Depth 8 -Compress
    foreach($value in @($Lab.Artifact,$Lab.Key,$Lab.Domain,$Lab.IP)){
        Assert-Lab ($trace.Contains($value.Replace('\','\\'))) "Timeline lost $value."
    }
    $previous=[DateTimeOffset]::MinValue
    foreach($r in $c.Timeline){
        if(!$r.TimeUtc){continue}
        $stamp=[DateTimeOffset]::Parse($r.TimeUtc)
        Assert-Lab ($stamp -ge $previous) 'The case timeline is not chronological.'
        $previous=$stamp
    }
}

function Invoke-LabCase([string]$Name,[scriptblock]$Prepare,[scriptblock]$Check) {
    $d=New-LabSnapshot
    $report=Join-Path $Output $Name
    $inputFile=Join-Path $Output ($Name+'.json')
    $errorText=''; $level=''; $seconds=$null; $rowCount=0; $digest=''
    try {
        & $Prepare
        Set-LabCoverage $d
        $rowCount=$d.Events.Count
        Write-LabJson $inputFile $d
        $digest=(Get-FileHash -LiteralPath $inputFile -Algorithm SHA256).Hash
        $watch=[Diagnostics.Stopwatch]::StartNew()
        $transcript=@(& $harness $Binary $report $inputFile)
        $exit=$LASTEXITCODE
        $seconds=[Math]::Round($watch.Elapsed.TotalSeconds,3)
        Assert-Lab ($exit -eq 0) ('Replay failed. Inspect failure.log. '+($transcript|Select-Object -Last 1))
        Assert-Lab ((Get-FileHash -LiteralPath $inputFile -Algorithm SHA256).Hash -eq $digest) 'Input changed during replay.'
        $view=Read-LabJson (Join-Path $report 'report-view.json')
        $level=$view.AssessmentLevel
        $plan=Read-LabJson (Join-Path $report 'response-plan.json')
        $analysis=Read-LabJson (Join-Path $report 'analysis.json')
        $network=Read-LabJson (Join-Path $report 'network-evidence.json')
        $html=Get-Content -LiteralPath (Join-Path $report 'report.html') -Encoding UTF8 -Raw
        $manifest=Read-LabJson (Join-Path $report 'manifest.json')
        Assert-Lab ($plan.Live -eq $false) 'The replay was not marked as offline.'
        Assert-Lab ($level -in @('red','yellow','green')) 'Missing assessment level.'
        Assert-Lab ($html.Length -gt 300) 'Empty HTML report.'
        $codeFiles=@(Get-ChildItem -LiteralPath $report -File -Recurse | Where-Object Extension -in @('.exe','.dll','.bat','.cmd','.vbs','.js','.ps1','.cs','.py'))
        Assert-Lab ($codeFiles.Count -eq 0) 'Unexpected executable code in a report directory.'
        foreach($expected in 'report.html','evidence.json','analysis.json','response-plan.json','network-evidence.json','report-view.json'){
            Assert-Lab ($manifest.Name -contains $expected) "Manifest does not include $expected."
        }
        foreach($entry in $manifest){
            Assert-Lab ($entry.Name -eq [IO.Path]::GetFileName($entry.Name)) 'Manifest contains an invalid file name.'
            $actual=(Get-FileHash -LiteralPath (Join-Path $report $entry.Name) -Algorithm SHA256).Hash
            Assert-Lab ($actual -eq $entry.SHA256) "Manifest digest differs: $($entry.Name)."
        }
        & $Check
    } catch {
        $errorText=$_.Exception.Message
    }
    $results.Add([pscustomobject]@{Name=$Name; Passed=(!$errorText); Error=$errorText; InputSHA256=$digest; Events=$rowCount; Level=$level; Seconds=$seconds})
    if($errorText){Write-Host "FAIL $Name | $errorText"}else{Write-Host "PASS $Name | $level | $seconds s"}
}

Invoke-LabCase 'clean-control' {
    Add-LabProcess $d $Lab.Agent $Lab.Id
    $d.Persistence=@(New-LabConfig 'Task' ($Lab.TaskPath+$Lab.TaskName) $Lab.TaskName $Lab.Agent)
    Add-LabConnection $d $d.Processes[1]
} {
    Assert-Lab ($view.AssessmentLevel -eq 'green' -and !$view.IssueCount) 'A signed benign application triggered an alert.'
    Assert-Lab (@($network.Rows|Where-Object {$_.Process -eq $Lab.Agent -and $_.State -eq 'Established'}).Count -ge 1) 'A clean endpoint lost its independent network evidence.'
}
Invoke-LabCase 'ordinary-developer-tools' {
    foreach($name in @('python','java','node')){
        $index=$d.Processes.Count
        Add-LabProcess $d ('C:\Program Files\Dev\'+$name+'.exe') ($Lab.Id+$index)
        Add-LabConnection $d $d.Processes[$index]
    }
} {
    Assert-Lab (!$view.IssueCount -and @($network.Rows|Where-Object {$_.State -eq 'Established' -and $_.IdentityMatched}|Select-Object -ExpandProperty Pid -Unique).Count -eq 3) 'An ordinary interpreter connection should be retained without a threat verdict.'
}
Invoke-LabCase 'modules-partial' {
    Add-LabGap $d ('模块身份 PID '+$d.Processes[0].Pid) '采集后身份不一致'
    $d.Modules=@()
} {Assert-LabPartial}
Invoke-LabCase 'memory-limited' {
    Add-LabProcess $d $Lab.Other $Lab.Id
    $d.Memory=@($d.Memory[0])
    Add-LabGap $d '内存预算' '达到检查时间上限，尚有未检查对象'
} {Assert-LabPartial}
Invoke-LabCase 'network-partial' {
    $d.Runtime.NetworkObservation.Notes=@('套接字ETW启动失败：模拟状态')
    Add-LabGap $d '网络观察' $d.Runtime.NetworkObservation.Notes[0]
} {Assert-LabPartial}
Invoke-LabCase 'permissions-limited' {
    $d.Host.Admin=$false
} {Assert-LabPartial}

Invoke-LabCase 'three-configurations' {
    Add-LabProcess $d $Lab.Agent $Lab.Id -Arguments $signal
    $d.Files+=@(New-LabImage $Lab.Other)
    $d.Persistence=@(
        New-LabConfig 'Service' $Lab.ServiceKey $Lab.Service $Lab.Agent
        New-LabConfig 'Run/RunOnce' $Lab.RunKey $Lab.Value $Lab.Agent
        New-LabConfig 'Task' ($Lab.TaskPath+$Lab.TaskName) $Lab.TaskName $Lab.Agent
        New-LabConfig 'Service' ($Lab.ServiceKey+'2') ($Lab.Service+'2') $Lab.Other
        New-LabConfig 'Run/RunOnce' $Lab.RunKey ($Lab.Value+'2') $Lab.Other
    )
} {
    $c=Get-LabCase $Lab.Agent
    Assert-LabHighEvidence $c
    Assert-Lab ($c.Persistence.Count -eq 3) 'Expected exactly one service, one registry value and one task.'
    foreach($item in $d.Persistence[0..2]) {
        $exact=@($c.Persistence | Where-Object {$_.Kind -eq $item.Kind -and $_.Location -eq $item.Location -and $_.Name -eq $item.Name})
        Assert-Lab ($exact.Count -eq 1) "Wrong configuration identity: $($item.Kind)."
    }
}
Invoke-LabCase 'shared-host-different-task-paths' {
    $hostExe='C:\Windows\System32\wscript.exe'
    $scriptA=$Lab.Root+'\first.js'; $scriptB=$Lab.Root+'\second.js'
    foreach($path in @($hostExe,$scriptA,$scriptB)){$d.Files+=@(New-LabImage $path)}
    $d.Persistence=@(
        New-LabConfig 'Task' ($Lab.TaskPath+$Lab.TaskName) $Lab.TaskName $hostExe (' "'+$scriptA+'" /label:stratum+')
        New-LabConfig 'Task' ('\Archive\'+$Lab.TaskName) $Lab.TaskName $hostExe (' "'+$scriptB+'"')
    )
} {
    $exact=@($plan.Cases.Persistence|Where-Object Location -eq $d.Persistence[0].Location)
    Assert-Lab ($exact.Count -eq 1) 'The triggered task was not identified by full path.'
    Assert-Lab (!@($plan.Cases.Persistence|Where-Object Location -eq $d.Persistence[1].Location).Count) 'Another task was linked through interpreter or leaf name alone.'
    Assert-Lab (!@($plan.Cases.ManualObjects|Where-Object Location -eq $d.Persistence[1].Location).Count) 'Unrelated task listed in manual actions.'
}
Invoke-LabCase 'module-and-child' {
    Add-LabProcess $d $Lab.Agent $Lab.Id
    Add-LabProcess $d $Lab.Child ($Lab.Id+1) -Start -30 -Parent $Lab.Id
    $d.Files+=@(New-LabImage $Lab.Library 'HashMismatch')
    $d.Modules+=@([pscustomobject]@{Pid=$Lab.Id; ProcessPath=$Lab.Agent; StartUtc=$d.Processes[1].StartUtc
        Path=$Lab.Library; IdentityMatched=$true; Source='Synthetic'})
    $d.Persistence=@(New-LabConfig 'Task' ($Lab.TaskPath+$Lab.TaskName) $Lab.TaskName $Lab.Agent)
    Add-LabConnection $d $d.Processes[2]
} {
    $c=Get-LabCase $Lab.Library
    Assert-Lab ($c.Processes.Pid -contains $Lab.Id -and $c.Processes.Pid -contains ($Lab.Id+1)) 'Parent or child instance missing.'
    Assert-Lab ($c.Persistence.Location -contains $d.Persistence[0].Location) 'The startup configuration of the loaded-module host is missing.'
    Assert-Lab (@($c.NetworkEvidence | Where-Object {$_.Process -eq $Lab.Child -and $_.State -eq 'Established'}).Count -ge 1) 'Connection ownership must stay with the child.'
    Assert-Lab (!@($c.ManualObjects | Where-Object {$_.Type -eq 'File' -and $_.Location -eq $Lab.Agent}).Count) 'A legitimate host became a file action target.'
    Assert-Lab (!@($c.WrittenFiles|Where-Object Path -eq $Lab.Library).Count) 'A load record alone was treated as a file write.'
}
Invoke-LabCase 'dns-without-connect' {
    Add-LabProcess $d $Lab.Agent $Lab.Id -Signature 'NotSigned'
    $d.Persistence=@(New-LabConfig 'Task' ($Lab.TaskPath+$Lab.TaskName) $Lab.TaskName $Lab.Agent)
    Add-LabFailedDns $d $d.Processes[1]
} {
    $c=Get-LabCase $Lab.Agent
    Assert-Lab ($view.AssessmentLevel -eq 'yellow' -and !$c.Connections.Count) 'Failed DNS is not an established connection or corroboration of a severe incident.'
    Assert-Lab (!$html.Contains('异常模块已加载')) 'The report invented an abnormal module load.'
    foreach($channel in @('Rows','NetworkEvidence')) {
        $records=if($channel -eq 'Rows'){$network.Rows}else{$c.NetworkEvidence}
        $dns=@($records|Where-Object {$_.Value -eq $Lab.Domain -and $_.Process -eq $Lab.Agent})
        Assert-Lab ($dns.Count -eq 1 -and $dns[0].State -eq 'DnsFailed') "DNS failure or identity missing in $channel."
        Assert-Lab ($dns[0].Count -eq $Lab.Repeats) "Aggregated query count changed in $channel."
        Assert-Lab ([DateTimeOffset]$dns[0].FirstUtc -eq [DateTimeOffset](Get-LabTime 5) -and [DateTimeOffset]$dns[0].LastUtc -eq [DateTimeOffset](Get-LabTime 19)) "Aggregated interval changed in $channel."
    }
}
Invoke-LabCase 'socket-unknown' {
    Add-LabProcess $d $Lab.Agent $Lab.Id -Arguments $signal
    $d.Runtime.Identity[[string]$Lab.Id]=$false
    $d.Runtime.NetworkObservation.ProcessInstances=@($d.Runtime.NetworkObservation.ProcessInstances[0])
    Add-LabConnection $d $d.Processes[1] $false
} {
    $c=Get-LabCase $Lab.Agent
    $rows=@($network.Rows|Where-Object Value -eq ($Lab.IP+':'+$Lab.Port))
    Assert-Lab ($rows.Count -gt 0 -and !@($rows | Where-Object {$_.IdentityMatched -or $_.Process}).Count) 'A PID-only socket must stay unassigned in network evidence.'
    Assert-Lab (!@($c.NetworkEvidence|Where-Object {$_.Process -eq $Lab.Agent -or $_.IdentityMatched}).Count) 'A PID-only socket turned into a confirmed case endpoint.'
    Assert-Lab (!@($c.Connections|Where-Object RemoteAddress -eq $Lab.IP).Count) 'The case retained a connection for an unverified owner.'
}
Invoke-LabCase 'pid-reused-in-observation' {
    Add-LabProcess $d $Lab.Agent $Lab.Id -Start 21 -Arguments $signal
    $o=$d.Runtime.NetworkObservation
    $old=[pscustomobject]@{Pid=$Lab.Id; Path=$Lab.Other; StartUtc=Get-LabTime -15; FirstSeenUtc=Get-LabTime 0; LastSeenUtc=Get-LabTime 20}
    $o.ProcessInstances+=@($old)
    Add-LabFailedDns $d $old
    Add-LabConnection $d $old
    $d.Runtime.Connections[0].IdentityMatched=$false
    $d.TCP=@()
} {
    $c=Get-LabCase $Lab.Agent
    Assert-Lab (@($network.Rows|Where-Object {$_.Process -eq $Lab.Other -and $_.ProcessStartUtc -eq (Get-LabTime -15)}).Count -ge 2) 'Earlier process metadata lost during PID reuse.'
    Assert-Lab (!@($network.Rows|Where-Object Process -eq $Lab.Agent).Count) 'An old endpoint was assigned to a newer process.'
    Assert-Lab (!@($c.NetworkEvidence|Where-Object {$_.Value -in @($Lab.Domain,($Lab.IP+':'+$Lab.Port))}).Count) 'The new instance inherited old DNS or TCP activity.'
}

Invoke-LabCase 'historical-command' {
    $d.Events=@(New-LabEvent 4688 1607 -475 @{NewProcessId=('0x{0:x}' -f $Lab.Id); NewProcessName=$Lab.Agent
        ProcessId='0x204'; ParentProcessName='C:\Windows\explorer.exe'; CommandLine=('"'+$Lab.Agent+'"'+$signal)} 'Security')
} {
    $c=Get-LabCase $Lab.Agent
    Assert-Lab ($c.HistoricalOnly -eq $true -and !$c.Processes.Count) 'An exited process must be identified as historical.'
    Assert-Lab ($view.AssessmentLevel -ne 'green') 'A suspicious historical command was overlooked.'
    Assert-Lab (@($c.HistoryEvents|Where-Object {$_.Id -eq 4688 -and $_.RecordId -eq 1607}).Count -eq 1) 'The historical creation event has no source record.'
}
Invoke-LabCase 'normal-history' {
    $d.Events=@(New-LabEvent 4688 1612 -493 @{NewProcessId=('0x{0:x}' -f $Lab.Id); NewProcessName=$Lab.Agent
        ProcessId='0x204'; ParentProcessName='C:\Windows\explorer.exe'; CommandLine=('"'+$Lab.Agent+'" --theme light')} 'Security')
} {
    Assert-Lab ($view.AssessmentLevel -eq 'green' -and !$view.IssueCount) 'A routine process creation was treated as a threat.'
}
Invoke-LabCase 'same-pid-and-path-new-lifetime' {
    Add-LabProcess $d $Lab.Agent $Lab.Id -Start -76 -Arguments ' --theme light'
    Add-LabConnection $d $d.Processes[1]
    $d.Events=@(New-LabEvent 4688 1615 -980 @{NewProcessId=('0x{0:x}' -f $Lab.Id); NewProcessName=$Lab.Agent
        ProcessId='0x204'; ParentProcessName='C:\Windows\explorer.exe'; CommandLine=('"'+$Lab.Agent+'"'+$signal)} 'Security')
} {
    $c=Get-LabCase $Lab.Agent
    Assert-Lab ($c.HistoricalOnly -eq $true -and !$c.Processes.Count) 'The 4688 event was joined to a later instance solely by PID and path.'
    Assert-Lab (!$c.Connections.Count -and !@($c.NetworkEvidence|Where-Object Value -eq ($Lab.IP+':'+$Lab.Port)).Count) 'The old command inherited a later TCP connection.'
    Assert-Lab (@($network.Rows|Where-Object {$_.Process -eq $Lab.Agent -and $_.IdentityMatched}).Count -ge 1) 'The current connection should remain available independently.'
}
Invoke-LabCase 'file-and-value' {
    Add-LabFileAndConfig $d
} {
    $c=Get-LabCase $Lab.Agent
    $valueRecord=$d.Events[0]; $fileRecord=$d.Events[1]
    Assert-Lab ($c.HistoricalOnly -eq $true -and !$c.Processes.Count) 'A past registry write was presented as active execution.'
    Assert-Lab (@($c.WrittenFiles | Where-Object {$_.Path -eq $Lab.Agent -and $_.Process -eq $Lab.Other -and $_.Source -like ('*#'+$fileRecord.RecordId+'*')}).Count -eq 1) 'The file creation event did not retain its exact destination, origin and record.'
    Assert-Lab (@($c.RegistryWrites | Where-Object {$_.Location -eq $valueRecord.Data.TargetObject -and $_.Value -eq $valueRecord.Data.Details -and $_.Source -like ('*#'+$valueRecord.RecordId+'*')}).Count -eq 1) 'The registry evidence omitted a value path, data or source record.'
    Assert-Lab (!$c.Persistence.Count) 'A historical write alone cannot establish a current configuration.'
}
Invoke-LabCase 'file-and-value-other-writer' {
    Add-LabFileAndConfig $d -DifferentOwner
} {
    Assert-Lab (!@($plan.Cases | Where-Object Target -eq $Lab.Agent).Count) 'Two separate process instances were treated as the same writer.'
}
Invoke-LabCase 'file-after-value' {
    Add-LabFileAndConfig $d -EarlierValue
} {
    Assert-Lab (!@($plan.Cases | Where-Object Target -eq $Lab.Agent).Count) 'An earlier registry event was treated as a follow-up to a later write.'
}
Invoke-LabCase 'active-alert' {
    Add-LabProcess $d $Lab.Agent $Lab.Id -Arguments $signal
} {Assert-LabHighEvidence (Get-LabCase $Lab.Agent)}
Invoke-LabCase 'active-alert-plus-history' {
    Add-LabProcess $d $Lab.Agent $Lab.Id -Arguments $signal
    $d.Detections=@([pscustomobject]@{ThreatID=($Lab.Id+600); InitialDetectionTime=Get-LabTime -4000
        ActionSuccess=$true; Resources=@('file:_'+$Lab.Agent)})
} {Assert-LabHighEvidence (Get-LabCase $Lab.Agent)}
Invoke-LabCase 'history-root' {Add-LabHistory $d} {Assert-LabHighEvidence (Get-LabCase $Lab.Agent)}
Invoke-LabCase 'history-chain' {Add-LabHistory $d -Full} {Assert-LabChain}
Invoke-LabCase 'history-shuffled' {Add-LabHistory $d -Full -Shuffled} {Assert-LabChain}
Invoke-LabCase 'history-volume' {
    Add-LabHistory $d -Full -Large -Shuffled
} {
    Assert-LabChain
    Assert-Lab (@($network.Rows|Where-Object {$_.Value -like ('*.'+$Lab.OtherDomain)}).Count -ge 240) 'The HTML display limit truncated the JSON evidence.'
}

$failed=@($results|Where-Object {!$_.Passed})
$summary=[pscustomobject]@{Seed=$Seed; BinarySHA256=$binaryHash; PowerShell=$PSVersionTable.PSVersion.ToString()
    Passed=($results.Count-$failed.Count); Failed=$failed.Count; Cases=$results.ToArray()}
Write-LabJson (Join-Path $Output 'summary.json') $summary
Write-Host ('Offline regression: {0}/{1} passed | seed {2} | {3}' -f $summary.Passed,$results.Count,$Seed,$Output)
if($failed.Count){throw ('Failed cases: '+($failed.Name -join ', '))}
