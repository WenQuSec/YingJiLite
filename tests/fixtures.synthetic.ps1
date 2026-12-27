# Inert records only. No process, task, service, registry key or socket is created.
# The command lines below are strings in JSON and must never be invoked.
function New-LabContext([int]$Seed) {
    $rng = New-Object Random($Seed)
    $guids = foreach ($i in 1..6) {
        $bytes = New-Object byte[] 16
        $rng.NextBytes($bytes)
        ([guid]::new($bytes)).ToString('B')
    }
    $tag = $guids[0].Substring(1,8)
    $base = 'C:\ProgramData\Lab '+$tag
    [pscustomobject]@{
        Tag=$tag; Root=$base; Id=$rng.Next(2200,25000)*2; Guids=$guids
        Time=[DateTimeOffset]::Parse('2025-04-01T03:00:00Z').AddMinutes($rng.Next(0,180000))
        Agent=$base+'\Panel '+$tag+'.exe'; Library=$base+'\Module '+$tag+'.dll'
        Child=$base+'\Display '+$tag+'.exe'; Artifact=$base+'\Cache '+$tag+'.dat'
        Other=$base+'\Panel '+$tag+'2.exe'; Unrelated=$base+'\Archive '+$tag+'.dat'
        Key='HKU\S-1-5-21-111-222-333-1001\Software\Fixture\'+$tag
        TaskPath='\Lab '+$tag+'\Jobs\'; TaskName='Refresh '+$tag
        Value='Check '+$tag; Service='Report'+$tag; ServiceKey='HKLM\SYSTEM\CurrentControlSet\Services\Report'+$tag
        RunKey='Registry::HKEY_USERS\S-1-5-21-111-222-333-1001\Software\Microsoft\Windows\CurrentVersion\Run'
        Domain='report-'+$tag+'.example.invalid'; OtherDomain='other-'+$tag+'.example.invalid'
        IP='203.0.113.'+$rng.Next(2,245); OtherIP='192.0.2.'+$rng.Next(2,245)
        Port=$rng.Next(9000,16000); Repeats=$rng.Next(10,90)
    }
}

function Get-LabTime([int]$Offset=0) {
    $Lab.Time.AddSeconds($Offset).UtcDateTime.ToString('o')
}

function New-LabImage([string]$Path,[string]$Signature='Valid') {
    $hasher=[Security.Cryptography.SHA256]::Create()
    try {$sum=[BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($Path))).Replace('-','')}
    finally {$hasher.Dispose()}
    [pscustomobject]@{Path=$Path; Exists=$true; Size=7168; Signature=$Signature; SHA256=$sum
        OriginalFilename=[IO.Path]::GetFileName($Path); CompanyName='Synthetic'; HiddenParent=$false
        Error=''; CreatedUtc=Get-LabTime -900; ModifiedUtc=Get-LabTime -800}
}

function Add-LabProcess($Data,$Path,[int]$Number,[int]$Start=-60,[int]$Parent=0,[string]$Arguments='', [string]$Signature='Valid') {
    $at=Get-LabTime $Start
    $p=[pscustomobject]@{Path=$Path; Pid=$Number; StartUtc=$at; Name=[IO.Path]::GetFileName($Path)
        ParentPid=$Parent; Command=('"'+$Path+'"'+$Arguments)}
    $Data.Processes+=@($p)
    $Data.Files+=@(New-LabImage $Path $Signature)
    $Data.Runtime.Identity[[string]$Number]=$true
    $Data.Modules+=@([pscustomobject]@{Pid=$Number; ProcessPath=$Path; Path=$Path; StartUtc=$at; IdentityMatched=$true; Source='Synthetic'})
    $Data.Memory+=@([pscustomobject]@{Pid=$Number; Path=$Path; StartUtc=$at; IdentityMatched=$true
        Opened=$true; Complete=$true; ReadFailures=0; ThreadFailures=0; Hits=@()})
    $Data.Runtime.NetworkObservation.ProcessInstances+=@([pscustomobject]@{
        Pid=$Number; Path=$Path; StartUtc=$at; ParentPid=$Parent; Name=$p.Name; Command=$p.Command
        FirstSeenUtc=Get-LabTime ([Math]::Max(0,$Start)); LastSeenUtc=Get-LabTime 30})
}

function New-LabSnapshot {
    $observation=[pscustomobject]@{StartUtc=Get-LabTime; EndUtc=Get-LabTime 30; RequestedSeconds=30
        TraceStatus='完成'; Notes=@(); DNSEvents=@(); SocketEvents=@(); SocketConnections=@()
        Connections=@(); ProcessInstances=@(); Samples=@([pscustomobject]@{TimeUtc=Get-LabTime 16; Count=0; Status='Read'})}
    $d=[pscustomobject]@{
        Host=[pscustomobject]@{Computer='LAB-'+$Lab.Tag; User='fixture'; OS='Windows x64'; Admin=$true
            TimeUtc=Get-LabTime; SystemRoot='C:\Windows'; Version='1.13'; Mode='合成回放'; CollectorPath='C:\Lab\Collector.exe'}
        Runtime=[pscustomobject]@{Identity=@{}; Connections=@(); Samples=$observation.Samples; NetworkObservation=$observation}
        NetworkObservation=$observation
        General=[pscustomobject]@{Neighbors=@(); Scripts=@(); PersistencePivots=@(); Directories=@(); RelatedFiles=@()}
        Investigation=[pscustomobject]@{DeepFiles=@(); StaticNetwork=@()}
        Events=@(); Processes=@(); Files=@(); Persistence=@(); Modules=@(); Memory=@(); ImageIntegrity=@()
        DNS=@(); TCP=@(); UDP=@(); Detections=@(); Users=@(); Admins=@(); Defender=@(); Exclusions=@(); WMI=@()
        RecentFiles=@(); ExecutionHistory=@(); Journals=@(); Packages=@(); Crashes=@(); Coverage=@()
    }
    Add-LabProcess $d 'C:\Windows\explorer.exe' 516 -1800
    return $d
}

function Set-LabCoverage($Data) {
    $modules=[ordered]@{
        '进程'=$Data.Processes.Count; '观察后进程身份'=$Data.Processes.Count; '实时网络与进程身份观察'=1
        '加载模块'=$Data.Modules.Count; '进程内存'=$Data.Memory.Count
        '服务'=@($Data.Persistence|Where-Object Kind -eq 'Service').Count
        '计划任务'=@($Data.Persistence|Where-Object Kind -eq 'Task').Count
        '注册表持久化'=@($Data.Persistence|Where-Object Kind -eq 'Run/RunOnce').Count
        '启动目录'=0; 'WMI永久订阅'=0; '启动目标与全部已加载模块验证'=$Data.Files.Count
        '深度文件与网络线索'=1; '驻留目标与加载目录优先检查'=1; '运行实例与外联追查'=1
        'Sysmon日志'=@($Data.Events|Where-Object {$_.Log -match 'Sysmon' -and $_.Id -notin 3,22}).Count
        'Sysmon网络日志'=@($Data.Events|Where-Object {$_.Log -match 'Sysmon' -and $_.Id -in 3,22}).Count
        'Security日志'=@($Data.Events|Where-Object Log -eq 'Security').Count
        'TCP连接'=$Data.TCP.Count; 'UDP端点'=0; 'DNS缓存'=$Data.DNS.Count
    }
    foreach($entry in $modules.GetEnumerator()){
        $Data.Coverage+=@([pscustomobject]@{Module=$entry.Key; Count=$entry.Value; Status='成功'; Detail=''; Seconds=0})
    }
}

function Add-LabGap($Data,$Name,$Reason) {
    $Data.Coverage+=@([pscustomobject]@{Module=$Name; Status='范围限制'; Count=0; Seconds=0; Detail=$Reason})
}

function New-LabConfig([string]$Kind,[string]$Location,[string]$Name,[string]$Path,[string]$Arguments='') {
    [pscustomobject]@{Kind=$Kind; Location=$Location; Name=$Name; Path=$Path; Enabled=$true
        Principal='Synthetic'; Command=('"'+$Path+'"'+$Arguments); Extra=''; State='Ready'}
}

function New-LabEvent([int]$Type,[long]$Record,[int]$Seconds,$Values,[string]$Log='Microsoft-Windows-Sysmon/Operational') {
    [pscustomobject]@{Id=$Type; RecordId=$Record; TimeUtc=Get-LabTime $Seconds; Log=$Log; Data=[pscustomobject]$Values}
}

function Add-LabFailedDns($Data,$Process) {
    $e=New-LabEvent 3008 954 5 @{QueryName=$Lab.Domain; QueryType='1'; QueryStatus='9003'; QueryResults=''} 'Microsoft-Windows-DNS-Client'
    $e | Add-Member -NotePropertyMembers @{EmitterPid=[string]$Process.Pid; FirstUtc=Get-LabTime 5
        LastUtc=Get-LabTime 19; Count=$Lab.Repeats; LastRecordId=(954+$Lab.Repeats-1)}
    $Data.Runtime.NetworkObservation.DNSEvents=@($e)
}

function Add-LabFileAndConfig($Data,[switch]$DifferentOwner,[switch]$EarlierValue) {
    $writer=@{ProcessGuid=$Lab.Guids[4]; ProcessId=[string]($Lab.Id+7); Image=$Lab.Other}
    $configWriter=if($DifferentOwner) {
        @{ProcessGuid=$Lab.Guids[5]; ProcessId=[string]($Lab.Id+12); Image=$Lab.Other}
    } else {$writer}
    $offset=if($EarlierValue){-256}else{-244}
    $valuePath='HKU\S-1-5-21-111-222-333-1001\Software\Microsoft\Windows\CurrentVersion\Run\'+$Lab.Value
    $changeId=if($EarlierValue){2001}else{2003}
    $Data.Events=@(
        New-LabEvent 13 $changeId $offset ($configWriter+@{TargetObject=$valuePath; Details=('"'+$Lab.Agent+'" --mode compact')})
        New-LabEvent 11 2002 -250 ($writer+@{TargetFilename=$Lab.Agent})
    )
}

function Add-LabConnection($Data,$Process,[bool]$Known=$true) {
    $tcp=[pscustomobject]@{Pid=$Process.Pid; LocalAddress='192.0.2.1'; LocalPort=59511; RemoteAddress=$Lab.IP;
        RemotePort=$Lab.Port; State='Established'}
    $observation=$tcp.PSObject.Copy()
    $observation | Add-Member -NotePropertyMembers @{TimeUtc=Get-LabTime 16; IdentityMatched=$Known}
    if($Known) {
        $observation | Add-Member -NotePropertyMembers @{ProcessStartUtc=$Process.StartUtc; ProcessPath=$Process.Path; ObservationIdentityMatched=$true}
    }
    $Data.TCP+=@($tcp)
    $Data.Runtime.Connections+=@($observation)
    $Data.Runtime.NetworkObservation.Connections+=@($observation)
    $Data.Runtime.NetworkObservation.Samples[0].Count=$Data.Runtime.Connections.Count
}

function Add-LabHistory($Data,[switch]$Full,[switch]$Shuffled,[switch]$Large) {
    # Both workers have the same path and PID but disjoint historical lifetimes.
    # Only the first worker has a GUID link to the process with the alert.
    $root=@{ProcessGuid=$Lab.Guids[1]; Image=$Lab.Agent; ProcessId=[string]$Lab.Id}
    $job=@{ProcessGuid=$Lab.Guids[2]; Image=$Lab.Child; ProcessId=[string]($Lab.Id+1)}
    $other=@{ProcessGuid=$Lab.Guids[3]; Image=$Lab.Child; ProcessId=[string]($Lab.Id+1)}
    $events=New-Object 'Collections.Generic.List[object]'
    $events.Add((New-LabEvent 1 71 -670 ($root+@{CommandLine=$Lab.Agent; ParentImage='C:\Windows\explorer.exe'; ParentProcessGuid=$Lab.Guids[4]})))
    $events.Add((New-LabEvent 25 72 -650 ($root+@{Type='Synthetic image change'})))
    if($Full) {
        $events.Add((New-LabEvent 1 73 -634 ($job+@{ParentProcessGuid=$root.ProcessGuid; ParentImage=$root.Image; CommandLine=$job.Image})))
        $events.Add((New-LabEvent 11 74 -620 ($job+@{TargetFilename=$Lab.Artifact})))
        $events.Add((New-LabEvent 13 75 -613 ($job+@{TargetObject=$Lab.Key; Details='Synthetic data'})))
        $events.Add((New-LabEvent 22 76 -601 ($job+@{QueryName=$Lab.Domain; QueryStatus='0'; QueryResults=$Lab.IP})))
        $events.Add((New-LabEvent 3 77 -600 ($job+@{DestinationIp=$Lab.IP; DestinationPort=[string]$Lab.Port; Protocol='tcp'; Initiated='true'})))
        $events.Add((New-LabEvent 1 91 -407 ($other+@{ParentProcessGuid=$Lab.Guids[5]; ParentImage=$Lab.Other; CommandLine=$other.Image})))
        $events.Add((New-LabEvent 11 92 -406 ($other+@{TargetFilename=$Lab.Unrelated})))
        $events.Add((New-LabEvent 22 93 -405 ($other+@{QueryName=$Lab.OtherDomain; QueryStatus='0'; QueryResults=$Lab.OtherIP})))
        $events.Add((New-LabEvent 3 94 -404 ($other+@{DestinationIp=$Lab.OtherIP; DestinationPort='443'; Protocol='tcp'; Initiated='true'})))
    }
    if($Large){
        # Keep the event count below the individual collection limits of 1500 per channel.
        for($j=0;$j -lt 1200;$j++) {
            $events.Add((New-LabEvent 11 (1000+$j) (-395+[Math]::Floor($j/5)) ($other+@{TargetFilename=$Lab.Root+'\Note'+$j+'.txt'})))
            $events.Add((New-LabEvent 22 (3000+$j) (-153+[Math]::Floor($j/10)) ($other+@{
                QueryName=('record-{0}.{1}' -f ($j%240),$Lab.OtherDomain); QueryStatus='9003'; QueryResults=''})))
        }
    }
    if($Shuffled){
        $rng=New-Object Random($Lab.Id)
        for($i=$events.Count-1;$i -gt 0;$i--){
            $j=$rng.Next(0,$i+1); $prior=$events[$j]; $events[$j]=$events[$i]; $events[$i]=$prior
        }
    }
    $Data.Events=$events.ToArray()
}
