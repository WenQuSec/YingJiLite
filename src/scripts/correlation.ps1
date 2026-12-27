# Evidence joins are deliberately separate from the user interface. A record,
# a process lifetime, a file path and a startup configuration have distinct keys.
function Set-IRValue($Object,[string]$Name,$Value) {
 if($Object.PSObject.Properties[$Name]){$Object.$Name=$Value}
 else{$Object|Add-Member -NotePropertyName $Name -NotePropertyValue $Value}
}
function Add-IRIndex($Table,[string]$Key,$Item) {
 if(!$Key){return}
 if(!$Table.ContainsKey($Key)){$Table[$Key]=New-Object 'Collections.Generic.List[object]'}
 $Table[$Key].Add($Item)
}
function IR-RecordKey($e){return ([string]$e.Log+'#'+$e.RecordId+' UTC='+$e.TimeUtc)}
function IR-EventGuid($e) {
 if($e.Log -notmatch 'Sysmon'){return ''}
 $s=if($e.Id -eq 8){$e.Data.TargetProcessGuid}else{$e.Data.ProcessGuid}
 if(!$s -or ([string]$s).Trim('{}') -eq [guid]::Empty.ToString()){return ''}
 return [string]$s
}
function IR-Number($s) {
 try { if([string]$s -match '^0x'){return [Convert]::ToInt64([string]$s,16)};return [long]$s } catch {return -1}
}
function IR-StartMatch($process,$event) {
 $d=$event.Data
 $name=if($event.Id -eq 4688){$d.NewProcessName}else{$d.Image}
 $number=if($event.Id -eq 4688){$d.NewProcessId}else{$d.ProcessId}
 if(!$process.StartUtc -or !$process.Path -or $process.Path -ne $name -or (IR-Number $number) -ne $process.Pid){return $false}
 try {
  $stamp=if($d.UtcTime){[DateTimeOffset]::Parse([string]$d.UtcTime,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)}else{[datetimeoffset]$event.TimeUtc}
  return ([math]::Abs(($stamp-([datetimeoffset]$process.StartUtc)).TotalMilliseconds) -le 1500)
 } catch {return $false}
}
function New-IRTraceIndex($raw) {
 $x=@{Records=@{};Starts=@{};ByGuid=@{};Writes=@{};Live=@{};Historical=@{};ModuleEvents=@{};Services=@{};ConfigEvents=@{};Images=@{}}
 foreach($p in $raw.Processes){if($p.Path){$x.Live[[string]$p.Pid]=$p}}
 foreach($e in $raw.Events){
  if(!$e){continue}
  $key=IR-RecordKey $e;$x.Records[$key]=$e;$d=$e.Data
  if($e.Log -match 'Sysmon'){
   $guid=IR-EventGuid $e
   if($guid){Add-IRIndex $x.ByGuid $guid $e}
   if($e.Id -eq 11){Add-IRIndex $x.Writes $d.TargetFilename $e}
   if($e.Id -eq 7){Add-IRIndex $x.ModuleEvents $d.ImageLoaded $e}
   if($e.Id -eq 13 -and $d.TargetObject -match '(?i)\\(Run(?:Once)?|Policies\\Explorer\\Run|Winlogon|Services\\[^\\]+(?:\\Parameters)?)\\[^\\]+$'){
    Add-IRIndex $x.ConfigEvents $guid $e
   }
   if($e.Id -eq 1){Add-IRIndex $x.Starts ([string](IR-Number $d.ProcessId)) $e;Add-IRIndex $x.Images $d.Image $e}
  }elseif($e.Log -eq 'Security' -and $e.Id -eq 4688){
   Add-IRIndex $x.Starts ([string](IR-Number $d.NewProcessId)) $e
   Add-IRIndex $x.Images $d.NewProcessName $e
  }elseif(($e.Log -eq 'Security' -and $e.Id -eq 4697) -or ($e.Log -eq 'System' -and $e.Id -eq 7045)){
   Add-IRIndex $x.Services $d.ServiceName $e
  }
 }
 return $x
}
function Get-IRBehavior([string]$Command,[string]$Image,[string]$Parent) {
 if($Command -match '(?i)(?:\bstratum\+(?:tcp|ssl)\b|(?:^|\s)--donate-level\b|(?:^|\s)--coin(?:\s+|=)monero\b|(?:^|[\\\s"])xmrig(?:\.exe)?(?=$|[\s"]))'){return '挖矿协议/参数线索'}
 if($Command -match '(?i)(?:^|\s)-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|DownloadString\s*\(|FromBase64String\s*\(|https?://[^\s]+?\.(?:hta|ps1)\b'){return '脚本下载/编码执行线索'}
 if($Parent -match '(?i)(?:^|\\)(?:winword|excel|outlook|powerpnt)\.exe$' -and $Image -match '(?i)(?:^|\\)(?:powershell|pwsh|cmd|mshta|wscript|cscript)\.exe$'){return 'Office 拉起脚本解释器候选'}
 return ''
}
function Add-IRHistoricalFindings($raw,$index) {
 # Parse existing event data only. No file mentioned in an old event is run or opened.
 foreach($e in $raw.Events){
  if(!$e){continue}
  $d=$e.Data;$source=IR-RecordKey $e
  $sec=$e.Log -eq 'Security' -and $e.Id -eq 4688
  if($sec -or ($e.Log -match 'Sysmon' -and $e.Id -eq 1)){
   $image=if($sec){$d.NewProcessName}else{$d.Image}
   $parent=if($sec){$d.ParentProcessName}else{$d.ParentImage}
   $child=if($sec){IR-Number $d.NewProcessId}else{IR-Number $d.ProcessId}
   if(!$image){continue}
   if($sec){Edge $parent $image '历史进程创建' $source ('Security 4688；新 PID='+$child+'；仅限该历史记录')}
   $signal=Get-IRBehavior $d.CommandLine $image $parent
   if($signal){
    Finding '高' ('历史执行 · '+$signal) $source $image ('父进程='+$parent+'；命令行='+$d.CommandLine) '对照进程创建时间、主体及后续证据，历史命令不代表当前仍在运行。'
   }
  }
  if(($e.Log -eq 'System' -and $e.Id -eq 7045) -or ($e.Log -eq 'Security' -and $e.Id -eq 4697)){
   $command=if($d.ImagePath){$d.ImagePath}else{$d.ServiceFileName}
   $file=PathOf $command
   if($file){Edge ('服务 '+$d.ServiceName) $file '历史服务安装' $source '记录了安装；不等于当前服务仍启用'}
   if($file -and (Get-IRBehavior $command $file '')){
    Finding '中' '历史服务配置包含异常执行参数' $source $file ($d.ServiceName+' · '+$command) '核实当时安装者与当前服务配置。'
   }
  }
 }
 # A process writing a file and pointing an autostart value at that very path
 # is more informative than a generic registry change. Do not infer execution.
 foreach($guid in $index.ConfigEvents.Keys){
  $writes=@($index.ByGuid[$guid]|Where-Object {$_.Id -eq 11 -and $_.Data.TargetFilename -match '(?i)\.(exe|dll|scr|ps1|vbs|js|bat|cmd|hta|sys)$'})
  if(!$writes.Count){continue}
  foreach($reg in $index.ConfigEvents[$guid]){
   foreach($w in $writes){
    $dest=[string]$w.Data.TargetFilename
    if(!(WritableHint $dest) -or !$reg.Data.Details -or $reg.TimeUtc -lt $w.TimeUtc){continue}
    if(!([regex]::IsMatch([string]$reg.Data.Details,'(?i)(?:^|[\s"'',])'+[regex]::Escape($dest)+'(?=$|[\s"'',;])'))){continue}
    Finding '中' '同一实例写入文件并设置启动引用' (IR-RecordKey $reg) $dest ('写入者='+$w.Data.Image+'；'+(IR-RecordKey $w)+'；键值='+$reg.Data.TargetObject+'；内容='+$reg.Data.Details) '对照文件来源和注册表当前值，正常安装也可能出现这一组合。'
   }
  }
 }
}
function Get-IRLiveGuidOwner($x,[string]$guid,[string]$path){
 if(!$guid -or !$path){return}
 $start=@($x.ByGuid[$guid]|Where-Object {$_.Id -eq 1})
 if($start.Count -ne 1){return}
 $num=[string](IR-Number $start[0].Data.ProcessId)
 $p=$x.Live[$num]
 if(!$p -or $p.Path -ne $path -or !(IR-StartMatch $p $start[0])){return}
 $matchesForPid=@($x.Starts[$num]|Where-Object {$_.Log -match 'Sysmon' -and (IR-StartMatch $p $_)})
 if($matchesForPid.Count -eq 1){return $p}
}
function Get-IRScope($f,$x) {
 $e=$x.Records[[string]$f.Source]
 if(!$e){return ''}
 $guid=IR-EventGuid $e
 if(($e.Log -match 'Sysmon' -and $e.Id -eq 1) -or ($e.Log -eq 'Security' -and $e.Id -eq 4688)){
  $idnum=if($e.Id -eq 4688){IR-Number $e.Data.NewProcessId}else{IR-Number $e.Data.ProcessId}
  $p=$x.Live[[string]$idnum]
  if($p -and (IR-StartMatch $p $e)){
   $matching=@($x.Starts[[string]$idnum]|Where-Object {$_.Log -eq $e.Log -and (IR-StartMatch $p $_)})
   if($matching.Count -eq 1){return ('live|'+$idnum)}
  }
 }
 if($guid){
  $owner=Get-IRLiveGuidOwner $x $guid $f.Target
  if($owner){return ('live|'+$owner.Pid)}
  return 'guid|'+$guid
 }
 return 'event|'+$f.Source
}
function Get-IRDistinct($items,[string]$field) {
 $seen=@{}
 foreach($entry in $items){
  if($null -eq $entry -or ($entry -is [string] -and !$entry)){continue}
  $key=switch($field){
   'Processes' { [string]$entry.Pid+'|'+$entry.StartUtc+'|'+$entry.Path }
   'Files' { [string]$entry.Path }
   'Persistence' { [string]$entry.Kind+'|'+$entry.Location+'|'+$entry.Name+'|'+$entry.Command }
   'Verification' { [string]$entry.Command+'|'+$entry.Question }
   'ManualObjects' { [string]$entry.Type+'|'+$entry.Location+'|'+$entry.Name }
   'Connections' { [string]$entry.Pid+'|'+$entry.ProcessStartUtc+'|'+$entry.RemoteAddress+'|'+$entry.RemotePort+'|'+$entry.State+'|'+$entry.TimeUtc }
   'HistoryEvents' { IR-RecordKey $entry }
   default { [string]$entry }
  }
  if(!$seen.ContainsKey($key)){$seen[$key]=$true;$entry}
 }
}
function Merge-IRPlans($auto,$manual,$x) {
 $all=New-Object 'Collections.Generic.List[object]'
 $table=@{}
 foreach($c in @($auto)+@($manual)){
  if(!$c){continue}
  $target=[string]$c.Target
  $scope=if($c.ScopeKey){$c.ScopeKey}elseif($c.RuntimeCase -and !$c.Processes.Count -and $c.ProcessGuids.Count){'guid|'+$c.ProcessGuids[0]}elseif($c.ContextOnly){'context|'+$c.Kind}elseif($c.Processes.Count){'live|'+$c.Processes[0].Pid}elseif((IR-SharedHost $target) -or !$target){'config|'+$c.Persistence[0].Location+'|'+$c.Persistence[0].Name+'|'+$c.Id}else{'file'}
  if($c.ContextOnly -and $c.ExecutionTrace){$scope+='|'+$c.ExecutionTrace.Launch.TimeUtc}
  if($scope -match '^guid\|(.+)$' -and $c.RuntimeCase){
   $owner=Get-IRLiveGuidOwner $x $matches[1] $target
   if($owner){
    $scope='live|'+$owner.Pid
    $c.Processes=@($owner);$c.HistoricalOnly=$false
    $c.Kind='进程异常与关联事件';$c.State='快照与历史创建事件的 PID、启动时间和映像一致'
   }
  }
  $historic=($scope -match '^(guid|event|context)\|')
  if($historic -and !$c.ContextOnly){
   Set-IRValue $c 'HistoricalOnly' $true
   $c.State='历史记录，当前活动状态未确认'
   $c.Processes=@();$c.Connections=@()
  }
  $key=$target+'|'+$scope
  if(!$table.ContainsKey($key)){
   $table[$key]=$c;$all.Add($c);continue
  }
  $prior=$table[$key]
  foreach($field in 'Trigger','EvidenceIds','Verification','Proof','ProcessGuids','HistoryEvents','Processes','Files','Persistence','ManualObjects','Connections','MissingEvidence'){
   $joined=@($prior.$field)+@($c.$field)
   Set-IRValue $prior $field @(Get-IRDistinct $joined $field)
  }
  if($c.Severity -eq '高'){$prior.Severity='高'}
  if($c.LoadedModules -and !$prior.LoadedModules){Set-IRValue $prior 'LoadedModules' $c.LoadedModules}
  if($c.Memory){Set-IRValue $prior 'Memory' $c.Memory}
  if($c.MemoryEvidence){Set-IRValue $prior 'MemoryEvidence' $c.MemoryEvidence}
 }
 foreach($c in $all){
  $guids=@($c.ProcessGuids|Where-Object {$_})
  $triggers=@($c.HistoryEvents|Where-Object {$_})
  foreach($p in $c.Processes){
   $potential=@($x.Starts[[string]$p.Pid]|Where-Object {$_ -and (IR-StartMatch $p $_)})
   foreach($g in @($potential|Group-Object Log)){
    if($g.Count -ne 1){continue}
    $start=$g.Group[0];$triggers+=@($start)
    $id=IR-EventGuid $start;if($id){$guids+=$id}
   }
  }
  if($c.HistoricalOnly){foreach($e in $triggers){$id=IR-EventGuid $e;if($id){$guids+=$id}}}
  Set-IRValue $c 'ProcessGuids' @($guids|Where-Object {$_}|Select-Object -Unique)
  Set-IRValue $c 'IdentityScoped' $true
  Set-IRValue $c 'HistoricalOnly' ([bool]($c.HistoricalOnly -or $c.ContextOnly))
  Set-IRValue $c 'HistoryEvents' @(Get-IRDistinct $triggers 'HistoryEvents')
  Set-IRValue $c 'Timeline' @()
 }
 return $all.ToArray()
}

function Join-IRConfiguration($existing,$extra){
 $persist=@($existing|Where-Object {$_})
 $configMap=@{}
 function ConfigKey($obj){
  $where=if($obj.Kind -in @('Service','Driver')){''}else{$obj.Location}
  $slot=if($obj.Kind -eq 'Task' -and $obj.ClassId){[string]$obj.ClassId}elseif($obj.Kind -in @('Service','ServiceDll','Driver')){''}else{[string]$obj.Command}
  return (@($obj.Kind,$where,$obj.Name,$slot) -join [char]31)
 }
 foreach($o in $persist){if($o){$configMap[(ConfigKey $o)]=$o}}
 foreach($s in $extra){
  if(!$s){continue}
  $ck=ConfigKey $s;$o=$configMap[$ck]
  if($o -and $s.Kind -eq 'Task' -and $o.Path -and ($s.Path -ne $o.Path -or $s.Extra -ne $o.Extra)){$o=$null}
  if($o){
   if($s.Kind -eq 'Task' -and $s.ClassId){$o.Command=$s.Command}
   foreach($key in @('Path','Extra','Enabled','Principal','StartMode','ServiceName','RegistryStart','RegistryType')){
    if($null -ne $s.$key){Set-IRValue $o $key $s.$key}
   }
  }else{$persist+=@($s);$configMap[$ck]=$s}
 }
 return $persist
}
