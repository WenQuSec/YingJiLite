# Independent network acquisition: evidence must not depend on a malware-rule hit.
function Convert-IRNetworkEvent($event) {
 $xml=[xml]$event.ToXml();$data=@{}
 foreach($v in $xml.Event.EventData.Data){if($v.Name){$data[[string]$v.Name]=[string]$v.'#text'}}
 [pscustomobject]@{Log=[string]$event.ProviderName;Id=$event.Id;RecordId=$event.RecordId;TimeUtc=$event.TimeCreated.ToUniversalTime().ToString('o');EmitterPid=[string]$xml.Event.System.Execution.ProcessID;Data=$data}
}
# The three acquisition channels report independent outcomes. Their failures
# must survive replay even when no events were returned.
function Get-IRNetworkHealth($o) {
 $dns=[string]$o.DnsStatus
 if(!$dns){$dns=if($o.TraceStatus){[string]$o.TraceStatus}else{'未采集'}}
 $socket=[string]$o.SocketStatus
 $tcp=[string]$o.TcpStatus
 $process=[string]$o.ProcessStatus
 $notes=@($o.Notes) -join ' '
 # Older evidence only recorded DNS status. Don't manufacture success for the other channels.
 if(!$socket){$socket=if($notes -match '套接字.+(失败|未成功)'){'部分完成'}else{'旧版未单列'}}
 if(!$process){$process=if($notes -match '进程快照失败'){'部分完成'}else{'旧版未单列'}}
 if(!$tcp){$tcp=if(@($o.Samples|Where-Object Status -eq 'Failed').Count){'部分完成'}elseif($o.Samples.Count){'完成'}else{'旧版未单列'}}
 $partial=@($dns,$socket,$tcp,$process|Where-Object {$_ -notin @('完成','旧版未单列')})
 $sum=if($partial.Count -or $notes -match '(?:解析上限|提前结束)'){'部分完成'}else{'完成'}
 [pscustomobject]@{DnsStatus=$dns;SocketStatus=$socket;TcpStatus=$tcp;ProcessStatus=$process;TraceStatus=$sum}
}

function Get-IRNetworkObservation([string]$directory,[int]$seconds=20) {
 $session='YingJiDNS-'+[guid]::NewGuid().ToString('N')
 $traces=@(
  @{Name=$session;Provider='Microsoft-Windows-DNS-Client';Label='DNS';Ids='3006,3008';Status='未采集';Active=$false;Events=(New-Object 'Collections.Generic.List[object]')},
  @{Name=($session+'-socket');Provider='Microsoft-Windows-Winsock-AFD';Label='套接字';Ids='1,4,5,6,21,22,1000,1007,1013,1017,1018';Status='未采集';Active=$false;Events=(New-Object 'Collections.Generic.List[object]')}
 )
 $notes=New-Object 'Collections.Generic.List[string]';$rows=New-Object 'Collections.Generic.List[object]';$samples=New-Object 'Collections.Generic.List[object]'
 $started=[datetime]::UtcNow;$instances=@{};$lastProcesses=-10
 $state=@{Process='完成';TCP='完成'}
 function Capture-IRProcessInstances {
  $time=[datetime]::UtcNow.ToString('o')
  try{
   $snapshot=@(Get-CimInstance Win32_Process -ErrorAction Stop)
   if(!$snapshot.Count){throw '未获得进程实例'}
   foreach($p in $snapshot){
    if(!$p.CreationDate){continue}
    $start=$p.CreationDate.ToUniversalTime().ToString('o');$key=[string]$p.ProcessId+'|'+$start
    $seen=if($start -gt $time){$start}else{$time}
    if($instances.ContainsKey($key)){$instances[$key].LastSeenUtc=$seen}
    else{$instances[$key]=[pscustomobject]@{Pid=[int]$p.ProcessId;StartUtc=$start;Path=[string]$p.ExecutablePath;Name=[string]$p.Name;Command=[string]$p.CommandLine;ParentPid=[int]$p.ParentProcessId;FirstSeenUtc=$seen;LastSeenUtc=$seen}}
   }
  }catch{$state.Process='部分完成';$notes.Add('观察期进程快照失败：'+$_.Exception.Message)}
 }
 Capture-IRProcessInstances
 try{
  foreach($tr in $traces){
   $tr.Path=Join-Path $directory ($tr.Name+'.etl')
   try{
    $message=@(& "$env:SystemRoot\System32\logman.exe" start $tr.Name -ets -p $tr.Provider "0xffffffffffffffff" 5 -o $tr.Path -f bincirc -max 16 2>&1)
    if($LASTEXITCODE -ne 0){throw ($message -join ' ')}
    $tr.Active=$true;$tr.Status='已启动'
   }catch{$tr.Status='启动失败';$notes.Add($tr.Label+' ETW启动失败：'+$_.Exception.Message)}
  }
  $timer=[Diagnostics.Stopwatch]::StartNew()
  do {
   if($timer.Elapsed.TotalSeconds-$lastProcesses -ge 2){Capture-IRProcessInstances;$lastProcesses=$timer.Elapsed.TotalSeconds}
   $time=[datetime]::UtcNow.ToString('o')
   try{
    $tcp=@(Get-NetTCPConnection -ErrorAction Stop|Where-Object {$_.State -notin @('Listen','Bound') -and $_.RemoteAddress -notin @('0.0.0.0','::')})
    foreach($n in $tcp){$rows.Add([pscustomobject]@{Pid=[int]$n.OwningProcess;LocalAddress=$n.LocalAddress;LocalPort=$n.LocalPort;RemoteAddress=$n.RemoteAddress;RemotePort=$n.RemotePort;State=[string]$n.State;TimeUtc=$time;IdentityMatched=$false})}
    $samples.Add(@{TimeUtc=$time;Count=$tcp.Count;Status='Read'})
   }catch{$state.TCP='部分完成';$samples.Add(@{TimeUtc=$time;Count=0;Status='Failed'});$notes.Add('TCP采样失败：'+$_.Exception.Message)}
   if($timer.Elapsed.TotalSeconds -lt $seconds){Start-Sleep -Milliseconds 500}
  }while($timer.Elapsed.TotalSeconds -lt $seconds)
 }finally{
  foreach($tr in $traces){
   if(!$tr.Active){continue}
   try{
    $message=@(& "$env:SystemRoot\System32\logman.exe" stop $tr.Name -ets 2>&1)
    if($LASTEXITCODE -ne 0){throw ($message -join ' ')}
    $tr.Status='完成'
   }catch{$tr.Status='停止失败';$notes.Add($tr.Label+' ETW会话未成功停止：'+$tr.Name+'；'+$_.Exception.Message)}
  }
  Capture-IRProcessInstances
 }
 $ended=[datetime]::UtcNow
 foreach($tr in $traces){
  if(!$tr.Active){continue}
  if(![IO.File]::Exists($tr.Path)){$tr.Status='文件缺失';$notes.Add($tr.Label+' ETL文件缺失');continue}
  try{
   $filter=($tr.Ids.Split(',')|ForEach-Object {'EventID='+$_}) -join ' or '
   $query="*[System[Provider[@Name='"+$tr.Provider+"'] and ("+$filter+")]]"
   Get-WinEvent -Path $tr.Path -FilterXPath $query -Oldest -MaxEvents 50000 -ErrorAction Stop|ForEach-Object {$tr.Events.Add((Convert-IRNetworkEvent $_))}
   if($tr.Events.Count -ge 50000){$tr.Status='达到上限';$notes.Add($tr.Label+' ETW达到50000条解析上限，早期记录可能缺失')}
  }catch{if($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound'){$tr.Status='解析失败';$notes.Add($tr.Label+' ETW解析失败：'+$_.Exception.Message)}}
 }
 $o=[pscustomobject]@{StartUtc=$started.ToString('o');EndUtc=$ended.ToString('o');RequestedSeconds=$seconds;DnsStatus=$traces[0].Status;SocketStatus=$traces[1].Status;TcpStatus=$state.TCP;ProcessStatus=$state.Process;TraceStatus='';TraceFile=$traces[0].Path;TraceFiles=@($traces.Path);Session=$session;Sessions=@($traces.Name);DNSEvents=@();SocketEvents=$traces[1].Events.ToArray();ProcessInstances=@($instances.Values);Connections=$rows.ToArray();Samples=$samples.ToArray();Notes=$notes.ToArray();Limit='DNS与套接字分别使用16MiB循环ETL。只观察本次窗口，短命进程、循环日志覆盖、自带解析器及每通道50000条事件上限仍可能造成缺口。TCP次数表示采样命中，非独立会话数。'}
 $o.TraceStatus=(Get-IRNetworkHealth $o).TraceStatus
 foreach($n in $rows){
  $owner=Resolve-IRDNSIdentity @{TimeUtc=$n.TimeUtc;Data=@{ProcessId=$n.Pid}} $o
  if($owner.IdentityMatched){$n|Add-Member ProcessPath $owner.Path;$n|Add-Member ProcessStartUtc $owner.StartUtc;$n|Add-Member ObservationIdentityMatched $true}
 }
 $o|Add-Member SocketConnections @(Resolve-IRSocketEvidence $o)
 $o.DNSEvents=@(Compress-IRQueryEvidence $traces[0].Events.ToArray() $o)
 return $o
}

function Resolve-IRDNSIdentity($e,$observation) {
 $d=$e.Data;$owner=[string]$d.ClientPID;$basis='DNS ClientPID字段'
 if(!$owner){$owner=[string]$d.ProcessId;$basis='DNS ProcessId字段'}
 # 3006/3008 are the API caller's query start/completion. Other events can be emitted by Dnscache.
 if(!$owner -and $e.Id -in @(3006,3008)){$owner=[string]$e.EmitterPid;$basis='DNS查询开始/完成事件的调用进程PID'}
 if(!$owner){return [pscustomobject]@{Pid=$e.EmitterPid;Path='';StartUtc='';IdentityMatched=$false;Basis='只有事件发出PID，未确认查询调用者'}}
 if(!$script:irInstanceIndex -or ![object]::ReferenceEquals($script:irIndexedInstances,$observation.ProcessInstances)){
  $script:irIndexedInstances=$observation.ProcessInstances;$script:irInstanceIndex=@{}
  foreach($p in $observation.ProcessInstances|Where-Object {$_}){$key=[string]$p.Pid;if(!$script:irInstanceIndex.ContainsKey($key)){$script:irInstanceIndex[$key]=New-Object 'Collections.Generic.List[object]'};$script:irInstanceIndex[$key].Add($p)}
 }
 $matches=@()
 try{
  $time=[datetimeoffset]$e.TimeUtc
  $first=if($e.FirstUtc){[datetimeoffset]$e.FirstUtc}else{$time}
  $last=if($e.LastUtc){[datetimeoffset]$e.LastUtc}else{$time}
  if($first -le $time -and $time -le $last){
   foreach($p in $script:irInstanceIndex[$owner]){
    if($p.Path -and $p.StartUtc -and $p.LastSeenUtc -and [datetimeoffset]$p.StartUtc -le $first -and [datetimeoffset]$p.LastSeenUtc -ge $last){$matches+=@($p)}
   }
  }
 }catch{$matches=@()}
 if($matches.Count -eq 1){return [pscustomobject]@{Pid=$owner;Path=$matches[0].Path;StartUtc=$matches[0].StartUtc;IdentityMatched=$true;Basis=($basis+'；创建时间早于事件，事件后仍观测到同一实例')}}
 [pscustomobject]@{Pid=$owner;Path='';StartUtc='';IdentityMatched=$false;Basis=($basis+'；未取得覆盖查询时间的进程身份，不套用当前同PID进程')}
}
function Compress-IRQueryEvidence($events,$observation) {
 $grouped=@{};$rows=New-Object 'Collections.Generic.List[object]'
 foreach($e in $events|Where-Object {$_ -and $_.Id -in @(3006,3008) -and $_.Data.QueryName}){
  $identity=Resolve-IRDNSIdentity $e $observation
  # Include the verified process creation time in the key; never merge PID reuse.
  $key=@([string]$identity.Pid,[string]$identity.StartUtc,$e.Id,$e.Data.QueryName,$e.Data.QueryType,$e.Data.QueryStatus,$e.Data.QueryResults) -join [char]31
  if(!$identity.IdentityMatched){$key+='|record='+$e.RecordId}
  if($grouped.ContainsKey($key)){$old=$grouped[$key];$old.Count++
   if($e.TimeUtc -gt $old.LastUtc){$old.LastUtc=$e.TimeUtc;$old.LastRecordId=$e.RecordId}
   if($e.TimeUtc -lt $old.FirstUtc){$old.FirstUtc=$e.TimeUtc;$old.TimeUtc=$e.TimeUtc;$old.RecordId=$e.RecordId}}
  else{$row=$e.PSObject.Copy();$row|Add-Member Count 1 -Force;$row|Add-Member FirstUtc $e.TimeUtc -Force;$row|Add-Member LastUtc $e.TimeUtc -Force;$row|Add-Member LastRecordId $e.RecordId -Force;$grouped[$key]=$row;$rows.Add($row)}
 }
 return $rows.ToArray()
}
function Convert-IRSocketAddress($d) {
 try{
  if($d.AddressLen -and $d.Address -match '^[0-9A-Fa-f]+$' -and ([string]$d.Address).Length -ge 16){
   $hex=[string]$d.Address;$bytes=New-Object byte[] ($hex.Length/2);for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
   $family=[BitConverter]::ToUInt16($bytes,0);$port=[int]$bytes[2]*256+[int]$bytes[3]
   if($family -eq 2 -and $bytes.Length -ge 16){$ip=New-Object Net.IPAddress -ArgumentList (,[byte[]]$bytes[4..7])}elseif($family -eq 23 -and $bytes.Length -ge 28){$ip=New-Object Net.IPAddress -ArgumentList (,[byte[]]$bytes[8..23])}else{return $null}
  }else{
   $ip=$null;if(![Net.IPAddress]::TryParse([string]$d.Address,[ref]$ip)){$number=if([string]$d.Address -match '^0x'){[Convert]::ToUInt32(([string]$d.Address).Substring(2),16)}else{[uint32]$d.Address};$ip=New-Object Net.IPAddress -ArgumentList (,[BitConverter]::GetBytes($number))}
   # Legacy AFD template encodes Port as a network-order UInt16.
   $rawPort=[int]$d.Port;$port=(($rawPort -band 255)*256)+(($rawPort -shr 8) -band 255)
  }
  return [pscustomobject]@{Address=$ip.ToString();Port=$port}
 }catch{return $null}
}
function Resolve-IRSocketEvidence($observation) {
 $sockets=@{};$result=New-Object 'Collections.Generic.List[object]'
 foreach($e in $observation.SocketEvents|Sort-Object TimeUtc,RecordId){
  $d=$e.Data;$key=[string]$d.Process+'|'+[string]$d.Endpoint
  $keyed=([string]$d.Endpoint -and [string]$d.Process)
  if($e.Id -eq 1 -or ($e.Id -eq 1000 -and $d.EnterExit -eq '0')){
   if(!$keyed){continue};$number=if($d.ProcessId){[string]$d.ProcessId}else{[string]$d.UserModePid}
   try{$owner=if($number -match '^0x'){[Convert]::ToInt32($number.Substring(2),16)}else{[int]$number};$sockets[$key]=@{Pid=$owner;Last=$null}}catch{};continue
  }
  if($e.Id -in @(6,1017) -or ($e.Id -eq 1018 -and $d.EnterExit -eq '1')){
   $entry=$sockets[$key];if($keyed -and $entry -and $entry.Last){$status=if($null -ne $d.Error){[string]$d.Error}else{[string]$d.Status};if(!$status){continue};$entry.Last.Status=$status;$entry.Last.EvidenceRecords+=@($e.RecordId)
    try{$code=if($status -match '^0x'){[Convert]::ToUInt32($status.Substring(2),16)}else{[uint32]$status};if($code -eq 0){$entry.Last.State='SocketConnectCompleted'}elseif($code -ge 0x80000000L -or ($null -ne $d.Error -and $code -ne 997)){$entry.Last.State='SocketConnectFailed'}}catch{};$entry.Last=$null
   };continue
  }
  if($e.Id -notin @(4,5,21,22,1007,1013,1018)){continue}
  if($e.Id -ge 1000 -and $d.EnterExit -ne '0'){continue}
  $endpoint=Convert-IRSocketAddress $d;if(!$endpoint){continue}
  $entry=$sockets[$key];$owner=if($entry){$entry.Pid}else{$e.EmitterPid}
  $identity=Resolve-IRDNSIdentity @{Id=0;TimeUtc=$e.TimeUtc;Data=@{ProcessId=$owner}} $observation
  if(!$entry){$identity=[pscustomobject]@{IdentityMatched=$false;Path='';StartUtc=''}}
  $row=[pscustomobject]@{Pid=$owner;RemoteAddress=$endpoint.Address;RemotePort=$endpoint.Port;State=if($e.Id -in @(21,22,1007,1013)){'SocketSendTo'}else{'SocketConnectAttempt'};Status='未取得完成状态';TimeUtc=$e.TimeUtc;Source='AFD ETW';IdentityMatched=$false;ObservationIdentityMatched=$identity.IdentityMatched;ProcessPath=$identity.Path;ProcessStartUtc=$identity.StartUtc;EvidenceRecords=@($e.RecordId)}
  $result.Add($row);if($entry -and $row.State -eq 'SocketConnectAttempt'){$entry.Last=$row}
 }
 $result.ToArray()
}
# Reject a contradictory path, creation time, explicit negative match, or a sample
# predating the process. A matching PID alone is never enough.
function Test-IRCurrentConnection($n,$p,$raw) {
 if(!$n -or !$p -or !$p.Path -or !$p.StartUtc -or [string]$p.Pid -ne [string]$n.Pid -or !$n.RemoteAddress -or $n.State -in @('Listen','Bound')){return $false}
 if($n.ProcessPath -and $n.ProcessPath -ne $p.Path){return $false}
 if($n.IdentityMatched -eq $false -or $n.ObservationIdentityMatched -eq $false){return $false}
 $id=$raw.Runtime.Identity
 $known=if($id -is [Collections.IDictionary]){$id[[string]$p.Pid]}elseif($id){$id.([string]$p.Pid)}
 if($known -eq $false){return $false}
 try{
  $start=[datetimeoffset]$p.StartUtc
  if($n.ProcessStartUtc -and [datetimeoffset]$n.ProcessStartUtc -ne $start){return $false}
  if($n.TimeUtc -and [datetimeoffset]$n.TimeUtc -lt $start){return $false}
 }catch{return $false}
 if($n.IdentityMatched -eq $true){return $true}
 # Only timestamped TCP snapshots obtained between two verified live snapshots.
 return [bool]($known -eq $true -and $n.TimeUtc -and !$n.Source -and !$n.ProcessStartUtc)
}
function Get-IRVerifiedConnections($raw) {
 if([object]::ReferenceEquals($script:irVerifiedSource,$raw) -and $null -ne $script:irVerifiedRows){return $script:irVerifiedRows}
 $byPid=@{}
 foreach($p in $raw.Processes){if($p){$key=[string]$p.Pid;if($byPid.ContainsKey($key)){$byPid[$key]=$null}else{$byPid[$key]=$p}}}
 $seen=@{};$items=New-Object 'Collections.Generic.List[object]'
 foreach($n in @($raw.Runtime.Connections)+@($raw.TCP)){
  if(!$n -or $n.RemoteAddress -in @('0.0.0.0','::','::1','127.0.0.1')){continue}
  $p=$byPid[[string]$n.Pid]
  if(!(Test-IRCurrentConnection $n $p $raw)){continue}
  $key=@($n.Pid,$n.TimeUtc,$n.State,$n.LocalAddress,$n.LocalPort,$n.RemoteAddress,$n.RemotePort,$n.Source) -join '|'
  if($seen.ContainsKey($key)){continue};$seen[$key]=$true
  $row=$n.PSObject.Copy()
  $row|Add-Member -NotePropertyMembers @{IdentityMatched=$true;ProcessPath=$p.Path;ProcessStartUtc=$p.StartUtc} -Force
  $items.Add($row)
 }
 $script:irVerifiedSource=$raw;$script:irVerifiedRows=$items.ToArray()
 return $script:irVerifiedRows
}
function Format-IREndpoint($address,$port) {
 if(!$address){return ''}
 if([string]$address -match ':' -and [string]$address -notmatch '^\['){$address='['+$address+']'}
 if($null -eq $port -or [string]$port -eq ''){return [string]$address}
 return [string]$address+':'+$port
}
function Get-IRIndependentNetwork($raw) {
 if([object]::ReferenceEquals($script:irNetSource,$raw) -and $script:irNetResult){return $script:irNetResult}
 $o=$raw.Runtime.NetworkObservation;if(!$o){$o=$raw.NetworkObservation}
 $health=Get-IRNetworkHealth $o
 $obs=[pscustomobject]@{StartUtc=$o.StartUtc;EndUtc=$o.EndUtc;RequestedSeconds=$o.RequestedSeconds;TraceStatus=$health.TraceStatus;DnsStatus=$health.DnsStatus;TcpStatus=$health.TcpStatus;ProcessStatus=$health.ProcessStatus;SocketStatus=$health.SocketStatus;TraceFile=$o.TraceFile;TraceFiles=$o.TraceFiles;Notes=$o.Notes;Limit=$o.Limit}
 $map=@{};$rows=New-Object 'Collections.Generic.List[object]'
 function Register-IRNetworkRow($r,$count=1,$first='',$last='') {
  if(!$r.Value){return}
  if(!$first){$first=$r.TimeUtc};if(!$last){$last=$r.TimeUtc}
  if(!$count -or $count -lt 1){$count=1}
  $key=@($r.State,$r.Value,$r.Pid,$r.Process,$r.ProcessStartUtc,$r.Identity,$r.Source,$r.Detail) -join [char]31
  if($map.ContainsKey($key)){
   $dest=$map[$key];$dest.Count+=[long]$count
   if($first -and $first -lt $dest.FirstUtc){$dest.FirstUtc=$first;$dest.TimeUtc=$first}
   if($last -and $last -gt $dest.LastUtc){$dest.LastUtc=$last}
   if($r.EvidenceRecords -and $dest.EvidenceRecords.Count -lt 32){$dest.EvidenceRecords+=@($r.EvidenceRecords)}
  }else{
   $r.Count=[long]$count;$r.FirstUtc=$first;$r.LastUtc=$last;$r.TimeUtc=$first
   $dest=[pscustomobject]$r;$map[$key]=$dest;$rows.Add($dest)
  }
 }
 $byPid=@{};foreach($p in $raw.Processes){if($p){$key=[string]$p.Pid;if($byPid.ContainsKey($key)){$byPid[$key]=$null}else{$byPid[$key]=$p}}}
 $seen=@{}
 foreach($set in @(@{Name='TCP观察';Data=$raw.Runtime.Connections},@{Name='TCP快照';Data=$raw.TCP})){
  foreach($n in $set.Data){
   if(!$n -or !$n.RemoteAddress -or $n.RemoteAddress -in @('0.0.0.0','::','127.0.0.1','::1') -or $n.State -in @('Listen','Bound')){continue}
   $p=$byPid[[string]$n.Pid];$path='';$start=''
   if($n.ObservationIdentityMatched -eq $true -and $n.ProcessPath -and $n.ProcessStartUtc -and $n.TimeUtc){
    try{if([datetimeoffset]$n.ProcessStartUtc -le [datetimeoffset]$n.TimeUtc){$path=$n.ProcessPath;$start=$n.ProcessStartUtc}}catch{}
   }elseif(Test-IRCurrentConnection $n $p $raw){$path=$p.Path;$start=$p.StartUtc}
   $key=@($n.Pid,$start,$path,$n.TimeUtc,$n.LocalAddress,$n.LocalPort,$n.RemoteAddress,$n.RemotePort,$n.State,$n.Source,($n.EvidenceRecords -join ',')) -join '|'
   if($n.TimeUtc -and $seen.ContainsKey($key)){continue};$seen[$key]=$true
   $state=[string]$n.State
   $kind=switch($state){'SocketConnectAttempt'{'套接字连接尝试'}'SocketConnectFailed'{'套接字连接失败'}'SocketConnectCompleted'{'套接字连接完成'}'SocketSendTo'{'套接字定向发送'}'SynSent'{'TCP连接尝试'}'Established'{'TCP已建立'}default{'TCP '+$state}}
   $detail=if($n.Source){'操作状态='+$n.Status+'；完成状态仅反映套接字操作'}else{'TCP次数为采样命中次数，不能据此推断发起方向或独立连接数'}
   Register-IRNetworkRow @{Kind=$kind;State=$state;Value=(Format-IREndpoint $n.RemoteAddress $n.RemotePort);TimeUtc=$n.TimeUtc;Pid=$n.Pid;Process=$path;ProcessStartUtc=$start;IdentityMatched=[bool]$path;Identity=if($path){'PID='+$n.Pid+' Start='+$start}else{'仅采样PID；未确认进程实例'};Source=if($n.Source){$n.Source}else{$set.Name};Detail=$detail;EvidenceRecords=@($n.EvidenceRecords|Where-Object {$_});Direction=if($n.Source){'Outbound'}else{'Unknown'}}
  }
 }
 # Keep event-log DNS separate from ETW. A start and a completion are distinct
 # stages. Suppress paired starts only for a resolved instance and query type.
 $dnsRows=New-Object 'Collections.Generic.List[object]';$completions=@{}
 foreach($feed in @(@{Etw=$true;Rows=$o.DNSEvents},@{Etw=$false;Rows=$raw.Events})){
  foreach($e in $feed.Rows){
   if(!$e){continue};$d=$e.Data
   $src=([string]$e.Log+' EventID='+$e.Id)
   if($feed.Etw -or $e.Log -match 'DNS-Client'){
    $name=if($d.QueryName){[string]$d.QueryName}else{[string]$d.Name}
    if(!$name){continue}
    $di=Resolve-IRDNSIdentity $e $o
    $pairKey=@($feed.Etw,$di.Pid,$di.StartUtc,$name,$d.QueryType) -join '|'
    $first=if($e.FirstUtc){$e.FirstUtc}else{$e.TimeUtc}
    $last=if($e.LastUtc){$e.LastUtc}else{$e.TimeUtc}
    if($di.IdentityMatched -and $e.Id -eq 3008 -and $last -gt $completions[$pairKey]){$completions[$pairKey]=$last}
    $dnsRows.Add(@{Event=$e;Name=$name;Owner=$di;Start=$first;End=$last;Key=$pairKey;Source=if($feed.Etw){'DNS ETW EventID='+$e.Id}else{$src}})
   }elseif($e.Log -match 'Sysmon' -and $e.Id -in @(3,22)){
    $guid=IR-EventGuid $e
    $r=@{TimeUtc=$e.TimeUtc;Pid=$d.ProcessId;Process=$d.Image;ProcessStartUtc='';ProcessGuid=$guid;IdentityMatched=[bool]$guid;Identity=if($guid){'ProcessGuid='+$guid}else{'历史事件未给出ProcessGuid'};Source=$src;EvidenceRecords=@($e.RecordId);Direction='Unknown'}
    if($e.Id -eq 22){
     $r.Value=$d.QueryName;$r.Domain=$d.QueryName
     $r.State=if([string]$d.QueryStatus -eq '0'){'DnsResolved'}elseif([string]$d.QueryStatus){'DnsFailed'}else{'DnsQuery'}
     $r.Kind=if($r.State -eq 'DnsFailed'){'DNS查询失败'}elseif($r.State -eq 'DnsResolved'){'DNS查询完成'}else{'DNS查询'}
     $r.Detail='查询状态='+$d.QueryStatus+'；结果='+$d.QueryResults+'；查询不等于连接'
    }else{
     $r.State='SysmonConnection'
     if([string]$d.Initiated -eq 'false'){$r.Direction='Inbound';$r.Kind='Sysmon入站';$r.Value=Format-IREndpoint $d.SourceIp $d.SourcePort;$r.Domain=$d.SourceHostname}
     else{
      if([string]$d.Initiated -eq 'true'){$r.Direction='Outbound'}
      $r.Kind=if($r.Direction -eq 'Outbound'){'Sysmon出站'}else{'Sysmon连接记录'}
      $r.Value=Format-IREndpoint $d.DestinationIp $d.DestinationPort;$r.Domain=$d.DestinationHostname
     }
     $r.Detail='协议='+$d.Protocol+'；主动发起='+$d.Initiated+'；主机名='+$r.Domain+'；连接记录不证明控制关系'
    }
    Register-IRNetworkRow $r
   }elseif($e.Log -eq 'Security' -and $e.Id -in @(5156,5157,5152,5153)){
    $from=Format-IREndpoint $d.SourceAddress $d.SourcePort;$to=Format-IREndpoint $d.DestAddress $d.DestPort
    $value=if($from -and $to){$from+' → '+$to}else{$to}
    Register-IRNetworkRow @{Kind=if($e.Id -eq 5156){'WFP允许'}else{'WFP阻止'};State=if($e.Id -eq 5156){'WfpAllowed'}else{'WfpBlocked'};Value=$value;TimeUtc=$e.TimeUtc;Pid=$d.ProcessID;Process=$d.Application;ProcessStartUtc='';IdentityMatched=$false;Identity='历史审核事件路径/PID，未确认进程实例';Source=$src;EvidenceRecords=@($e.RecordId);Detail=('方向='+$d.Direction+'；协议='+$d.Protocol+'；允许不等于连接成功');Direction=$d.Direction}
   }
  }
 }
 foreach($item in $dnsRows){
  $e=$item.Event;$d=$e.Data;$di=$item.Owner
  if($e.Id -eq 3006 -and $di.IdentityMatched -and $completions[$item.Key] -and $completions[$item.Key] -ge $item.End){continue}
  $status=[string]$d.QueryStatus
  $state=if($e.Id -eq 3008 -and $status -eq '0'){'DnsResolved'}elseif($e.Id -eq 3008 -and $status){'DnsFailed'}else{'DnsQuery'}
  $kind=if($state -eq 'DnsFailed'){'DNS查询失败'}elseif($state -eq 'DnsResolved'){'DNS查询完成'}elseif($e.Id -eq 3006){'DNS查询开始'}else{'DNS查询事件'}
  $detail='类型='+$d.QueryType+'；状态='+$status+'；结果='+$d.QueryResults+'；查询不证明成功连接'
  $records=@($e.RecordId);if($e.LastRecordId -and $e.LastRecordId -ne $e.RecordId){$records+=@($e.LastRecordId)}
  $count=if($e.PSObject.Properties['Count']){$e.Count}else{1}
  Register-IRNetworkRow @{Kind=$kind;State=$state;Value=$item.Name;Domain=$item.Name;TimeUtc=$item.Start;Pid=$di.Pid;Process=$di.Path;ProcessStartUtc=$di.StartUtc;IdentityMatched=$di.IdentityMatched;Identity=$di.Basis;Source=$item.Source;EvidenceRecords=$records;Detail=$detail;Direction='Unknown'} $count $item.Start $item.End
 }
 foreach($d in $raw.DNS){
  if($d.Entry){Register-IRNetworkRow @{Kind='DNS缓存';State='DnsCache';Value=([string]$d.Entry+' → '+[string]$d.Data);TimeUtc=$raw.Host.TimeUtc;Pid='';Process='';ProcessStartUtc='';IdentityMatched=$false;Identity='无进程归属，时间为读取时间';Source='DNS缓存';Detail=('类型='+$d.Type+'；TTL='+$d.TimeToLive+'；缓存不是查询历史');Direction='Unknown'}}
 }
 foreach($row in $rows){$row|Add-Member Assessment ($row.Detail+'；记录次数='+$row.Count)}
 $script:irNetSource=$raw
 $script:irNetResult=[pscustomobject]@{Observation=$obs;Rows=$rows.ToArray();Assessment='独立网络证据不依赖异常规则命中。DNS、允许记录和连接尝试均不能证明成功通信。不同来源可能重叠，次数不得直接累加。原始材料保留完整记录，索引列出部分记录号。'}
 return $script:irNetResult
}
# Build one index per source to keep process and module correlation linear.
function Get-IRNetworkPivots($raw,$network) {
 $all=New-Object 'Collections.Generic.List[object]';$index=0
 $metadata=@{};$live=@{};$modules=@{};$memory=@{};$groups=@{};$byConfig=@{};$byReference=@{};$services=@{}
 foreach($f in $raw.Files){if($f.Path){$metadata[[string]$f.Path]=$f}}
 foreach($p in $raw.Processes){if($p.Path -and $p.StartUtc){$live[(@($p.Pid,$p.StartUtc,$p.Path) -join '|')]=$p}}
 foreach($item in $raw.Modules){
  if(!$item.Path -or $item.IdentityMatched -eq $false){continue}
  $id=[string]$item.Pid
  if(!$modules.ContainsKey($id)){$modules[$id]=New-Object 'Collections.Generic.List[object]'}
  $modules[$id].Add($item)
 }
 foreach($item in $raw.Memory){if($item.IdentityMatched -and $item.Hits.Count){$memory[(@($item.Pid,$item.StartUtc,$item.Path) -join '|')]=$item}}
 foreach($s in $raw.Persistence){
  if(!$s){continue}
  $key=@($s.Kind,$s.Location,$s.Name,$s.Command) -join [char]31
  $byConfig[$key]=$s
  if($s.Kind -eq 'Service' -and $s.Pid){$services[[string]$s.Pid]+=@($s)}
 }
 foreach($ref in IR-References $raw){
  if(!$ref.Path -or $ref.Kind -in @('Detection','ServiceEvent') -or (IR-SharedHost $ref.Path)){continue}
  $key=@($ref.Kind,$ref.Location,$ref.Name,$ref.Command) -join [char]31
  if($byConfig.ContainsKey($key)){$byReference[[string]$ref.Path]+=@($key)}
 }
 foreach($n in $network.Rows){
  if(!$n.Process -or !$n.ProcessStartUtc -or !$n.IdentityMatched){continue}
  $key=@($n.Pid,$n.ProcessStartUtc,$n.Process) -join '|'
  if(!$groups.ContainsKey($key)){$groups[$key]=New-Object 'Collections.Generic.List[object]'}
  $groups[$key].Add($n)
 }
 foreach($key in @($groups.Keys|Sort-Object)){
  $entries=$groups[$key].ToArray();$n=$entries[0];$current=$live[$key]
  $count=0;$alerts=@();$hits=@();$configs=@{};$hosted=@()
  if($current){
   foreach($item in $modules[[string]$n.Pid]){
    if(($item.ProcessPath -and $item.ProcessPath -ne $current.Path) -or ($item.StartUtc -and $item.StartUtc -ne $current.StartUtc)){continue}
    $count++;$f=$metadata[[string]$item.Path]
    if($f -and ($f.Signature -eq 'HashMismatch' -or ($f.Signature -in @('NotSigned','NotTrusted') -and ($f.HiddenParent -or $item.Path -notmatch '(?i)\\Windows\\')))){
     $alerts+=@{Path=$item.Path;Signature=$f.Signature;SHA256=$f.SHA256;HiddenParent=$f.HiddenParent}
    }
    foreach($cfg in $byReference[[string]$item.Path]){$configs[$cfg]=$byConfig[$cfg]}
   }
   foreach($cfg in $byReference[[string]$current.Path]){$configs[$cfg]=$byConfig[$cfg]}
   if($memory.ContainsKey($key)){$hits=@($memory[$key])}
   if($services.ContainsKey([string]$n.Pid)){$hosted=@($services[[string]$n.Pid])}
  }
  $index++;$all.Add([pscustomobject]@{Id=('N{0:d3}' -f $index);Pid=$n.Pid;Path=$n.Process;StartUtc=$n.ProcessStartUtc;CurrentIdentityMatched=[bool]$current;Command=if($current){$current.Command}else{''};Network=$entries;LoadedModuleCount=$count;ModuleCandidates=$alerts;MemoryEvidence=$hits;ConfigurationReferences=@($configs.Values);HostedServices=$hosted;Assessment='按观察期进程身份追查。网络条目及配置引用不自动认定恶意。没有当前同一实例时，不套用当前进程的模块或服务。'})
 }
 $all.ToArray()
}
