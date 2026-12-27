# Convert explicit observations to a stable timeline. Never link two rows by time alone.
function Complete-IRCase($c,$raw,$index) {
 $rows=New-Object 'Collections.Generic.List[object]';$seen=@{}
 function Record([string]$when,[string]$kind,[string]$what,[string]$obj,[string]$source,[string]$confidence){
  if(!$what -and !$obj){return}
  $key=$when+'|'+$kind+'|'+$what+'|'+$obj+'|'+$source
  if($seen.ContainsKey($key)){return};$seen[$key]=$true
  $ticks=[long]::MaxValue
  if($when){try{$ticks=([datetimeoffset]$when).UtcTicks}catch{$when=''}}
  $rows.Add([pscustomobject]@{TimeUtc=$when;Kind=$kind;Subject=$what;Object=$obj;Source=$source;Confidence=$confidence;Order=$ticks})
 }
 $allEvents=@($c.HistoryEvents)+@($c.LinkedEvents)
 $trace=$c.ExecutionTrace
 if($trace){
  Record $trace.Launch.TimeUtc '历史启动' $c.Target '' 'UserAssist' '历史记录'
  Record $trace.Deletion.TimeUtc '历史文件变动' $c.Target '记录显示当时被删除，操作者未知' 'USN' '路径已解析'
 }
 $matched=@{}
 foreach($gu in $c.ProcessGuids){
  foreach($evt in $index.ByGuid[[string]$gu]){
   if($evt.Id -in @(1,7,8,11,12,13,14,25)){$allEvents+=@($evt)}
  }
 }
 foreach($evt in @(Get-IRDistinct $allEvents 'HistoryEvents')){
  $d=$evt.Data;$src=IR-RecordKey $evt;$when=$evt.TimeUtc
  if($evt.Log -match 'Sysmon'){
   switch($evt.Id){
    1 {Record $when '进程创建' $d.ParentImage $d.Image $src '事件记录'}
    7 {if($d.ImageLoaded -eq $c.Target -or $d.SignatureStatus -eq 'Invalid'){Record $when '模块加载' $d.Image $d.ImageLoaded $src '历史加载'}}
    8 {Record $when '跨进程线程' $d.SourceImage $d.TargetImage $src '事件记录，意图待核验'}
    11 {Record $when '文件写入' $d.Image $d.TargetFilename $src '同实例事件'}
    {$_ -in 12,13,14} {Record $when '注册表变更' $d.Image $d.TargetObject $src '变更不等于驻留'}
    25 {Record $when '进程映像变化' $d.Image $d.Type $src '事件记录'}
   }
  }elseif($evt.Id -eq 4688 -and $evt.Log -eq 'Security'){
   Record $when '进程创建' $d.ParentProcessName $d.NewProcessName $src '创建审核'
  }elseif($evt.Id -in 7045,4697){
   Record $when '安装服务' $d.ServiceName ($d.ImagePath+$d.ServiceFileName) $src '历史配置'
  }else{Record $when '历史线索' $c.Target ('事件 '+$evt.Id) $src '事件记录'}
 }
 $written=@($c.WrittenFiles|Where-Object {$_})
 foreach($f in $written){$matched[[string]$f.Source]=$true}
 if(!$c.HistoricalOnly -and $c.Target -and !(IR-SharedHost $c.Target)){
  foreach($evt in $index.Writes[[string]$c.Target]){
   $src=$evt.Log+'#'+$evt.RecordId
   if($matched.ContainsKey($src)){continue}
   $written+=@([pscustomobject]@{Path=$evt.Data.TargetFilename;TimeUtc=$evt.TimeUtc;Source=$src;Identity=$evt.Data.ProcessGuid;Process=$evt.Data.Image;Relation='此路径曾被写入，不能单凭路径认定与当前文件内容相同'})
   Record $evt.TimeUtc '同路径写入' $evt.Data.Image $evt.Data.TargetFilename $src '内容连续性待核验'
  }
 }
 Set-IRValue $c 'WrittenFiles' $written
 foreach($p in $c.Processes){
  Record $p.StartUtc '观察到进程' $p.Path ('PID '+$p.Pid) '进程快照' '进程启动时间'
  $parent=$index.Live[[string]$p.ParentPid]
  if($parent -and $parent.Path -and $parent.StartUtc -and $p.StartUtc -and $parent.StartUtc -le $p.StartUtc){
   Record $p.StartUtc '父进程候选' $parent.Path $p.Path ('PPID '+$p.ParentPid) '快照关系，因果待核验'
  }
 }
 $loaded=$false
 foreach($m in $c.LoadedModules){
  if(!$m -or $m.Path -ne $c.Target -or $m.Path -eq $m.ProcessPath -or $m.IdentityMatched -eq $false){continue}
  $loaded=$true
  Record '' '观察到加载' $m.ProcessPath $m.Path ('模块快照 PID '+$m.Pid) '确切加载时刻未知'
 }
 foreach($s in $c.Persistence){
  $state=if($s.Enabled -eq $true){'启用'}elseif($s.Enabled -eq $false){'禁用'}else{'状态待核'}
  if($s.StartMode -eq 'Manual'){$state='按需启动'}
  Record '' '配置引用' ($s.Location+' ['+$s.Name+']') $s.Command $s.Kind ($state+'，不证明触发')
  if($s.Kind -eq 'Service'){
   foreach($evt in $index.Services[[string]$s.Name]){
    Record $evt.TimeUtc '同名服务安装' $s.Name ($evt.Data.ImagePath+$evt.Data.ServiceFileName) (IR-RecordKey $evt) '核对历史与当前路径'
   }
  }
 }
 foreach($n in $c.NetworkEvidence){
  if(!$n.Value){continue}
  $when=if($n.FirstUtc){$n.FirstUtc}else{$n.TimeUtc}
  $label=if($n.State -eq 'DnsFailed'){'DNS 查询失败'}elseif($n.State -eq 'DnsResolved'){'DNS 解析完成'}elseif($n.State -eq 'Established'){'TCP 已建立'}else{[string]$n.Kind}
  $confidence=if($n.IdentityMatched -eq $true -or $n.ProcessGuid){'进程实例已关联'}elseif($n.Identity){[string]$n.Identity}else{'地址线索'}
  Record $when $label $n.Process $n.Value $n.Source $confidence
 }
 $active=@($c.Persistence|Where-Object {$_.Enabled -eq $true -and $_.StartMode -ne 'Manual' -and $_.Kind -ne 'User COM'})
 $established=@($c.NetworkEvidence|Where-Object {($_.IdentityMatched -eq $true -or $_.ProcessGuid) -and $_.Direction -ne 'Inbound' -and $_.State -in @('Established','SocketConnectCompleted','SysmonConnection')})
 if($c.RuntimeCase -and $active.Count -and $loaded -and $established.Count){
  $c.Severity='高'
  $c.Trigger+=@('关联到实际加载、启用的启动引用及同链连接记录，通信性质待核验')
 }
 if($c.RuntimeCase -and $active.Count -and $loaded -and @($c.Files|Where-Object {$_.Path -eq $c.Target -and $_.HiddenParent -and $_.Signature -in @('NotSigned','NotTrusted','HashMismatch')}).Count){
  $c.Severity='高'
  $c.Trigger+=@('启用的配置关联宿主，实际加载的未验证模块位于隐藏目录')
 }
 $order=@($rows.ToArray()|Sort-Object Order,Kind,Source,Subject,Object|Select-Object TimeUtc,Kind,Subject,Object,Source,Confidence)
 Set-IRValue $c 'Timeline' $order
}
function Get-IRChainSummary($plan) {
 foreach($c in $plan.Cases){
  [pscustomobject]@{Id=$c.Id;Target=$c.Target;Severity=$c.Severity;HistoricalOnly=$c.HistoricalOnly;EvidenceIds=$c.EvidenceIds;ProcessGuids=$c.ProcessGuids;Trigger=$c.Trigger;Timeline=$c.Timeline;WrittenFiles=$c.WrittenFiles;RegistryWrites=$c.RegistryWrites;Persistence=$c.Persistence;NetworkEvidence=$c.NetworkEvidence;MissingEvidence=$c.MissingEvidence}
 }
}
