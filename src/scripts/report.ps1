param([object]$RawEvidence,[object]$Analysis,[string]$Output,[int]$Hours=72,[object]$Plan,[object]$Network)
$ErrorActionPreference='Stop'
$utf8=New-Object Text.UTF8Encoding($true)
$raw=$RawEvidence
$a=$Analysis
function SaveText($name,$body){[IO.File]::WriteAllText((Join-Path $Output $name),[string]$body,$utf8)}
function ReadOutput($name){
 $path=Join-Path $Output $name
 if([IO.File]::Exists($path)){[IO.File]::ReadAllText($path)|ConvertFrom-Json}
}
if(!$Plan){$Plan=ReadOutput 'response-plan.json'}
if(!$Plan){throw '未取得对象核验计划，无法生成报告。'}
if(!$Network){$Network=ReadOutput 'network-evidence.json'}
function E($v){[Net.WebUtility]::HtmlEncode([string]$v)}
function Short($v,$limit=180){
 $t=([string]$v -replace '\s+',' ').Trim()
 if($t.Length -gt $limit){$t.Substring(0,$limit)+'…'}else{$t}
}
function T($v){
 if(!$v){return ''}
 try{
  $dt=if($v -is [datetime] -or $v -is [datetimeoffset]){[datetimeoffset]$v}else{[datetimeoffset]::Parse([string]$v,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)}
  $dt.ToOffset([timespan]::FromHours(8)).ToString('yyyy-MM-dd HH:mm:ss.fff')
 }catch{[string]$v}
}
function Row($key,$value){
 if([string]$value){'<div class="row"><dt>'+(E $key)+'</dt><dd>'+(E $value)+'</dd></div>'}
}
function Fold($title,$body){if($body){'<details><summary>'+(E $title)+'</summary>'+$body+'</details>'}}
function Box($title,$body){if($body){'<section><h3>'+(E $title)+'</h3>'+$body+'</section>'}}
function CompactList($values,$limit=3,$empty='未取得对应记录'){
 $list=@($values|Where-Object {$_}|Select-Object -Unique)
 if(!$list.Count){return $empty}
 $suffix=if($list.Count -gt $limit){'  … 共 '+$list.Count+' 项，见详情'}else{''}
 (@($list|Select-Object -First $limit) -join [Environment]::NewLine)+$suffix
}
# Primary collection status is independent of the risk assigned to a finding.
$critical=New-Object 'Collections.Generic.List[string]'
$limits=New-Object 'Collections.Generic.List[object]'
$dedup=@{}
function Limit($area,$fact,$impact,[bool]$material=$true){
 if($material -and !$critical.Contains($area)){$critical.Add($area)}
 $key=$area+'|'+$fact
 if(!$dedup.ContainsKey($key)){
  $dedup[$key]=$true
  $limits.Add([pscustomobject]@{Area=$area;Fact=$fact;Impact=$impact;Material=$material})
 }
}
$stages=@{}
$localFailures=@{}
$optional=@('Sysmon日志','Sysmon网络日志','Sysmon文件与注册表','Sysmon模块')
foreach($entry in $a.Coverage){
 if(!$entry.Module){continue}
 $name=[string]$entry.Module
 $stages[$name]=$entry
 if($entry.Status -eq '成功'){continue}
 $detail=Short $entry.Detail 240
 if($entry.Status -in @('不可用/不完整','失败','部分完成','未完成','部分成功','超时','不可用','未采集','不完整','截断','Failed','Partial')){
  Limit $name $detail '该项未完整采集，相关结论受限。' ($name -notin $optional)
  continue
 }
 if($name -match '^(模块(?:身份|快照)? PID|注册表|服务注册表|任务索引|目录 |深度目录 |脚本读取 |相邻DLL |静态内容 |PE导入表 )'){
  $group=$matches[1].Trim()
  if($group -like '模块*'){$group='模块身份或快照'}
  $localFailures[$group]=1+[int]$localFailures[$group]
 }elseif($name -in @('内存预算','主映像内存比较预算','自动追查预算','运行态验证预算','关键验证预算','历史命令行','调试权限','用户COM范围','静态网络提取','自动追查目标')){
  Limit $name $detail '存在未检查对象，不能对其下结论。'
 }elseif($name -eq '关键对象验证' -and $detail -match '目标=(\d+)，完成=(\d+)'){
  Limit $name $detail '统计包含启动目标和实际加载模块。' ([int]$matches[1] -gt [int]$matches[2])
 }elseif($name -eq '深度文件范围' -and $detail -match '剩余目录=(\d+)'){
  Limit $name $detail '有限目录与文件头抽查，未覆盖全盘。' ([int]$matches[1] -gt 0)
 }elseif($name -in @('文件搜索预算','自动追查范围','深度文件范围','内存检查范围','运行态验证范围')){
  Limit $name $detail '以原始材料记录的范围为准。' $false
 }elseif($name -eq '网络观察' -and $detail -match '失败|未能|未启动|未采集|达到.{0,10}上限'){
  Limit '网络观察' $detail '网络观察可能遗漏部分活动。'
 }elseif($detail -match '达到.{0,12}上限|超时|未扫描完|未检查完|已截断'){
  Limit $name $detail '超出采集范围的记录未进入分析。'
 }
}
foreach($key in @($localFailures.Keys|Sort-Object)){
 Limit ($key+'读取受限') ($localFailures[$key].ToString()+' 项未完成。') '原始对象和原因见 analysis.json 的 Coverage。'
}
$required=@('进程','实时网络与进程身份观察','加载模块','进程内存','服务','注册表持久化','计划任务','启动目录','WMI永久订阅','启动目标与全部已加载模块验证','深度文件与网络线索','运行实例与外联追查')
foreach($name in $required){
 if(!$stages[$name]){Limit $name '缺少核心检查状态。' '无法核实本次是否采集。'}
 elseif($stages[$name].Status -ne '成功' -and !$critical.Contains($name)){Limit $name $stages[$name].Status '核心检查未完成。'}
}
foreach($name in @('Sysmon日志','Security日志')){
 if(!$stages[$name] -or ($stages[$name].Status -eq '成功' -and !$stages[$name].Count)){
  Limit $name '未取得该项历史事件或采集状态。' '当前证据不足以重建该日志涵盖的历史行为。' $false
 }
}
if(!$raw.Host.Admin){Limit '管理员权限' '未确认管理员权限。' '部分进程、配置和日志可能不可读。'}
$processes=@($raw.Processes|Where-Object {$_})
$memory=@($raw.Memory|Where-Object {$_ -and $_.Pid -notin @(0,4)})
if(!$processes.Count){Limit '进程列表' '没有进程记录。' '无法确认运行状态。'}
$absent=@($processes|Where-Object {!$_.Path -and $_.Pid -notin @(0,4)}).Count
if($absent){Limit '进程路径' ("$absent 个进程缺少路径。") '无法按路径核验对应文件。'}
$checked=@{}
$incomplete=0
foreach($m in $memory){
 $checked[[string]$m.Pid]=$m
 if(!$m.Opened -or !$m.Complete -or !$m.IdentityMatched -or $m.ReadFailures -or $m.ThreadFailures){$incomplete++}
}
$eligible=0
$skipped=0
foreach($p in $processes){
 if($p.Pid -le 4 -or ($p.Path -and $p.Path -eq $raw.Host.CollectorPath)){continue}
 $eligible++
 $m=$checked[[string]$p.Pid]
 if(!$m -or ($p.Path -and $m.Path -and $p.Path -ne $m.Path) -or ($p.StartUtc -and $m.StartUtc -and $p.StartUtc -ne $m.StartUtc)){$skipped++}
}
Limit '内存覆盖' ("应查 $eligible 个进程，$skipped 个缺少匹配记录，$incomplete 条检查未完成。") '不保存内存转储，无法排除未读区域中的异常。' ($skipped -gt 0 -or $incomplete -gt 0 -or !$memory.Count)
$fileCount=0
$unsignedCount=0
$noHash=0
foreach($file in $a.Files){
 if(!$file){continue}
 $fileCount++
 if(!$file.SHA256){$noHash++}
 if((!$file.Signature -or $file.Signature -in @('未知','未检查','证据未提供','UnknownError')) -and $file.Path -match '\.(exe|dll|sys|ps1|msi|ocx|cpl|drv|pyd|scr|com)$'){$unsignedCount++}
}
if($unsignedCount -or $noHash -or !$fileCount){
 Limit '文件校验' ("$fileCount 个候选文件，$noHash 个缺少哈希，$unsignedCount 个目标未完成签名检查。") '未取得签名结果不能视为未签名。'
}
$obs=$Network.Observation
$channels=[ordered]@{DnsStatus='DNS 查询';SocketStatus='套接字';TcpStatus='TCP 采样';ProcessStatus='进程身份'}
$channelText=@()
$partial=$false
foreach($key in $channels.Keys){
 $value=$obs.$key
 if(!$value){continue}
 $channelText+=($channels[$key]+' '+$value)
 if($value -eq '旧版未单列'){
  Limit ($channels[$key]+'观察') $value '旧证据未说明该通道的完成情况。' $false
 }elseif($value -ne '完成'){
  Limit ($channels[$key]+'观察') $value '观察窗口内的活动可能未记录。'
  $partial=$true
 }
}
if(!$partial -and $obs.TraceStatus -ne '完成'){Limit '实时网络观察' ('状态 '+$obs.TraceStatus) '没有完整的网络观察记录。'}
if(!$channelText.Count){
 foreach($note in $obs.Notes){if($note -match '失败|未能|未启动|未采集|上限'){Limit '网络观察' (Short $note) '部分网络通道采集受限。'}}
}
$criticalList=$critical.ToArray()
$complete=$critical.Count -eq 0
$coverageLabel=if($complete){'核心检查完成'}else{'检查不完整'}
$history=@($Plan.Cases|Where-Object {$_.ContextOnly})
$cases=@($Plan.Cases|Where-Object {$_ -and !$_.ContextOnly}|Sort-Object @{e={if($_.Severity -eq '高'){0}else{1}}},@{e={if($_.HistoricalOnly){1}else{0}}},@{e={$_.EvidenceRank};Descending=$true},Id)
$severe=@($cases|Where-Object Severity -eq '高').Count
$diagnostics=@($Plan.Diagnostics|Where-Object {$_})
$pending=@($diagnostics|Where-Object Title -eq '历史检测处置状态待确认').Count
$risk=if($severe){'red'}elseif($cases.Count -or $pending -or $history.Count){'yellow'}else{'none'}
$level=if($risk -ne 'none'){$risk}elseif(!$complete){'yellow'}else{'green'}
$label=if($severe){'严重风险'}elseif($cases.Count){'异常待核查'}elseif($risk -eq 'yellow'){'历史线索待核查'}elseif(!$complete){'检查不完整'}else{'未见明确异常'}
$color=@{red='#aa302d';yellow='#8a570d';green='#116650'}[$level]
$summary=if($cases.Count){$coverageLabel+'，先核对 '+$cases[0].Id+' 的证据。'}elseif($risk -eq 'yellow'){'请核对历史记录与现状。'}elseif(!$complete){'尚有 '+$critical.Count+' 类检查缺口。'}else{'仅限本次采集范围。'}
$title=$label+' · '+$cases.Count+' 组对象'
$next=New-Object 'Collections.Generic.List[object]'
if($cases.Count){$next.Add([pscustomobject]@{Title='核验异常对象';Text='先保全关联文件、配置与日志，核对进程身份和业务用途。处置前确认恶意性及影响范围。'})}
if($pending -or $history.Count){$next.Add([pscustomobject]@{Title='复核历史记录';Text='对照历史告警、处置状态与当前活动，区分遗留记录和在运行的实例。'})}
if(!$complete){$next.Add([pscustomobject]@{Title='补充证据';Text='先核对检查缺口。检查权限、采集预算与日志可用性，再对缺失项复查。'})}
if(!$next.Count){$next.Add([pscustomobject]@{Title='保留记录';Text='本次检查未定位明确异常。症状持续时，扩大回溯范围并核对其他日志。'})}

# These views consume one case model. Host data is always encoded, including commands.
$brand=''
if('YingJiRuntime.Collector' -as [type]){
 $stream=[YingJiRuntime.Collector].Assembly.GetManifestResourceStream('brand-on-light.png')
 if($stream){
  $buffer=New-Object IO.MemoryStream
  try{$stream.CopyTo($buffer);$brand='<img width="41" height="41" alt="问渠安全实验室" src="data:image/png;base64,'+[Convert]::ToBase64String($buffer.ToArray())+'">'}
  finally{$stream.Dispose();$buffer.Dispose()}
 }
}
$stamp=T $raw.Host.TimeUtc
$mode=if($raw.Host.Mode -match '合成|synthetic'){'合成回放 · 非现场结果'}elseif(!$Plan.Live){'离线回放'}else{'现场采集'}
$style=@'
*{box-sizing:border-box}body{margin:0;background:#f1f5f6;color:#1c3543;font:15px/1.65 "Segoe UI","Microsoft YaHei",sans-serif;overflow-wrap:anywhere}main{max-width:1040px;margin:auto;padding:22px 32px 44px}header,.brand,.meta,nav,.cap,.stats,.verdict,.inline{display:flex;align-items:center;flex-wrap:wrap;gap:6px 16px}header,.cap,.verdict{justify-content:space-between}header{padding:0 0 16px}.brand{gap:10px;font-weight:650}.brand small{display:block;letter-spacing:.08em;font-size:11px}.meta{font-size:13px;gap:4px 14px}.paper{background:#fff;padding:25px 32px;border-radius:16px;border:1px solid #d8e5e9}h1,h2,h3,h4,p,dl,ul,ol{margin:0}h1{font-size:26px;line-height:1.3}h2{font-size:20px;margin:24px 0 12px}h3{font-size:16px;margin:13px 0 6px}p{margin:6px 0}a{color:#086966;text-underline-offset:3px}a:focus-visible,summary:focus-visible{outline:3px solid #2f9985;outline-offset:3px}nav{padding:13px 0;margin:4px 0 19px;border-bottom:1px solid #dce6e8;font-size:14px;gap:7px 22px}nav a{text-decoration:none}nav a:hover{text-decoration:underline}.meta,small,.minor,footer{color:#526d7a}.minor,footer,small{font-size:13px}.red{--signal:#aa302d;--tint:#fff3f1}.yellow{--signal:#8a570d;--tint:#fff8e8}.green{--signal:#116650;--tint:#edf8f4}.verdict{padding:16px 22px;border-left:4px solid var(--signal);border-radius:7px;background:var(--tint);margin-bottom:13px}.verdict b{font-size:24px;color:var(--signal)}.stats{gap:12px 28px}.stats div{font-size:13px}.stats strong{display:block;font-size:21px;font-variant-numeric:tabular-nums}.pill,.num{display:inline-block;padding:2px 8px;font-size:13px;font-weight:600;border-radius:5px}.pill{color:var(--signal);background:var(--tint)}.num{color:#14655d;background:#e8f5f1}.card{border:1px solid #d7e2e7;border-radius:10px;margin:12px 0;padding:14px 18px}.card h3{margin:0;display:inline;font-size:17px}.inline{gap:6px 9px}.target{font-size:16px;color:#163e54;font-weight:650;margin:7px 0}.focus{background:#f2f7f8;padding:12px 16px;border-radius:6px;margin:9px 0}.row{display:grid;grid-template-columns:132px minmax(0,1fr);gap:4px 14px;padding:5px 0}.row+.row{border-top:1px solid #edf1f2}dt{color:#536d7b}dd{margin:0;white-space:pre-wrap}section{margin:12px 0}article{scroll-margin-top:15px}.item{border-left:2px solid #bad6d4;padding:1px 0 1px 14px;margin:10px 0}details{border-top:1px solid #e3ebed;padding:9px 0;margin:4px 0}summary{cursor:pointer;color:#155b63;font-weight:600}details[open]>summary{margin-bottom:8px}details.card{padding:13px 17px;margin:10px 0}.event{position:relative;border-left:2px solid #bfdcd7;padding:0 0 13px 16px;margin-left:6px}.event:before{position:absolute;content:"";left:-5px;top:.55em;background:#1b7d72;width:8px;height:8px;border-radius:50%}.event:last-child{padding-bottom:2px}.event b{margin-right:10px}pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:12px 15px;background:#eff4f6;border-radius:5px;font:13px/1.6 Consolas,monospace}ul{padding-left:1.35em}li{margin:5px 0}footer{margin-top:23px;padding-top:12px;border-top:1px solid #dce6e8}footer a{margin-right:13px}a.action{display:inline-block;font-weight:600;margin-top:9px}summary span{margin-right:7px}summary small{font-weight:400}summary small.path{display:block;margin-top:4px;padding-left:1.2em}
@media(max-width:680px){main{padding:12px}.paper{padding:15px}.card,details.card{padding:12px}.row{grid-template-columns:1fr;gap:0}dt{font-size:13px}.stats{gap:15px}.verdict{padding:12px}h1{font-size:23px}.target{font-size:15px}header{gap:10px}}
@media print{body{background:white;font-size:10pt}main,.paper{padding:0;border:0;max-width:none}nav{display:none}.card,.item,.row,.event{break-inside:avoid}.verdict,.pill{-webkit-print-color-adjust:exact;print-color-adjust:exact}a{text-decoration:none}}
'@
$menu='<nav><a href="report.html">排查概要</a><a href="findings-detail.html">全部对象</a><a href="response-plan.html">攻击链与核验</a><a href="network-evidence.html">网络证据</a><a href="persistence-pivots.html">驻留追查</a></nav>'
$footer='<footer><p>证据文件　<a href="evidence.json">采集证据</a><a href="analysis.json">分析发现</a><a href="chains.json">关联链路</a><a href="response-plan.json">核验计划</a><a href="manifest.json">校验清单</a><a href="report.md">文字简报</a></p><span>时间按 UTC+8 显示，事件原文保留原始时区。报告含敏感现场数据，请妥善保管。</span></footer>'
function Page($file,$heading,$body){
 $page='<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; img-src data:; style-src ''unsafe-inline''; base-uri ''none''; form-action ''none''"><title>'+(E $heading)+' · '+(E $raw.Host.Computer)+'</title><style>'+$style+'</style></head><body><main><header><div class="brand">'+$brand+'<div>问渠安全实验室<small>应急轻 2.0　/　WINDOWS</small></div></div><div class="meta"><b>'+(E $mode)+'</b><span>'+(E $raw.Host.Computer)+'</span><span>'+(E $stamp)+' UTC+8</span></div></header><div class="paper"><h1>'+(E $heading)+'</h1>'+$menu+$body+$footer+'</div></main></body></html>'
 SaveText $file $page
}
function ConfigName($s){
 $kind=switch($s.Kind){'Task'{'任务'}'Service'{'服务'}'Driver'{'驱动'}'Run/RunOnce'{'注册表启动项'}'Startup'{'启动目录'}'ServiceDll'{'服务 DLL'}default{[string]$s.Kind}}
 $state=if($s.Enabled -eq $false){'已禁用'}elseif($s.StartMode -eq 'Manual'){'按需启动'}elseif($s.Enabled -eq $true){'已启用'}else{'启用状态未知'}
 $loc=[string]$s.Location
 if($s.Name -and $s.Kind -ne 'Task'){$loc+=' ['+$s.Name+']'}
 "$kind · $state · $loc"
}
function ConfigDetail($s){
 '<dl class="item">'+(Row '配置位置' (ConfigName $s))+(Row '执行目标' $s.Path)+(Row '命令或值' $s.Command)+(Row '配置账号' $s.Principal)+(Row '启动类型' $s.StartMode)+(Row '触发条件' ($s.Triggers -join '，'))+(Row '运行级别' $s.RunLevel)+(Row '当前状态' $s.State)+(Row '任务文件' $s.TaskFile)+(Row '任务索引' $s.RegistryTree)+(Row '任务对象' $s.RegistryTask)+(Row '补充记录' $s.Extra)+'</dl>'
}
function NetTitle($n){
 $kind=switch($n.State){
  'DnsFailed'{'DNS 查询失败'}'DnsResolved'{'DNS 已解析'}'DnsQuery'{'DNS 查询'}'DnsCache'{'DNS 缓存'}
  'Established'{'TCP 已建立'}'SocketConnectAttempt'{'套接字连接尝试'}'SocketConnectCompleted'{'套接字连接完成'}
  'SocketConnectFailed'{'套接字连接失败'}'SocketSendTo'{'定向发送'}'WfpAllowed'{'策略允许'}'WfpBlocked'{'策略阻止'}
  'Static'{'静态地址'}default{[string]$n.Kind}
 }
 $seen=if($n.Count -gt 1){' × '+$n.Count}else{''}
 $proc=if($n.Process){' · '+([string]$n.Process -split '\\')[-1]}else{''}
 $kind+' · '+$n.Value+$seen+$proc
}
function NetDetail($n){
 $first=if($n.FirstUtc){T $n.FirstUtc}else{T $n.TimeUtc}
 $period=if($n.LastUtc -and $n.LastUtc -ne $n.FirstUtc){$first+' 至 '+(T $n.LastUtc)}else{$first}
 $note=if($n.Assessment){$n.Assessment}else{$n.Detail}
 '<dl class="item">'+(Row '活动与目标' (NetTitle $n))+(Row '进程路径' $n.Process)+(Row 'PID' $n.Pid)+(Row '身份依据' $n.Identity)+(Row '进程 GUID' $n.ProcessGuid)+(Row '进程启动' (T $n.ProcessStartUtc))+(Row '时间范围' $period)+(Row '记录次数' $n.Count)+(Row '来源' $n.Source)+(Row '判读' $note)+'</dl>'
}
function EventTrail($c){
 $events=@($c.Timeline|Where-Object {$_.Kind})
 if(!$events.Count){return '<p class="minor">未取得可排序的关联事件，请按下面的对象证据逐项核验。</p>'}
 $rows=foreach($event in $events|Select-Object -First 100){
  $flow=@($event.Subject,$event.Object|Where-Object {$_}) -join ' → '
  $sourceText=@($event.Source,$event.Confidence|Where-Object {$_}) -join ' · '
  '<div class="event"><b>'+(E $event.Kind)+'</b><small>'+(E (T $event.TimeUtc))+'</small><div>'+(E $flow)+'</div><small>'+(E $sourceText)+'</small></div>'
 }
 if($events.Count -gt 100){$rows+='<p>仅列前 100 项，剩余事件见 response-plan.json。</p>'}
 $rows -join ''
}
$factsById=@{}
foreach($f in $a.Findings){if($f.Id){$factsById[[string]$f.Id]=$f}}
function CaseType($c){
 if($c.HistoricalOnly -or $c.ContextOnly){return '历史线索'}
 if(@($c.Processes|Where-Object {$_.Pid}).Count){return '进程快照'}
 if($c.Persistence){return '配置线索'}
 return '待核查'
}
function CaseFacts($c){
 $items=foreach($id in $c.EvidenceIds){
  $f=$factsById[$id]
  if($f){'<dl class="item">'+(Row $id $f.Title)+(Row '来源' $f.Source)+(Row '对象' $f.Target)+(Row '记录' $f.Evidence)+'</dl>'}
 }
 $proof=foreach($p in $c.Proof){if($p){'<li>'+(E $p)+'</li>'}}
 if($proof){$items=@($items)+@('<ul>'+($proof -join '')+'</ul>')}
 $events=foreach($evt in $c.HistoryEvents|Select-Object -First 25){
  if($evt){'<div class="item"><b>'+(E ($evt.Log+' #'+$evt.RecordId+' · ID '+$evt.Id+' · '+(T $evt.TimeUtc)))+'</b><pre>'+(E (ConvertTo-Json -InputObject $evt.Data -Depth 7))+'</pre></div>'}
 }
 Fold '原始依据和历史记录（事件摘录最多 25 条）' (($items -join '')+($events -join ''))
}
function DetailsForCase($c){
 $body=New-Object Text.StringBuilder
 $null=$body.Append('<dl>'+(Row '调查对象' $c.Target)+(Row '状态' $c.State)+(Row '触发依据' ($c.Trigger -join [Environment]::NewLine))+(Row '发现编号' ($c.EvidenceIds -join '、'))+'</dl>')
 $null=$body.Append((Box '攻击链证据' (EventTrail $c)))
 $rows=foreach($p in $c.Processes){
  if(!$p){continue}
  '<dl class="item">'+(Row ('PID '+$p.Pid) $p.Path)+(Row '进程启动' (T $p.StartUtc))+(Row '运行账号' $p.Owner)+(Row '命令行' $p.Command)+(Row '父进程线索' $p.Parent)+(Row '父 PID' $p.ParentPid)+'</dl>'
 }
 $null=$body.Append((Box '进程实例' ($rows -join '')))
 $rows=foreach($write in $c.WrittenFiles|Select-Object -First 80){
  '<dl class="item">'+(Row '写入位置' $write.Path)+(Row '进程' $write.Process)+(Row '时间' (T $write.TimeUtc))+(Row '来源' $write.Source)+(Row '关联说明' $write.Relation)+'</dl>'
 }
 if(!$rows){$rows='<p class="minor">未取得直接写入记录，文件路径和加载关系不能确定投放者。</p>'}
 $null=$body.Append((Box '落地文件与写入记录' ($rows -join '')))
 $rows=foreach($file in $c.Files|Where-Object {$_.Path}|Select-Object -First 50){
  $role=@()
  if($file.Path -in $c.WrittenFiles.Path){$role+='有写入记录'}
  if($file.Path -in $c.Processes.Path){$role+='进程映像'}
  if($file.Path -in $c.LoadedModules.Path -and $file.Path -notin $c.Processes.Path){$role+='已加载模块'}
  if($file.Path -in $c.Persistence.Path){$role+='配置引用'}
  if(!$role.Count){$role+='关联文件'}
  $present=if($file.Exists -eq $true){'已读取'}elseif($file.Exists -eq $false){'不存在或不可读'}else{'状态未知'}
  '<dl class="item">'+(Row ($role -join ' / ') $file.Path)+(Row '采集状态' $present)+(Row '签名' $file.Signature)+(Row '签名主体' $file.Signer)+(Row 'SHA-256' $file.SHA256)+(Row '创建时间' (T $file.CreatedUtc))+(Row '修改时间' (T $file.ModifiedUtc))+(Row '来源标记' $file.ZoneIdentifier)+(Row '备注' $file.Error)+'</dl>'
 }
 $null=$body.Append((Fold '文件身份与签名' ($rows -join '')))
 $rows=foreach($s in $c.Persistence){if($s){ConfigDetail $s}}
 if(!$rows){$rows='<p class="minor">未定位直接关联的启动配置。</p>'}
 $null=$body.Append((Box '权限维持与配置引用' ($rows -join '')))
 $rows=foreach($reg in $c.RegistryWrites|Select-Object -First 80){
  '<dl class="item">'+(Row '位置' $reg.Location)+(Row '内容' $reg.Value)+(Row '进程' $reg.Process)+(Row '时间' (T $reg.TimeUtc))+(Row '来源' $reg.Source)+'</dl>'
 }
 $null=$body.Append((Fold '历史注册表操作，需核实是否用于驻留' ($rows -join '')))
 $rows=foreach($n in $c.NetworkEvidence|Where-Object {$_.Value}|Select-Object -First 80){NetDetail $n}
 if(!$rows){$rows='<p class="minor">未取得直接关联的网络记录。</p>'}
 $null=$body.Append((Box '网络活动与归属' ($rows -join '')))
 $arr=@($c.MemoryEvidence)+@($c.Memory)|Where-Object {$_}
 if($arr){$null=$body.Append((Fold '内存核验记录' ('<pre>'+(E (ConvertTo-Json -InputObject $arr -Depth 7))+'</pre>')))}
 if($c.ExecutionTrace){$null=$body.Append((Fold '启动轨迹与文件变更' ('<pre>'+(E (ConvertTo-Json -InputObject $c.ExecutionTrace -Depth 7))+'</pre>')))}
 $null=$body.Append((CaseFacts $c))
 $rows=foreach($v in $c.Verification){
  if($v){Fold $v.Question ('<pre><code>'+(E $v.Command)+'</code></pre><p>'+(E $v.Expected)+'</p>')}
 }
 if(!$rows){$rows='<p class="minor">没有专用核验命令，请对照上面的证据来源核实。</p>'}
 $null=$body.Append((Box '人工核验步骤' ($rows -join '')))
 $rows=foreach($o in $c.ManualObjects|Select-Object -First 80){
  if($o){'<dl class="item">'+(Row $o.Type $o.Location)+(Row '名称' $o.Name)+(Row '处置条件' $o.Decision)+'</dl>'}
 }
 $null=$body.Append((Fold '待人工确认的对象' ($rows -join '')))
 $null=$body.Append('<dl class="focus">'+(Row '仍需补证' ($c.MissingEvidence -join [Environment]::NewLine))+(Row '核查建议' $c.Containment)+(Row '复查标准' $c.ExitCriteria)+'</dl>')
 if($c.WrittenFiles.Count -gt 80 -or $c.Files.Count -gt 50 -or $c.RegistryWrites.Count -gt 80 -or $c.NetworkEvidence.Count -gt 80 -or $c.ManualObjects.Count -gt 80){$null=$body.Append('<p class="minor">部分长列表仅展示摘录，完整内容见 response-plan.json。</p>')}
 $body.ToString()
}

$homePage=New-Object Text.StringBuilder
$index=New-Object Text.StringBuilder
$deep=New-Object Text.StringBuilder
$md=New-Object Text.StringBuilder
$view=New-Object 'Collections.Generic.List[object]'
$configCount=@($cases.Persistence|Where-Object {$_}|ForEach-Object {$_.Kind+'|'+$_.Location+'|'+$_.Name}|Sort-Object -Unique).Count
$netCount=@($cases.NetworkEvidence|Where-Object Value|ForEach-Object {$_.Value}|Sort-Object -Unique).Count
$writeCount=@($cases.WrittenFiles|Where-Object Path|ForEach-Object {$_.Path}|Sort-Object -Unique).Count
$nRows=@($Network.Rows|Where-Object {$_})
$badge=if($complete){'核心检查完成'}else{$critical.Count.ToString()+' 类检查缺口'}
$verdict='<div class="verdict '+$level+'"><div><b>'+$label+'</b><div>'+$cases.Count+' 组调查对象 · '+$severe+' 组高风险</div></div><div class="stats"><div><strong>'+$writeCount+'</strong>文件写入路径</div><div><strong>'+$configCount+'</strong>关联配置</div><div><strong>'+$netCount+'</strong>地址线索</div></div></div>'
$gapSummary=if($complete){'请结合历史日志的可用范围解读。'}else{CompactList $criticalList 4}
$null=$homePage.Append($verdict+'<div class="minor"><a href="#scope">'+$badge+'</a>　'+(E $gapSummary)+'</div>')
$null=$md.AppendLine('# 应急轻 2.0 · 排查简报').AppendLine().AppendLine(((E $raw.Host.Computer)+' · '+(E $stamp)+' UTC+8 · '+$mode)).AppendLine().AppendLine(('**'+$title+'**　'+$badge)).AppendLine()
if(!$cases.Count){
 $empty='<p class="focus">未定位到可直接核验的异常对象。'+(E $summary)+'</p>'
 $null=$homePage.Append($empty)
 $null=$index.Append($empty)
 $null=$deep.Append($empty)
}else{
 $null=$homePage.Append('<h2>优先调查</h2>')
 $null=$deep.Append('<p class="minor">每条关系标明线索来源。时间相邻本身不能证明因果，DNS 查询与连接记录需分别核对。</p>')
}
$i=0
foreach($c in @($cases)+@($history)){
 if($c.Id -notmatch '^C[0-9]+$'){throw '调查对象编号格式不正确。'}
 $i++
 $kind=CaseType $c
 $class=if($c.Severity -eq '高'){'red'}else{'yellow'}
 $tag=if($c.Severity -eq '高'){'高风险'}else{'待核查'}
 if($c.ContextOnly){$tag='仅供参考';$class='yellow'}
 $path=if($c.Target){$c.Target}else{'目标未确定'}
 $trigger=Short (($c.Trigger -join '；') -replace '。；','。') 155
 $heading='<span class="num">'+$c.Id+'</span><span class="pill '+$class+'">'+$tag+'</span><b>'+(E $c.Kind)+'</b>　<small>'+$kind+'</small>'
 $config=CompactList @($c.Persistence|Where-Object {$_}|ForEach-Object {ConfigName $_}) 3 '未取得现存配置的关联证据'
 $configCommands=CompactList @($c.Persistence|Where-Object {$_.Command -and ([string]$_.Command).Trim().Trim('"') -ne $path}|Select-Object -First 3|ForEach-Object {Short $_.Command 160}) 2 ''
 $changes=CompactList $c.RegistryWrites.Location 2 ''
 $writes=CompactList @($c.WrittenFiles|Where-Object {$_.Path}|ForEach-Object {
  if($_.Process){(([string]$_.Process -split '\\')[-1])+' → '+$_.Path}else{$_.Path}
 }) 3 '未取得直接写入记录'
 $launch=CompactList @($c.Timeline|Where-Object {$_.Kind -eq '进程创建' -and $_.Subject -and $_.Object}|Select-Object -First 3|ForEach-Object {([string]$_.Subject -split '\\')[-1]+' → '+([string]$_.Object -split '\\')[-1]}) 2 ''
 $addresses=CompactList @($c.NetworkEvidence|Where-Object Value|Select-Object -First 80|ForEach-Object {NetTitle $_}) 3 '未取得关联地址'
 $proc=CompactList @($c.Processes|Where-Object {$_.Pid}|ForEach-Object {'PID '+$_.Pid+' · '+$_.Path}) 3 ''
 $core='<p class="target">'+(E $path)+'</p><dl>'+(Row '调查依据' $trigger)+(Row '历史进程创建' $launch)+(Row '关联进程' $proc)+(Row '落地写入' $writes)+(Row '权限维持线索' $config)+(Row '配置命令' $configCommands)+(Row '历史注册表变更' $changes)+(Row '网络活动' $addresses)+'</dl>'
 $core+='<a class="action" href="response-plan.html#'+$c.Id+'">查看攻击链、原始依据与核验步骤 →</a>'
 $compact='<details class="card"><summary>'+$heading+'<small class="path">'+(E $path)+'</small></summary>'+$core+'</details>'
 $null=$index.Append($compact)
 $null=$deep.Append('<article class="card" id="'+$c.Id+'"><div class="inline">'+$heading+'</div>'+(DetailsForCase $c)+'</article>')
 if($c.ContextOnly){continue}
 if($i -le 8){
  if($i -eq 1){$null=$homePage.Append('<article class="card"><div class="inline">'+$heading+'</div>'+$core+'</article>')}else{$null=$homePage.Append($compact)}
  $view.Add([pscustomobject]@{Id=$c.Id;Title=$c.Kind;Target=$c.Target;Description=$trigger;Severity=$c.Severity;HistoricalOnly=[bool]$c.HistoricalOnly})
 }
 $null=$md.AppendLine(('## '+$c.Id+' · '+(E $c.Kind)+' · '+$tag+' · '+$kind)).AppendLine()
 $textSummary=@($path,$trigger)
 if($launch){$textSummary+=('进程创建　'+$launch)}
 $textSummary+=@(('写入记录　'+$writes),('配置　'+$config))
 if($configCommands){$textSummary+=('配置命令　'+$configCommands)}
 if($changes){$textSummary+=('历史注册表变更　'+$changes)}
 $textSummary+=('网络　'+$addresses)
 foreach($v in $textSummary){
  $null=$md.AppendLine(('    '+([string]$v -replace '\r\n?|\n',([Environment]::NewLine+'    '))))
 }
 $null=$md.AppendLine().AppendLine(('[对象核验](response-plan.html#'+$c.Id+')')).AppendLine()
}
if($cases.Count -gt 8){$null=$homePage.Append('<p><a href="findings-detail.html">查看全部 '+$cases.Count+' 组调查对象 →</a></p>')}
if($history.Count){
 $null=$homePage.Append('<h3>历史背景</h3>')
 foreach($c in $history|Select-Object -First 5){
  $null=$homePage.Append('<p><a href="response-plan.html#'+$c.Id+'">'+(E ($c.Kind+' · '+$c.Target))+'</a></p>')
 }
 $null=$md.AppendLine(('另有 '+$history.Count+' 组历史背景，见全部对象页。'))
}
$notes=foreach($d in $diagnostics|Select-Object -First 60){
 Fold ($d.Title+' · '+(Short $d.Location 100)) ('<dl>'+(Row '来源' $d.Location)+(Row '目标' $d.Target)+(Row '事实' $d.Fact)+(Row '建议' $d.Next)+'</dl><pre>'+(E $d.Command)+'</pre>')
}
if($diagnostics.Count){
 $null=$deep.Append('<h2 id="notes">其他核查事项</h2>'+($notes -join ''))
 $null=$homePage.Append('<p><a href="response-plan.html#notes">其他核查事项 '+$diagnostics.Count+' 条 · 历史处置待核对 '+$pending+' 条</a></p>')
}
$netBody=New-Object Text.StringBuilder
$null=$netBody.Append('<div class="focus"><b>'+ $nRows.Count+' 组网络记录</b><p>'+ (E ($channelText -join ' · '))+'</p><small>'+(E (T $obs.StartUtc))+' 至 '+(E (T $obs.EndUtc))+'</small><p class="minor">域名查询、地址缓存及连接尝试都不能证明连接成功。远端地址需结合进程身份和业务用途判断。</p></div>')
if($obs.Notes){$null=$netBody.Append((Fold '网络观察备注' ('<p>'+(E ($obs.Notes -join '；'))+'</p>')))}
if($nRows.Count){
 $null=$netBody.Append('<h2>网络记录</h2>')
 foreach($r in $nRows|Select-Object -First 250){$null=$netBody.Append((Fold (NetTitle $r) (NetDetail $r)))}
}else{$null=$netBody.Append('<p>没有可用的地址记录，无法据此排除通信。</p>')}
if($Network.Pivots){
 $null=$netBody.Append('<h2>按进程核查</h2>')
 foreach($p in $Network.Pivots|Select-Object -First 150){
  $info='<dl>'+(Row '进程启动' (T $p.StartUtc))+(Row '命令行' $p.Command)+(Row '加载模块数' $p.LoadedModuleCount)+(Row '判读' $p.Assessment)+'</dl>'
  if(!$p.CurrentIdentityMatched){$info+='<p>未在当前快照核实该实例，不能借用同 PID 进程的模块或配置。</p>'}
  foreach($m in $p.ModuleCandidates|Select-Object -First 40){$info+='<dl class="item">'+(Row '模块候选' $m.Path)+(Row '签名' $m.Signature)+(Row 'SHA-256' $m.SHA256)+'</dl>'}
  foreach($s in $p.ConfigurationReferences|Select-Object -First 25){$info+=ConfigDetail $s}
  if($p.HostedServices){$info+='<p>此实例承载的服务，归属待核查　'+(E ($p.HostedServices.Name -join '、'))+'</p>'}
  $null=$netBody.Append((Fold ('PID '+$p.Pid+' · '+$p.Path) $info))
 }
}
$null=$netBody.Append('<p class="minor">页面最多列出 250 组网络记录与 150 个进程摘要，完整内容见 <a href="network-evidence.json">网络证据 JSON</a>。</p>')
$pivots=@($raw.General.PersistencePivots|Where-Object {$_})
$startup=New-Object Text.StringBuilder
$null=$startup.Append('<p class="focus">找到 '+$pivots.Count+' 组启动目标与相邻文件。静态引用只能说明加载可能性，实际加载以模块快照和日志为准。</p>')
foreach($p in $pivots|Select-Object -First 180){
 $info='<dl>'+(Row '启动目标' $p.HostPath)+(Row '相邻文件' $p.Path)+(Row '签名' $p.Signature)+(Row 'SHA-256' $p.SHA256)+(Row '关系' $p.Assessment)+'</dl>'
 foreach($s in $p.References|Select-Object -First 30){$info+=ConfigDetail $s}
 $null=$startup.Append((Fold $p.Path $info))
}
$null=$startup.Append('<p class="minor">页面最多列 180 组摘要，完整内容见 <a href="persistence-pivots.json">配置追查 JSON</a>。</p>')
$null=$homePage.Append('<p class="minor"><a href="network-evidence.html">网络记录 '+$nRows.Count+' 组</a>　<a href="persistence-pivots.html">驻留追查 '+$pivots.Count+' 组</a></p><h2>下一步</h2>')
$null=$md.AppendLine('## 下一步').AppendLine()
foreach($item in $next){
 $null=$homePage.Append('<p><b>'+(E $item.Title)+'</b>　'+(E $item.Text)+'</p>')
 $null=$md.AppendLine(('- '+$item.Text))
}
$null=$homePage.Append('<h2 id="scope">检查范围</h2><p>'+$coverageLabel+' · '+$processes.Count+' 个进程 · '+$fileCount+' 个候选文件</p>')
if(!$complete){$null=$homePage.Append('<p>'+(E ($criticalList -join '、'))+'</p>')}
$scope=foreach($g in $limits|Sort-Object Material -Descending){
 '<dl class="item">'+(Row $g.Area $g.Fact)+(Row '影响' $g.Impact)+'</dl>'
}
$null=$homePage.Append((Fold '查看采集状态、限制和原因' (($scope -join '')+'<p>仅做有范围的采集和关联，未执行自动处置。检查不覆盖全部磁盘和内核。</p>')))
$null=$md.AppendLine().AppendLine('## 检查范围').AppendLine().AppendLine(($coverageLabel+'　'+(E ($criticalList -join '、')))).AppendLine().AppendLine('[完整报告](report.html) · [全部对象](findings-detail.html) · [网络证据](network-evidence.html) · [原始材料](evidence.json) · [校验清单](manifest.json)')
Page 'network-evidence.html' '网络证据' $netBody.ToString()
Page 'persistence-pivots.html' '驻留追查' $startup.ToString()
Page 'response-plan.html' '攻击链与核验' $deep.ToString()
Page 'findings-detail.html' '全部对象' $index.ToString()
Page 'report.html' '应急排查报告' $homePage.ToString()
SaveText 'report.md' $md.ToString()
$v=[pscustomobject]@{
 Version='2.0';Brand='问渠安全实验室'
 AssessmentLevel=$level;AssessmentLabel=$label;AssessmentColor=$color;AssessmentBasis=$summary
 RiskLevel=$risk;CoverageComplete=$complete;CoverageLabel=$coverageLabel;MaterialGaps=$criticalList
 Status=$title;IssueCount=$cases.Count;PriorityCount=$severe;DisplayedCount=$view.Count;Findings=$view.ToArray()
 DiagnosticCount=$diagnostics.Count;HistoryCount=$history.Count;Limitations=$limits.ToArray();Summary=$summary;NextSteps=$next.ToArray()
}
SaveText 'report-view.json' (ConvertTo-Json -InputObject $v -Depth 10)
SaveText 'scan-summary.txt' ($title+' · '+$badge)
