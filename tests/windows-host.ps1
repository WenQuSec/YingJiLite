# Explicit, local integration test on a fresh Windows CI host. Never upload its reports.
param([Parameter(Mandatory=$true)][string]$Binary,[Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'This integration test is for the disposable GitHub-hosted Windows runner.'}
if(Test-Path -LiteralPath $Output){throw 'Choose a new output root.'}
$begin=Get-Date
$app=Start-Process -FilePath $Binary -ArgumentList @('--scan',('"'+$Output+'"')) -WindowStyle Hidden -PassThru -Wait
$dirs=@(Get-ChildItem -LiteralPath $Output -Directory -Filter 'IR-*')
if($dirs.Count -ne 1){throw 'A single report directory was expected.'}
$dir=$dirs[0].FullName
if($app.ExitCode -ne 0){
 # Publish only exception classes, source offsets and the final stage, never host content.
 foreach($item in 'progress.log','failure.log'){
  if(Test-Path -LiteralPath (Join-Path $dir $item)){
   $log=[IO.File]::ReadAllText((Join-Path $dir $item))
   [regex]::Matches($log,'(?:[A-Za-z.]+Exception\b|line \d+|行 \d+|开始 [\u4e00-\u9fffA-Za-z ]+)')|Select-Object -Last 7|ForEach-Object {Write-Host $_.Value}
  }
 }
 throw 'Host integration did not complete.'
}
$manifest=Get-Content -LiteralPath (Join-Path $dir 'manifest.json') -Raw -Encoding utf8|ConvertFrom-Json
foreach($name in 'evidence.json','analysis.json','chains.json','response-plan.json','report.html','network-evidence.json','report-view.json'){
 if($manifest.Name -notcontains $name){throw ('Missing output '+$name)}
}
foreach($entry in $manifest){
 if($entry.Name -ne [IO.Path]::GetFileName($entry.Name)){throw 'Expected a local file.'}
 if((Get-FileHash -LiteralPath (Join-Path $dir $entry.Name) -Algorithm SHA256).Hash -ne $entry.SHA256){throw 'Checksum error'}
}
if(@(Get-ChildItem -LiteralPath $dir -File -Recurse|Where-Object Extension -in '.ps1','.exe','.dll','.bat','.cmd','.js','.vbs','.cs').Count){throw 'Unexpected code in output'}
$evidence=Get-Content -LiteralPath (Join-Path $dir 'evidence.json') -Raw -Encoding utf8 | ConvertFrom-Json
if(!$evidence.Processes.Count -or !$evidence.Files.Count -or !$evidence.Persistence.Count -or !$evidence.Host.Admin){throw 'No administrator collection or empty system observations'}
foreach($name in '进程','观察后进程身份','服务','计划任务','注册表持久化','加载模块','启动目标与全部已加载模块验证','运行实例与外联追查','深度文件与网络线索'){
 $entry=@($evidence.Coverage|Where-Object Module -eq $name)
 if(!$entry.Count -or $entry[0].Status -ne '成功'){
  if($entry.Count){[regex]::Matches($entry[0].Detail,'(?:line \d+|行 \d+)')|ForEach-Object {Write-Host $_.Value}}
  throw ('Essential stage did not return: '+$name)
 }
}
Write-Host ('Windows host test passed in {0} seconds. Processes {1}, file records {2}, startup records {3}, module records {4}, verified outputs {5}.' -f [math]::Round(((Get-Date)-$begin).TotalSeconds),$evidence.Processes.Count,$evidence.Files.Count,$evidence.Persistence.Count,$evidence.Modules.Count,$manifest.Count)
Write-Host ('DNS {0}, socket {1}, TCP {2}, process observation {3}.' -f $evidence.NetworkObservation.DnsStatus,$evidence.NetworkObservation.SocketStatus,$evidence.NetworkObservation.TcpStatus,$evidence.NetworkObservation.ProcessStatus)
