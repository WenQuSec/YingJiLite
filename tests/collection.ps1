# Local fixtures only. No host enumeration, registry writes or trace sessions.
param([Parameter(Mandatory=$true)][string]$Binary,[Parameter(Mandatory=$true)][string]$Work)
$ErrorActionPreference='Stop'
if(Test-Path -LiteralPath $Work){throw 'Choose a new test directory'}
$null=New-Item -Type Directory -Path $Work
$Output=Join-Path $Work 'reports'
$assembly=[Reflection.Assembly]::LoadFile([IO.Path]::GetFullPath($Binary))
$modules=[YingJiRuntime.Payload]::Load()
foreach($name in 'packages','general','correlation','investigate'){
 . ([scriptblock]::Create($modules[($name+'.ps1')]))
}
function Gap($name,$detail){if($name -like '深度目录 *'){throw $detail}}
function Entry($kind,$cmd,$path,$id=''){
 [pscustomobject]@{Kind=$kind;Name='Same';Location='Bank';Command=$cmd;Path=$path;ClassId=$id;Enabled=$true;Extra=''}
}
$rows=@(foreach($p in 'One','Two','Three'){Entry 'LSA' ($p+'.dll') ('C:\Lab\'+$p+'.dll')})
$rows+=@(Entry 'Task' 'handler.dll' 'C:\Lab\handler.dll' 'test-id')
$original=@((Entry 'Task' 'desk.exe' 'C:\Lab\desk.exe'),(Entry 'Task' '' '' 'test-id'))
$merged=@(Join-IRConfiguration $original $rows)
if($merged.Count -ne 5 -or @($merged|Where-Object {$_.Command -ne [IO.Path]::GetFileName($_.Path)}).Count){throw 'Configuration path and command lost their correspondence.'}
$base=Join-Path $Work 'depth'
$dir=$base
for($depth=0;$depth -le 12;$depth++){
 $null=New-Item -Type Directory -Path $dir
 [IO.File]::WriteAllText((Join-Path $dir ('text'+$depth+'.js')),'// inert depth marker')
 $dir=Join-Path $dir 'next'
}
$found=@(Get-IRDeepFiles ([pscustomobject]@{}) 24 @($base))
if($found.Count -ne 11 -or @($found|Where-Object {$_.Path -like '*text11.js'}).Count){throw ('Expected depths 0-10. Records: '+$found.Count)}
Write-Host 'PASS configuration slots and bounded local traversal'
