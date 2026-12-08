# ai-guard 本地多 JDK 构建矩阵（与 .github/workflows/ai-guard-matrix.yml 同构）。
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File ai-guard\build-matrix.ps1
# 逐个 JDK 组合执行 mvn clean install：本机装了哪些 JDK 就测哪些，缺失的组合 SKIP；
# 集成测试自动探测 127.0.0.1:6379——Redis 在跑就真实执行，没跑就跳过（不误红）。
$ErrorActionPreference = 'Continue'

$repoRoot = Split-Path -Parent $PSScriptRoot
$mvn      = Join-Path $repoRoot '.mvn\apache-maven-3.9.16\bin\mvn.cmd'
$pom      = Join-Path $PSScriptRoot 'pom.xml'

if (-not (Test-Path $mvn)) { Write-Host "Maven not found: $mvn" -ForegroundColor Red; exit 2 }

# 解析指定大版本的 JDK Home：环境变量优先，其次常见安装目录
function Find-Jdk([string]$ver) {
  $envVar = "JAVA_HOME_$ver"
  if (Test-Path "env:$envVar") {
    $p = (Get-Item "env:$envVar").Value
    if (Test-Path (Join-Path $p 'bin\java.exe')) { return $p }
  }
  $roots = @(
    "C:\Program Files\Microsoft\jdk-$ver.*",
    "C:\Program Files\Java\jdk-$ver*",
    "C:\Program Files\Eclipse Adoptium\jdk-$ver*",
    "C:\Program Files\Amazon Corretto\jdk1.$ver*",
    "C:\Program Files\Zulu\zulu-$ver*"
  )
  foreach ($r in $roots) {
    $hit = Get-ChildItem -Path $r -Directory -ErrorAction SilentlyContinue |
           Where-Object { Test-Path (Join-Path $_.FullName 'bin\java.exe') } |
           Select-Object -First 1
    if ($hit) { return $hit.FullName }
  }
  return $null
}

# 与 GitHub 矩阵一致：JDK 11 跳过 Boot 3（需 17+），17/21 全量
$combos = @(
  @{ Jdk = '11'; Modules = '-pl', 'ai-guard-core,ai-guard-redis,ai-guard-micrometer,ai-guard-spring-common,ai-guard-boot2-starter' },
  @{ Jdk = '17'; Modules = @() },
  @{ Jdk = '21'; Modules = @() }
)

$results = @()
foreach ($c in $combos) {
  $jdkHome = Find-Jdk $c.Jdk
  if (-not $jdkHome) {
    Write-Host "`n=== SKIP JDK $($c.Jdk) (not installed on this machine) ===" -ForegroundColor Yellow
    $results += @{ Jdk = $c.Jdk; Status = 'SKIP' }
    continue
  }
  Write-Host "`n=== JDK $($c.Jdk) @ $jdkHome ===" -ForegroundColor Cyan
  $env:JAVA_HOME = $jdkHome
  $mods = $c.Modules
  & $mvn -B -f $pom clean install @mods -q
  $code = $LASTEXITCODE
  if ($code -eq 0) {
    Write-Host "PASS JDK $($c.Jdk)" -ForegroundColor Green
    $results += @{ Jdk = $c.Jdk; Status = 'PASS' }
  } else {
    Write-Host "FAIL JDK $($c.Jdk) (exit $code)" -ForegroundColor Red
    $results += @{ Jdk = $c.Jdk; Status = 'FAIL' }
  }
}

Write-Host "`n===== Matrix summary =====" -ForegroundColor Cyan
foreach ($r in $results) { Write-Host ("  JDK {0,-3} {1}" -f $r.Jdk, $r.Status) }
$failCount = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
exit $failCount
