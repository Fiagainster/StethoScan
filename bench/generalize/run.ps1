# 泛化自测：跑一批「不是 Root-Me 语料」的合成样本
#
#   pwsh -File bench\generalize\run.ps1            # 先跑 gen.py 生成样本
#   pwsh -File bench\generalize\run.ps1 -NoGen     # 用上次生成的
#
# 退出码：0 全过；1 有失败。

param(
    [string]$Dir = "",
    [switch]$NoGen
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Exe = Join-Path $root "target\release\stethoscan-cli.exe"
if (-not (Test-Path $Exe)) { Write-Error "先 cargo build --release" }
if ([string]::IsNullOrEmpty($Dir)) { $Dir = Join-Path $PSScriptRoot "samples" }
if (-not $NoGen) {
    & python (Join-Path $PSScriptRoot "gen.py") $Dir | Out-Null
}

$expected = Get-Content (Join-Path $PSScriptRoot "expected.json") -Raw -Encoding utf8 | ConvertFrom-Json
$tmp = [System.IO.Path]::GetTempFileName()
$pass = 0
$fail = 0
$rows = @()

foreach ($case in $expected) {
    $path = Join-Path $Dir $case.file
    if (-not (Test-Path $path)) { $rows += [pscustomobject]@{ 样本 = $case.file; 结果 = "SKIP"; 说明 = "没生成" }; continue }
    & $Exe $path --json $tmp --quiet 2>$null | Out-Null
    $j = Get-Content $tmp -Raw -Encoding utf8 | ConvertFrom-Json
    $ids = @($j.findings | ForEach-Object { $_.id })
    $bad = @()
    foreach ($m in @($case.must)) { if ($m -and ($ids -notcontains $m)) { $bad += "缺:$m" } }
    foreach ($f in @($case.forbid)) { if ($f -and ($ids -contains $f)) { $bad += "误报:$f" } }
    if ($bad.Count -eq 0) { $pass++; $rows += [pscustomobject]@{ 样本 = $case.file; 结果 = "PASS"; 说明 = $case.note } }
    else { $fail++; $rows += [pscustomobject]@{ 样本 = $case.file; 结果 = "FAIL"; 说明 = ($bad -join "; ") } }
}

Remove-Item $tmp -Force -ErrorAction SilentlyContinue
$rows | Format-Table -AutoSize | Out-String -Width 160 | Write-Host
Write-Host ("通过 {0} / 失败 {1}" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
