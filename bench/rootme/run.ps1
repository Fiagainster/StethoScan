# Root-Me 语料回归：跑一遍、对照 expected.json、打印差异
#
# 用法：
#   pwsh -File bench\rootme\run.ps1
#   pwsh -File bench\rootme\run.ps1 -Corpus "D:\临时取证\test"
#
# 退出码：0 全过；1 有失败（CI 直接拿这个当门槛）。

param(
    [string]$Corpus = "D:\临时取证\test",
    [string]$Exe = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ([string]::IsNullOrEmpty($Exe)) {
    $Exe = Join-Path $root "target\release\stethoscan-cli.exe"
}
if (-not (Test-Path $Exe)) {
    Write-Error "找不到 $Exe，先 cargo build --release"
}
$expected = Get-Content (Join-Path $PSScriptRoot "expected.json") -Raw -Encoding utf8 | ConvertFrom-Json
$tmp = [System.IO.Path]::GetTempFileName()

$pass = 0
$fail = 0
$rows = @()

foreach ($case in $expected) {
    $path = Join-Path $Corpus $case.file
    if (-not (Test-Path $path)) {
        $rows += [pscustomobject]@{ 样本 = $case.file; 结果 = "SKIP"; 说明 = "语料里没有" }
        continue
    }
    & $Exe $path --json $tmp --quiet 2>$null | Out-Null
    $j = Get-Content $tmp -Raw -Encoding utf8 | ConvertFrom-Json
    $ids = @($j.findings | ForEach-Object { $_.id })

    $missing = @()
    foreach ($m in @($case.must)) {
        if ($m -and ($ids -notcontains $m)) { $missing += $m }
    }
    foreach ($f in @($case.forbid)) {
        if ($f -and ($ids -contains $f)) { $missing += "不该出现:$f" }
    }

    # 包内成员检查
    if ($case.child) {
        $kid = @($j.children | Where-Object { $_.name -like "*$($case.child.name)" }) | Select-Object -First 1
        if (-not $kid) {
            $missing += "缺成员:$($case.child.name)"
        } else {
            $kids = @($kid.findings | ForEach-Object { $_.id })
            foreach ($m in @($case.child.must)) {
                if ($m -and ($kids -notcontains $m)) { $missing += "$($case.child.name) 缺:$m" }
            }
        }
    }

    if ($missing.Count -eq 0) {
        $pass++
        $rows += [pscustomobject]@{ 样本 = $case.file; 结果 = "PASS"; 说明 = $case.note }
    } else {
        $fail++
        $rows += [pscustomobject]@{ 样本 = $case.file; 结果 = "FAIL"; 说明 = ($missing -join "; ") }
    }
}

Remove-Item $tmp -Force -ErrorAction SilentlyContinue
$rows | Format-Table -AutoSize | Out-String -Width 160 | Write-Host
Write-Host ""
Write-Host ("通过 {0} / 失败 {1}" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
