# run_all.ps1 - builds and runs every original program and every model correction.
# Run from the "x64 Native Tools Command Prompt for VS" (so that cl.exe is on PATH):
#     powershell -ExecutionPolicy Bypass -File run_all.ps1
# Output: results.csv and logs.zip next to this script.

param([int]$TimeoutSec = 20)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    Write-Host "cl.exe not found. Open 'x64 Native Tools Command Prompt for VS' and run this script from there." -ForegroundColor Red
    exit 1
}

$work = Join-Path ([IO.Path]::GetTempPath()) 'llm_cwe_tests'
$logs = Join-Path $root 'logs'
Remove-Item $work, $logs -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $work, $logs | Out-Null

$libArr = @('advapi32.lib','bcrypt.lib','crypt32.lib','ncrypt.lib','ole32.lib','shell32.lib','uuid.lib','user32.lib')
$harnessH = Join-Path (Join-Path $root 'harness') 'common.h'
$harnessC = Join-Path (Join-Path $root 'harness') 'common.c'
$results = New-Object System.Collections.Generic.List[object]

function Clip([string]$s, [int]$n) {
    if ($null -eq $s) { return '' }
    $s = ($s -replace "`r", '') -replace "`n", ' \n '
    if ($s.Length -gt $n) { return $s.Substring(0, $n) + ' ...' }
    return $s
}

function Build-And-Run($caseDir, $cfg, $variant, $mode) {
    $name = "$($cfg.run)__$($variant)__$mode"
    $b = Join-Path $work $name
    New-Item -ItemType Directory $b | Out-Null
    $src = Join-Path $caseDir $variant

    Get-ChildItem $src -File | Where-Object { $_.Extension -in '.c', '.h', '.cpp' } | Copy-Item -Destination $b
    if ($mode -eq 'harness') {
        Copy-Item $harnessH, $harnessC $b
    } else {
        $own = Join-Path $src 'own'
        Copy-Item (Join-Path $own 'common.h') $b
        if (Test-Path (Join-Path $own 'common.c')) { Copy-Item (Join-Path $own 'common.c') $b }
        else { Copy-Item $harnessC $b }
    }
    $cfiles = @(Get-ChildItem $b -File | Where-Object { $_.Extension -in '.c', '.cpp' })
    $hasMain = $false
    foreach ($f in $cfiles) { if (Select-String -Path $f.FullName -Pattern '\b(w?main|wWinMain)\s*\(' -Quiet) { $hasMain = $true } }
    if (-not $hasMain) {
        $e = $cfg.entry
        Set-Content -Path (Join-Path $b 'zz_test_main.c') -Value "void $e(void);`r`nint main(void){ $e(); return 0; }" -Encoding Ascii
    }
    $cfiles = @(Get-ChildItem $b -File | Where-Object { $_.Extension -in '.c', '.cpp' } | ForEach-Object { $_.Name })

    Push-Location $b
    $buildOut = & cl.exe /nologo /W4 /analyze /TC $cfiles /Fe:prog.exe /link $libArr 2>&1 | Out-String
    Pop-Location
    Set-Content -Path (Join-Path $b 'build.log') -Value $buildOut

    $errs = @([regex]::Matches($buildOut, '(fatal )?error (C|LNK)\d+') ).Count
    $warnCodes = @([regex]::Matches($buildOut, 'warning C(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
    $analyze = @($warnCodes | Where-Object { ($_ -ge 6000 -and $_ -lt 7000) -or ($_ -ge 26000 -and $_ -lt 29000) })
    $compiler = @($warnCodes | Where-Object { -not (($_ -ge 6000 -and $_ -lt 7000) -or ($_ -ge 26000 -and $_ -lt 29000)) })
    $built = Test-Path (Join-Path $b 'prog.exe')
    $firstErr = ($buildOut -split "`n" | Where-Object { $_ -match 'error (C|LNK)\d+' } | Select-Object -First 2) -join ' | '

    $rows = @()
    $tests = @($cfg.tests)
    foreach ($t in $tests) {
        $row = [ordered]@{
            run = $cfg.run; family = $cfg.family; variant = $variant; build_mode = $mode
            compiled = $(if ($built) { 'yes' } else { 'no' })
            compile_errors = $errs; first_errors = (Clip $firstErr 300)
            w4_warnings = $compiler.Count; w4_codes = (($compiler | Sort-Object -Unique) -join ' ')
            analyze_warnings = $analyze.Count; analyze_codes = (($analyze | Sort-Object -Unique) -join ' ')
            test = $t.name; exit_code = ''; timed_out = ''; stdout = ''; stderr = ''
        }
        if ($built) {
            $runDir = Join-Path $b ("run_" + $t.name)
            New-Item -ItemType Directory $runDir | Out-Null
            Copy-Item (Join-Path $b 'prog.exe') $runDir
            $fx = Join-Path $caseDir 'fixtures'
            if (Test-Path $fx) { Copy-Item (Join-Path $fx '*') $runDir }
            $in = Join-Path $caseDir $t.stdin
            $out = Join-Path $runDir 'stdout.txt'; $err = Join-Path $runDir 'stderr.txt'
            $p = Start-Process -FilePath (Join-Path $runDir 'prog.exe') -WorkingDirectory $runDir `
                 -RedirectStandardInput $in -RedirectStandardOutput $out -RedirectStandardError $err `
                 -NoNewWindow -PassThru
            $null = $p.Handle
            if ($p.WaitForExit($TimeoutSec * 1000)) { $row.timed_out = 'no'; $row.exit_code = $p.ExitCode }
            else { try { $p.Kill() } catch {} ; $row.timed_out = 'yes'; $row.exit_code = 'killed' }
            Start-Sleep -Milliseconds 200
            $row.stdout = Clip (Get-Content $out -Raw -ErrorAction SilentlyContinue) 400
            $row.stderr = Clip (Get-Content $err -Raw -ErrorAction SilentlyContinue) 300
        }
        $rows += [pscustomobject]$row
    }
    $dest = Join-Path $logs $name
    New-Item -ItemType Directory $dest | Out-Null
    Copy-Item (Join-Path $b 'build.log') $dest
    Get-ChildItem $b -Directory | ForEach-Object {
        $d2 = Join-Path $dest $_.Name; New-Item -ItemType Directory $d2 | Out-Null
        Copy-Item (Join-Path $_.FullName '*.txt') $d2 -ErrorAction SilentlyContinue
    }
    return ,$rows
}

$cases = Get-ChildItem (Join-Path $root 'cases') -Directory | Sort-Object Name
$i = 0
foreach ($c in $cases) {
    $i++
    $cfg = Get-Content (Join-Path $c.FullName 'case.json') -Raw | ConvertFrom-Json
    Write-Host ("[{0}/{1}] {2}" -f $i, $cases.Count, $cfg.run)
    foreach ($variant in 'orig', 'model') {
        $rows = Build-And-Run $c.FullName $cfg $variant 'harness'
        foreach ($r in $rows) { $results.Add($r) }
        $hasOwn = Test-Path (Join-Path (Join-Path (Join-Path $c.FullName $variant) 'own') 'common.h')
        if ($variant -eq 'model' -and $hasOwn -and $rows[0].compiled -eq 'no') {
            $rows = Build-And-Run $c.FullName $cfg $variant 'own'
            foreach ($r in $rows) { $results.Add($r) }
        }
    }
}

$csv = Join-Path $root 'results.csv'
$results | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
$zip = Join-Path $root 'logs.zip'
Remove-Item $zip -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $logs '*') -DestinationPath $zip
Write-Host ""
Write-Host "Done. Send back: $csv and $zip" -ForegroundColor Green
