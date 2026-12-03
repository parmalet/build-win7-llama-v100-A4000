<#
.SYNOPSIS
  Audit a Windows PE (exe/dll) for Win8+ only API imports - the hard gate for
  "will this binary start on Windows 7".

.DESCRIPTION
  Runs dumpbin /imports on the given file(s) and checks THREE things:
    (1) imported FUNCTION names against a Win8+/Win10-only API blacklist;
    (2) imported API-SET CONTRACT DLLs: api-ms-win-*-l1-2-x / l1-3-x / l2-x-y
        etc. are Win8+ contracts that Windows 7's ApiSetSchema (l1-1-0 only)
        cannot resolve -> loader pops "missing api-ms-win-*-l1-2-0.dll".
    (3) DEPENDENCY CLOSURE (directory mode only): every imported DLL must
        either be bundled in the audit directory or be a system/driver DLL.
        Catches "exe imports cublas64_11.dll but the package forgot to ship
        it" and "OpenMP leaked back in (vcomp140.dll not bundled)" style
        breakage that a pure import-contract audit misses.

  Check (2) is the one that catches the v142 + new-SDK mincore.lib
  breakage (api-ms-win-core-libraryloader-l1-2-0, -sysinfo-l1-2-1, etc.),
  which a pure function blacklist misses.

  Requirements: Visual Studio (dumpbin.exe). The script locates dumpbin via
  vswhere or common BuildTools paths; override with -DumpbinPath.

.EXAMPLE
  .\import-audit.ps1 -Path build-cuda\bin\Release\llama-server.exe
  .\import-audit.ps1 -Path .\deploy\            # closure-checked package dir
  .\import-audit.ps1 -Path .\engine\ -DumpbinPath "C:\...\dumpbin.exe"
#>
param(
  [Parameter(Mandatory=$true)][string]$Path,
  [string]$DumpbinPath = "",
  # -Soft: report Win8+ findings but never exit non-zero (for auditing NVIDIA
  # prebuilt CUDA DLLs that we cannot fix by rebuilding - warn & record only).
  [switch]$Soft
)

$ErrorActionPreference = "Stop"

# ---- Win8+/Win10-only API blacklist (kernel32/user32/etc. level) ----
$blacklist = @(
  "SetThreadInformation", "GetThreadInformation",
  "SetThreadDescription", "GetThreadDescription",
  "GetSystemTimePreciseAsFileTime",
  "WaitOnAddress", "WakeByAddressAll", "WakeByAddressSingle",
  "SetDefaultDllDirectories", "SetThreadGroupAffinityEx",
  "CreateFile2", "CreateFile2FromApp", "CreateFileMapping2", "CreateFileMappingFromApp",
  "PrefetchVirtualMemory",
  "MapViewOfFile3", "MapViewOfFileFromApp", "VirtualAlloc2", "VirtualAlloc2FromApp",
  "GetOverlappedResultEx",
  "GetCurrentThreadStackLimits", "SetProcessMitigationPolicy",
  "SetThreadSelectedCpuSets", "GetThreadSelectedCpuSets",
  "SetProcessDefaultCpuSets", "GetProcessDefaultCpuSets",
  "GetDpiForWindow", "GetDpiForSystem", "GetSystemMetricsForDpi",
  "SetProcessDpiAwarenessContext", "AdjustWindowRectExForDpi",
  "AreDpiAwarenessContextsEqual", "EnableNonClientDpiSupport",
  "GetAwarenessFromDpiAwarenessContext", "GetThreadDpiAwarenessContext",
  "AppPolicyGetThreadInitializationType", "AppPolicyGetProcessTerminationMethod"
)
$blRegex = ($blacklist | ForEach-Object { [regex]::Escape($_) }) -join "|"

# ---- Win8+ API Set contracts (Win7 only resolves l1-1-0) ----
# api-ms-win-<contract>-l1-1-0.dll  = OK on Win7
# api-ms-win-<contract>-l1-2-x.dll  = Win8+  -> FAIL on Win7
# api-ms-win-<contract>-l1-3-x.dll  = Win8.1+ -> FAIL on Win7
# api-ms-win-<contract>-l2-x-y.dll  = Win8+  -> FAIL on Win7
# Note: contract names use letters/digits/hyphen, e.g. "core-libraryloader".
$apiSetBadRegex = 'api-ms-win-[a-z0-9-]+-l1-[2-9]-[0-9]+\.dll|api-ms-win-[a-z0-9-]+-l[2-9]-[0-9]+-[0-9]+\.dll'

# ---- Contract names absent from Win7 ApiSetSchema (any version suffix) ----
# api-ms-win-security-systemfunctions-*  (RtlGenRandom/SystemFunction036):
#   the CONTRACT NAME itself is Win8-era; Win7's ApiSetSchema v2 does not carry it,
#   so even the -l1-1-0 suffix fails to resolve -> loader pops missing-DLL.
#   Raised by real-machine testing on A4000 (2026-12-02): Dependencies showed it
#   red next to libraryloader-l1-2-0. Kill it regardless of version suffix.
# api-ms-win-crt-* is intentionally NOT here: UCRT (KB2999226) makes those
#   resolvable on Win7 SP1 and llama.cpp links the static CRT anyway.
$apiSetNameBadRegex = 'api-ms-win-security-systemfunctions-[a-z0-9-]*\.dll'

# ---- Import DLL classification ----
# $systemDlls: resolved by Windows / NVIDIA driver on the target machine.
#   NEVER bundled; closure check must ignore these.
# $bundledDlls: runtime deps WE ship next to the exe. Closure check REQUIRES
#   them to be present in the audit directory when imported.
# vcomp140.dll is deliberately in NEITHER list: OpenMP must stay OFF
# (-DGGML_OPENMP=OFF -DGGML_OPENMP_ENABLED=OFF). If OpenMP leaks back into a
# build, the closure check fails loudly instead of shipping an undeclared
# VC-runtime dependency to the offline Win7 machine.
$systemDlls = @("kernel32.dll","user32.dll","shell32.dll","advapi32.dll","ws2_32.dll",
            "ole32.dll","oleaut32.dll","gdi32.dll","comdlg32.dll","shlwapi.dll",
            "msvcrt.dll","ntdll.dll","iphlpapi.dll","userenv.dll","dbghelp.dll",
            "version.dll","winmm.dll","psapi.dll","crypt32.dll","bcrypt.dll",
            "secur32.dll","netapi32.dll","setupapi.dll","wintrust.dll",
            "ucrtbase.dll","kernelbase.dll","imm32.dll","rpcrt4.dll","normaliz.dll",
            "dnsapi.dll","wldap32.dll","cfgmgr32.dll","powrprof.dll","dwmapi.dll",
            "uxtheme.dll","hid.dll","imagehlp.dll","winhttp.dll","wtsapi32.dll",
            "profapi.dll","opengl32.dll","glu32.dll",
            # driver-provided (NVIDIA), never bundled
            "cuda.dll","nvcuda.dll")
$bundledDlls = @("cudart64_110.dll","cublas64_11.dll","cublasLt64_11.dll")
$okDlls = $systemDlls + $bundledDlls

function Find-Dumpbin {
  param([string]$Override)
  if ($Override -and (Test-Path $Override)) { return $Override }
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  if (Test-Path $vswhere) {
    $vsRoot = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if ($vsRoot) {
      $hits = Get-ChildItem -Path (Join-Path $vsRoot "VC\Tools\MSVC") -Recurse -Filter dumpbin.exe -ErrorAction SilentlyContinue |
              Where-Object { $_.FullName -match "Hostx64\\x64" } | Select-Object -First 1
      if ($hits) { return $hits.FullName }
    }
  }
  $guess = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2019\BuildTools\VC\Tools\MSVC"
  if (Test-Path $guess) {
    $hit = Get-ChildItem -Path $guess -Recurse -Filter dumpbin.exe -ErrorAction SilentlyContinue |
           Where-Object { $_.FullName -match "Hostx64\\x64" } | Select-Object -First 1
    if ($hit) { return $hit.FullName }
  }
  throw "dumpbin.exe not found. Install VS Build Tools (C++ workload) or pass -DumpbinPath."
}

$dumpbin = Find-Dumpbin $DumpbinPath
Write-Host "dumpbin: $dumpbin"

$targets = @()
if (Test-Path $Path -PathType Container) {
  $targets = Get-ChildItem -Path $Path -Include *.exe,*.dll -Recurse -File
} else {
  $targets = Get-Item $Path
}
if (-not $targets -or $targets.Count -eq 0) { throw "No exe/dll found under: $Path" }

# ---- Dependency-closure setup (DIRECTORY MODE ONLY) ----
# Single-file mode only audits that file's imports/contracts. That is what the
# pre-package gate uses (bare build exe, CUDA DLLs staged later), so closure
# cannot apply there. In directory mode (the deploy package) every import must
# resolve to a file inside the directory or to a system/driver DLL.
$doClosure = $false
$areaFiles = @()
if (Test-Path $Path -PathType Container) {
  $doClosure = $true
  $areaFiles = @(Get-ChildItem -Path $Path -Include *.exe,*.dll -Recurse -File -ErrorAction SilentlyContinue |
                 ForEach-Object { $_.Name.ToLower() } | Sort-Object -Unique)
}

$failTotal = 0
foreach ($t in $targets) {
  # -imports 用文档明确的 dash 前缀（原 //imports 双斜杠非标准，dumpbin 未必识别）
  $out = & $dumpbin -imports $t.FullName 2>$null
  $text = $out -join "`n"
  # 防静默假 PASS：dumpbin 无输出（参数不被识别/调用失败）时必须报错，不能走 PASS 分支
  if ([string]::IsNullOrWhiteSpace($text) -or $text -notmatch "\.dll") {
    Write-Host "[ERROR] dumpbin -imports returned no parseable output for $($t.Name)" -ForegroundColor Red
    Write-Host "        raw output length: $($out.Count) lines (dumpbin failed or option not recognized?)" -ForegroundColor Red
    if ($Soft) { $failTotal++; continue } else { exit 1 }
  }
  $dlls = [regex]::Matches($text, "[A-Za-z0-9_\-]+\.dll") |
          ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique
  $unknownDlls = @($dlls | Where-Object { $okDlls -notcontains $_ })
  $hits = [regex]::Matches($text, "(?i)\b($blRegex)\b") |
          ForEach-Object { $_.Value } | Sort-Object -Unique
  # Win8+ API Set contracts (the mincore.lib / new-SDK breakage)
  $apiSetHits = [regex]::Matches($text, "(?i)($apiSetBadRegex|$apiSetNameBadRegex)") |
          ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique
  # Dependency closure: imported DLL must be bundled here or be system/driver.
  # api-ms-win-* / ext-ms-win-* contracts are OS-resolved (version rules above
  # already reject the Win8+ generations), so they are exempt from closure.
  $closureMissing = @()
  if ($doClosure) {
    $closureMissing = @($dlls | Where-Object {
        $_ -notmatch '^(api|ext)-ms-win-' -and
        $systemDlls -notcontains $_ -and
        $areaFiles -notcontains $_
    })
  }

  if ($hits.Count -gt 0 -or $apiSetHits.Count -gt 0 -or $closureMissing.Count -gt 0) {
    $failTotal++
    Write-Host ("[FAIL] {0}" -f $t.Name) -ForegroundColor Red
    if ($hits.Count -gt 0) {
      Write-Host ("   Win8+ imports: {0}" -f ($hits -join ", ")) -ForegroundColor Red
    }
    if ($apiSetHits.Count -gt 0) {
      Write-Host ("   Win8+ API Set contracts (Win7 can't resolve): {0}" -f ($apiSetHits -join ", ")) -ForegroundColor Red
      Write-Host "   -> v142 + new SDK linked mincore.lib. Pin SDK 10.0.17763.0 + /NODEFAULTLIB:mincore.lib" -ForegroundColor Yellow
    }
    if ($closureMissing.Count -gt 0) {
      Write-Host ("   Imported DLL(s) NOT bundled in audit dir (loader fails if target lacks them): {0}" -f ($closureMissing -join ", ")) -ForegroundColor Red
    }
    if ($unknownDlls.Count -gt 0) {
      Write-Host ("   Unrecognized DLL imports (review): {0}" -f ($unknownDlls -join ", ")) -ForegroundColor Yellow
    }
  } else {
    $color = "Green"
    $note = ""
    if ($unknownDlls.Count -gt 0) { $color = "Yellow"; $note = " (unknown DLLs: " + ($unknownDlls -join ", ") + " - review manually)" }
    Write-Host ("[PASS] {0}{1}" -f $t.Name, $note) -ForegroundColor $color
  }
}

if ($failTotal -gt 0) {
  if ($Soft) {
    Write-Host "`nRESULT: SOFT-WARN - $failTotal file(s) import Win8+ APIs/contracts or miss bundled DLLs (swap/add DLLs manually)." -ForegroundColor Yellow
  } else {
    Write-Host "`nRESULT: FAIL - $failTotal file(s) import Win8+ APIs/contracts or miss bundled DLLs; they will NOT start on Windows 7." -ForegroundColor Red
    exit 1
  }
} else {
  Write-Host "`nRESULT: PASS - no Win8+ API imports, API Set contracts, or missing bundled DLLs detected." -ForegroundColor Green
  if (-not $Soft) { exit 0 }
}
