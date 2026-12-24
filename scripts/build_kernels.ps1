[CmdletBinding()]
param(
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$buildDir = Join-Path $repoRoot "build\cpp"
$defPath = Join-Path $repoRoot "native\kernels_cpp\sovereign_kernels.def"
$incDir = Join-Path $repoRoot "native\kernels_cpp\include"
$srcFile = Join-Path $repoRoot "native\kernels_cpp\src\sovereign_kernels.cpp"
$dllPath = Join-Path $buildDir "sovereign_kernels.dll"

if ($Clean -and (Test-Path $buildDir)) {
    Remove-Item -Recurse -Force $buildDir
}
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) {
        throw "vswhere_not_found: instala Visual Studio Build Tools con C++ x64"
    }
    $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vsPath) {
        throw "msvc_x64_not_found"
    }
    $vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
    if (-not (Test-Path $vcvars)) {
        throw "vcvars64_not_found:$vcvars"
    }
    cmd /c "`"$vcvars`" && set" | ForEach-Object {
        if ($_ -match "^(.*?)=(.*)$") {
            [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2], "Process")
        }
    }
}

Push-Location $repoRoot
try {
    $linkArgs = @("/LD", "/Fe:$dllPath", "/link", "/OUT:$dllPath")
    if (Test-Path $defPath) {
        $linkArgs += "/DEF:$defPath"
    }
    cl /nologo /std:c++17 /O2 /W4 /I $incDir $srcFile @linkArgs
    if ($LASTEXITCODE -ne 0) {
        throw "msvc_build_failed:$LASTEXITCODE"
    }
    Write-Host "[OK] Built Windows DLL: $dllPath"
}
finally {
    Pop-Location
}
