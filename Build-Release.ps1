<#
.SYNOPSIS
    WinForensicReporter (WFR) reprodukálható kiadási csomag előállítása.

.DESCRIPTION
    Projektterv 5./6./7. fejezet: "Ajánlott kiadási szerkezet" - önálló, mappás,
    self-contained kiadás (WFR.exe + Config + Templates + LICENSES), amit a portable
    USB-s bevetéshez lehet másolni. A szkript mindig TISZTA állapotból indul (törli
    a korábbi kiadást), hogy a build reprodukálható legyen és ne maradjon benne
    korábbi teszt-ügykönyvtár (Cases\...) vagy elavult fájl.

.PARAMETER OutputDir
    A kiadási mappa. Alapértelmezett: <repo gyökér>\publish.

.PARAMETER Zip
    Ha meg van adva, a kész mappát egy verziószámozott .zip fájlba is becsomagolja.

.EXAMPLE
    .\Build-Release.ps1
    .\Build-Release.ps1 -Zip
#>
param(
    [string]$OutputDir = (Join-Path $PSScriptRoot "publish"),
    [switch]$Zip
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$csproj = Join-Path $PSScriptRoot "src\WFR.App\WFR.App.csproj"

Write-Host "=== WFR kiadási csomag előállítása ===" -ForegroundColor Cyan

if (Test-Path $OutputDir) {
    Write-Host "Korábbi kiadás törlése: $OutputDir"
    Remove-Item $OutputDir -Recurse -Force
}

Write-Host "dotnet publish (Release, win-x64, self-contained)..."
dotnet publish $csproj -c Release -r win-x64 --self-contained true -o $OutputDir -nologo
if ($LASTEXITCODE -ne 0) {
    throw "A dotnet publish sikertelen volt (kilépési kód: $LASTEXITCODE)."
}

# --- Ellenőrzések: a kiadás pontosan a projektterv 5. fejezete szerinti szerkezetet
#     kövesse, és NE tartalmazzon korábbi teszt-ügyeket (ez egy reprodukálhatósági,
#     nem funkcionális ellenőrzés - lásd 7. fejezet "reprodukálhatóság").
$requiredPaths = @("WFR.exe", "Config\rules.json", "Templates\report-hu.html", "Templates\report-en.html", "LICENSES\README.md")
$missing = $requiredPaths | Where-Object { -not (Test-Path (Join-Path $OutputDir $_)) }
if ($missing.Count -gt 0) {
    throw "Hiányzó kötelező elem(ek) a kiadásból: $($missing -join ', ')"
}

$casesDir = Join-Path $OutputDir "Cases"
if (Test-Path $casesDir) {
    throw "A friss kiadás váratlanul tartalmaz egy 'Cases' mappát - ez korábbi teszt-ügy maradványa lenne, ami NEM része a kiadási csomagnak."
}

$files = Get-ChildItem $OutputDir -Recurse -File
$totalSizeMb = [math]::Round(($files | Measure-Object Length -Sum).Sum / 1MB, 1)
$wfrExe = Get-Item (Join-Path $OutputDir "WFR.exe")
$wfrCoreDll = Get-Item (Join-Path $OutputDir "WFR.Core.dll")

Write-Host ""
Write-Host "=== Kiadás kész ===" -ForegroundColor Green
Write-Host "Mappa:          $OutputDir"
Write-Host "Fájlok száma:   $($files.Count)"
Write-Host "Teljes méret:   $totalSizeMb MB"
Write-Host "WFR.exe verzió: $($wfrExe.VersionInfo.ProductVersion)"
Write-Host "WFR.exe SHA-256:      $((Get-FileHash $wfrExe.FullName -Algorithm SHA256).Hash)"
Write-Host "WFR.Core.dll SHA-256: $((Get-FileHash $wfrCoreDll.FullName -Algorithm SHA256).Hash)"

if ($Zip) {
    $version = $wfrExe.VersionInfo.ProductVersion
    $zipPath = Join-Path $PSScriptRoot "WinForensicReporter-v$version-win-x64.zip"
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Write-Host ""
    Write-Host "Tömörítés: $zipPath"
    Compress-Archive -Path (Join-Path $OutputDir "*") -DestinationPath $zipPath -CompressionLevel Optimal
    Write-Host "Zip SHA-256: $((Get-FileHash $zipPath -Algorithm SHA256).Hash)"
}
