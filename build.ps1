param(
    [string]$Python = "",
    [string]$Compiler = ""
)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    if (!$Python) {
        $candidates = @(
            (Join-Path $PSScriptRoot '.venv/Scripts/python.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python313\python.exe')
        )
        $Python = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (!$Python) {
            $Python = (Get-Command python -ErrorAction Stop).Source
        }
    }

    & $Python -c "import PyInstaller" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[build] Installing PyInstaller..."
        & $Python -m pip install 'pyinstaller>=6.12.0'
        if ($LASTEXITCODE -ne 0) { throw 'PyInstaller install failed' }
    }

    if (!$Compiler) {
        $Compiler = @(
            (Join-Path $env:LOCALAPPDATA 'Programs/Inno Setup 6/ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe')
        ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (!$Compiler) { $Compiler = (Get-Command ISCC.exe -ErrorAction Stop).Source }
    }

    $verMatch = [regex]::Match((Get-Content -Raw -Encoding utf8 -LiteralPath 'updates.py'), '(?m)^VERSION = "(\d+\.\d+\.\d+)"')
    if (!$verMatch.Success) { throw 'Could not read VERSION from updates.py' }
    $appVersion = $verMatch.Groups[1].Value
    Write-Host "[build] Building PII Shield EN v$appVersion Windows installer..."

    # Run one OCR pass so the English PP-OCRv5 models (det/cls/rec) are downloaded and bundled for offline use
    & $Python -c "import io; from PIL import Image, ImageDraw; from ocr_engine import ocr_image_bytes; im=Image.new('RGB',(300,80),'white'); ImageDraw.Draw(im).text((10,20),'TEST 010-1234-5678',fill='black'); b=io.BytesIO(); im.save(b,'PNG'); ocr_image_bytes(b.getvalue()); print('OCR_MODELS_PRELOADED')"

    & $Python -m PyInstaller --noconfirm --clean --windowed --name PIIShieldEN --icon assets/app.ico `
        --add-data 'public;public' `
        --collect-data rapidocr `
        --collect-all onnxruntime `
        --hidden-import uvicorn.logging `
        --hidden-import uvicorn.loops.asyncio `
        --hidden-import uvicorn.protocols.http.h11_impl `
        --hidden-import uvicorn.lifespan.on `
        --hidden-import multipart `
        --exclude-module websockets `
        --exclude-module wsproto `
        --exclude-module torch `
        --exclude-module torchvision `
        --exclude-module torchaudio `
        --exclude-module tensorflow `
        --exclude-module keras `
        --exclude-module tensorboard `
        --exclude-module transformers `
        --exclude-module pandas `
        --exclude-module sklearn `
        --exclude-module playwright `
        --exclude-module pytest `
        --exclude-module PySide6 `
        --exclude-module PyQt5 `
        --exclude-module matplotlib `
        --exclude-module scipy `
        --exclude-module tkinter `
        --exclude-module IPython `
        launcher.py
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller packaging failed' }

    # Smoke test: start the built EXE and wait for /api/status (abort the release on failure)
    Write-Host "[build] Smoke-testing PIIShieldEN.exe..."
    $exePath = Join-Path $PSScriptRoot 'dist/PIIShieldEN/PIIShieldEN.exe'
    $env:PII_SHIELD_PORT = '18790'
    $env:PII_SHIELD_NO_OPEN = '1'
    $proc = Start-Process -FilePath $exePath -PassThru
    $smokeOk = $false
    try {
        for ($i = 0; $i -lt 40; $i++) {
            Start-Sleep -Milliseconds 500
            if ($proc.HasExited) { throw "PIIShieldEN.exe exited unexpectedly (exit code: $($proc.ExitCode))" }
            try {
                $resp = Invoke-RestMethod -Uri 'http://127.0.0.1:18790/api/status' -TimeoutSec 2
                if ($resp.ok -eq $true -and $resp.local_ocr.package_installed -eq $true) {
                    $smokeOk = $true
                    Write-Host "[build] Smoke test passed: v$($resp.version), OCR=$($resp.local_ocr.package_installed)"
                    break
                }
            } catch {}
        }
        if (-not $smokeOk) { throw 'PIIShieldEN.exe smoke test timed out' }
    } finally {
        Remove-Item Env:PII_SHIELD_PORT -ErrorAction SilentlyContinue
        Remove-Item Env:PII_SHIELD_NO_OPEN -ErrorAction SilentlyContinue
        if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    }

    & $Compiler "/DAppVersion=$appVersion" 'installer/PIIShieldEN.iss'
    if ($LASTEXITCODE -ne 0) { throw 'Inno Setup build failed' }

    $outExe = Join-Path $PSScriptRoot "dist/PIIShieldEN-Setup-$appVersion-x64.exe"
    Write-Host "[build] Done: $outExe"
} finally {
    Pop-Location
}
