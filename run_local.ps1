# EV Sarathi - local run (Windows PowerShell)
Set-Location -Path $PSScriptRoot
if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
python -m pip install -r requirements.txt
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.*" } | Select-Object -First 1).IPAddress
Write-Host ""
Write-Host "Laptop :  http://localhost:8001" -ForegroundColor Green
Write-Host "Phone  :  http://${ip}:8001   (same Wi-Fi)" -ForegroundColor Green
Write-Host ""
python -m uvicorn server:app --host 0.0.0.0 --port 8001
