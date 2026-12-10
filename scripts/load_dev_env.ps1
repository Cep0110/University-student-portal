# Run from the repository root after installing requirements.
# Creates persistent local demo secrets once, then loads them into this PowerShell process.
if (!(Test-Path .env)) {
    $dataKey = py -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"
    $jwtSecret = py -c "import secrets; print(secrets.token_urlsafe(48))"
    if (!(Test-Path signing_key.pem)) { py crypto/generate_signing_key.py }
    @(
        "DATA_KEY_B64=$dataKey",
        "JWT_SECRET=$jwtSecret",
        "SIGNING_KEY_PEM_PATH=signing_key.pem",
        "DB_PATH=./portal.db"
    ) | Set-Content -Encoding ascii .env
}
Get-Content .env | ForEach-Object {
    if ($_ -match '^([^#][^=]+)=(.*)$') {
        Set-Item -Path "Env:$($matches[1])" -Value $matches[2]
    }
}
Write-Host "Development secrets loaded. Keep this terminal open for backend startup."
