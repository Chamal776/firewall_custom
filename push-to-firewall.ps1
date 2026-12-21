param(
    [ValidatePattern('^[A-Za-z0-9.-]+$')][string]$HostAddress = '10.5.200.200',
    [ValidatePattern('^[A-Za-z_][A-Za-z0-9_-]*$')][string]$Username = 'hunter',
    [switch]$UploadOnly
)

$ErrorActionPreference = 'Stop'
$archiveName = 'Aegira_Stable_Full_v1.5.0.zip'
$destination = "$Username@$HostAddress"
$temporaryArchive = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N') + '-' + $archiveName)

if (-not (Get-Command scp -ErrorAction SilentlyContinue) -or -not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    throw 'Install the Windows OpenSSH client first (ssh and scp must be available).'
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'install-fresh.sh'))) {
    throw 'Extract the entire ZIP first and run this script from its extracted folder.'
}

try {
    $sources = @(Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | ForEach-Object FullName)
    Compress-Archive -LiteralPath $sources -DestinationPath $temporaryArchive -Force
    Write-Host "Uploading Aegira to $destination ..."
    & scp $temporaryArchive ("${destination}:~/" + $archiveName)
    if ($LASTEXITCODE -ne 0) { throw 'Upload failed; installation was not started.' }

    $extract = "mkdir -p ~/aegira-stable-v1.5.0 && python3 -m zipfile -e ~/$archiveName ~/aegira-stable-v1.5.0"
    & ssh $destination $extract
    if ($LASTEXITCODE -ne 0) { throw 'Upload completed, but extraction on the server failed.' }
    if ($UploadOnly) {
        Write-Host 'Uploaded. At the physical server console run: cd ~/aegira-stable-v1.5.0 && sudo bash install-fresh.sh'
        exit 0
    }

    Write-Host 'Installing on the preconfigured bridge. This will ask for the sudo and new dashboard passwords.'
    $install = 'cd ~/aegira-stable-v1.5.0 && sudo bash install-fresh.sh --preconfigured-remote && sudo bash /opt/firewallcentral/verify-install.sh'
    & ssh -tt $destination $install
    if ($LASTEXITCODE -ne 0) { throw 'Remote installation or verification failed. Check the server console; do not rerun blindly.' }
    Write-Host 'Aegira installed. Test one protected client before reconnecting the whole network.'
}
finally {
    Remove-Item -LiteralPath $temporaryArchive -Force -ErrorAction SilentlyContinue
}
