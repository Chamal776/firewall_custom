param([string]$RepositoryUrl)

$ErrorActionPreference = 'Stop'
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'Git is required.' }
if (-not $RepositoryUrl) { $RepositoryUrl = Read-Host 'URL of your new, empty GitHub repository' }
if ($RepositoryUrl -notmatch '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?$' -and
    $RepositoryUrl -notmatch '^git@github\.com:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git$') {
    throw 'Enter an HTTPS or SSH GitHub repository URL.'
}

Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not (Test-Path -LiteralPath '.git')) {
        & git init -b main
        if ($LASTEXITCODE -ne 0) { throw 'Git initialization failed.' }
    }
    $origin = & git remote get-url origin 2>$null
    if ($LASTEXITCODE -eq 0) {
        if ($origin -ne $RepositoryUrl) { throw "The existing origin points to $origin. Review it before pushing." }
    } else {
        & git remote add origin $RepositoryUrl
        if ($LASTEXITCODE -ne 0) { throw 'Could not configure origin.' }
    }
    & git add -- .
    if ($LASTEXITCODE -ne 0) { throw 'Could not stage files.' }
    & git diff --cached --quiet
    if ($LASTEXITCODE -ne 0) {
        & git commit -m 'Add Aegira stable 1.5.0 full source and installer'
        if ($LASTEXITCODE -ne 0) { throw 'Commit failed. Configure your Git name and email and rerun.' }
    }
    & git push -u origin main
    if ($LASTEXITCODE -ne 0) { throw 'GitHub push failed. Check authentication and that the repository is empty.' }
    Write-Host 'Aegira source published to GitHub.'
}
finally { Pop-Location }
