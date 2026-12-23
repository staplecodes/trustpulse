# TrustPulse One-Shot Launch Helper (Windows PowerShell)
param(
  [string]$GitHubRepoUrl = ""
)

Set-Location $PSScriptRoot

if ($GitHubRepoUrl -ne "") {
  Write-Host "==> Pushing TrustPulse to GitHub ($GitHubRepoUrl)..." -ForegroundColor Cyan
  $hasOrigin = git remote | Select-String -Pattern "^origin$"
  if ($hasOrigin) {
    git remote set-url origin $GitHubRepoUrl
  } else {
    git remote add origin $GitHubRepoUrl
  }
  git push -u origin main
} else {
  Write-Host "Tip: Pass -GitHubRepoUrl 'https://github.com/staplecodes/trustpulse.git' to push to GitHub." -ForegroundColor Yellow
}

Write-Host "==> Checking Apify CLI..." -ForegroundColor Cyan
$apifyCmd = Get-Command apify -ErrorAction SilentlyContinue
if (-not $apifyCmd) {
  Write-Host "Installing apify-cli globally via npm.cmd..." -ForegroundColor Yellow
  npm.cmd install -g apify-cli
}

Write-Host "==> Logging into Apify & pushing Actor..." -ForegroundColor Cyan
apify login
apify push
