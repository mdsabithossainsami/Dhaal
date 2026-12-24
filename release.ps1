# Builds, signs and publishes a new version of Dhaal. Every installed copy then updates itself.
#
#   1. Write the new version in Cargo.toml and tauri.conf.json (26.12.24+4: the date and the edition), and what changed in
#      CHANGELOG.md (there it is 26.12.24.4).
#   2. .\release.ps1 -Key D:\safe\update-key.txt            builds and signs
#      .\release.ps1 -Key D:\safe\update-key.txt -Publish   and puts it on GitHub (needs `gh auth login` once)
#
# The Linux packages are built and tried on GitHub (.github/workflows/linux.yml). With -Linux, the ones from the last good run of
# the main branch are fetched, signed here and published together with the installer.
#
# The key is the secret half of update-key.pub. Keep it out of this folder and keep a second copy: without it
# no installed copy accepts an update any more.
param([Parameter(Mandatory)][string]$Key, [switch]$Publish, [switch]$Linux, [string]$Iscc = 'ISCC.exe', [string]$Gh = 'gh')
$ErrorActionPreference = 'Stop'; Set-Location $PSScriptRoot
function Must($what) { if ($LASTEXITCODE) { throw "$what failed" } }

$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "(.+?)"').Groups[1].Value
# On GitHub the edition is left out: Dhaal 0.2.0 understands only three numbers and would never see the update. Only a second
# release on one day has to carry it, and 0.2.0 then waits for the next day's.
$tag = "v$($version -replace '\+.*')"
if ($Publish) { $null = & $Gh release view $tag --repo mdsabithossainsami/Dhaal --json tagName 2>$null; if (-not $LASTEXITCODE) { $tag = "v$($version -replace '\+', '.')" } }
if ((Get-Content tauri.conf.json -Raw | ConvertFrom-Json).version -ne $version) { throw 'Cargo.toml and tauri.conf.json have different versions.' }
$version = $version -replace '\+', '.'
$notes = [regex]::Match((Get-Content CHANGELOG.md -Raw -Encoding UTF8), "(?ms)^## $([regex]::Escape($version))\s*\r?\n(.+?)(?=^## |\z)").Groups[1].Value.Trim()
if (-not $notes) { throw "CHANGELOG.md says nothing about $version." }

cargo test --release --features app --lib --bin dhaal; Must 'Testing'
cargo build --release --features app --bin dhaal; Must 'Building'
cargo build --release --bin sign; Must 'Building the signing tool'
& $Iscc /Qp installer\dhaal.iss; Must 'Making the installer'
& target\release\sign.exe $Key $tag installer\Dhaal-Setup.exe; Must 'Signing'
$files = @('installer\Dhaal-Setup.exe', 'installer\Dhaal-Setup.exe.sig')
if ($Linux) {
  $run = & $Gh run list --repo mdsabithossainsami/Dhaal --workflow linux.yml --branch main --status success --limit 1 --json databaseId,headSha | ConvertFrom-Json; Must 'Asking for the Linux packages'
  if ($run.headSha -ne (git rev-parse HEAD)) { throw 'The last good run on GitHub was not for this commit. Push it and wait for the run.' }
  if (Test-Path dist) { Remove-Item dist -Recurse }
  & $Gh run download $run.databaseId --repo mdsabithossainsami/Dhaal --pattern 'packages-*' --dir dist; Must 'Fetching the Linux packages'
  foreach ($p in Get-ChildItem dist -Recurse -File | Where-Object Extension -ne '.sig') { & target\release\sign.exe $Key $tag $p.FullName; Must "Signing $($p.Name)"; $files += $p.FullName, "$($p.FullName).sig" }
}
"Ready: $($files.Count / 2) signed files, $version, tag $tag"

if ($Publish) {
  $file = New-TemporaryFile; [IO.File]::WriteAllText($file, $notes)
  & $Gh release create $tag @files --repo mdsabithossainsami/Dhaal --title "Dhaal $version" --notes-file $file; Must 'Publishing'
  Remove-Item $file
}
