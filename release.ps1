# Builds, signs and publishes a new version of Dhaal. Every installed copy then updates itself.
#
#   1. Write the new version in Cargo.toml (26.12.25+5), tauri.conf.json (26.12.5) and CHANGELOG.md (26.12.5).
#      26.12.25 becomes the tag. Installed copies compare it, so it has to be higher than every tag before; 26.12.5 is what people see.
#   2. .\release.ps1 -Key D:\safe\update-key.txt            builds and signs
#      .\release.ps1 -Key D:\safe\update-key.txt -Publish   and puts it on GitHub (needs `gh auth login` once)
#
# The Linux packages are built and tried on GitHub (.github/workflows/linux.yml). With -Linux, the ones from the good run for this
# commit are fetched, signed here and published together with the installer.
#
# The key is the secret half of update-key.pub. Keep it out of this folder and keep a second copy: without it
# no installed copy accepts an update any more.
param([Parameter(Mandatory)][string]$Key, [switch]$Publish, [switch]$Linux, [string]$Iscc = 'ISCC.exe', [string]$Gh = 'gh')
$ErrorActionPreference = 'Stop'; Set-Location $PSScriptRoot
function Must($what) { if ($LASTEXITCODE) { throw "$what failed" } }
# What stands on top of the release page: which file is for which computer. Only files that are published get a row.
function Which-File([string]$Tag, [string[]]$Names) {
  $rows = @(
    @('Dhaal-Setup.exe', '**Windows 10 or 11**'),
    @('Dhaal-linux-x86_64.deb', '**Ubuntu** 22.04+, **Kali**, **Debian** 12+, **Linux Mint** 21+, Pop!_OS, Zorin'),
    @('Dhaal-linux-x86_64.rpm', '**Fedora, openSUSE**'),
    @('Dhaal-linux-x86_64.pkg.tar.zst', '**Arch, Manjaro**, EndeavourOS'),
    @('Dhaal-linux-x86_64.AppImage', '**Another Linux**, or without installing'))
  $new = $Names | Where-Object { $_ -notlike '*.sig' -and $_ -notin ($rows | ForEach-Object { $_[0] }) }
  if ($new) { throw "The table on the release page does not know $($new -join ', '). Add a row in release.ps1." }
  $repo = 'https://github.com/mdsabithossainsami/Dhaal'
  $out = @('## Which file is for me?', '', '| Your computer | File |', '|:--|:--|')
  foreach ($r in $rows) { if ($r[0] -in $Names) { $out += '| {0} | [`{1}`]({2}/releases/download/{3}/{1}) |' -f $r[1], $r[0], $repo, $Tag } }
  $how = if ($Names -like '*linux*') { " [How to install on Linux]($repo#-linux)" }
  $out += '', "All of them are for ordinary 64-bit PCs and laptops (Intel or AMD).$how", ''
  $out += '**Already have Dhaal on Windows?** It updates itself, or press *About > Check for updates*.'.Replace('>', [string][char]0x2192), ''
  $out += 'You do not need the `.sig` files. Dhaal uses them to check its own updates.'
  $out -join "`n"
}
# The words GitHub shows for a file in the list under a release. Its real name stays, because Dhaal looks for that.
function Label([string]$Name) {
  if ($Name -like '*.sig') { return "Not needed: for Dhaal's own update check ($Name)" }
  switch ($Name) {
    'Dhaal-Setup.exe' { 'Windows 10 / 11 (Dhaal-Setup.exe)' }
    'Dhaal-linux-x86_64.deb' { 'Linux: Ubuntu, Kali, Debian, Mint (.deb)' }
    'Dhaal-linux-x86_64.rpm' { 'Linux: Fedora, openSUSE (.rpm)' }
    'Dhaal-linux-x86_64.pkg.tar.zst' { 'Linux: Arch, Manjaro (.pkg.tar.zst)' }
    'Dhaal-linux-x86_64.AppImage' { 'Linux: any other, or without installing (.AppImage)' }
    default { throw "No label for $Name. Add one in release.ps1." }
  }
}


$m = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "((\d+\.\d+)\.\d+)\+(\d+)"')
if (-not $m.Success) { throw 'The version in Cargo.toml has to look like 26.12.25+5.' }
$tag = "v$($m.Groups[1].Value)"; $version = "$($m.Groups[2].Value).$($m.Groups[3].Value)"
if ($Publish) {
  $last = & $Gh release view --repo mdsabithossainsami/Dhaal --json tagName --jq .tagName; Must 'Asking for the last release'
  if ([version]$tag.Substring(1) -le [version]$last.Substring(1)) { throw "$tag is not higher than $last, so nobody would get it as an update." }
}
if ((Get-Content tauri.conf.json -Raw | ConvertFrom-Json).version -ne $version) { throw 'Cargo.toml and tauri.conf.json have different versions.' }
$notes = [regex]::Match((Get-Content CHANGELOG.md -Raw -Encoding UTF8), "(?ms)^## $([regex]::Escape($version))\s*\r?\n(.+?)(?=^## |\z)").Groups[1].Value.Trim()
if (-not $notes) { throw "CHANGELOG.md says nothing about $version." }

cargo test --release --features app --lib --bin dhaal; Must 'Testing'
cargo build --release --features app --bin dhaal; Must 'Building'
cargo build --release --bin sign; Must 'Building the signing tool'
& $Iscc /Qp installer\dhaal.iss; Must 'Making the installer'
& target\release\sign.exe $Key $tag installer\Dhaal-Setup.exe; Must 'Signing'
$files = @('installer\Dhaal-Setup.exe', 'installer\Dhaal-Setup.exe.sig')
if ($Linux) {
  $run = & $Gh run list --repo mdsabithossainsami/Dhaal --workflow linux.yml --commit (git rev-parse HEAD) --status success --limit 1 --json databaseId | ConvertFrom-Json; Must 'Asking for the Linux packages'
  if (-not $run) { throw "There is no good run on GitHub for this commit. Push it and wait for the run." }
  if (Test-Path dist) { Get-ChildItem dist -Directory -Filter 'packages-*' | Remove-Item -Recurse }
  & $Gh run download $run.databaseId --repo mdsabithossainsami/Dhaal --pattern 'packages-*' --dir dist; Must 'Fetching the Linux packages'
  # Folder by folder: a wildcard together with -Recurse finds nothing.
  $packages = Get-ChildItem dist -Directory -Filter 'packages-*' | Get-ChildItem -Recurse -File | Where-Object Extension -ne '.sig'
  if (-not $packages) { throw 'The run on GitHub had no Linux packages.' }
  foreach ($p in $packages) { & target\release\sign.exe $Key $tag $p.FullName; Must "Signing $($p.Name)"; $files += $p.FullName, "$($p.FullName).sig" }
}
# Dhaal's own window shows only what follows this heading (`changes` in src/updater.rs).
$notes = (Which-File $tag ($files | Split-Path -Leaf)) + "`n`n## What is new`n`n" + $notes
$files = $files | ForEach-Object { "$_#$(Label (Split-Path $_ -Leaf))" }
"Ready: $($files.Count / 2) signed files, $version, tag $tag"

if ($Publish) {
  $file = New-TemporaryFile; [IO.File]::WriteAllText($file, $notes)
  & $Gh release create $tag @files --repo mdsabithossainsami/Dhaal --target (git rev-parse HEAD) --latest --title "Dhaal $version" --notes-file $file; Must 'Publishing'
  Remove-Item $file
}
