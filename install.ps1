# Install genesis-wiretap on Windows from GitHub Releases with SHA-256 verification.
# Usage:
#   irm https://raw.githubusercontent.com/tempextAI/genesis-wiretap/main/install.ps1 | iex
$ErrorActionPreference = "Stop"

try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
  # Newer .NET runtimes manage TLS negotiation automatically.
}

$Repo = if ($env:WIRETAP_REPO) { $env:WIRETAP_REPO } else { "tempextAI/genesis-wiretap" }
$Version = if ($env:WIRETAP_VERSION) { $env:WIRETAP_VERSION } else { "latest" }
$InstallDir = if ($env:WIRETAP_INSTALL_DIR) { $env:WIRETAP_INSTALL_DIR } else { Join-Path $HOME ".local\bin" }

if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' -or $Repo.Contains('..')) {
  throw "Invalid WIRETAP_REPO: expected owner/name without path traversal."
}

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$Target = switch ($Arch) {
  "x64" { "x86_64-pc-windows-msvc" }
  "arm64" { "aarch64-pc-windows-msvc" }
  default { throw "Unsupported Windows architecture: $Arch" }
}

if ($Version -eq "latest") {
  $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
  $Tag = [string]$Release.tag_name
  if (-not $Tag) { throw "Could not resolve latest release tag from GitHub." }
} else {
  $Tag = $Version
}

if ($Tag -notmatch '^[A-Za-z0-9._-]+$' -or $Tag.Contains('..')) {
  throw "Invalid release tag: $Tag"
}

$Archive = "genesis-wiretap-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wiretap-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
  $ArchivePath = Join-Path $TmpDir $Archive
  $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

  Write-Host "Downloading $Archive ($Tag)..."
  Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
  Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

  $Pattern = "^[0-9a-fA-F]{64}\s+\*?$([regex]::Escape($Archive))$"
  $ExpectedLine = Get-Content $SumsPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -match $Pattern } | Select-Object -First 1
  if (-not $ExpectedLine) { throw "Valid SHA-256 checksum entry for $Archive not found in SHA256SUMS.txt." }
  $Expected = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
  $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($Expected -ne $Actual) { throw "SHA-256 mismatch for ${Archive}: expected $Expected, got $Actual" }
  Write-Host "Verified SHA-256: $Actual"

  Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
  $Bin = Get-ChildItem -Path $TmpDir -Filter "genesis-wiretap.exe" -Recurse | Select-Object -First 1
  if (-not $Bin) { throw "genesis-wiretap.exe not found inside $Archive." }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $Dest = Join-Path $InstallDir "genesis-wiretap.exe"
  Copy-Item -Path $Bin.FullName -Destination $Dest -Force
  Write-Host "Installed $Dest ($Tag)"

  $Resolved = Get-Command genesis-wiretap -ErrorAction SilentlyContinue
  if (-not $Resolved) {
    Write-Host "Add $InstallDir to your user PATH, then open a new terminal."
  } elseif ($Resolved.Source -ne $Dest) {
    Write-Warning "PATH currently resolves genesis-wiretap to $($Resolved.Source) instead of $Dest. Run 'genesis-wiretap doctor --env' to inspect shadowing."
  }
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
