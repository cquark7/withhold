# Download, verify, and install withhold on Windows into %LOCALAPPDATA%\Programs\withhold\bin (or -BinDir).
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$BinDir = "",
    [switch]$VerifyProvenance,
    [string]$Commit = "",
    [switch]$Help
)

# Keep execution in a child scope at the end so `irm ... | iex` neither starts
# on a truncated download nor leaks StrictMode/functions into the caller shell.
& {
    param(
        [string]$Version,
        [string]$BinDir,
        [bool]$VerifyProvenance,
        [string]$Commit,
        [bool]$Help
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"

function Show-Usage {
    @"
Install withhold on Windows (no Administrator required).
Usage: .\install.ps1 [-Version vX.Y.Z] [-BinDir DIR] [-VerifyProvenance] [-Commit FULL_SHA]

Defaults to the latest non-prerelease; pin -Version for release candidates.
Checks SHA-256 before installing the binary; checksums alone do not prove origin.
-VerifyProvenance also checks the signed release record using GitHub CLI (gh >= 2.102.0).
-Commit FULL_SHA implies -VerifyProvenance and pins the source commit.
Does not edit your registry, PowerShell profile, certificate trust, or editor settings.
"@
}

function Fail([string]$Message) {
    throw "withhold installer: $Message"
}

function Get-WithholdArch {
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        switch ($arch) {
            "X64"   { return "amd64" }
            "Arm64" { return "arm64" }
        }
    } catch {
        # Fallback for Windows PowerShell 5.1 without RuntimeInformation
    }
    $procArch = if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
        $env:PROCESSOR_ARCHITEW6432
    } else {
        $env:PROCESSOR_ARCHITECTURE
    }
    switch ($procArch) {
        "AMD64" { return "amd64" }
        "ARM64" { return "arm64" }
        default { Fail "unsupported CPU ($procArch); use an amd64 or arm64 build" }
    }
}

function Resolve-LatestVersion([string]$Repo) {
    Write-Host "Finding latest release..." -ForegroundColor DarkGray
    $url = "https://github.com/$Repo/releases/latest"
    $request = [System.Net.HttpWebRequest]::Create($url)
    $request.Method = "HEAD"
    $request.AllowAutoRedirect = $false
    $request.Timeout = 15000
    $request.UserAgent = "withhold-installer"
    $response = $null
    try {
        $response = $request.GetResponse()
        $location = $response.Headers["Location"]
    } catch [System.Net.WebException] {
        if ($_.Exception.Response -and $_.Exception.Response.Headers["Location"]) {
            $location = $_.Exception.Response.Headers["Location"]
        } else {
            Fail "could not determine latest release: $($_.Exception.Message); pin -Version vX.Y.Z"
        }
    } finally {
        if ($response) { $response.Close() }
    }
    $prefix = "https://github.com/$Repo/releases/tag/"
    if (-not $location -or -not $location.StartsWith($prefix)) {
        Fail "unexpected latest release URL; pin -Version vX.Y.Z"
    }
    $tag = $location.Substring($prefix.Length)
    return ($tag -replace '%2[Bb]', '+')
}

function Download-File([string]$Url, [string]$OutFile, [string]$Label) {
    try {
        $ProgressPreference = "SilentlyContinue"
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5 -TimeoutSec 300
    } catch {
        Fail "$Label failed: $($_.Exception.Message); nothing was installed"
    }
}

function Extract-ZipEntry([System.IO.Compression.ZipArchive]$Zip, [string]$EntryName, [string]$DestPath, [bool]$Required) {
    $entry = $Zip.GetEntry($EntryName)
    if (-not $entry) {
        if ($Required) {
            Fail "could not read $EntryName from the archive; nothing was installed"
        }
        return $false
    }
    $inStream = $entry.Open()
    $outStream = [System.IO.File]::Open($DestPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $inStream.CopyTo($outStream)
    } finally {
        $outStream.Dispose()
        $inStream.Dispose()
    }
    if ($Required -and (Get-Item $DestPath).Length -le 0) {
        Fail "empty $EntryName in the archive; nothing was installed"
    }
    return $true
}

function Install-Withhold {
    if ($Help) {
        Show-Usage
        return
    }

    $prevSecurityProtocol = [Net.ServicePointManager]::SecurityProtocol
    $tls = [Net.SecurityProtocolType]::Tls12
    try { $tls = $tls -bor [Net.SecurityProtocolType]::Tls13 } catch {}
    [Net.ServicePointManager]::SecurityProtocol = $tls

    $tempDir = $null
    $staged = $null
    try {
        $repo = "cquark7/withhold"
        if ([string]::IsNullOrWhiteSpace($BinDir)) {
            if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
                Fail "LOCALAPPDATA is not set; pass -BinDir DIR"
            }
            $BinDir = Join-Path $env:LOCALAPPDATA "Programs\withhold\bin"
        }
        if ($BinDir -notmatch '^([A-Za-z]:[\\/]|\\\\[^\\]+[\\/][^\\]+)') {
            Fail "-BinDir must be an absolute path"
        }

        if (-not [string]::IsNullOrWhiteSpace($Commit)) {
            if ($Commit -cnotmatch '^[0-9a-f]{40}$') {
                Fail "-Commit must be a full lowercase Git commit SHA"
            }
            $VerifyProvenance = $true
        }

        if ($VerifyProvenance) {
            if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
                Fail "provenance verification requires GitHub CLI >= 2.102.0: https://cli.github.com/"
            }
            $prevEap = $ErrorActionPreference
            try {
                $ErrorActionPreference = "Continue"
                $ghVersionOutput = (& gh --version 2>$null | Select-Object -First 1)
            } finally {
                $ErrorActionPreference = $prevEap
            }
            if ($ghVersionOutput -match '^gh version v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?(?:\s|$)') {
                $ghVersion = [version]"$($Matches[1]).$($Matches[2]).$($Matches[3])"
                $ghPre = $Matches[4]
                if ($ghVersion -lt [version]"2.102.0" -or ($ghVersion -eq [version]"2.102.0" -and $ghPre)) {
                    Fail "provenance verification requires GitHub CLI >= 2.102.0 (found $ghVersion$ghPre); upgrade gh and retry"
                }
            } else {
                Fail "could not determine GitHub CLI version; provenance verification requires gh >= 2.102.0"
            }
        }

        $arch = Get-WithholdArch
        $resolvedVersion = $Version
        if ([string]::IsNullOrWhiteSpace($resolvedVersion)) {
            $resolvedVersion = Resolve-LatestVersion $repo
        }
        if ($resolvedVersion.Length -gt 128) {
            Fail "version exceeds 128 characters"
        }
        $semverPattern = '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
        if ($resolvedVersion -cnotmatch $semverPattern) {
            Fail "-Version must be a v-prefixed SemVer tag (for example v0.2.0)"
        }

        $target = "windows-$arch"
        $archive = "withhold-$resolvedVersion-$target.zip"
        $baseUrl = "https://github.com/$repo/releases/download/$resolvedVersion"

        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("withhold-install-" + [System.Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

        Write-Host "Downloading withhold $resolvedVersion for $target..." -ForegroundColor DarkGray
        $archivePath = Join-Path $tempDir $archive
        $sumsPath = Join-Path $tempDir "SHA256SUMS"
        Download-File "$baseUrl/$archive" $archivePath "Downloading $archive"
        Download-File "$baseUrl/SHA256SUMS" $sumsPath "Downloading SHA256SUMS"

        $bundlePath = Join-Path $tempDir "native-release.sigstore.json"
        if ($VerifyProvenance) {
            Download-File "$baseUrl/native-release.sigstore.json" $bundlePath "Downloading provenance bundle"
            Write-Host "Verifying signed provenance..." -ForegroundColor DarkGray
            foreach ($subject in @($archivePath, $sumsPath)) {
                $ghArgs = @(
                    "attestation", "verify", $subject,
                    "--repo", $repo,
                    "--signer-workflow", "$repo/.github/workflows/native-artifacts.yml",
                    "--source-ref", "refs/tags/$resolvedVersion",
                    "--deny-self-hosted-runners",
                    "--bundle", $bundlePath
                )
                if (-not [string]::IsNullOrWhiteSpace($Commit)) {
                    $ghArgs += @("--source-digest", $Commit)
                }
                $prevEap = $ErrorActionPreference
                try {
                    $ErrorActionPreference = "Continue"
                    & gh @ghArgs
                    $ghExit = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevEap
                }
                if ($ghExit -ne 0) {
                    Fail "provenance verification failed; nothing was installed (update gh if flags are unsupported)"
                }
            }
        } else {
            Write-Output "Checking SHA-256 checksums; these do not verify the publisher."
        }

        Write-Host "Verifying SHA-256 checksums..." -ForegroundColor DarkGray
        $matchesFound = @()
        foreach ($line in (Get-Content -Path $sumsPath)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $trimmed = $line.Trim()
            $parts = $trimmed -split '\s+', 2
            if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $archive) {
                $matchesFound += $parts[0]
            }
        }
        if ($matchesFound.Count -ne 1) {
            Fail "missing or duplicate checksum for $archive; nothing was installed"
        }
        $expected = $matchesFound[0]
        if ($expected -cnotmatch '^[0-9a-f]{64}$') {
            Fail "invalid checksum for $archive; nothing was installed"
        }
        $actual = (Get-FileHash -Algorithm SHA256 -Path $archivePath).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            Fail "checksum mismatch for $archive; nothing was installed"
        }

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
        $hasNotices = $false
        try {
            $null = Extract-ZipEntry $zip "withhold.exe" (Join-Path $tempDir "withhold.exe") $true
            $null = Extract-ZipEntry $zip "LICENSE" (Join-Path $tempDir "LICENSE") $true
            $hasNotices = Extract-ZipEntry $zip "THIRD_PARTY_NOTICES.txt" (Join-Path $tempDir "THIRD_PARTY_NOTICES.txt") $false
        } finally {
            $zip.Dispose()
        }

        $destExe = Join-Path $BinDir "withhold.exe"
        if (Test-Path -Path $destExe -PathType Container) {
            Fail "$destExe is an existing directory; nothing was installed"
        }
        Write-Host "Installing to $destExe..." -ForegroundColor DarkGray
        New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
        $staged = Join-Path $BinDir (".withhold-install-" + [System.Guid]::NewGuid().ToString("N") + ".tmp")
        Copy-Item -Path (Join-Path $tempDir "withhold.exe") -Destination $staged -Force
        try {
            Move-Item -Path $staged -Destination $destExe -Force
        } catch {
            Fail "cannot replace $destExe (if withhold is running, close it and retry): $($_.Exception.Message)"
        }
        $staged = $null

        $dataRoot = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { $BinDir }
        $docsDir = Join-Path $dataRoot "withhold\releases\$resolvedVersion\$target"
        New-Item -ItemType Directory -Path $docsDir -Force | Out-Null
        Copy-Item -Path (Join-Path $tempDir "LICENSE") -Destination (Join-Path $docsDir "LICENSE") -Force
        Copy-Item -Path $sumsPath -Destination (Join-Path $docsDir "SHA256SUMS") -Force
        if ($hasNotices) {
            Copy-Item -Path (Join-Path $tempDir "THIRD_PARTY_NOTICES.txt") -Destination (Join-Path $docsDir "THIRD_PARTY_NOTICES.txt") -Force
        }
        if ($VerifyProvenance) {
            Copy-Item -Path $bundlePath -Destination (Join-Path $docsDir "native-release.sigstore.json") -Force
        }

        Write-Output ""
        Write-Output "Installed withhold to $destExe."
        Write-Output "Release documentation and verification evidence: $docsDir"

        $normBin = $BinDir.TrimEnd('\', '/')
        $onPath = $false
        foreach ($entry in (($env:PATH -split ';') | Where-Object { $_ })) {
            if ($entry.TrimEnd('\', '/').Equals($normBin, [System.StringComparison]::OrdinalIgnoreCase)) {
                $onPath = $true
                break
            }
        }
        if ($onPath) {
            Write-Output ""
            Write-Output "Next:"
            Write-Output "  withhold doctor"
            Write-Output "  withhold init --dry-run   # preview moving .env off disk (or: withhold init)"
            Write-Output "  withhold scan ."
            Write-Output "  withhold hook install"
        } else {
            Write-Output ""
            Write-Output "Add the install directory to PATH (your registry and PowerShell profile were not edited):"
            Write-Output "  `$env:PATH = `"$BinDir;`$env:PATH`"   # current PowerShell session"
            Write-Output ""
            Write-Output "To keep it across sessions, add $BinDir to your user PATH in Windows Environment Variables."
            Write-Output ""
            Write-Output "Next (after updating PATH, or run `"$destExe`" directly):"
            Write-Output "  withhold doctor"
            Write-Output "  withhold init --dry-run   # preview moving .env off disk (or: withhold init)"
            Write-Output "  withhold scan ."
            Write-Output "  withhold hook install"
        }
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $prevSecurityProtocol
        if ($staged -and (Test-Path $staged)) {
            Remove-Item -Path $staged -Force -ErrorAction SilentlyContinue
        }
        if ($tempDir -and (Test-Path $tempDir)) {
            Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Install-Withhold
} -Version $Version -BinDir $BinDir -VerifyProvenance ([bool]$VerifyProvenance) -Commit $Commit -Help ([bool]$Help)
