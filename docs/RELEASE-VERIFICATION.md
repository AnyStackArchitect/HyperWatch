<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Verify a release

Check the download before you run it. A release has five files. For the installation you need the first three:

| File | What it is |
| --- | --- |
| `HyperWatch-1.3.9-windows.zip` | Setup and the program |
| `HyperWatch-1.3.9-windows.release.json` | The release manifest: size, SHA-256 and source commit of the ZIP |
| `SHA256SUMS.txt` | The SHA-256 values of the other four files |
| `HyperWatch-1.3.9-corresponding-source.zip` | The [source code of the components](CORRESPONDING-SOURCE.md) |
| `HyperWatch-1.3.9-source.release.json` | The manifest of the source ZIP |

Download them only from the [1.3.9 release](https://github.com/AnyStackArchitect/HyperWatch/releases/tag/v1.3.9) of `AnyStackArchitect/HyperWatch`.

## Quick check

Run this in the folder with the downloads:

```powershell
$zip = 'HyperWatch-1.3.9-windows.zip'
$expected = ((Get-Content SHA256SUMS.txt) -match [regex]::Escape($zip) -split '\s+')[0]
$manifest = (Get-Content 'HyperWatch-1.3.9-windows.release.json' -Raw | ConvertFrom-Json).packageSha256
$actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$actual -eq $expected -and $actual -eq $manifest
```

The result must be `True`. If it is `False`, delete the file and download it again. Do not run it.

## Full check

The full check also opens the ZIP safely and compares every file in it with the list in the package. It uses the scripts of the source code, not the ones in the ZIP that you want to check.

1. On the release page, download **Source code (zip)** and extract it.
2. Open **Windows PowerShell** as an administrator in the extracted folder.
3. Run:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\scripts\Test-HyperWatchRelease.ps1 `
     -PackagePath "$env:USERPROFILE\Downloads\HyperWatch-1.3.9-windows.zip" `
     -ReleaseManifestPath "$env:USERPROFILE\Downloads\HyperWatch-1.3.9-windows.release.json"
   ```

The last line of the output names the checked file with its size, `packageSha256` and source commit. An error means that the package is not the published one.

Between the check and the installation, keep the ZIP in a folder that only you and administrators can change. Then extract it into a new folder and follow the [installation](DEPLOYMENT-WINDOWS.md#clean-installation).

## What this proves

**HyperWatch is not code-signed.** Windows shows an unknown publisher. The checks prove that you have exactly the file that was published here, complete and unchanged. They do not prove who published it, because the SHA-256 values come from the same place as the file. Follow the rules of your organization for unsigned software. Do not turn off security software for it.

The installation checks each file again before it changes your server, and refuses a changed package.

## How the full check protects itself

The script copies the ZIP into a new private folder, keeps it open so that nobody can replace it, and works only with this copy. It extracts nothing before it has checked every entry. It needs about 1.8 GB of free space for 1.3.9 and removes the folder at the end. If you stop it, delete the remaining `HyperWatch-Verify-*` folder yourself.

As an administrator, the folder is under `C:\ProgramData`, where only the system and administrators have access. Without administrator rights, it is in your temporary folder, and another program that runs as you could interfere.

It refuses archives beyond these limits:

| Limit | Value | HyperWatch 1.3.9, about |
| --- | ---: | ---: |
| Size of the ZIP | 1 GiB | 434 MB |
| Files | 2,000 | 270 |
| One extracted file | 2 GiB | 931 MB |
| All extracted files | 3 GiB | 1.03 GB |
| Compression of one file | 100:1 | 20:1 |
| Length and depth of a path | 120 characters, 10 levels | 57 characters, 5 levels |
| Time for each copy | 15 minutes | 10 seconds |
| Free space that stays | 256 MiB | |

It also refuses unsafe or duplicate names, links, encryption, ZIP64, comments and anything after the end of the archive.

## What was tested

[Supported scope](PUBLIC-DISTRIBUTION.md#what-was-tested) says what was tested and what was not. The release page has the numbers.
