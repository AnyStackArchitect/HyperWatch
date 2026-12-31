<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Build and test HyperWatch

You need this page only if you want to change or check HyperWatch. To use it, take the [release](RELEASE-VERIFICATION.md).

- [What you need](#what-you-need)
- [Run it from the source](#run-it-from-the-source)
- [Run the tests](#run-the-tests)
- [Build the Linux gateway](#build-the-linux-gateway)
- [Build the Windows package](#build-the-windows-package)
- [Build the same package again](#build-the-same-package-again)
- [Prepare the source ZIP](#prepare-the-source-zip)

## What you need

| For | You need |
| --- | --- |
| Run and test | Node.js 24.24.0 or later in 24.x. For the complete tests also 22.23.5 or later in 22.x |
| Windows tests and the package | Windows with Windows PowerShell 5.1 and .NET Framework 4.8 |
| Python tests | Python 3.12 or later |
| Browser tests | Microsoft Edge or Google Chrome |
| The Linux gateway | A Linux computer or WSL with Docker, Git, GnuPG and Python 3.12 or later, and about 20 GB of free space |

There is no `npm install`. The one package that HyperWatch uses, `ws`, is part of the source.

Clone the repository, so that Git keeps the line endings and the build knows the commit:

```powershell
git clone https://github.com/AnyStackArchitect/HyperWatch.git
cd HyperWatch
```

**From an archive instead of a clone.** **Source code (zip)** on the release page and the folder `hyperwatch-source` in the source ZIP have the same files, but no Git repository. The build, the readiness check and one of the tests need one. So make a repository in the extracted folder first:

```powershell
git init -b main
git -c core.autocrlf=false add -A
git -c core.autocrlf=false commit -m "HyperWatch 1.3.9 source"
git remote add origin https://github.com/AnyStackArchitect/HyperWatch.git
git rev-parse 'HEAD^{tree}'
```

The new commit has its own ID. The last command shows the ID of the file tree. For unchanged files, it is the `sourceTree` in `HyperWatch-1.3.9-source.release.json`.

Windows does not run unsigned scripts from a downloaded ZIP. Run this first in each PowerShell window in which you use the scripts of this guide. It applies only to that window:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Run it from the source

This starts HyperWatch with made-up data on your own computer, without Hyper-V, IIS or a sign-in:

```powershell
npm run dev
```

Open `http://127.0.0.1:8787`. This mode is only for development. The installed program refuses it.

## Run the tests

```powershell
npm test
npm run smoke
node scripts/check-source-attribution.mjs
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\powershell-validate.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-HyperWatchPublicReadiness.ps1
```

`npm test` takes a while, because it plays thousands of clipboard sequences. On Linux, the tests that need Windows are skipped, and the other way round.

The tests of the gateway in Python, one after the other. `test_gateway_initialize` alone can take several minutes:

```powershell
Get-ChildItem tests -Filter 'test_*.py' | ForEach-Object { python -m unittest "tests.$($_.BaseName)" }
```

The pages in a real browser, with made-up data. The folder must not exist yet:

```powershell
$env:HYPERWATCH_TEST_BROWSER = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
node tests/browser/review.mjs --output C:\Temp\hyperwatch-browser
```

One command runs most of this with both versions of Node.js and writes a report. It accepts only Node.js 22.23.5 and 24.24.0, no later versions. The output folder must be new and outside the source:

```powershell
.\scripts\Invoke-LocalValidation.ps1 -Node22Path C:\node22\node.exe -Node24Path C:\node24\node.exe `
  -PythonPath C:\Python313\python.exe -PythonVersion 3.13.12 -OutputDirectory C:\Temp\hyperwatch-validation
```

All tests should pass. On Windows, a few are skipped because they need Linux. Put the source on a drive with normal Windows permissions. Some tests check permissions and fail in a folder that everybody can change.

**Tests that change a computer.** The scripts `tests/*-native.ps1`, `tests/Invoke-HyperWatch*Native.ps1`, `tests/deployment-lifecycle-validate.ps1`, `tests/native-*.ps1`, `tests/service-*-validate.ps1`, `tests/iis-*-validate.ps1` and `tests/step2-*.ps1` create services, accounts, IIS sites or folders. The commands above do not start them. Run them only on a Windows Server that you can throw away, and read them first.

**Clipboard.** The behavior is written down in the [clipboard rules](CLIPBOARD-RULES.md). Change the rule first, then the test, then the program. In the names of the tests, `R` numbers are those rules, and `HW-` numbers only mark problems that were found earlier.

## Build the Linux gateway

Without a gateway, you can still build a package for monitoring. For the local managed gateway, build the image on Linux, from a clean clone of the same commit:

```bash
python3 verification/gateway-build/build.py --local \
  --expected-commit "$(git rev-parse HEAD)" \
  --expected-tree "$(git rev-parse 'HEAD^{tree}')" \
  --output-root /absolute/path/outside/the/clone/gateway-build
```

The build refuses uncommitted changes, another origin than `AnyStackArchitect/HyperWatch`, and an output folder that exists. For a fork, change the list of origins in `verification/gateway-build/build.py`.

It does this:

1. It loads the files from `upstream-lock.json` and checks their SHA-256 and signatures. Apache keeps only current versions at the address in this file. If a download is no longer there, take the same file from `https://archive.apache.org/dist/`: change the address, not the SHA-256.
2. It takes the current packages of Ubuntu 24.04 from the signed archive. So two builds on different days are not identical.
3. It applies the patches of HyperWatch to Guacamole and compiles `guacd` with FreeRDP. Only RDP is included. In Guacamole's web application, it replaces the Jackson and Logback libraries with newer versions.
4. It starts the finished image in a test container and checks the supervisor, `guacd`, Java, the sign-in with a token, the limits for files, and that everything stops.

The result has two folders. `bundle` has the image, the supervisor, the notices and the manifest. `evidence` has the records of the build, with `BUILD-RECEIPT.json`. It contains the name of your computer. The build takes about 20 minutes and 6 GB.

**Use an image for a later commit.** If nothing changed that goes into the image, you do not need to build it again. This command checks all files that went into it and binds the image to the new commit. It keeps the commit of the real build in the record. You need the `evidence` folder of a build of your own for this. The release does not have it:

```powershell
python scripts\Compose-HyperWatchGatewayBundle.py --source . --base-bundle <bundle> `
  --build-receipt <evidence>\BUILD-RECEIPT.json --expected-manifest-sha256 <SHA-256 of MANAGED-GATEWAY-BUNDLE.json> `
  --output <new folder>
```

## Build the Windows package

The build takes the files from the commit, not from your working folder. Commit your changes first.

```powershell
.\scripts\Build-HyperWatchPackage.ps1 -OutputDirectory C:\Temp\hyperwatch-package -GatewayBundleDirectory <bundle>
```

- `node.exe` 24.24.0 must be in the `PATH`. It goes into the package, and the build checks its SHA-256.
- The gateway must come from the same commit. The one in the release package belongs to the commit of the release, so the build refuses it for your own commit. Without `-GatewayBundleDirectory`, the package has no local managed gateway.
- The build compiles Setup, the services and the IIS module with the C# compiler of Windows.
- The package is not signed. With `-RequireSigning` and a certificate of your own, the build signs it.

The result is the ZIP, the release manifest and a folder with the extracted package. Check it:

```powershell
.\scripts\Test-HyperWatchRelease.ps1 -PackagePath <ZIP> -ReleaseManifestPath <manifest>
```

Then install it on a test server. A changed version must [credit HyperWatch by Eric Black](../NOTICE.md) and offer its source.

## Build the same package again

With `-Reproducible`, two builds of the same commit with the same inputs give the same bytes. This needs the C# compiler of an installed Visual Studio, in a fixed version. First record it:

```powershell
.\scripts\New-HyperWatchCompilerInputManifest.ps1 -CompilerRoot <folder of csc.exe> -OutputPath C:\Temp\toolchain.json
Get-FileHash C:\Temp\toolchain.json -Algorithm SHA256
```

Check the file, then build with it:

```powershell
.\scripts\Build-HyperWatchPackage.ps1 -SourcePath . -SourceCommit <commit> -OutputDirectory <new folder> `
  -GatewayBundleDirectory <bundle> -Reproducible `
  -CompilerToolchainManifest C:\Temp\toolchain.json -ExpectedToolchainSha256 <SHA-256 in lower case>
```

- All times in the package are the time of the commit.
- The package records the SHA-256 of the compiler, the .NET libraries, PowerShell and the ZIP functions that were used. Only builds with the same ones are comparable.
- The profile does not work together with signing.
- The Linux image is an input here. This does not show that the image itself can be built again with the same bytes.

The published package was built this way.

## Prepare the source ZIP

If you give a package with the Linux image to others, you also have to give them the source of its components. `scripts/Prepare-HyperWatchSourceDelivery.py` puts it together from the image, the source packages of Ubuntu, the archives of the other projects and this repository:

```bash
python3 scripts/Prepare-HyperWatchSourceDelivery.py --bundle <bundle> --ubuntu <Ubuntu sources> \
  --nested <Java sources> --upstream <archives> --public-source <export of the commit> --output <new folder>
```

It stops if a source is missing. Check the licenses yourself. The ZIP of the release has more documents, see [its contents](SOURCE-DELIVERY-CONTENTS.md).
