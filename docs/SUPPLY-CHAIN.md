<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Dependencies and supply chain

HyperWatch uses few components of others. Each one has a fixed version, and the build stops if its SHA-256 is different.

## Overview

| Component | Version | Where it is pinned |
| --- | --- | --- |
| Node.js, in the package | 24.24.0 | `scripts/Build-HyperWatchPackage.ps1` |
| ws, changed and in the source | 8.23.4 | `src/vendor/ws/SOURCE-MANIFEST.json` |
| URL Rewrite, ARR, from Microsoft | 2.1 and 3.0 | `scripts/HyperWatch.IisPrerequisiteDownloads.psm1` |
| WSL, from Microsoft | 3.0.5.0 | `scripts/HyperWatch.WslPrerequisites.psm1` |
| Linux image of the gateway | Ubuntu 24.04, by digest | `verification/gateway-build/upstream-lock.json` |
| Guacamole, Tomcat, FreeRDP | 1.6.0, 9.0.125, 3.35.1 | The same file, with the signing keys of the projects |
| Jackson and Logback, in Guacamole | 2.22.3 and 1.3.16 | The same file, with the signing keys of the projects |

Nothing is installed with npm. HyperWatch does not download code while it runs.

## Node.js

Setup installs the Node.js in the package only for HyperWatch. It does not use or change another Node.js on the server. Version 24.24.0 contains the [security fixes of December 9, 2026](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases).

To run HyperWatch from the source, use Node.js 24.24.0 or later in the 24.x line, or 22.23.5 or later in the 22.x line. HyperWatch refuses other versions.

`THIRD-PARTY-NOTICES/Node.js-24.24.0-LICENSE.txt` is the complete license file of this version. The build checks its SHA-256, `0d3371e921ea91519c5fb046f169eb2fb3ac3a9cee53d06a7e87604425dc491b`.

## Components from Microsoft

URL Rewrite, ARR and WSL are not in the package. Setup accepts only the exact files that it knows: it checks the size, the SHA-256, Microsoft's signature and the product code. It opens them with Microsoft's installer. It never accepts terms for you.

The WSL installer is `wsl.3.0.5.0.x64.msi` from [Microsoft's release 3.0.5](https://github.com/microsoft/WSL/releases/tag/3.0.5), 367,788,032 bytes, SHA-256:

```text
2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa
```

HyperWatch asks for this version because the Linux kernel of the earlier 3.0.3.0 is affected by [CVE-2026-98432](https://www.cve.org/CVERecord?id=CVE-2026-98432). WSL 3.0.5.0 has kernel 6.18.58.1, which contains the correction. This does not say that it has no other faults. A newer version is accepted only when a new version of HyperWatch knows it. See [updates of WSL](GATEWAY-SETUP.md#updates-of-wsl).

## Linux image

The [build](BUILDING.md#build-the-linux-gateway) checks the digest of the Ubuntu image, the signatures of Guacamole, Tomcat, FreeRDP, Jackson and Logback, and the signed package lists of Ubuntu. The image in the package has a list of all components, `dependency-inventory.json`, and the notices.

Guacamole 1.6.0 comes with Jackson 2.19.0 and Logback 1.3.15, which have known faults. The build replaces them with 2.22.3 and 1.3.16, in the web application and in its JSON authentication. The rest of Guacamole's Java files is not changed.

The image does not update itself, and its packages [cannot be updated separately](GATEWAY-SETUP.md#updates-of-the-linux-system). They change only with the version of HyperWatch.

The image in 1.3.9 has the Ubuntu packages of December 31, 2026 (UTC). `gateway-bundle/dependency-inventory.json` in the package names the commit that it was built from. That commit is from the preparation of this release and is not in this repository. Its build files for the image are the same as here: the packaging compares them and stops if one differs. You can [build the image yourself](BUILDING.md#build-the-linux-gateway) from this source. It will not be identical, because the build takes the current packages of Ubuntu.

### What a vulnerability scanner shows

These entries were left in a scan of the package and the image with Trivy, with the vulnerability data of December 30, 2026 (UTC). There were none for the Windows part. New entries can appear at any time.

| Component | Entries | Why it is still there |
| --- | --- | --- |
| Ubuntu packages | 47 CVEs in Trivy and 106 in [Ubuntu's own list](https://security-metadata.canonical.com/oval/), none rated higher than medium | Ubuntu had released no correction on that day |
| `uriparser` of Ubuntu | 6, rated medium | The correction is only for customers of Ubuntu Pro. FreeRDP needs the library for a clipboard function that the gateway does not use. |
| Guava 32.1.3, in Guacamole | CVE-2026-102554, rated high | The fault needs a program that reads Java objects sent by an attacker. The gateway does not do that. |
| Logback 1.3.16, in Guacamole | CVE-2026-1225, CVE-2026-9828, CVE-2026-10532, rated low | Corrected only in the 1.5 line, which Guacamole 1.6.0 does not use. The first needs write access to a configuration file. The others need a log receiver, which the gateway does not run. |
| AngularJS 1.8.3, in Guacamole | Not shown by Trivy, but by some scanners | It belongs to Guacamole's own web page. HyperWatch has its own page for sessions, and the gateway refuses requests for the other one. |

If you find a fault that can be used, please [report it privately](../SECURITY.md).

## The package

- The build takes only files from a list, and only from the named commit. It refuses databases, keys, settings and logs.
- `PACKAGE-MANIFEST.json` in the ZIP has the size and SHA-256 of each file.
- The list of files that Setup may run is bound to `HyperWatch-Setup.exe` by its SHA-256. Setup copies the package to a protected folder and checks it there before it starts anything.
- The programs of HyperWatch are compiled during the build. Your server does not compile them.
- With the same inputs, the build gives the same bytes. See [build the same package again](BUILDING.md#build-the-same-package-again).

**The package is not signed.** See [what the checks prove](RELEASE-VERIFICATION.md#what-this-proves).
