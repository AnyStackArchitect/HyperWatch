<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Components and licenses

This page lists the components in the HyperWatch package, their licenses and where their source is. The AGPL-3.0 of HyperWatch does not change the licenses of others. This is a record, not legal advice.

## In the package

| Component | Where | License | Source |
| --- | --- | --- | --- |
| HyperWatch 1.3.9 | Everything not named below | AGPL-3.0-only with the attribution term in [NOTICE.md](../NOTICE.md). Some texts and scripts in the source ZIP name MIT in their first lines, and that license applies to them. Copyright (c) 2026 Eric Black | This repository |
| Node.js 24.24.0 | `runtime/node/node.exe` | MIT, and the licenses of its parts. Complete text in `THIRD-PARTY-NOTICES`. | Source ZIP, `supplement/node` |
| ws 8.23.4, changed | `src/vendor/ws` | MIT. The part that loads native add-ons was removed. | Source ZIP and this repository |
| Guacamole client library 1.6.0 (JavaScript) | `public/vendor` | Apache-2.0 | Source ZIP, `upstream` |

## In the Linux image of the local managed gateway

The complete license texts are in `gateway-bundle/THIRD-PARTY-NOTICES.txt` in the package. `gateway-bundle/dependency-inventory.json` lists every package with version and SHA-256.

| Component | License | Notes |
| --- | --- | --- |
| Ubuntu 24.04 packages | Many licenses, among them GPL-2.0, GPL-3.0, LGPL and AGPL-3.0 | Source ZIP, `ubuntu`: the exact versions with Ubuntu's patches |
| Ghostscript 10.02.1 (`10.02.1~dfsg1-0ubuntu7.10`), jbig2dec 0.20 and the URW base 35 fonts (`20200910-8`) | AGPL-3.0, the fonts with an exception for documents | Used only to make a PDF from a print job. Not changed. |
| Python 3.12 (`3.12.3-1ubuntu0.19`) | PSF and others | The source is a [documented variant](SOURCE-DELIVERY-CONTENTS.md#python-source-variant). |
| OpenJDK 17 (`17.0.21.1+2-1~24.04.1`) | GPL-2.0 with the Classpath exception | Not changed |
| SQLite 3.45.1 (`3.45.1-1ubuntu2.15`) | Public domain | Not changed |
| Apache Guacamole 1.6.0: server, web application, JSON authentication | Apache-2.0, and the licenses of its libraries | HyperWatch changes `guacd`. The patches are in `verification/gateway-build`. In the web application and the JSON authentication, Jackson and Logback are newer than in the official files. |
| Apache Tomcat 9.0.125 | Apache-2.0 and others | Not changed |
| FreeRDP 3.35.1 | Apache-2.0 | Not changed. Built from the signed release. |

### Java libraries

`docs/third-party/Managed-Java/NOTICES.txt` in the package has the notices. Where a library offers a choice of licenses, HyperWatch uses these:

| Library | License used |
| --- | --- |
| Logback 1.3.16 | LGPL-2.1 |
| Jackson 2.22.3 | Apache-2.0 |
| Javassist 3.30.2-GA | Apache-2.0 |
| HK2, Jersey and Jakarta components | EPL-2.0 |
| JAXB 2.2.12 | CDDL-1.1 |
| JSR 250 1.0 | CDDL-1.0 |
| Eclipse compiler in Tomcat (`ecj-4.20.jar`) | EPL-2.0 |

`JAVA-BINARY-LICENSE-ROUTES.json` in the source ZIP names the source and the license of each file.

## Not in the package

You get these from Microsoft, and Microsoft's terms apply. Setup shows you the terms, or opens Microsoft's own installer. HyperWatch does not accept anything for you and offers no copies. Their license texts are in `docs/third-party` for your information.

| Component | Needed for |
| --- | --- |
| URL Rewrite 2.1 and Application Request Routing 3.0 | Every installation |
| Windows Subsystem for Linux 3.0.5.0 | The local managed gateway |

## Terms of this release

HyperWatch is free, without warranty, paid support or additional promises. Whoever distributes HyperWatch or a changed version, for example as part of a commercial offer, has to check the licenses for that case. Keep all license texts and notices.

Eric Black / AnyStackArchitect publishes HyperWatch. There is another project named Hyperwatch, for monitoring HTTP traffic. The two have nothing to do with each other. The names Microsoft, Windows, Hyper-V, Apache, Guacamole and others belong to their owners, who do not endorse HyperWatch.
