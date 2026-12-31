<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Contents of the source ZIP

`HyperWatch-1.3.9-corresponding-source.zip` belongs to the Windows package of the same version, with the Linux system of the local managed gateway. [Source code of the components](CORRESPONDING-SOURCE.md) says where to get it. After you extract it, compare the files with its `SHA256SUMS.txt`.

| Path | Contents |
| --- | --- |
| `SOURCE-DELIVERY-INDEX.json` | Versions, source archives and notices of each program, and the SHA-256 of the Windows package and the Linux image |
| `SOURCE-DELIVERY-REBUILD.md` | How to build the gateway with a changed component, step by step, with an example |
| `COMPONENT-ROUTES.md`, `JAVA-BINARY-LICENSE-ROUTES.json` | Where the source, the license and the notices of each component are |
| `ubuntu/`, `notices/ubuntu/` | Ubuntu source packages with their patches, and the license texts from the image, such as for Ghostscript, Python and OpenJDK |
| `upstream/` | FreeRDP, Guacamole and Tomcat with their signatures |
| `nested/`, `notices/nested/`, `supplement/` | Java libraries, Node.js, and their notices |
| `hyperwatch-source/` | The source code of HyperWatch, with the build of the gateway and the Windows package. It has no Git repository. [Building](BUILDING.md#what-you-need) says how to make one. |
| `source-input-supplement/`, `guacamole-source-notice/` | Scripts, patches and notices for building the components |

## Python source variant

For the Ubuntu package `python3.12`, version `3.12.3-1ubuntu0.19`, the ZIP has a documented variant of the source. Two archives that are only used by Python's own tests are left out. Those tests are skipped without them. The program code, the patches of Ubuntu and the license texts are complete. `PYTHON-SOURCE-REPACK-PROVENANCE.json` in the same folder lists the changes and all SHA-256 values. The new `.dsc` file is not signed. Extract it with `dpkg-source --require-strong-checksums -x`.

## GCC source variant

The source of GCC is also a documented variant, without one test file. See `GCC-SOURCE-DELIVERY.md` and `GCC-SOURCE-REPACK-PROVENANCE.json` in the ZIP.

## Rebuild the gateway and package

[Building](BUILDING.md) explains how to build the Linux image and the Windows package from the source, also with a changed component. For a changed component, begin with `SOURCE-DELIVERY-REBUILD.md` in the ZIP. Build both from the same commit, keep all licenses and notices, and install the result with Setup.
