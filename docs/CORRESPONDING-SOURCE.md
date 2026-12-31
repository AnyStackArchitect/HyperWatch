<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Source code of the components

HyperWatch itself is licensed under AGPL-3.0-only, with the attribution term in [NOTICE.md](../NOTICE.md). Its source is this repository. The Windows package also contains components of others, which keep their own licenses. Several of these licenses give you the right to the source code. It is part of each release:

- `HyperWatch-1.3.9-corresponding-source.zip`
- `HyperWatch-1.3.9-source.release.json`, its manifest with size and SHA-256
- `SHA256SUMS.txt`

Download them from the [1.3.9 release](https://github.com/AnyStackArchitect/HyperWatch/releases/tag/v1.3.9). You do not need them to install or use HyperWatch.

Compare the SHA-256 of the ZIP with `SHA256SUMS.txt` before you extract it. [What it contains](SOURCE-DELIVERY-CONTENTS.md) describes the folders. `SOURCE-DELIVERY-INDEX.json` in the ZIP names the exact source for each program in the package.

The source is offered at the same place as the program. This is the way that GPLv2 section 3 and section 6(d) of GPLv3 and AGPLv3 describe. For components under the LGPL, the ZIP also has what you need to replace the libraries.

**If you change HyperWatch** and let others use it over a network, section 13 of the AGPL asks you to offer them the source of your version. [Building](BUILDING.md) explains how to build a changed gateway and package, so that all parts belong together. Keep the integrity checks on.

URL Rewrite, Application Request Routing and WSL are not in the package. You get them from Microsoft under Microsoft's terms. [Components and licenses](COMPONENT-DISTRIBUTION.md) lists everything.
