<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Security policy

## Report a problem

Send suspected security problems confidentially to **contact@anystackarchitect.com**. Do not open a public issue or pull request for them.

Please include:

- the version of HyperWatch
- what an attacker could do, and which access they need for it
- the steps to reproduce it, without real passwords, names, addresses or customer data

Do not send databases, backups, keys or passwords.

Security work is best effort. There are no guaranteed response times and no fixed dates for corrections.

## Versions

Corrections are made for the latest release only. The current one is on the [releases page](https://github.com/AnyStackArchitect/HyperWatch/releases).

## Before you install

- Download HyperWatch only from [AnyStackArchitect/HyperWatch](https://github.com/AnyStackArchitect/HyperWatch/releases) and [check the SHA-256](docs/RELEASE-VERIFICATION.md). The package is not signed. The check proves that the file is unchanged, not who published it.
- Keep security software, certificate checks and Windows Authentication on. If one of them stops HyperWatch, please report that instead.
- Read [the security model](docs/THREAT-MODEL.md). It says what HyperWatch protects and what remains your task.
