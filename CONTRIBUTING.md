<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Contribute to HyperWatch

Thank you for helping. Bug reports with exact steps are as welcome as code.

## Before you start

- Search the issues first. For a larger change, open an issue before you write code.
- Keep to one topic for each pull request.
- Never add real host names, addresses, customer data, passwords, certificates, databases, logs or screenshots of a real environment.
- Do not report security problems here. See the [security policy](SECURITY.md).

## What HyperWatch is and is not

HyperWatch reads and shows. A change must not make it

- create, move, configure or patch VMs, hosts or clusters
- run commands of a user's choice on a host
- show missing or old data as current, zero or healthy
- mix the sign-in of users, the account for collection, and browser RDP

HyperWatch installs nothing with npm. A new component needs a good reason, a fixed version and a compatible license.

## Test your change

[Build and test](docs/BUILDING.md#run-the-tests) has all commands. At least:

```powershell
npm test
npm run smoke
node scripts/check-source-attribution.mjs
```

On Windows also:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\powershell-validate.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-HyperWatchPublicReadiness.ps1
```

- Add a test that fails without your change.
- Do not delete, skip or loosen a test to make it pass. If a test is wrong, say why.
- For a change to copy and paste, change the [clipboard rules](docs/CLIPBOARD-RULES.md) first.
- Say what you tested on a real server and what you did not.

## Files

- Each source file starts with the copyright line and `SPDX-License-Identifier: AGPL-3.0-only`. List a new file in `FIRST-PARTY-ATTRIBUTION.json`.
- Write documentation for administrators, in short plain sentences. Check each name of a button against the program.
- Update the documentation and the [changelog](CHANGELOG.md) together with the program.
- With each release, take the finished points out of the [roadmap](ROADMAP.md) and write down what is planned for the version after it.

## License

HyperWatch is licensed under [AGPL-3.0-only](LICENSE) with the attribution term in [NOTICE.md](NOTICE.md). Your contribution is under the same license. Contribute only what you may license this way.
