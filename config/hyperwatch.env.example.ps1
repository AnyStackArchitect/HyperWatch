# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Copy to config\hyperwatch.env.ps1 and adjust for the deployment host.
$env:HYPERWATCH_COLLECTOR_MODE = 'powershell'
$env:HYPERWATCH_BIND = '127.0.0.1'
$env:PORT = '8787'
$env:HYPERWATCH_SEED_DEMO = 'false'

# Host-owned SMTP egress policy. Unset, email may use public relays on ports
# 25, 465, 587 and 2525 only. Set it to list the exact relays allowed; internal
# relays also need their exact addresses, for example:
# $env:HYPERWATCH_SMTP_ALLOWLIST = '[{"host":"smtp.contoso.local","port":587,"addresses":["10.0.0.25"]}]'

# Human web access: production HyperWatch is published through same-host IIS over HTTPS.
# IIS performs Windows Authentication (Kerberos/NTLM) and the bridge assigns Reader,
# Operator, or Admin from the fixed HyperWatch-owned local role-group SIDs.
$env:HYPERWATCH_AUTH_MODE = 'windows-proxy'
$env:HYPERWATCH_GROUP_SOURCE = 'bridge-role'
$env:HYPERWATCH_PROXY_SECRET = 'replace-with-a-long-random-proxy-secret'

# The HyperWatch role-group SIDs are written by Setup into the protected runtime config.
# Routine membership administration is performed from Access Control in HyperWatch.
# Emergency recovery uses the elevated local Manage-HyperWatchAccessGroups.ps1
# RecoverAdmin workflow against the Setup ownership ledger; application Basic break-glass
# is not part of the HyperWatch 1.3 production bridge-role model.

