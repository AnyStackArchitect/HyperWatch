# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# HyperWatch 1.3 qualification uses the current native service baseline.
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'native-deployment-lifecycle.ps1')
exit $LASTEXITCODE
