# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference='Stop'
$Root=(Resolve-Path $Root).Path
New-Item -ItemType Directory -Path $Output -Force | Out-Null
try {
    if (-not $env:HYPERWATCH_TEST_BROWSER) {
        $tools=Join-Path $env:RUNNER_TEMP 'hw-browser-tools-1.63.0'
        $env:PLAYWRIGHT_BROWSERS_PATH=Join-Path $tools 'browsers'
        & npm.cmd install --prefix $tools --ignore-scripts --no-audit --no-fund playwright@1.63.0
        if ($LASTEXITCODE -ne 0) { throw 'BLOCKED: isolated browser dependency could not be installed.' }
        & node (Join-Path $tools 'node_modules\playwright\cli.js') install chromium --no-shell
        if ($LASTEXITCODE -ne 0) { throw 'BLOCKED: test Chromium could not be provisioned.' }
        $env:HW_BROWSER_MODULE=Join-Path $tools 'node_modules\playwright'
        $env:HYPERWATCH_TEST_BROWSER=(& node -e "process.stdout.write(require(process.env.HW_BROWSER_MODULE).chromium.executablePath())")
        if ($LASTEXITCODE -ne 0) { throw 'BLOCKED: test browser path could not be resolved.' }
    }
    Set-Location $Root
    & node tests/browser/review.mjs --root $Root --output $Output
    exit $LASTEXITCODE
} catch {
    @{verdict='BLOCKED';error=$_.Exception.Message;kind='browser prerequisite';cases=@()} | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $Output 'results.json') -Encoding UTF8
    Write-Error $_
    exit 2
}
