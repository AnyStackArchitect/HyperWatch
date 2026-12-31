# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Resolve both sides under the same Windows path rules. GetFullPath may expand
# an existing 8.3 name; normalizing only the recorded side rejects a true match.
function Test-HyperWatchBackupSource {
    [CmdletBinding()]
    param([AllowNull()][string]$RecordedPath,[AllowNull()][string]$RequestedPath)
    if ([string]::IsNullOrWhiteSpace($RecordedPath) -or [string]::IsNullOrWhiteSpace($RequestedPath)) { return $false }
    try {
        return ([IO.Path]::GetFullPath($RecordedPath)).Equals(
            [IO.Path]::GetFullPath($RequestedPath),[StringComparison]::OrdinalIgnoreCase)
    } catch { return $false }
}
Export-ModuleMember -Function Test-HyperWatchBackupSource
