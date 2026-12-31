# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Read-only qualification inspection must not pin the installed DLL that the
# real lifecycle is about to replace/remove. This assembly grants no native
# authority and is used only to decode independently observed record bytes.
function Read-HyperWatchQualificationAssembly([string]$Path){
    [byte[]]$bytes=[IO.File]::ReadAllBytes($Path)
    return [Reflection.Assembly]::Load($bytes)
}
