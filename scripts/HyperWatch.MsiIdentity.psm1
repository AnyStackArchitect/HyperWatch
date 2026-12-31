# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
function Get-HyperWatchMsiIdentity {
    param([Parameter(Mandatory)][string]$Path)
    if(-not ('HyperWatch.Prerequisites.MsiIdentity' -as [type])){
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace HyperWatch.Prerequisites {
    public static class MsiIdentity {
        [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiOpenDatabase(string path,IntPtr persist,out uint database);
        [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiDatabaseOpenView(uint database,string query,out uint view);
        [DllImport("msi.dll")] static extern uint MsiViewExecute(uint view,uint record);
        [DllImport("msi.dll")] static extern uint MsiViewFetch(uint view,out uint record);
        [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiRecordGetString(uint record,uint field,StringBuilder value,ref uint length);
        [DllImport("msi.dll")] static extern uint MsiCloseHandle(uint handle);
        static string Text(uint record,uint field) {
            uint size=0;uint code=MsiRecordGetString(record,field,null,ref size);
            if((code!=0 && code!=234) || size>65536)throw new InvalidOperationException("MSI_PROPERTY_BOUNDS");
            size++;StringBuilder buffer=new StringBuilder((int)size);
            if(MsiRecordGetString(record,field,buffer,ref size)!=0)throw new InvalidOperationException("MSI_PROPERTY_READ");
            return buffer.ToString();
        }
        public static Dictionary<string,string> Read(string path) {
            uint database=0,view=0;Dictionary<string,string> result=new Dictionary<string,string>(StringComparer.Ordinal);
            try {
                // NULL persistence opens the database read-only. No installer
                // session, custom action, repair, or product enumeration runs.
                if(MsiOpenDatabase(path,IntPtr.Zero,out database)!=0)throw new InvalidOperationException("MSI_DATABASE_READ");
                if(MsiDatabaseOpenView(database,"SELECT `Property`,`Value` FROM `Property`",out view)!=0 || MsiViewExecute(view,0)!=0)throw new InvalidOperationException("MSI_PROPERTY_VIEW");
                for(int count=0;count<4096;count++) {
                    uint record=0;uint code=MsiViewFetch(view,out record);
                    if(code==259)return result;
                    if(code!=0)throw new InvalidOperationException("MSI_PROPERTY_FETCH");
                    try {string name=Text(record,1);if(name=="ProductCode" || name=="ProductName" || name=="ProductVersion")result.Add(name,Text(record,2));}
                    finally{MsiCloseHandle(record);}
                }
                throw new InvalidOperationException("MSI_PROPERTY_COUNT");
            } finally{if(view!=0)MsiCloseHandle(view);if(database!=0)MsiCloseHandle(database);}
        }
    }
}
'@ -ErrorAction Stop
    }
    return [HyperWatch.Prerequisites.MsiIdentity]::Read([IO.Path]::GetFullPath($Path))
}

function Test-HyperWatchInstalledMsiIdentity {
    param([Parameter(Mandatory)][string]$ProductCode,[Parameter(Mandatory)][string]$ProductVersion)
    foreach($base in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
        $path=Join-Path $base $ProductCode
        if(Test-Path -LiteralPath $path){
            $value=Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            if([version]([string]$value.DisplayVersion) -ne [version]$ProductVersion){throw 'MICROSOFT_PREREQUISITE_VERSION_MISMATCH'}
            return $true
        }
    }
    return $false
}
function Assert-HyperWatchPrerequisiteAdministrator {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    if(-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'ADMINISTRATOR_TOKEN_REQUIRED'}
}

function Assert-HyperWatchInteractivePrerequisiteSession {
    if(-not [Environment]::UserInteractive -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0){
        throw 'MICROSOFT_PREREQUISITE_INTERACTIVE_SESSION_REQUIRED: Install the prerequisite as an interactive administrator, then rerun HyperWatch Setup.'
    }
}

function Invoke-HyperWatchMicrosoftPrerequisiteInstaller {
    param([Parameter(Mandatory)][string]$Path)
    Assert-HyperWatchInteractivePrerequisiteSession
    # No UI-suppression options or license properties. Where the vendor MSI
    # includes an agreement page, only the administrator can accept it.
    Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'msiexec.exe') -ArgumentList @('/i',('"{0}"' -f $Path),'/norestart') -PassThru
}

Export-ModuleMember -Function Assert-HyperWatchPrerequisiteAdministrator,Get-HyperWatchMsiIdentity,Test-HyperWatchInstalledMsiIdentity,Assert-HyperWatchInteractivePrerequisiteSession,Invoke-HyperWatchMicrosoftPrerequisiteInstaller
