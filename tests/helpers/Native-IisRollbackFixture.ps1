# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

function Test-NativeIisRollbackFixture([string]$Package,[string]$Root,$Access){
  Import-Module WebAdministration -ErrorAction Stop
  $oldFail=$env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_IIS;$oldRestore=$env:HYPERWATCH_TEST_FAIL_IIS_RESTORE
  foreach($variant in @('proven','unproven')){
    $siteName='HW-Native-IIS-'+[guid]::NewGuid().ToString('N')
    $sitePath=Join-Path $Root ('iis-'+$variant)
    $install=Join-Path $Root ('iis-'+$variant+'-install');$data=$install+'-data';$logs=$install+'-logs'
    $createdSite=$false;$createdPool=$false
    try{
      New-Item -ItemType Directory -Path $sitePath|Out-Null
      $webConfig=Join-Path $sitePath 'web.config'
      '<configuration><!-- original-iis-state --></configuration>'|Set-Content $webConfig -Encoding UTF8
      $original=(Get-FileHash $webConfig).Hash
      New-WebAppPool -Name $siteName|Out-Null;$createdPool=$true
      Set-ItemProperty "IIS:\AppPools\$siteName" -Name managedRuntimeVersion -Value 'v4.0'
      Set-ItemProperty "IIS:\AppPools\$siteName" -Name managedPipelineMode -Value 'Integrated'
      $listener=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
      $listener.Start();$port=([Net.IPEndPoint]$listener.LocalEndpoint).Port;$listener.Stop()
      New-Website -Name $siteName -PhysicalPath $sitePath -ApplicationPool $siteName -IPAddress '127.0.0.1' -Port $port|Out-Null;$createdSite=$true
      Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $false
      Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled -Value $true
      $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_IIS='true'
      $env:HYPERWATCH_TEST_FAIL_IIS_RESTORE=if($variant -eq 'unproven'){'true'}else{$null}
      if((Install-NativeFixture $Package $install $data $logs $Access -IisSitePath $sitePath -IisIdentity ('IIS AppPool\'+$siteName)) -eq 0){throw "Injected $variant IIS-stage install failure succeeded."}
      if(($script:NativeInstallLastOutput -replace '\s+',' ') -notmatch 'Injected installer failure after IIS publishing changes'){throw 'IIS rollback fixture never reached its intended publication failure stage.'}
      foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw "IIS failure left $name registered."}}
      foreach($path in @($install,$data,$logs)){if(Test-Path $path){throw 'IIS-stage rollback stranded application/data/log state.'}}
      $app=Get-WebApplication -Site $siteName -Name 'app' -ErrorAction SilentlyContinue
      if($variant -eq 'proven'){
        if((Get-FileHash $webConfig).Hash -ne $original -or $app){throw 'Proven IIS rollback did not restore original publication state.'}
        foreach($path in @('app','assets','bin\HyperWatch.WindowsAuthBridge.dll')){if(Test-Path (Join-Path $sitePath $path)){throw "Proven rollback left created IIS publication $path"}}
      }elseif(-not $app){throw 'Unproven IIS restoration did not retain its external state for diagnosis.'}
    }catch{
      Save-NativeFixtureFailure $Root $install $logs $_.Exception.Message
      $evidence=$env:HYPERWATCH_NATIVE_EVIDENCE
      if(-not $evidence){$evidence=Join-Path ([IO.Path]::GetTempPath()) ('hw-native-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT)}
      $target=Join-Path (Join-Path $evidence (Split-Path -Leaf $Root)) ('iis-'+$variant)
      New-Item -ItemType Directory -Path $target -Force|Out-Null
      if(Test-Path $webConfig){Copy-Item -LiteralPath $webConfig -Destination (Join-Path $target 'web.config')}
      @{site=$siteName;physicalPath=$sitePath;originalWebConfigSha256=$original;installOutput=$script:NativeInstallLastOutput}|ConvertTo-Json -Depth 5|Set-Content (Join-Path $target 'rollback.json') -Encoding UTF8
      if($createdSite){Get-WebApplication -Site $siteName|Select-Object path,physicalPath,applicationPool|ConvertTo-Json|Set-Content (Join-Path $target 'applications.json') -Encoding UTF8;Get-WebBinding -Name $siteName|Select-Object protocol,bindingInformation|ConvertTo-Json|Set-Content (Join-Path $target 'bindings.json') -Encoding UTF8}
      throw
    }finally{
      $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_IIS=$oldFail;$env:HYPERWATCH_TEST_FAIL_IIS_RESTORE=$oldRestore
      try{
        Remove-TestRuntime $Root $install (Join-Path $env:ProgramData 'HyperWatch-CollectorVault')
        if($createdSite){
          $site=Get-Website -Name $siteName -ErrorAction Stop
          if([IO.Path]::GetFullPath($site.physicalPath) -ne [IO.Path]::GetFullPath($sitePath)){throw 'IIS fixture path ownership changed.'}
          Remove-Website -Name $siteName -ErrorAction Stop
        }
        if($createdPool){Remove-WebAppPool -Name $siteName -ErrorAction Stop}
      }catch{Save-NativeFixtureFailure $Root $install $logs ('IIS cleanup: '+$_.Exception.Message);throw}
    }
  }
}
