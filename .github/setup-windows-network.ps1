#!/usr/bin/env pwsh
Add-Type @'
using System;
using System.Runtime.InteropServices;

public static class NetIoApi
{
    [StructLayout(LayoutKind.Sequential)]
    public struct DNS_INTERFACE_SETTINGS
    {
        public uint Version;
        public ulong Flags;
        [MarshalAs(UnmanagedType.LPWStr)] public string Domain;
        [MarshalAs(UnmanagedType.LPWStr)] public string NameServer;
        [MarshalAs(UnmanagedType.LPWStr)] public string SearchList;
        public uint RegistrationEnabled;
        public uint RegisterAdapterName;
        public uint EnableLLMNR;
        public uint QueryAdapterName;
        [MarshalAs(UnmanagedType.LPWStr)] public string ProfileNameServer;
    }

    [DllImport("Iphlpapi.dll", SetLastError = true)]
    public static extern int SetInterfaceDnsSettings(
        Guid Interface,
        ref DNS_INTERFACE_SETTINGS Settings);
}
'@

$ErrorActionPreference = 'Stop'

$wdkSource = 'https://download.microsoft.com/download/7e94e645-61e3-479b-811b-981b4c514d5d/KIT_BUNDLE_WDK_MEDIACREATION/Installers'
$wdkFiles = [ordered]@{
  'Windows Tools Versioned-x86_en-us.msi' = 'C5F0ACC93EEDCCAAF9FDCA1A013017E7ED6AC98FCC8144594F63CE74119830D4'
  'cbebe232e33bda55ca54bcccbe1e2abb.cab' = 'E41C819D01F23DC9E1EB9E001274186B68519BC27456601C301E85866D649043'
  'cdb5230300947c91317984f4de9a10d3.cab' = 'F4D472343E4ADFDF4EB6625B8DA8C9BFF24304049B8F3C9C0E210F79A5F2F9F1'
  'df4751bef4fb9442625389fc81d63c30.cab' = '7DB4F0C2081977657FE2BBC01042B5B3E75922095338F2E4542CC406AB030F25'
}

$wdkDirectory = Join-Path $env:RUNNER_TEMP 'wdk-tools'
New-Item -ItemType Directory -Path $wdkDirectory -Force | Out-Null
foreach ($file in $wdkFiles.Keys) {
  $path = Join-Path $wdkDirectory $file
  Invoke-WebRequest -Uri "$wdkSource/$([uri]::EscapeDataString($file))" -OutFile $path
  if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $wdkFiles[$file]) {
    throw "Invalid checksum for $file"
  }
}

$wdkInstaller = Join-Path $wdkDirectory 'Windows Tools Versioned-x86_en-us.msi'
$kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
$installLog = Join-Path $wdkDirectory 'install.log'
# This MSI feature contains the x64 tools; the other feature is for ARM64.
$install = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -Wait -PassThru -ArgumentList @(
  '/i', "`"$wdkInstaller`"", '/qn', '/norestart', '/l*v', "`"$installLog`"",
  'ADDLOCAL=fedaeeb4e4812646d1ab387d15a17b2f8d', "KITSROOT=`"$kitsRoot`""
)
if ($install.ExitCode -ne 0) {
  if (Test-Path -LiteralPath $installLog) {
    Get-Content -LiteralPath $installLog -Tail 80
  }

  throw "Windows WDK tools installation failed with exit code $($install.ExitCode)"
}

Get-NetAdapter | fl
Get-NetIPConfiguration | fl
Get-DnsClient  | fl
Get-DnsClientGlobalSetting | fl

$devgen = Get-Command devgen.exe -ErrorAction SilentlyContinue
if ($devgen) {
  $devgenPath = $devgen.Source
} else {
  $toolsDirectory = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Tools'
  if (-not (Test-Path -LiteralPath $toolsDirectory)) {
    throw "Windows Driver Kit tools directory not found: $toolsDirectory"
  }

  $devgenPath = Get-ChildItem -LiteralPath $toolsDirectory -Filter devgen.exe -File -Recurse |
    Where-Object { $_.Directory.Name -eq 'x64' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
}

if (-not $devgenPath) {
  throw 'devgen.exe not found in PATH or the Windows Driver Kit'
}

$loopbackInf = Join-Path $env:windir 'inf\netloop.inf'
if (-not (Test-Path -LiteralPath $loopbackInf)) {
  throw "Loopback driver not found: $loopbackInf"
}

$infHash = (Get-FileHash -LiteralPath $loopbackInf -Algorithm SHA256).Hash
$driverStore = Join-Path $env:windir 'System32\DriverStore\FileRepository'
$loopbackPackages = @(Get-ChildItem -LiteralPath $driverStore -Directory -Filter 'netloop.inf_amd64_*' |
  ForEach-Object {
    $packageInf = Join-Path $_.FullName 'netloop.inf'
    if ((Test-Path -LiteralPath $packageInf) -and
        (Get-FileHash -LiteralPath $packageInf -Algorithm SHA256).Hash -eq $infHash) {
      $packageInf
    }
  })
if ($loopbackPackages.Count -ne 1) {
  throw "Expected one matching loopback driver package; found $($loopbackPackages.Count)"
}

$loopbackInf = $loopbackPackages[0]

$adapter = Get-NetIPConfiguration |
  Where-Object { $_.NetAdapter.Status -eq 'Up' } |
  Select-Object -First 1
if (-not $adapter) {
  throw 'No active network adapter found'
}

$primarySuffix = 'primary.dnsjava.org'
Set-DnsClient -InterfaceIndex $adapter.InterfaceIndex -ConnectionSpecificSuffix $primarySuffix
if ((Get-DnsClient -InterfaceIndex $adapter.InterfaceIndex).ConnectionSpecificSuffix -ne $primarySuffix) {
  throw "Could not configure DNS suffix on interface $($adapter.InterfaceIndex)"
}

$netIoDnsSettings = [NetIoApi+DNS_INTERFACE_SETTINGS]::new()
$netIoDnsSettings.Version = 1
$netIoDnsSettings.Flags = 0x4 # DNS_SETTING_SEARCHLIST
$netIoDnsSettings.SearchList = "suffix1.dnsjava.org suffix2.dnsjava.org"

$status = [NetIoApi]::SetInterfaceDnsSettings(
    $adapter.NetAdapter.InterfaceGuid,
    [ref]$netIoDnsSettings)

if ($status -ne 0) {
    throw "SetInterfaceDnsSettings failed: $status"
}

$globalSuffixes = @('global1.dnsjava.org', 'global2.dnsjava.org')
Set-DnsClientGlobalSetting -SuffixSearchList $globalSuffixes
if ((Get-DnsClientGlobalSetting).SuffixSearchList -join ',' -ne ($globalSuffixes -join ',')) {
  throw 'Could not configure global DNS search suffixes'
}

$existingGuids = @(Get-NetAdapter -IncludeHidden | Select-Object -ExpandProperty InterfaceGuid)
& $devgenPath /add /bus ROOT /hardwareid '*MSLOOP'
if ($LASTEXITCODE -ne 0) {
  throw "DevGen failed with exit code $LASTEXITCODE"
}

& pnputil.exe /add-driver $loopbackInf /install
if ($LASTEXITCODE -ne 0) {
  throw "PnPUtil failed to install the loopback driver with exit code $LASTEXITCODE"
}

$created = @()
for ($attempt = 0; $attempt -lt 20; $attempt++) {
  $created = @(Get-NetAdapter -IncludeHidden | Where-Object {
    $_.InterfaceGuid -notin $existingGuids -and $_.InterfaceDescription -like '*Loopback*'
  })

  if ($created.Count -gt 0) {
    break
  }

  Start-Sleep -Seconds 1
}

if ($created.Count -ne 1) {
  Write-Host 'Network adapters:'
  Get-NetAdapter -IncludeHidden |
    Select-Object Name, InterfaceDescription, InterfaceGuid, Status, PnPDeviceID |
    Format-List | Out-String | Write-Host

  Write-Host 'DevGen devices and matching drivers:'
  $devices = @(Get-PnpDevice | Where-Object { $_.InstanceId -like 'ROOT\DEVGEN\*' })
  foreach ($device in $devices) {
    & pnputil.exe /enum-devices /instanceid $device.InstanceId /deviceids /drivers /interfaces
    if ($LASTEXITCODE -ne 0) {
      Write-Warning "PnPUtil could not enumerate $($device.InstanceId): exit code $LASTEXITCODE"
    }
  }

  throw "Expected one new loopback adapter; found $($created.Count)"
}

Disable-NetAdapter -InputObject $created[0] -Confirm:$false
$disabled = Get-NetAdapter -InterfaceIndex $created[0].InterfaceIndex -IncludeHidden

if ($disabled.Status -ne 'Disabled') {
  throw "Loopback adapter $($created[0].Name) was not disabled"
}

Add-Content -LiteralPath $env:GITHUB_ENV -Value "DNSJAVA_EXPECTED_WINDOWS_SUFFIXES=$primarySuffix $($netIoDnsSettings.SearchList) $($globalSuffixes -join ' ')"
Write-Host "Configured DNS suffix on $($adapter.InterfaceAlias) and disabled $($disabled.Name)"

Get-NetAdapter | fl
Get-NetIPConfiguration | fl
Get-DnsClient  | fl
Get-DnsClientGlobalSetting | fl
