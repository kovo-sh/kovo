# Kovo: the ONLY script that runs elevated. Turns on the two Windows features WSL2 needs and installs the
# pinned WSL MSI (re-verifying its SHA-256 in the elevated context). Never restarts the machine itself.
# Exit codes: 0 done, 3010 restart required, 2 MSI hash mismatch, anything else = the failing tool's code.
param(
  [switch]$EnableFeatures,
  [string]$MsiPath = '',
  [string]$MsiSha256 = ''
)
$ErrorActionPreference = 'Stop'
$restart = $false
if ($EnableFeatures) {
  foreach ($feature in @('Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform')) {
    $p = Start-Process -FilePath "$env:SystemRoot\System32\dism.exe" -Wait -PassThru -WindowStyle Hidden `
      -ArgumentList @('/online', '/enable-feature', "/featurename:$feature", '/all', '/norestart')
    if ($p.ExitCode -eq 3010) { $restart = $true } elseif ($p.ExitCode -ne 0) { exit $p.ExitCode }
  }
}
if ($MsiPath -ne '') {
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $MsiPath).Hash.ToLowerInvariant()
  if ($actual -ne $MsiSha256.ToLowerInvariant()) { exit 2 }
  $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -Wait -PassThru -WindowStyle Hidden `
    -ArgumentList @('/i', "`"$MsiPath`"", '/qn', '/norestart')
  if ($p.ExitCode -eq 3010 -or $p.ExitCode -eq 1641) { $restart = $true } elseif ($p.ExitCode -ne 0) { exit $p.ExitCode }
}
if ($restart) { exit 3010 }
exit 0
