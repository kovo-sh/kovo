# Kovo: the ONLY script that runs elevated. Turns on the Windows features WSL2 still needs and installs the
# pinned WSL MSI (re-verifying its SHA-256 in the elevated context). Never restarts the machine itself.
# -Features: their names, separated by commas (`-File` passes no arrays); empty when WSL2 has all it needs.
# Exit codes: 0 done, 3010 restart required, 2 MSI hash mismatch, anything else = the failing tool's code.
# -BusyFile: written while the MSI waits behind Windows Installer / Windows Update, so setup can say so (message only:
# nothing here times out or gives up).
param(
  [string]$Features = '',
  [string]$MsiPath = '',
  [string]$MsiSha256 = '',
  [string]$BusyFile = ''
)
$ErrorActionPreference = 'Stop'
$restart = $false
$busyMarked = $false
# Another Windows Installer install holds this mutex; ours waits for it. Checked before ours starts (ours takes it).
function Test-InstallerBusy {
  $mutex = $null
  try { $held = [System.Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$mutex) } catch { $held = $true }
  if ($null -ne $mutex) { $mutex.Dispose() }
  return $held
}
# Windows Update is installing or removing updates right now (Windows Update Agent API).
function Test-UpdateBusy {
  try { return [bool](New-Object -ComObject 'Microsoft.Update.Installer').IsBusy } catch { return $false }
}
function Set-BusyMarker {
  if ($script:busyMarked -or $BusyFile -eq '') { return }
  Set-Content -LiteralPath $BusyFile -Value 'busy' -Encoding ascii -ErrorAction SilentlyContinue
  $script:busyMarked = $true
}
if ($Features -ne '') {
  foreach ($feature in $Features.Split(',')) {
    $p = Start-Process -FilePath "$env:SystemRoot\System32\dism.exe" -Wait -PassThru -WindowStyle Hidden `
      -ArgumentList @('/online', '/enable-feature', "/featurename:$feature", '/all', '/norestart')
    if ($p.ExitCode -eq 3010) { $restart = $true } elseif ($p.ExitCode -ne 0) { exit $p.ExitCode }
  }
}
if ($MsiPath -ne '') {
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $MsiPath).Hash.ToLowerInvariant()
  if ($actual -ne $MsiSha256.ToLowerInvariant()) { exit 2 }
  if ((Test-InstallerBusy) -or (Test-UpdateBusy)) { Set-BusyMarker }
  $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -PassThru -WindowStyle Hidden `
    -ArgumentList @('/i', "`"$MsiPath`"", '/qn', '/norestart')
  # Keep the handle so the exit code survives; look at Windows Update every few seconds while the MSI runs.
  $null = $p.Handle
  while (-not $p.WaitForExit(5000)) { if (Test-UpdateBusy) { Set-BusyMarker } }
  if ($p.ExitCode -eq 3010 -or $p.ExitCode -eq 1641) { $restart = $true } elseif ($p.ExitCode -ne 0) { exit $p.ExitCode }
}
if ($restart) { exit 3010 }
exit 0
