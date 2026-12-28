# Kovo: non-admin launcher for the single elevated (UAC) step.
# Runs enable-wsl.ps1 elevated via Start-Process -Verb RunAs and reports machine-readable lines:
#   KOVO_UAC_DECLINED            the user clicked "No", or Windows cancelled the unanswered prompt (Win32 error 1223)
#   KOVO_UAC_APPROVED            the user clicked "Yes": the elevated helper runs (also written to -ApprovedFile at
#                                once, so setup stops saying "waiting for you" while dism + the MSI still run)
#   KOVO_ELEVATED_EXIT=<code>    the elevated helper exited with <code> (0, 3010 = restart required, ...)
# -BusyFile is passed on: the elevated helper writes it while the WSL MSI waits behind Windows Installer / Update.
param(
  [Parameter(Mandatory = $true)][string]$Script,
  [Parameter(Mandatory = $true)][string]$ApprovedFile,
  [Parameter(Mandatory = $true)][string]$BusyFile,
  [string]$MsiPath = '',
  [string]$MsiSha256 = '',
  [string]$Features = ''
)
$ErrorActionPreference = 'Stop'
$argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$Script`"", '-BusyFile', "`"$BusyFile`"")
if ($Features -ne '') { $argList += @('-Features', $Features) }
if ($MsiPath -ne '') { $argList += @('-MsiPath', "`"$MsiPath`"", '-MsiSha256', $MsiSha256) }
try {
  $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -PassThru -WindowStyle Hidden -ArgumentList $argList
} catch [System.ComponentModel.Win32Exception] {
  if ($_.Exception.NativeErrorCode -eq 1223) { Write-Output 'KOVO_UAC_DECLINED'; exit 0 }
  throw
} catch [System.InvalidOperationException] {
  # PowerShell 5.1 wraps the UAC cancel ("The operation was canceled by the user") in InvalidOperationException.
  $inner = $_.Exception.InnerException
  if ($inner -is [System.ComponentModel.Win32Exception] -and $inner.NativeErrorCode -eq 1223) { Write-Output 'KOVO_UAC_DECLINED'; exit 0 }
  if ($_.Exception.Message -match 'canceled by the user') { Write-Output 'KOVO_UAC_DECLINED'; exit 0 }
  throw
}
# Touch the handle now: without -Wait, .NET only keeps the exit code of a process whose handle was opened before exit.
$null = $p.Handle
Set-Content -LiteralPath $ApprovedFile -Value 'approved' -Encoding ascii
Write-Output 'KOVO_UAC_APPROVED'
$p.WaitForExit()
Write-Output ("KOVO_ELEVATED_EXIT=" + $p.ExitCode)
exit 0
