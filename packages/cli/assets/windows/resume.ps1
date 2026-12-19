# Kovo: the visible, branded "Kovo setup" window (run by the logon task with -AtLogon, and by the Start-menu shortcut).
# Runs `kovo setup --resume` with Kovo's pinned Node; setup prints one progress line per step and, when it stops
# without finishing, also shows a toast. The window keeps the final message, and closes by itself once setup finishes
# elsewhere (e.g. the coding agent completes it) or Kovo is uninstalled.
param(
  [Parameter(Mandatory = $true)][string]$Node,
  [Parameter(Mandatory = $true)][string]$Cli,
  [switch]$AtLogon
)
# Same name as RESUME_TASK in packages/cli/src/runtime/windows.mjs.
$taskName = 'Kovo setup'
$kovoHome = if ($env:KOVO_HOME) { $env:KOVO_HOME } else { Join-Path $env:USERPROFILE '.kovo' }
$stateFile = Join-Path $kovoHome 'setup-state.json'
function Read-KovoState {
  if (-not (Test-Path -LiteralPath $stateFile)) { return $null }
  try { return Get-Content -Raw -LiteralPath $stateFile | ConvertFrom-Json } catch { return $null }
}
# When `ready` was last recorded ('' while it is not done). A finished setup keeps `ready` done, so only a newer
# record means setup finished again elsewhere after this window opened.
function Get-ReadyAt($s) {
  if ($null -ne $s -and [string]$s.steps.ready.status -eq 'done') { return [string]$s.steps.ready.at }
  return ''
}
# Wait for Enter, but close on our own once nothing is left to show: Kovo was uninstalled (CLI or state gone), or
# (-WhenReady) setup re-recorded `ready` from another surface after this window opened.
function Wait-Close([switch]$WhenReady) {
  Write-Host -NoNewline '  Press Enter to close this window. '
  while ($true) {
    if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Enter') { return }
    if (-not (Test-Path -LiteralPath $Cli) -or -not (Test-Path -LiteralPath $stateFile)) { return }
    if ($WhenReady) {
      $readyAt = Get-ReadyAt (Read-KovoState)
      if ($readyAt -ne '' -and $readyAt -ne $readyAtStart) { return }
    }
    Start-Sleep -Seconds 2
  }
}
$Host.UI.RawUI.WindowTitle = 'Kovo setup'
Write-Host ''
Write-Host '  Kovo setup' -ForegroundColor Cyan
$before = Read-KovoState
$readyAtStart = Get-ReadyAt $before
if ($AtLogon -and $null -ne $before -and $before.restartPending -eq $true) {
  Write-Host '  Finishing the setup you started before Windows restarted.'
} else {
  Write-Host '  Continuing Kovo setup.'
}
Write-Host ''
$env:KOVO_SETUP_WINDOW = '1'
& $Node $Cli setup --resume
$code = $LASTEXITCODE
Write-Host ''
if ($code -eq 0) {
  # "Restart now": the dashboard was opened in the browser, so a short countdown. "Later" (or an unreadable state):
  # a toast may be hidden by Do Not Disturb, so the window keeps the final message until it is dismissed.
  $after = Read-KovoState
  $choice = if ($null -ne $after) { [string]$after.restart.choice } else { '' }
  if ($choice -ne 'now') {
    Write-Host '  Done. Kovo is ready. Click the Kovo notification, or run: kovo login, to open your dashboard.' -ForegroundColor Green
    Write-Host ''
    Wait-Close
    exit 0
  }
  Write-Host '  Done. Kovo is ready and your dashboard is open in the browser.' -ForegroundColor Green
  for ($i = 30; $i -gt 0; $i--) {
    Write-Host -NoNewline "`r  This window closes in $i s (press any key to close it now). "
    if ([Console]::KeyAvailable) { break }
    Start-Sleep -Seconds 1
  }
  exit 0
}
$next = if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
  '  Kovo setup opens again at your next sign-in, or ask your coding agent to run: kovo setup --json'
} else {
  '  Ask your coding agent to run: kovo setup --json'
}
$color = if ($code -eq 3) { 'Yellow' } else { 'Red' }
$what = if ($code -eq 3) { '  Kovo needs you for the step above.' } else { "  Kovo setup stopped (exit code $code)." }
Write-Host $what -ForegroundColor $color
Write-Host $next -ForegroundColor $color
Write-Host '  This window closes by itself once setup finishes.'
Write-Host ''
Wait-Close -WhenReady
exit $code
