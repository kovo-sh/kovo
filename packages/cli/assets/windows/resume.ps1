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
# How setup ended, from its exit code (AGENT_EXIT_CODES in packages/cli/src/agent-envelope.mjs):
#   ready  = setup finished;                 person = the user has one thing to do
#   agent  = a normal stop: Kovo is running and the coding agent does the next step
#   failed = a real failure, and any code setup should not return (also none at all: Node did not start)
function Get-SetupEnding($ExitCode, [bool]$Finished) {
  if ($null -eq $ExitCode) { return 'failed' }
  switch ($ExitCode) {
    0 { if ($Finished) { return 'ready' } else { return 'agent' } }
    3 { return 'person' }
    10 { return 'agent' }
    11 { return 'agent' }
    default { return 'failed' }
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
# The old console's raster font has only the characters of its code page: Kovo prints "ok" where that has no check mark.
$check = [string][char]0x221A
$codePage = [Console]::OutputEncoding
if ($codePage.GetString($codePage.GetBytes($check)) -eq $check) { $env:KOVO_CONSOLE_CHECK_MARK = '1' }
& $Node $Cli setup --resume
$code = $LASTEXITCODE
Write-Host ''
# A finished run always records `ready` anew. Exit code 0 without that means the lab still waits for the agent.
$readyAt = Get-ReadyAt (Read-KovoState)
$ending = Get-SetupEnding $code ($readyAt -ne '' -and $readyAt -ne $readyAtStart)
if ($ending -eq 'ready') {
  # Setup ends in the chat: no browser opens. A toast may be hidden by Do Not Disturb, so the window keeps the final
  # message until it is dismissed.
  Write-Host '  Done. Kovo is ready.' -ForegroundColor Green
  Write-Host ''
  Wait-Close
  exit 0
}
if ($ending -eq 'agent') {
  Write-Host '  Kovo is running. Go back to your coding agent to continue.' -ForegroundColor Gray
} else {
  $color = if ($ending -eq 'person') { 'Yellow' } else { 'Red' }
  $what = if ($ending -eq 'person') { '  Kovo needs you for the step above.' } else { "  Kovo setup stopped (exit code $code)." }
  $next = if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    '  Kovo setup opens again at your next sign-in, or ask your coding agent to run: kovo setup --json'
  } else {
    '  Ask your coding agent to run: kovo setup --json'
  }
  Write-Host $what -ForegroundColor $color
  Write-Host $next -ForegroundColor $color
}
Write-Host '  This window closes by itself once setup finishes.'
Write-Host ''
Wait-Close -WhenReady
exit $code
