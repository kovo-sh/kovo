# Kovo: the visible, branded "Kovo setup" window (run by the logon task with -AtLogon, and by the Start-menu shortcut).
# Runs `kovo setup --resume` with Kovo's pinned Node; setup prints one progress line per step and, when it stops
# without finishing, also shows a toast. The window keeps the final message, and closes by itself once setup finishes
# elsewhere (e.g. the coding agent completes it) or Kovo is uninstalled.
# At the end it offers the way back to the chat Kovo was installed from (packages/cli/src/agent-chat.mjs). With -Chat it is the
# new terminal window that way opens: it runs the agent, and is an ordinary PowerShell once the agent ends.
param(
  [Parameter(Mandatory = $true)][string]$Node,
  [Parameter(Mandatory = $true)][string]$Cli,
  [switch]$AtLogon,
  [switch]$Chat
)
# Same name as RESUME_TASK in packages/cli/src/runtime/windows.mjs.
$taskName = 'Kovo setup'
$kovoHome = if ($env:KOVO_HOME) { $env:KOVO_HOME } else { Join-Path $env:USERPROFILE '.kovo' }
$stateFile = Join-Path $kovoHome 'setup-state.json'
# Same names as in packages/cli/src/setup-windows.mjs.
$wayBackFile = Join-Path $kovoHome 'run\back-to-chat.json'
$openedFile = Join-Path $kovoHome 'run\back-to-chat-opened.json'
$answerFile = Join-Path $kovoHome 'run\setup-answer.json'
if ($Chat) {
  $start = @((Get-Content -Raw -Encoding UTF8 -LiteralPath $openedFile -ErrorAction Stop | ConvertFrom-Json).steps)[-1].start
  # What the user runs here from now on follows the computer's own rule for scripts, not the one this script was started with.
  Remove-Item -LiteralPath 'Env:PSExecutionPolicyPreference' -ErrorAction SilentlyContinue
  # cmd.exe, which runs an agent installed by npm, looks for programs in the current folder first: that is the app's.
  $env:NoDefaultCurrentDirectoryInExePath = '1'
  foreach ($variable in $start.env.PSObject.Properties) { [Environment]::SetEnvironmentVariable($variable.Name, $variable.Value) }
  Set-Location -LiteralPath $start.folder -ErrorAction Stop
  $arguments = @($start.arguments)
  & $start.file @arguments
  return
}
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
# Wait for Enter: $true once it was pressed, $false once nothing is left to show: Kovo was uninstalled (CLI or state gone),
# (-WhenReady) setup re-recorded `ready` from another surface after this window opened, or an agent has called Kovo since
# ($WayBack), so the user is in a chat again.
function Wait-Enter([string]$Prompt, $WayBack, [switch]$WhenReady) {
  Write-Host -NoNewline "  $Prompt "
  while ($true) {
    $pressed = [Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Enter'
    if (-not (Test-Path -LiteralPath $Cli) -or -not (Test-Path -LiteralPath $stateFile)) { return $false }
    $state = Read-KovoState
    if ($null -ne $WayBack -and $null -ne $state -and [string]$state.restart.chat.since -ne [string]$WayBack.since) { return $false }
    if ($pressed) { return $true }
    if ($WhenReady) {
      $readyAt = Get-ReadyAt $state
      if ($readyAt -ne '' -and $readyAt -ne $readyAtStart) { return $false }
    }
    Start-Sleep -Seconds 2
  }
}
# Whether a program on this computer opens this link. Without one Windows would offer to look for an app.
function Test-LinkProgram([string]$Link) {
  Add-Type -Namespace KovoShell -Name Links -MemberDefinition @'
[DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
public static extern int AssocQueryStringW(int flags, int what, string scheme, string extra, System.Text.StringBuilder text, ref int length);
'@
  $length = 0
  # ASSOCF_IS_PROTOCOL + ASSOCF_INIT_IGNOREUNKNOWN, ASSOCSTR_FRIENDLYAPPNAME. No program is a negative answer; without room for
  # the name, a program is S_FALSE.
  $answer = [KovoShell.Links]::AssocQueryStringW(0x1400, 4, $Link.Split(':')[0], [NullString]::Value, $null, [ref]$length)
  return $answer -ge 0
}
# Do one step of the way back. The chat's id and folder stay in the file: no command line here has them.
function Open-ChatStep($Start) {
  if ($Start.kind -eq 'link') { Start-Process -FilePath $Start.link -ErrorAction Stop; return }
  $window = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"", '-Node', "`"$Node`"", '-Cli', "`"$Cli`"", '-Chat')
  Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $window -ErrorAction Stop
}
# The end of this window: Enter opens the chat Kovo was installed from. Where Kovo cannot, the window says how the user does it,
# and Enter only closes it.
function Wait-End([switch]$WhenReady) {
  $wayBack = $null
  $steps = @()
  if (Test-Path -LiteralPath $wayBackFile) {
    try {
      $wayBack = Get-Content -Raw -Encoding UTF8 -LiteralPath $wayBackFile -ErrorAction Stop | ConvertFrom-Json
      $steps = @($wayBack.steps)
      foreach ($step in $steps) { if ($step.start.kind -eq 'link' -and -not (Test-LinkProgram $step.start.link)) { $steps = @(); break } }
    } catch { $steps = @() }
  }
  # What this window starts is not part of it.
  Remove-Item -LiteralPath 'Env:KOVO_SETUP_WINDOW', 'Env:KOVO_CONSOLE_CHECK_MARK', 'Env:PSExecutionPolicyPreference' -ErrorAction SilentlyContinue
  $opened = 0
  foreach ($step in $steps) {
    if (-not (Wait-Enter $step.ask $wayBack -WhenReady:$WhenReady)) { return }
    Write-Host ''
    try {
      # Before the last step: a chat that is opened twice would run twice.
      if ($opened -eq $steps.Count - 1) { Move-Item -LiteralPath $wayBackFile -Destination $openedFile -Force -ErrorAction Stop }
      Open-ChatStep $step.start
      $opened++
    } catch {
      Write-Host "  That did not work: $($_.Exception.Message)"
      break
    }
  }
  if ($steps.Count -gt 0 -and $opened -eq $steps.Count) { return }
  if ($null -ne $wayBack) { Write-Host "  $($wayBack.tell)" }
  [void](Wait-Enter 'Press Enter to close this window.' $wayBack -WhenReady:$WhenReady)
}
# The status of setup's last answer, as setup left it for this window (packages/cli/src/setup-windows.mjs); '' without one.
function Read-SetupStatus {
  try { return [string](Get-Content -Raw -LiteralPath $answerFile -ErrorAction Stop | ConvertFrom-Json).status } catch { return '' }
}
# How setup ended. An exit code other than 0 (or none at all: Node did not start) is a failure; the status says the rest:
#   ready  = setup finished;                 person = the user has one thing to do
#   agent  = a normal stop: Kovo is running and the coding agent, or a person without one, does the next step
#   failed = a real failure, and any status setup should not end with
function Get-SetupEnding($ExitCode, [string]$Status, [bool]$Finished) {
  if ($null -eq $ExitCode -or $ExitCode -ne 0) { return 'failed' }
  switch ($Status) {
    'ok' { if ($Finished) { return 'ready' } else { return 'agent' } }
    'needs_human' { return 'person' }
    'lab_file_needed' { return 'agent' }
    default { return 'failed' }
  }
}
# A click into an old console window starts to mark text there, and until that ends the window draws nothing: setup would look
# stuck. So the mouse marks nothing while setup draws. Returns the setting to put back, $null where it cannot be changed.
function Disable-MouseMarking {
  try {
    Add-Type -Namespace KovoConsole -Name Native -ErrorAction Stop -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern IntPtr GetStdHandle(int which);
[DllImport("kernel32.dll")]
public static extern bool GetConsoleMode(IntPtr console, out uint mode);
[DllImport("kernel32.dll")]
public static extern bool SetConsoleMode(IntPtr console, uint mode);
'@
    [uint32]$mode = 0
    # STD_INPUT_HANDLE
    if (-not [KovoConsole.Native]::GetConsoleMode([KovoConsole.Native]::GetStdHandle(-10), [ref]$mode)) { return $null }
    # Windows reads ENABLE_QUICK_EDIT_MODE (0x40) only together with ENABLE_EXTENDED_FLAGS (0x80), also to put it back.
    if (-not (Set-MouseMarking ([uint32](($mode -band 0xFFFFFFBFL) -bor 0x80)))) { return $null }
    return [uint32]($mode -bor 0x80)
  } catch { return $null }
}
function Set-MouseMarking([uint32]$Mode) {
  return [KovoConsole.Native]::SetConsoleMode([KovoConsole.Native]::GetStdHandle(-10), $Mode)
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
# Only what this run says counts.
Remove-Item -LiteralPath $wayBackFile, $answerFile -Force -ErrorAction SilentlyContinue
$marking = Disable-MouseMarking
try {
  & $Node $Cli setup --resume
  $code = $LASTEXITCODE
} finally {
  if ($null -ne $marking) { [void](Set-MouseMarking $marking) }
}
Write-Host ''
# A finished run always records `ready` anew. An `ok` without that means the lab still waits for the agent.
$after = Read-KovoState
$readyAt = Get-ReadyAt $after
# Whether a person set Kovo up without a coding agent: setup keeps that on record (packages/cli/src/setup-state.mjs `driver`).
$alone = $null -ne $after -and [string]$after.driver.kind -eq 'human'
$ending = Get-SetupEnding $code (Read-SetupStatus) ($readyAt -ne '' -and $readyAt -ne $readyAtStart)
if ($ending -eq 'ready') {
  # Setup ends in the chat: no browser opens. A toast may be hidden by Do Not Disturb, so the window keeps the final
  # message until it is dismissed.
  Write-Host '  Done. Kovo is ready.' -ForegroundColor Green
  Write-Host ''
  Wait-End
  exit 0
}
if ($ending -eq 'agent') {
  $next = if ($alone) { 'Do the step above, then open a terminal and run: kovo setup' } else { 'Go back to your coding agent to continue.' }
  Write-Host "  Kovo is running. $next" -ForegroundColor Gray
} else {
  $color = if ($ending -eq 'person') { 'Yellow' } else { 'Red' }
  $what = if ($ending -eq 'person') { '  Kovo needs you for the step above.' } else { "  Kovo setup stopped (exit code $code)." }
  $run = if ($alone) { 'open a terminal and run: kovo setup' } else { 'ask your coding agent to run: kovo setup --json' }
  $next = if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    "  Kovo setup opens again at your next sign-in, or $run"
  } else {
    "  $($run.Substring(0, 1).ToUpper())$($run.Substring(1))"
  }
  Write-Host $what -ForegroundColor $color
  Write-Host $next -ForegroundColor $color
}
Write-Host '  This window closes by itself once setup finishes.'
Write-Host ''
Wait-End -WhenReady
exit $code
