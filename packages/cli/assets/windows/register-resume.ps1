# Kovo: register (or replace) the per-user "Kovo setup" logon task. No admin: the task runs as the signed-in user,
# only at that user's logon, in a visible window (Interactive logon, limited rights). It re-runs setup at every
# logon until setup reaches `ready`, then `kovo setup` deletes it. Names and the launcher arrive via env.
$ErrorActionPreference = 'Stop'
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
# -AtLogon tells the window it was opened at sign-in (it may follow the restart), not from the Start menu.
$action = New-ScheduledTaskAction -Execute $env:KOVO_LAUNCH_EXE -Argument "$env:KOVO_LAUNCH_ARGS -AtLogon"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName $env:KOVO_TASK_NAME -Action $action -Trigger $trigger -Principal $principal `
  -Settings $settings -Description 'Finishes Kovo setup after Windows restarts, then removes itself.' -Force | Out-Null
exit 0
