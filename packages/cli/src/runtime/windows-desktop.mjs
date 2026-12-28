// Kovo on the Windows desktop: the logon task that resumes setup, the notifications, opening the dashboard, and what is (or must
// not be) in the Start menu and Windows Terminal.
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { windowsExe } from '../windows-exe.mjs'
import { ASSETS, DISTRO, kovoDir, PS, run, wslFailure } from './windows-host.mjs'

/** @typedef {import('./windows-host.mjs').RuntimeCtx} RuntimeCtx */

/** Per-user logon scheduled task that re-runs setup in a visible window until it reaches `ready`. */
export const RESUME_TASK = 'Kovo setup'
/** Per-user AppUserModelID toasts are attributed to (registered by a Start-menu shortcut, no admin). */
export const APP_ID = 'Kovo'
const KOVO_BIN = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'bin', 'kovo.mjs')
/**
 * What Kovo leaves in the Start menu and the notification settings of this user: the shortcut; the folder WSL makes for a
 * distro's own shortcut (named like the distro), once it is empty; the settings Windows keeps per app that showed a toast.
 * Each marker is printed only when the thing was there and is gone.
 */
const START_MENU_REMOVE = "$p = Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs'; "
  + "$l = Join-Path $p 'Kovo.lnk'; "
  + "if (Test-Path -LiteralPath $l) { Remove-Item -LiteralPath $l -Force; 'KOVO_SHORTCUT_REMOVED' }; "
  + `$d = Join-Path $p '${DISTRO}'; `
  + 'if ((Test-Path -LiteralPath $d -PathType Container) -and @(Get-ChildItem -LiteralPath $d -Force).Count -eq 0) '
  + "{ Remove-Item -LiteralPath $d -Force; if (-not (Test-Path -LiteralPath $d)) { 'KOVO_FOLDER_REMOVED' } }; "
  + `$n = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings\\${APP_ID}'; `
  + 'if (Test-Path -LiteralPath $n) '
  + "{ Remove-Item -LiteralPath $n -Recurse -Force; if (-not (Test-Path -LiteralPath $n)) { 'KOVO_NOTIFICATIONS_REMOVED' } }; exit 0"

/**
 * WSL's settings that keep a distro out of the Start menu and out of Windows Terminal
 * (https://learn.microsoft.com/windows/wsl/build-custom-distro). WSL reads the file only while it registers a distro, before
 * Kovo can write into a new one, so {@link HIDE_ENTRIES} removes what it has made by then.
 */
const DISTRIBUTION_CONF = `# Written by Kovo: this distro is Kovo's sandbox, not a Linux to open.
[shortcut]
enabled = false
[windowsterminal]
enabled = false
`
/** Remove the Start-menu shortcut and the Windows Terminal profile WSL made for Kovo's distro, by the paths WSL recorded. */
const HIDE_ENTRIES = "$ErrorActionPreference = 'Stop'; "
  + "Get-ChildItem -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss' | "
  + `ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath } | Where-Object { $_.DistributionName -ceq '${DISTRO}' } | `
  + 'ForEach-Object { foreach ($f in $_.ShortcutPath, $_.TerminalProfilePath) '
  + '{ if ($f -and (Test-Path -LiteralPath $f)) { Remove-Item -LiteralPath $f -Force } } }'

/** Present once {@link hideDistro} has run for the distro that is registered now. */
export const hiddenMarker = ctx => join(kovoDir(ctx), 'run', 'wsl-hidden')

/**
 * Keep Kovo's distro out of the Start menu and Windows Terminal: its settings for the next time WSL registers it, and what WSL
 * made this time. A failure is logged and not tried again before the distro is registered anew: Kovo works either way.
 * @param {RuntimeCtx} ctx
 */
export async function hideDistro(ctx) {
  const write = ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', 'cat > /etc/wsl-distribution.conf']
  const conf = await run(ctx, 'wsl', write, { input: DISTRIBUTION_CONF })
  if (conf.code !== 0) ctx.log(`windows: could not write /etc/wsl-distribution.conf: ${wslFailure(conf)}`)
  const hidden = await run(ctx, 'powershell', [...PS, '-Command', HIDE_ENTRIES])
  if (hidden.code !== 0) ctx.log(`windows: could not hide the kovo distro (code ${hidden.code}): ${hidden.stderr.trim()}`)
  await ctx.fs.mkdir(dirname(hiddenMarker(ctx)), { recursive: true })
  await ctx.fs.writeFile(hiddenMarker(ctx), '')
}

/**
 * The visible, branded "Kovo setup" window: resume.ps1 runs this CLI's `setup --resume` with the pinned Node,
 * printing one line per step, and stays open with the final message. Shared by the logon task and the Start-menu
 * shortcut that registers the toast AppUserModelID.
 * @returns {{ exe: string, args: string }}
 */
export function resumeLauncher() {
  const quote = value => `"${value}"`
  return {
    exe: windowsExe('powershell.exe'),
    args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Normal', '-File', quote(join(ASSETS, 'resume.ps1')),
      '-Node', quote(process.execPath), '-Cli', quote(KOVO_BIN)].join(' '),
  }
}

/** Launcher + names for the asset scripts; passed via env so paths with spaces need no extra quoting. */
const launcherEnv = () => {
  const { exe, args } = resumeLauncher()
  return { KOVO_TASK_NAME: RESUME_TASK, KOVO_APP_ID: APP_ID, KOVO_LAUNCH_EXE: exe, KOVO_LAUNCH_ARGS: args }
}

/**
 * Register (or replace) the per-user, no-admin logon task that resumes setup at every logon until setup reaches
 * `ready` (setup then calls {@link unregisterResumeTask}).
 * @param {RuntimeCtx} ctx
 */
export async function registerResumeTask(ctx) {
  const r = await run(ctx, 'powershell', [...PS, '-File', join(ASSETS, 'register-resume.ps1')], { env: launcherEnv() })
  if (r.code !== 0) ctx.log(`windows: registering the "${RESUME_TASK}" task failed (code ${r.code}): ${r.stderr.trim()}`)
  return r.code === 0
}

/**
 * Delete the resume task (setup reached `ready`, or uninstall). Deleting a missing task is not an error.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'removed' } | { kind: 'absent' }>}
 */
export async function unregisterResumeTask(ctx) {
  const r = await run(ctx, 'schtasks', ['/delete', '/tn', RESUME_TASK, '/f'])
  return r.code === 0 ? { kind: 'removed' } : { kind: 'absent' }
}

/** The variable that hands {@link openDashboard}'s link to PowerShell. */
export const OPEN_URL_ENV = 'KOVO_OPEN_URL'

/** Open the dashboard in the default browser. The URL may carry a sign-in token, so it goes via env, not argv. */
export async function openDashboard(ctx, url) {
  const r = await run(ctx, 'powershell', [...PS, '-Command', `Start-Process $env:${OPEN_URL_ENV}`], { env: { [OPEN_URL_ENV]: url } })
  return r.code === 0 ? { kind: 'opened' } : { kind: 'fallback', message: `Open this URL in your browser: ${url}` }
}

/**
 * Windows toast attributed to "Kovo" (notify.ps1 registers the per-user AppUserModelID through a Start-menu
 * shortcut on first use); on failure the caller prints `message` instead. Text goes via env, never argv.
 */
export async function notify(ctx, title, body, url) {
  const r = await run(ctx, 'powershell', [...PS, '-File', join(ASSETS, 'notify.ps1')], {
    env: { ...launcherEnv(), KOVO_NOTIFY_TITLE: title, KOVO_NOTIFY_BODY: body, KOVO_NOTIFY_URL: url ?? '' },
  })
  if (r.code === 0) return { kind: 'toast' }
  ctx.log(`windows: toast failed (code ${r.code}); falling back to printing`)
  return { kind: 'fallback', message: url ? `${title}: ${body} ${url}` : `${title}: ${body}` }
}

/**
 * Remove the Start-menu shortcut that opens setup, the empty Start-menu folder and Kovo's notification settings.
 * @param {RuntimeCtx} ctx @returns {Promise<string[]>} what was there and is gone
 */
export async function removeStartMenu(ctx) {
  const { stdout } = await run(ctx, 'powershell', [...PS, '-Command', START_MENU_REMOVE])
  return [
    ...(stdout.includes('KOVO_SHORTCUT_REMOVED') ? ['Start-menu shortcut Kovo'] : []),
    ...(stdout.includes('KOVO_FOLDER_REMOVED') ? [`empty Start-menu folder ${DISTRO}`] : []),
    ...(stdout.includes('KOVO_NOTIFICATIONS_REMOVED') ? ['notification settings of Kovo'] : []),
  ]
}
