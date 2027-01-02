// What Windows itself needs for WSL 2: which features and which WSL are there, whose WSL it is, the one elevated step that adds
// what is missing, and the restart.
import { dirname, join } from 'node:path'
import { ASSETS, blocked, DISTRO, exists, kovoDir, PS, run, wslText } from './windows-host.mjs'

/** @typedef {import('./windows-host.mjs').RuntimeCtx} RuntimeCtx */

/** What setup shows (status, window) while the elevated step waits on the UAC dialog. */
export const UAC_WAITING = 'Waiting for you to approve the Windows permission prompt within about 2 minutes'
/** How often the elevated step checks whether the user approved the dialog (elevate.ps1 writes the marker). */
const UAC_POLL_MS = 1000
/**
 * What setup shows while the WSL installer waits behind Windows Installer / Windows Update (enable-wsl.ps1 writes the
 * busy marker). Plain words for the person at the computer: nothing is stuck, Windows goes first.
 */
export const WINDOWS_BUSY = 'Windows is installing updates first; this can take a while'

export const VM_PLATFORM = 'VirtualMachinePlatform'
/** The WSL 1 driver and, on Windows 10, a part WSL 2 needs too. */
export const WSL_COMPONENT = 'Microsoft-Windows-Subsystem-Linux'
const FIRST_WINDOWS_11_BUILD = 22000

/**
 * The Windows features WSL 2 needs, by WSL's own rule (`WslInstall::CheckForMissingOptionalComponents`: "Include the WSL
 * optional component if it was requested, or if the OS is not Windows 11 or later"):
 * https://github.com/microsoft/WSL/blob/0629695b0169b6148a5c7213688db8305aadbc83/src/windows/common/WslInstall.cpp#L186-L199
 * An unknown build gets both: turning on one too many is harmless.
 * @param {number | null} build
 */
const featuresNeeded = build => (build !== null && build >= FIRST_WINDOWS_11_BUILD ? [VM_PLATFORM] : [WSL_COMPONENT, VM_PLATFORM])

const FEATURES_QUERY = "'KOVO_BUILD=' + [Environment]::OSVersion.Version.Build; Get-CimInstance Win32_OptionalFeature | "
  + `Where-Object { $_.Name -in '${VM_PLATFORM}','${WSL_COMPONENT}' -and $_.InstallState -eq 1 } | `
  + "ForEach-Object { 'KOVO_FEATURE=' + $_.Name }"

/**
 * The two Windows features via CIM (readable without admin; InstallState 1 = enabled).
 * @returns {Promise<{ kind: 'read', enabled: string[], missing: string[] } | { kind: 'unread', missing: string[] }>}
 *   `missing`: what Kovo has to turn on, everything when Windows did not say
 */
export async function windowsFeatures(ctx) {
  const r = await run(ctx, 'powershell', [...PS, '-Command', FEATURES_QUERY])
  if (r.code !== 0) {
    ctx.log(`windows: could not read the Windows features (code ${r.code}): ${r.stderr.trim()}`)
    return { kind: 'unread', missing: featuresNeeded(null) }
  }
  const enabled = [...r.stdout.matchAll(/^KOVO_FEATURE=(\S+)/gm)].map(([, name]) => name)
  const build = /^KOVO_BUILD=(\d+)/m.exec(r.stdout)
  return { kind: 'read', enabled, missing: featuresNeeded(build && Number(build[1])).filter(name => !enabled.includes(name)) }
}

/**
 * The first WSL version that is not a preview (November 2022). It has all Kovo uses: `--import-in-place` and, in its Linux
 * kernel (5.15), what Docker and the lab wall need.
 * https://devblogs.microsoft.com/commandline/the-windows-subsystem-for-linux-in-the-microsoft-store-is-now-generally-available-on-windows-10-and-11/
 */
const WSL_MIN_MAJOR = 1

/**
 * The WSL package (MSI/Store). The `wsl.exe` built into Windows rejects `--version`, so there it is `absent`. The labels
 * around the version are translated; WSL's own version is always the first one.
 * @returns {Promise<'absent' | 'too_old' | 'usable'>}
 */
export async function wslPackage(ctx) {
  const r = await run(ctx, 'wsl', ['--version'])
  if (r.code !== 0) return 'absent'
  const version = /(\d+)\.\d+\.\d+/.exec(wslText(r.stdout))
  if (version === null) ctx.log('windows: `wsl --version` names no version; using this WSL as it is')
  return version !== null && Number(version[1]) < WSL_MIN_MAJOR ? 'too_old' : 'usable'
}

/**
 * WSL's distros run only through its service: `WSLService` of the package, or `LxssManager` of the WSL that is a part of Windows. Removing
 * WSL removes the service. The two processes are that service and the virtual machine of WSL 2; other virtual machines have other names.
 * https://github.com/microsoft/WSL/blob/0629695b0169b6148a5c7213688db8305aadbc83/msipackage/package.wix.in#L299
 */
const WSL_QUERY = "$ErrorActionPreference = 'Stop'; 'WSLService', 'LxssManager' | "
  + "Where-Object { Test-Path -LiteralPath ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $_) } | ForEach-Object { 'KOVO_WSL=service ' + $_ }; "
  + "Get-Process | Where-Object { $_.ProcessName -in 'wslservice', 'vmmemWSL' } | ForEach-Object { 'KOVO_WSL=process ' + $_.ProcessName }; "
  + "'KOVO_WSL=looked'"

/**
 * Is there no WSL on this computer, so that nothing can run in it? Windows says so, not `wsl`: that program is there without WSL too, and
 * its failure does not tell a WSL that is gone from one that is broken ({@link wslPackage} calls both `absent`).
 * @param {RuntimeCtx} ctx @returns {Promise<boolean>} false: WSL is there, or that could not be read
 */
export async function wslIsGone(ctx) {
  const r = await run(ctx, 'powershell', [...PS, '-Command', WSL_QUERY])
  if (r.code !== 0) ctx.log(`windows: could not look for WSL (code ${r.code}): ${r.stderr.trim()}`)
  const found = [...r.stdout.matchAll(/^KOVO_WSL=(.*?)\r?$/gm)].map(([, what]) => what)
  // `looked` is the last line of a look that got to its end.
  return r.code === 0 && found.length === 1 && found[0] === 'looked'
}

/** Windows lists each distro of this user in the registry; unlike `wsl --list`, reading it tells "none" from a failure. */
const DISTROS_QUERY = "$ErrorActionPreference = 'Stop'; $k = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'; "
  + "if (Test-Path -LiteralPath $k) { Get-ChildItem -LiteralPath $k | ForEach-Object { $_.GetValue('DistributionName') } | "
  + "Where-Object { $_ } | ForEach-Object { 'KOVO_LISTED=' + $_ } }"

/** The WSL distros of this user; null when that could not be read. @returns {Promise<string[] | null>} */
export async function registeredDistros(ctx) {
  const r = await run(ctx, 'powershell', [...PS, '-Command', DISTROS_QUERY])
  if (r.code !== 0) {
    ctx.log(`windows: could not list the WSL distros (code ${r.code}): ${r.stderr.trim()}`)
    return null
  }
  return [...r.stdout.matchAll(/^KOVO_LISTED=(.*?)\r?$/gm)].map(([, name]) => name)
}

/** Whether WSL is the user's: another distro is registered, or that could not be read. */
export const wslInUse = async ctx => (await registeredDistros(ctx))?.some(name => name !== DISTRO) ?? true

/** Poll for a marker the elevated scripts write until it appears (true) or the elevated step ends (false). */
async function markerSeen(ctx, file, ended) {
  while (!ended()) {
    if (await exists(ctx, file)) return true
    await ctx.sleep(UAC_POLL_MS)
  }
  return false
}

/**
 * The single UAC step: turn on the named Windows features and/or install the pinned WSL MSI. The dialog is "settled" as
 * soon as the user approves it (elevate.ps1 writes the marker before dism + the MSI run for minutes), else when the step
 * ends. After that, enable-wsl.ps1's busy marker (the MSI waits behind Windows Installer / Windows Update) becomes a
 * `windows_busy` notice, so setup says why the step takes long instead of a bare "finishing the sandbox".
 */
export async function elevate(ctx, { features, msi }) {
  const approved = join(kovoDir(ctx), 'run', 'uac-approved')
  const busy = join(kovoDir(ctx), 'run', 'windows-busy')
  await ctx.fs.rm(approved, { recursive: true, force: true })
  await ctx.fs.rm(busy, { recursive: true, force: true })
  await ctx.fs.mkdir(dirname(approved), { recursive: true })
  const args = [...PS, '-File', join(ASSETS, 'elevate.ps1'), '-Script', join(ASSETS, 'enable-wsl.ps1'), '-ApprovedFile', approved,
    '-BusyFile', busy]
  if (features.length > 0) args.push('-Features', features.join(','))
  if (msi) args.push('-MsiPath', msi.path, '-MsiSha256', msi.sha256)
  ctx.notice({ kind: 'uac_waiting', message: UAC_WAITING })
  let ended = false
  let settled = false
  const settle = () => {
    if (!settled) ctx.notice({ kind: 'uac_settled' })
    settled = true
  }
  let r
  try {
    const step = run(ctx, 'powershell', args).finally(() => {
      ended = true
    })
    const watch = markerSeen(ctx, approved, () => ended).then(async seen => {
      if (!seen) return
      settle()
      if (await markerSeen(ctx, busy, () => ended)) ctx.notice({ kind: 'windows_busy' })
    })
    r = await step
    await watch
  } finally {
    settle()
    await ctx.fs.rm(approved, { recursive: true, force: true })
    await ctx.fs.rm(busy, { recursive: true, force: true })
  }
  if (r.stdout.includes('KOVO_UAC_DECLINED')) return { kind: 'declined' }
  const m = /KOVO_ELEVATED_EXIT=(-?\d+)/.exec(r.stdout)
  if (r.code !== 0 || !m) return { kind: 'failed', reason: `Elevation helper failed (code ${r.code}): ${r.stderr.trim()}` }
  return { kind: 'exited', code: Number(m[1]) }
}

/**
 * Restart Windows now. Only call after the user explicitly chose "Restart now".
 * @param {RuntimeCtx} ctx @param {{ consent: true }} opts
 */
export async function restartNow(ctx, opts) {
  if (opts?.consent !== true) throw new TypeError('restartNow requires explicit { consent: true }')
  const r = await run(ctx, 'shutdown', ['/r', '/t', '0'])
  return r.code === 0 ? { kind: 'restarting' } : blocked(`shutdown /r failed (code ${r.code}): ${r.stderr.trim()}`)
}
