// Windows sandbox runtime: reuse a working Docker Desktop, else a hidden Kovo-owned WSL2 distro `kovo`
// (Alpine + Docker) whose engine never listens on TCP; compose runs INSIDE the distro via `wsl -d kovo --exec`.
// Every process / network / file effect goes through the injected `ctx`, so tests drive it with fakes.
import { createHash } from 'node:crypto'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { folderPlace, placeRefusal } from '../folder-place.mjs'
import { windowsExe } from '../windows-exe.mjs'
import { downloadErrorText } from './download-error.mjs'
import { labWallScript } from './lab-wall.mjs'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {(cmd: string, args: string[], opts?: { input?: string, env?: Record<string, string>, timeoutMs?: number }) => Promise<ExecResult>} Exec
 * @typedef {{
 *   mkdir(path: string, opts: { recursive: true }): Promise<unknown>,
 *   writeFile(path: string, data: Uint8Array | string): Promise<void>,
 *   readFile(path: string, encoding: 'utf8'): Promise<string>,
 *   rm(path: string, opts: { recursive: true, force: true }): Promise<void>,
 *   access(path: string): Promise<void>,
 *   lstat(path: string): Promise<{ isSymbolicLink(): boolean }>,
 * }} RuntimeFs
 * @typedef {{
 *   exec: Exec, fetch: typeof fetch, fs: RuntimeFs, homedir: () => string, log: (line: string) => void,
 *   interactive: boolean, arch: 'x64' | 'arm64', notice: (event: RuntimeNotice) => void,
 *   sleep: (ms: number) => Promise<void>,
 * }} RuntimeCtx
 * @typedef {{ kind: 'uac_waiting', message: string } | { kind: 'uac_settled' } | { kind: 'windows_busy' }} RuntimeNotice
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ kind: 'ready', engine: 'docker-desktop' | 'wsl-kovo',
 *   composeArgv: (args: string[]) => string[], dockerArgv: (args: string[]) => string[] }} Ready
 * @typedef {{ kind: 'blocked', reason: string, remediation: Remediation[] }} Blocked
 * @typedef {Ready | { kind: 'missing', plan: string } | Blocked} DetectResult
 * @typedef {Ready
 *   | { kind: 'needs_human', reason: string, action: string, resumeCommand: string }
 *   | { kind: 'restart_required', resumeCommand: string }
 *   | Blocked} InstallResult
 */

export const DISTRO = 'kovo'
export const RESUME_COMMAND = 'kovo setup --resume'
/** Per-user logon scheduled task that re-runs setup in a visible window until it reaches `ready`. */
export const RESUME_TASK = 'Kovo setup'
/** Per-user AppUserModelID toasts are attributed to (registered by a Start-menu shortcut, no admin). */
export const APP_ID = 'Kovo'
const KOVO_BIN = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'bin', 'kovo.mjs')
const LXSS_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
const ASSETS = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'assets', 'windows')
const UAC_ACTION = 'Approve the Windows permission prompt within about 2 minutes of it appearing to turn on virtualization'
/** Windows cancels an unanswered consent prompt after about 2 minutes; that reads exactly like a "No". */
/** Shown to the user verbatim (window, toast): plain words for them, no instructions addressed to the agent. */
const UAC_DECLINED = 'The Windows permission prompt was declined or timed out (Windows cancels it after about 2 minutes). '
  + 'It appears again when setup retries: click Yes within about 2 minutes.'
/** What setup shows (status, window) while the elevated step waits on the UAC dialog. */
export const UAC_WAITING = 'Waiting for you to approve the Windows permission prompt within about 2 minutes'
/** How often the elevated step checks whether the user approved the dialog (elevate.ps1 writes the marker). */
const UAC_POLL_MS = 1000
/**
 * What setup shows while the WSL installer waits behind Windows Installer / Windows Update (enable-wsl.ps1 writes the
 * busy marker). Plain words for the person at the computer: nothing is stuck, Windows goes first.
 */
export const WINDOWS_BUSY = 'Windows is installing updates first; this can take a while'
/** The launcher inside the distro: the only thing that starts its dockerd (kovo-dockerd-up.sh says why). */
const DOCKERD_UP = '/usr/local/bin/kovo-dockerd-up'
/** Atomically (re)install the launcher from stdin, then run it: existing distros pick up a fixed script. */
const DOCKERD_UP_INSTALL = `cat > ${DOCKERD_UP}.new && chmod 0755 ${DOCKERD_UP}.new && mv -f ${DOCKERD_UP}.new ${DOCKERD_UP} && exec ${DOCKERD_UP}`
/** The launcher's lock file. It lives on the distro's /run tmpfs, so it is gone once the distro has stopped. */
const DOCKERD_LOCK = '/run/kovo-dockerd-up.lock'
const SETUP_RETRY = 'kovo setup --json'
const PS = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass']
/** Stopping a distro takes seconds; this bounds a WSL that hangs. */
const TERMINATE_TIMEOUT_MS = 2 * 60_000
const RESTART_CODES = new Set([3010, 1641])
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

/** Pinned official downloads (exact version + SHA-256, verified before use). */
export const PINS = {
  wslMsi: {
    x64: {
      url: 'https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.x64.msi',
      sha256: '2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa',
    },
    arm64: {
      url: 'https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.arm64.msi',
      sha256: '0596d4e3f4df1d7c78eed39ac83576863a9fd663c90fac35f76ba7d2c8d79157',
    },
  },
  alpineRootfs: {
    x64: {
      url: 'https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/alpine-minirootfs-3.25.1-x86_64.tar.gz',
      sha256: 'b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53',
    },
    arm64: {
      url: 'https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/aarch64/alpine-minirootfs-3.25.1-aarch64.tar.gz',
      sha256: 'ec3045bc27d4fdb0a6f4405f7f8a71058477832225c03f853f062e949d442964',
    },
  },
}

const kovoDir = ctx => join(ctx.homedir(), '.kovo')
const distroDir = ctx => join(kovoDir(ctx), 'wsl')
/** The disk `wsl --import` makes in {@link distroDir}. */
const distroDisk = ctx => join(distroDir(ctx), 'ext4.vhdx')
const downloadsDir = ctx => join(kovoDir(ctx), 'downloads', 'windows')
const blocked = (reason, remediation = [{ title: 'Retry Kovo setup', command: RESUME_COMMAND }]) => ({ kind: 'blocked', reason, remediation })

/** `C:\Users\a\x` -> `/mnt/c/Users/a/x`; non-drive paths are returned unchanged. */
export function toWslPath(winPath) {
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(winPath)
  return m ? `/mnt/${m[1].toLowerCase()}/${m[2].replaceAll('\\', '/')}` : winPath
}

/**
 * Full argv running `docker <args>` inside the `kovo` distro (Windows drive paths, e.g. a temp file, mapped to /mnt).
 * `--exec` runs docker directly: `--` would hand the joined command line to the distro's login shell, which re-parses
 * every argument (inline build scripts break, and `$(...)` in a lab-file value would run).
 */
const wslDockerArgv = args => ['wsl', '-d', DISTRO, '--exec', 'docker', ...args.map(toWslPath)]
const wslRuntime = () => ({ kind: 'ready', engine: 'wsl-kovo', composeArgv: wslComposeArgv, dockerArgv: wslDockerArgv })

/** Full argv running `docker compose <args>` inside the `kovo` distro (Windows drive paths mapped to /mnt). */
export function wslComposeArgv(args) {
  return wslDockerArgv(['compose', ...args])
}
const desktopDockerArgv = args => ['docker', ...args]
const desktopComposeArgv = args => desktopDockerArgv(['compose', ...args])

/** wsl.exe prints UTF-16LE; decoded as UTF-8 that leaves NULs between characters. */
const wslText = s => String(s).replaceAll('\0', '').replace(/^\uFEFF/, '')
/** WSL's own bug tracker and log collection, by their links or the English words around them. */
const WSL_BUG_REPORT = /github\.com\/microsoft\/wsl\b|aka\.ms\/wsllogs|\bfile an issue\b/i
/**
 * `text` of wsl.exe without its advice to report a problem to the WSL project: what failed here is Kovo's to explain.
 * @param {string} text @returns {string}
 */
const withoutBugReport = text =>
  text.split(/\r?\n/).map(line => line.split(/(?<=[.!?])\s+/).filter(part => !WSL_BUG_REPORT.test(part)).join(' ')).join('\n').trim()
/** Why a `wsl` call failed: its stderr, else its stdout, else its exit code (never an empty reason). */
export const wslFailure = r =>
  withoutBugReport(wslText(r.stderr)) || withoutBugReport(wslText(r.stdout)) || `wsl exited with code ${r.code}`

async function run(ctx, cmd, args, opts) {
  try {
    return await ctx.exec(cmd, args, opts)
  } catch (err) {
    return { code: -1, stdout: '', stderr: err instanceof Error ? err.message : String(err) }
  }
}

/** Suppress the first-run WSL welcome window. Must run before the first `wsl` call. */
async function markWslOobeComplete(ctx) {
  const r = await run(ctx, 'reg', ['add', LXSS_KEY, '/v', 'OOBEComplete', '/t', 'REG_DWORD', '/d', '1', '/f'])
  if (r.code !== 0) ctx.log(`windows: could not set OOBEComplete (code ${r.code}): ${r.stderr.trim()}`)
}

/** `wsl --list --quiet` output names the kovo distro. */
const listsKovo = r => wslText(r.stdout).split(/\r?\n/).some(line => line.trim() === DISTRO)

async function kovoDistroExists(ctx) {
  const r = await run(ctx, 'wsl', ['--list', '--quiet'])
  return r.code === 0 && listsKovo(r)
}

/**
 * True when the kovo distro has stopped since the CLI last started its engine: it is not running now, or it runs again
 * without the launcher's lock file (any `wsl -d kovo` command, such as a failed docker one, wakes a stopped distro).
 * A check that fails is logged and reads as "not known to have stopped".
 * @param {Pick<RuntimeCtx, 'exec' | 'log'>} ctx @returns {Promise<boolean>}
 */
export async function distroStopped(ctx) {
  const listed = await run(ctx, 'wsl', ['--list', '--running', '--quiet'])
  if (listed.code !== 0) {
    ctx.log(`windows: could not list the running distros: ${wslFailure(listed)}`)
    return false
  }
  if (!listsKovo(listed)) return true
  const lock = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'test', '-e', DOCKERD_LOCK])
  if (lock.code !== 0 && lock.code !== 1) ctx.log(`windows: could not look into the kovo distro: ${wslFailure(lock)}`)
  return lock.code === 1
}

const exists = (ctx, path) => ctx.fs.readFile(path, 'utf8').then(() => true, () => false)
/**
 * Written once Kovo's admin step turned WSL on (or installed it) on a computer that had none: the uninstall then says that it
 * stays. Older versions also wrote it where the user already had WSL, so {@link cleanup} looks for other distros too.
 */
const wslTurnedOnMarker = ctx => join(kovoDir(ctx), 'wsl-turned-on')
/** A value beside WSL's own settings that a purge by a build of December 2026 left behind: {@link cleanup} only deletes it. */
const OLD_WSL_NOTE = 'KovoTurnedOnWsl'
/** Present while the last kovo-dockerd-up failed: a second failure in a row is a repeated, diagnosed one. */
const dockerdFailedMarker = ctx => join(kovoDir(ctx), 'run', 'dockerd-up-failed')

/**
 * wsl.exe's own notices (`wsl: Nested virtualization is not supported on this machine.`) share stderr with the
 * launcher's output. They say nothing about dockerd, so the user message leaves them out (the log keeps them).
 * @param {string} text @returns {string}
 */
function withoutWslNotices(text) {
  const kept = text.split(/\r?\n/).filter(line => !line.startsWith('wsl: '))
  return withoutBugReport(kept.join('\n'))
}

/** Longest dockerd log tail a failure message carries (the full stderr is in the setup log). */
const ENGINE_LOG_TAIL = 600

/**
 * The dockerd log as its own sentence, `" Engine log: ...<tail>."`: a tail cut mid-text starts with "...", and the
 * log always ends with a period so the next sentence never runs into it ('' when there is no log).
 * @param {string} log @returns {string}
 */
function engineLogTail(log) {
  if (!log) return ''
  const tail = log.length > ENGINE_LOG_TAIL ? `...${log.slice(-ENGINE_LOG_TAIL).trimStart()}` : log
  return ` Engine log: ${tail}${/[.!?]$/.test(tail) ? '' : '.'}`
}

/**
 * Rewrite the distro's kovo-dockerd-up launcher from kovo-dockerd-up.sh, then run it: start dockerd idempotently
 * and wait for its unix socket. It also moves an older install over: the wsl.conf boot command goes, and a dockerd
 * the distro's init owns is replaced by one this WSL session owns, with its containers started again. A failure is a
 * retry (dockerd often starts on the next try); remediation commands stay safe retries. Only a second failure in a row
 * also names removing Kovo, in the message, as the user's last resort (never as a command an agent would run).
 * Before that it closes WSL to connections from the labs (`lab-wall.mjs`); without that dockerd does not start.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'up' } | Blocked>}
 */
async function ensureDistroDockerd(ctx) {
  const launcher = await ctx.fs.readFile(join(ASSETS, 'kovo-dockerd-up.sh'), 'utf8')
  // The wall first: its rules go when WSL stops, and only the launcher starts dockerd, so no lab ever runs without them.
  const wall = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh'], { input: labWallScript('labs') })
  const r = wall.code === 0
    ? await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', DOCKERD_UP_INSTALL], { input: launcher })
    : wall
  const marker = dockerdFailedMarker(ctx)
  if (r.code === 0) {
    const notes = withoutWslNotices(wslText(r.stderr))
    if (notes) ctx.log(`windows: kovo-dockerd-up: ${notes}`)
    await ctx.fs.rm(marker, { recursive: true, force: true })
    return { kind: 'up' }
  }
  const stderr = wslText(r.stderr).trim()
  ctx.log(`windows: kovo-dockerd-up failed (code ${r.code}): ${stderr}`)
  const repeated = await exists(ctx, marker)
  await ctx.fs.mkdir(dirname(marker), { recursive: true })
  await ctx.fs.writeFile(marker, `${r.code}\n`)
  const again = repeated ? ' again' : ''
  const lastResort = repeated
    ? ' If it keeps failing after a retry, uninstalling Kovo (kovo uninstall --purge) and installing it again resets the engine, '
      + `but deletes Kovo's data in it (${distroDisk(ctx)}).`
    : ''
  return blocked(`The Docker engine in the Kovo WSL distro did not start${again}.${engineLogTail(withoutWslNotices(stderr))}${lastResort}`, [
    { title: 'Retry Kovo setup; the Docker engine usually starts on the next try', command: SETUP_RETRY },
  ])
}

/** Present once {@link hideDistro} has run for the distro that is registered now. */
const hiddenMarker = ctx => join(kovoDir(ctx), 'run', 'wsl-hidden')

/**
 * Keep Kovo's distro out of the Start menu and Windows Terminal: its settings for the next time WSL registers it, and what WSL
 * made this time. A failure is logged and not tried again before the distro is registered anew: Kovo works either way.
 * @param {RuntimeCtx} ctx
 */
async function hideDistro(ctx) {
  const write = ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', 'cat > /etc/wsl-distribution.conf']
  const conf = await run(ctx, 'wsl', write, { input: DISTRIBUTION_CONF })
  if (conf.code !== 0) ctx.log(`windows: could not write /etc/wsl-distribution.conf: ${wslFailure(conf)}`)
  const hidden = await run(ctx, 'powershell', [...PS, '-Command', HIDE_ENTRIES])
  if (hidden.code !== 0) ctx.log(`windows: could not hide the kovo distro (code ${hidden.code}): ${hidden.stderr.trim()}`)
  await ctx.fs.mkdir(dirname(hiddenMarker(ctx)), { recursive: true })
  await ctx.fs.writeFile(hiddenMarker(ctx), '')
}

/**
 * A distro provisioned before Kovo installed buildx gets Alpine's signed `docker-cli-buildx` package (compose builds
 * through buildx; without it compose falls back to the classic builder). A failure is logged, never fatal.
 */
async function ensureDistroBuildx(ctx) {
  const script = 'docker buildx version >/dev/null 2>&1 || apk add --no-cache docker-cli-buildx'
  const r = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', script])
  if (r.code !== 0) ctx.log(`windows: adding docker buildx failed (code ${r.code}): ${wslText(r.stderr).trim()}`)
}

/** @param {RuntimeCtx} ctx @returns {Promise<DetectResult>} */
export async function detect(ctx) {
  const desktop = await run(ctx, 'docker', ['info', '--format', '{{.ServerVersion}}'])
  if (desktop.code === 0 && desktop.stdout.trim() !== '') {
    ctx.log(`windows: reusing Docker Desktop ${desktop.stdout.trim()}`)
    return { kind: 'ready', engine: 'docker-desktop', composeArgv: desktopComposeArgv, dockerArgv: desktopDockerArgv }
  }
  await markWslOobeComplete(ctx)
  if (await kovoDistroExists(ctx)) {
    const engine = await ensureDistroDockerd(ctx)
    if (engine.kind !== 'up') return engine
    // A distro from before Kovo did this.
    if (!(await exists(ctx, hiddenMarker(ctx)))) await hideDistro(ctx)
    return wslRuntime()
  }
  return {
    kind: 'missing',
    plan: 'Turn on WSL2 if needed (one Windows permission prompt, maybe a restart), then create a private "kovo" '
      + 'WSL distro (Alpine + Docker) under ~/.kovo/wsl.',
  }
}

/**
 * Uniform runtime port: `detect` already starts the kovo distro's dockerd idempotently (kovo-dockerd-up waits for
 * its socket), and Docker Desktop is the user's own engine, so ensuring it runs is exactly a detect.
 * @param {RuntimeCtx} ctx @returns {Promise<DetectResult>}
 */
export function ensureRunning(ctx) {
  return detect(ctx)
}

/** Fetch a pinned artifact into ~/.kovo/downloads/windows, verifying SHA-256 before it is written or used. */
async function download(ctx, pin) {
  const dest = join(downloadsDir(ctx), basename(new URL(pin.url).pathname))
  let bytes
  try {
    const res = await ctx.fetch(pin.url)
    if (!res.ok) return { kind: 'failed', reason: `Download failed (${res.status}) for ${pin.url}` }
    bytes = new Uint8Array(await res.arrayBuffer())
  } catch (error) {
    return { kind: 'failed', reason: downloadErrorText(pin.url, error) }
  }
  const actual = createHash('sha256').update(bytes).digest('hex')
  if (actual !== pin.sha256) return { kind: 'failed', reason: `SHA-256 mismatch for ${pin.url}: got ${actual}` }
  await ctx.fs.mkdir(downloadsDir(ctx), { recursive: true })
  await ctx.fs.writeFile(dest, bytes)
  return { kind: 'ok', path: dest }
}

const VM_PLATFORM = 'VirtualMachinePlatform'
/** The WSL 1 driver and, on Windows 10, a part WSL 2 needs too. */
const WSL_COMPONENT = 'Microsoft-Windows-Subsystem-Linux'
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
async function windowsFeatures(ctx) {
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
async function wslPackage(ctx) {
  const r = await run(ctx, 'wsl', ['--version'])
  if (r.code !== 0) return 'absent'
  const version = /(\d+)\.\d+\.\d+/.exec(wslText(r.stdout))
  if (version === null) ctx.log('windows: `wsl --version` names no version; using this WSL as it is')
  return version !== null && Number(version[1]) < WSL_MIN_MAJOR ? 'too_old' : 'usable'
}

/** Windows lists each distro of this user in the registry; unlike `wsl --list`, reading it tells "none" from a failure. */
const DISTROS_QUERY = "$ErrorActionPreference = 'Stop'; $k = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'; "
  + "if (Test-Path -LiteralPath $k) { Get-ChildItem -LiteralPath $k | ForEach-Object { $_.GetValue('DistributionName') } | "
  + "Where-Object { $_ } | ForEach-Object { 'KOVO_LISTED=' + $_ } }"

/** The WSL distros of this user; null when that could not be read. @returns {Promise<string[] | null>} */
async function registeredDistros(ctx) {
  const r = await run(ctx, 'powershell', [...PS, '-Command', DISTROS_QUERY])
  if (r.code !== 0) {
    ctx.log(`windows: could not list the WSL distros (code ${r.code}): ${r.stderr.trim()}`)
    return null
  }
  return [...r.stdout.matchAll(/^KOVO_LISTED=(.*?)\r?$/gm)].map(([, name]) => name)
}

/** Whether WSL is the user's: another distro is registered, or that could not be read. */
const wslInUse = async ctx => (await registeredDistros(ctx))?.some(name => name !== DISTRO) ?? true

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
async function elevate(ctx, { features, msi }) {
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
 * Windows lists its distros in the registry. When Kovo's is not listed but its disk is still there, that disk holds Kovo's
 * data: register it again as it is. WSL leaves the file alone when that fails, and so does Kovo.
 * @param {RuntimeCtx} ctx @returns {Promise<InstallResult>}
 */
async function adoptDistro(ctx) {
  const disk = distroDisk(ctx)
  ctx.log(`windows: ${disk} is there but not registered: registering it again`)
  const added = await run(ctx, 'wsl', ['--import-in-place', DISTRO, disk])
  if (added.code !== 0) {
    return blocked(`The disk of Kovo's WSL distro is still at ${disk}, but WSL could not use it: ` +
      `${wslFailure(added).replace(/\.$/, '')}. Setup left it ` +
      'as it is and made no new one. Run setup again; if it says the same, restart Windows first. To start with a new, empty ' +
      'sandbox instead, move that file to another folder, then run setup again.')
  }
  // A failure from before the distro was lost says nothing about this start.
  await ctx.fs.rm(dockerdFailedMarker(ctx), { recursive: true, force: true })
  const started = await startAdopted(ctx)
  if (started.kind !== 'blocked') return started
  return { ...started, reason: `Kovo's earlier data is still in ${disk}, but its sandbox did not start from it. ${started.reason}` }
}

/** @param {RuntimeCtx} ctx @returns {Promise<InstallResult>} */
async function startAdopted(ctx) {
  // provision.sh writes this line last. Running the script again on a distro with data changes none of the data.
  const provisioned = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'grep', '-q', '^appendWindowsPath', '/etc/wsl.conf'])
  if (provisioned.code !== 0) return provisionDistro(ctx, { title: 'Retry Kovo setup', command: RESUME_COMMAND })
  return startDistro(ctx)
}

/**
 * The disk of an earlier distro. `unreachable`: a link on the way to it leads nowhere, such as a folder moved to a drive that
 * is not connected. Only "no such file" without such a link means that there is none.
 * @param {RuntimeCtx} ctx @returns {Promise<'none' | 'there' | 'unreachable'>}
 */
async function earlierDisk(ctx) {
  const noFile = path => ctx.fs.access(path).then(() => false, error => error?.code === 'ENOENT')
  if (!(await noFile(distroDisk(ctx)))) return 'there'
  for (const path of [kovoDir(ctx), distroDir(ctx), distroDisk(ctx)]) {
    const link = await ctx.fs.lstat(path).then(stat => stat.isSymbolicLink(), error => {
      if (error?.code === 'ENOENT') return false
      throw error
    })
    if (link && (await noFile(path))) return 'unreachable'
  }
  return 'none'
}

/** Import the pinned Alpine rootfs as the `kovo` distro, provision Docker, and start dockerd. */
async function createDistro(ctx) {
  const earlier = await earlierDisk(ctx)
  if (earlier === 'there') return adoptDistro(ctx)
  if (earlier === 'unreachable') {
    return blocked(`Kovo could not check whether the disk of its sandbox is still at ${distroDisk(ctx)}: the folder is a link that ` +
      'leads nowhere. Setup installed nothing. If it is on a drive that is not connected, connect it, then run setup again.')
  }
  const rootfs = await download(ctx, PINS.alpineRootfs[ctx.arch])
  if (rootfs.kind === 'failed') return blocked(rootfs.reason)
  await ctx.fs.mkdir(distroDir(ctx), { recursive: true })
  const imp = await run(ctx, 'wsl', ['--import', DISTRO, distroDir(ctx), rootfs.path, '--version', '2'])
  if (imp.code !== 0) return blocked(`wsl --import failed (code ${imp.code}): ${wslText(imp.stderr || imp.stdout).trim()}`)
  return provisionDistro(ctx, { title: 'Remove the half-built distro, then retry setup', command: 'kovo uninstall --purge' })
}

/** @param {RuntimeCtx} ctx @param {Remediation} fix what to do when it fails @returns {Promise<InstallResult>} */
async function provisionDistro(ctx, fix) {
  const script = await ctx.fs.readFile(join(ASSETS, 'provision.sh'), 'utf8')
  const prov = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-s'], { input: script })
  if (prov.code !== 0 || !prov.stdout.includes('KOVO_PROVISIONED')) {
    return blocked(`Provisioning the kovo distro failed (code ${prov.code}): ${wslText(prov.stderr).trim().slice(-400)}`, [fix])
  }
  // Restart the distro so the wsl.conf written by provisioning takes effect.
  await run(ctx, 'wsl', ['--terminate', DISTRO])
  return startDistro(ctx)
}

/** @param {RuntimeCtx} ctx @returns {Promise<InstallResult>} */
async function startDistro(ctx) {
  const engine = await ensureDistroDockerd(ctx)
  if (engine.kind !== 'up') return engine
  // WSL has just registered it, whatever an earlier one was.
  await hideDistro(ctx)
  ctx.log('windows: kovo distro ready')
  return wslRuntime()
}

/** @param {RuntimeCtx} ctx @returns {Promise<InstallResult>} */
export async function install(ctx) {
  const found = await detect(ctx)
  if (found.kind === 'ready' && found.engine === 'wsl-kovo') await ensureDistroBuildx(ctx)
  if (found.kind !== 'missing') return found
  if (!Object.hasOwn(PINS.wslMsi, ctx.arch)) return blocked(`Unsupported Windows architecture: ${ctx.arch}`, [])
  const features = await windowsFeatures(ctx)
  const wsl = await wslPackage(ctx)
  const needMsi = wsl !== 'usable'
  if (features.missing.length > 0 || needMsi) {
    let msi
    if (needMsi) {
      const pin = PINS.wslMsi[ctx.arch]
      const got = await download(ctx, pin)
      if (got.kind === 'failed') return blocked(got.reason)
      msi = { path: got.path, sha256: pin.sha256 }
    }
    ctx.log(`windows: elevating (features=${features.missing.join(',') || 'none'}, msi=${needMsi})`)
    const up = await elevate(ctx, { features: features.missing, msi })
    if (up.kind === 'declined') {
      return { kind: 'needs_human', reason: UAC_DECLINED, action: UAC_ACTION, resumeCommand: RESUME_COMMAND }
    }
    if (up.kind === 'failed') return blocked(up.reason)
    // A distro could run before: WSL 1 with its component, WSL 2 with the VM platform and the package.
    const hadWsl = features.kind === 'unread' || features.enabled.includes(WSL_COMPONENT) ||
      (features.enabled.includes(VM_PLATFORM) && wsl !== 'absent')
    if (!hadWsl && (up.code === 0 || RESTART_CODES.has(up.code))) await ctx.fs.writeFile(wslTurnedOnMarker(ctx), '')
    if (RESTART_CODES.has(up.code)) {
      if (!(await registerResumeTask(ctx))) {
        return blocked('Windows needs a restart, but Kovo could not register itself to resume after it.', [
          { title: 'After restarting Windows, finish setup', command: RESUME_COMMAND },
        ])
      }
      ctx.log(`windows: restart required; "${RESUME_TASK}" logon task registered`)
      return { kind: 'restart_required', resumeCommand: RESUME_COMMAND }
    }
    if (up.code === 2) return blocked('The WSL installer failed its SHA-256 check in the elevated step.')
    if (up.code !== 0) return blocked(`Turning on WSL2 failed (exit code ${up.code}).`)
  }
  await markWslOobeComplete(ctx)
  return createDistro(ctx)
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

/**
 * Make the given files (NUL-separated on stdin, via xargs) executable. A tracked file may be absent from the copy
 * (deleted, or under node_modules), so only regular files are touched. With `-f` and an empty IFS an unquoted `$f`
 * stays one word, and the script needs no double quotes to survive the Windows command line.
 */
const CHMOD_EXEC = 'set -f; IFS=; for f do if [ -f $f ] && [ ! -L $f ]; then chmod 0755 $f || exit 1; fi; done'

/**
 * Set the executable bit on every file git records as 100755 in the checkout at `winPath`. A folder that is not a
 * readable git checkout (or a Windows without git) has no recorded modes to restore.
 * @param {RuntimeCtx} ctx @param {string} winPath @param {string} distroPath
 * @returns {Promise<{ kind: 'restored', files: number } | Blocked>}
 */
async function restoreExecBits(ctx, winPath, distroPath) {
  const listed = await run(ctx, 'git', ['-C', winPath, '-c', 'core.fsmonitor=false', 'ls-files', '-s', '-z'])
  if (listed.code !== 0) {
    ctx.log(`windows: no git file modes for the repo copy (code ${listed.code}): ${listed.stderr.trim()}`)
    return { kind: 'restored', files: 0 }
  }
  const files = listed.stdout.split('\0').filter(entry => entry.startsWith('100755 '))
    .map(entry => `${distroPath}/${entry.slice(entry.indexOf('\t') + 1)}`)
  if (files.length === 0) return { kind: 'restored', files: 0 }
  const input = files.map(file => `${file}\0`).join('')
  const set = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'xargs', '-0', 'sh', '-c', CHMOD_EXEC, 'sh'], { input })
  if (set.code !== 0) return blocked(`Restoring the repo's executable files in the distro failed (code ${set.code}): ${wslFailure(set).slice(-400)}`)
  ctx.log(`windows: restored the executable bit on ${files.length} file(s)`)
  return { kind: 'restored', files: files.length }
}

/**
 * Copy a Windows-side repo into the distro (reading C: from inside WSL is ~15x slower). Windows' bundled
 * tar.exe reads the tree natively into one archive that busybox tar inside the distro unpacks. Windows files carry no
 * executable bit, so the ones git records are set again on the copy.
 * @param {RuntimeCtx} ctx @param {string} winPath
 * @returns {Promise<{ kind: 'imported', distroPath: string } | Blocked>}
 */
export async function importRepo(ctx, winPath) {
  // Setup refuses these when the app is chosen; an app an older version recorded, or one named with --repo, ends here.
  const refusal = placeRefusal(folderPlace({ platform: 'win32', cwd: 'C:\\' }, winPath))
  if (refusal !== null) return blocked(`${refusal.reason} ${refusal.hint}`, [])
  if (!/^[A-Za-z]:\\[^"%^&|<>\r\n]*$/.test(winPath)) {
    return blocked(`Unsupported repo path for import (need an absolute drive path without " % ^ & | < >): ${winPath}`)
  }
  const trimmed = winPath.replace(/\\+$/, '')
  const slug = basename(trimmed.replaceAll('\\', '/')).replace(/[^A-Za-z0-9._-]/g, '_') || 'app'
  const id = createHash('sha256').update(trimmed.toLowerCase()).digest('hex').slice(0, 8)
  const distroPath = `/var/lib/kovo/apps/${slug}-${id}`
  const engine = await ensureDistroDockerd(ctx)
  if (engine.kind !== 'up') return engine
  // Each step runs its program directly (`--exec`): the path is an argv entry, never part of a shell script.
  for (const step of [['rm', '-rf', distroPath], ['mkdir', '-p', distroPath]]) {
    const prep = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', ...step])
    if (prep.code !== 0) return blocked(`Could not prepare ${distroPath} in the distro (${step[0]}): ${wslFailure(prep)}`)
  }
  // No cmd.exe pipe: cmd re-quotes the path (tar then cannot chdir to `"C:\..."`). Windows' tar.exe writes an archive
  // under ~/.kovo with Node quoting each argv entry, and busybox tar unpacks it via `--exec` (no Linux shell).
  const archive = join(kovoDir(ctx), 'run', `repo-import-${id}.tar`)
  await ctx.fs.mkdir(dirname(archive), { recursive: true })
  try {
    const pack = await run(ctx, 'tar.exe', ['-cf', archive, '--exclude=node_modules', '-C', trimmed, '.'])
    if (pack.code !== 0) return blocked(`Packing the repo failed (code ${pack.code}): ${pack.stderr.trim().slice(-400)}`)
    const unpack = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'tar', '-xf', toWslPath(archive), '-C', distroPath])
    if (unpack.code !== 0) {
      return blocked(`Copying the repo into the distro failed (code ${unpack.code}): ${wslFailure(unpack).slice(-400)}`)
    }
  } finally {
    await ctx.fs.rm(archive, { recursive: true, force: true })
  }
  const modes = await restoreExecBits(ctx, trimmed, distroPath)
  if (modes.kind === 'blocked') return modes
  ctx.log(`windows: imported repo into ${distroPath}`)
  return { kind: 'imported', distroPath }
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
async function removeStartMenu(ctx) {
  const { stdout } = await run(ctx, 'powershell', [...PS, '-Command', START_MENU_REMOVE])
  return [
    ...(stdout.includes('KOVO_SHORTCUT_REMOVED') ? ['Start-menu shortcut Kovo'] : []),
    ...(stdout.includes('KOVO_FOLDER_REMOVED') ? [`empty Start-menu folder ${DISTRO}`] : []),
    ...(stdout.includes('KOVO_NOTIFICATIONS_REMOVED') ? ['notification settings of Kovo'] : []),
  ]
}

/** Why the `kovo` distro still runs after Kovo stopped it; null when it does not. @param {RuntimeCtx} ctx */
async function terminateDistro(ctx) {
  const end = await run(ctx, 'wsl', ['--terminate', DISTRO], { timeoutMs: TERMINATE_TIMEOUT_MS })
  if (end.code !== 0) {
    // WSL also refuses a distro it does not know, and one that is not registered does not run.
    const distros = await registeredDistros(ctx)
    return distros !== null && !distros.includes(DISTRO) ? null : wslFailure(end)
  }
  const running = await run(ctx, 'wsl', ['--list', '--running', '--quiet'])
  return running.code === 0 && listsKovo(running) ? 'it is still running.' : null
}

/**
 * Uninstall without --purge: remove what opens Kovo setup (the logon task, the Start-menu shortcut), then stop the `kovo`
 * distro. The distro and its disk stay, so a later install starts it again.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function retire(ctx) {
  // `schtasks /delete` fails the same way for a task that is not there and for one it could not delete.
  if ((await unregisterResumeTask(ctx)).kind === 'absent' && (await run(ctx, 'schtasks', ['/query', '/tn', RESUME_TASK])).code === 0) {
    return { kind: 'failed', reason: `Kovo could not delete its scheduled task "${RESUME_TASK}", which opens setup when you sign in.` }
  }
  await removeStartMenu(ctx)
  const runs = await terminateDistro(ctx)
  return runs === null ? { kind: 'stopped' } : { kind: 'failed', reason: `Kovo could not stop its WSL distro "${DISTRO}": ${runs}` }
}

/**
 * Remove only what Kovo installed: the `kovo` distro, the resume logon task, what {@link START_MENU_REMOVE} names,
 * ~/.kovo/wsl and the pinned downloads. The WSL package and Windows features stay (other software may rely on them);
 * `wsl` says so when Kovo turned them on, WSL is still there and no other distro is registered. A purge forgets who turned
 * WSL on, so only the first one says it.
 * @param {RuntimeCtx} ctx @param {{ purge: boolean }} opts
 * @returns {Promise<{ kind: 'cleaned', removed: string[], wsl: 'kept' | 'none' } | Blocked>}
 */
export async function cleanup(ctx, { purge }) {
  const removed = []
  if (await kovoDistroExists(ctx)) {
    const r = await run(ctx, 'wsl', ['--unregister', DISTRO])
    if (r.code !== 0) return blocked(`wsl --unregister ${DISTRO} failed (code ${r.code}): ${wslText(r.stderr).trim()}`)
    removed.push(`wsl distro ${DISTRO}`)
  }
  if ((await unregisterResumeTask(ctx)).kind === 'removed') removed.push(`scheduled task ${RESUME_TASK}`)
  removed.push(...(await removeStartMenu(ctx)))
  for (const dir of [distroDir(ctx), downloadsDir(ctx)]) {
    await ctx.fs.rm(dir, { recursive: true, force: true })
    removed.push(dir)
  }
  const ours = (await exists(ctx, wslTurnedOnMarker(ctx))) && (await wslPackage(ctx)) !== 'absent'
  // Without purge the marker stays: a later purge still has to say that WSL stays.
  if (purge) {
    // `reg delete` fails the same way for a value that is not there, which is the usual case.
    await run(ctx, 'reg', ['delete', LXSS_KEY, '/v', OLD_WSL_NOTE, '/f'])
    await ctx.fs.rm(wslTurnedOnMarker(ctx), { recursive: true, force: true })
  }
  return { kind: 'cleaned', removed, wsl: ours && !(await wslInUse(ctx)) ? 'kept' : 'none' }
}
