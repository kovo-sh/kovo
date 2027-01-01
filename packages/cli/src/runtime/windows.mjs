// Windows sandbox runtime: a first setup reuses a working Docker Desktop, else makes a hidden Kovo-owned WSL2 distro `kovo`
// (Alpine + Docker) whose engine never listens on TCP; compose runs INSIDE the distro via `wsl -d kovo --exec`.
// This module detects, installs and removes it. Its parts: `windows-engine.mjs` (dockerd in the distro), `windows-distro.mjs`
// (the distro's life), `windows-folders.mjs` (it shares nothing with Windows), `windows-files.mjs` (how files get in),
// `windows-features.mjs` (Windows features, WSL and the admin step) and `windows-desktop.mjs`.
// Every process / network / file effect goes through the injected `ctx`, so tests drive it with fakes.
import { createHash } from 'node:crypto'
import { basename, join } from 'node:path'
import { knownAmount } from '../terminal-progress.mjs'
import { ENGINE_VERSION_ARGS, engineAnswer, notStarted } from './docker-answer.mjs'
import { downloadErrorText } from './download-error.mjs'
import { usersDockerBlocked, usersDockerMissing } from './last-docker.mjs'
import { hiddenMarker, hideDistro, registerResumeTask, removeStartMenu, RESUME_TASK, unregisterResumeTask } from './windows-desktop.mjs'
import { adoptDistro, earlierDisk, provisionDistro } from './windows-distro.mjs'
import * as folders from './windows-folders.mjs'
import { ensureDistroBuildx, ensureDistroDockerd, stopDistroDockerd, toWslPath, wslRuntime } from './windows-engine.mjs'
import {
  elevate, registeredDistros, VM_PLATFORM, windowsFeatures, WSL_COMPONENT, wslInUse, wslIsGone, wslPackage,
} from './windows-features.mjs'
import {
  blocked, DISTRO, distroDir, distroDisk, exists, kovoDir, listsKovo, RESUME_COMMAND, run, tellPart, wslFailure, wslText,
} from './windows-host.mjs'

export {
  APP_ID, notify, registerResumeTask, RESUME_TASK, resumeLauncher, unregisterResumeTask,
} from './windows-desktop.mjs'
export { importRepo } from './windows-distro.mjs'
export { distroStopped, startsDockerd, toWslPath, wslComposeArgv } from './windows-engine.mjs'
export { feedDistro, usersFiles } from './windows-files.mjs'
export { setToShare, sharedFolders } from './windows-folders.mjs'
export { restartNow, UAC_WAITING, WINDOWS_BUSY } from './windows-features.mjs'
export { DISTRO, RESUME_COMMAND, wslFailure } from './windows-host.mjs'

/**
 * @typedef {import('./windows-host.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {import('./windows-host.mjs').RuntimeNotice} RuntimeNotice
 * @typedef {import('./windows-host.mjs').Ready} Ready
 * @typedef {import('./windows-host.mjs').Blocked} Blocked
 * @typedef {import('./windows-host.mjs').DetectResult} DetectResult
 * @typedef {import('./windows-host.mjs').InstallResult} InstallResult
 */

const LXSS_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
const UAC_ACTION = 'Approve the Windows permission prompt within about 2 minutes of it appearing to turn on virtualization'
/** Windows cancels an unanswered consent prompt after about 2 minutes; that reads exactly like a "No". */
/** Shown to the user verbatim (window, toast): plain words for them, no instructions addressed to the agent. */
const UAC_DECLINED = 'The Windows permission prompt was declined or timed out (Windows cancels it after about 2 minutes). '
  + 'It appears again when setup retries: click Yes within about 2 minutes.'
/** Stopping a distro takes seconds; this bounds a WSL that hangs. */
const TERMINATE_TIMEOUT_MS = 2 * 60_000
const RESTART_CODES = new Set([3010, 1641])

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

const downloadsDir = ctx => join(kovoDir(ctx), 'downloads', 'windows')
const desktopDockerArgv = args => ['docker', ...args]
const desktopComposeArgv = args => desktopDockerArgv(['compose', ...args])

/** Suppress the first-run WSL welcome window. Must run before the first `wsl` call. */
async function markWslOobeComplete(ctx) {
  const r = await run(ctx, 'reg', ['add', LXSS_KEY, '/v', 'OOBEComplete', '/t', 'REG_DWORD', '/d', '1', '/f'])
  if (r.code !== 0) ctx.log(`windows: could not set OOBEComplete (code ${r.code}): ${r.stderr.trim()}`)
}

/**
 * Is Kovo's distro there? `wsl --list` also fails where there is no distro at all, or no WSL, and says so in the language of the user:
 * what Windows itself records tells these two from a WSL that does not answer.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<{ kind: 'there' } | { kind: 'absent' } | { kind: 'unknown', reason: string }>} `absent`: nothing uses its disk
 */
async function kovoDistro(ctx) {
  const list = await run(ctx, 'wsl', ['--list', '--quiet'])
  if (list.code === 0) return { kind: listsKovo(list) ? 'there' : 'absent' }
  const distros = await registeredDistros(ctx)
  // Windows can still record the distro of a WSL that is gone.
  if ((distros !== null && !distros.includes(DISTRO)) || (await wslIsGone(ctx))) return { kind: 'absent' }
  if (distros !== null) return { kind: 'there' }
  const failed = wslFailure(list).replace(/[.\s]+$/, '')
  return {
    kind: 'unknown',
    reason: `Kovo could not find out whether its WSL distro "${DISTRO}" is still there: \`wsl --list\` failed (${failed}), `
      + 'and Windows did not give its own list of the distros.',
  }
}

/**
 * Written once Kovo's admin step turned WSL on (or installed it) on a computer that had none: the uninstall then says that it
 * stays. Older versions also wrote it where the user already had WSL, so {@link cleanup} looks for other distros too.
 */
const wslTurnedOnMarker = ctx => join(kovoDir(ctx), 'wsl-turned-on')
/** A value beside WSL's own settings that a purge by a build of December 2026 left behind: {@link cleanup} only deletes it. */
const OLD_WSL_NOTE = 'KovoTurnedOnWsl'

/** Docker Desktop, which the user starts and stops; null when it does not answer. @param {RuntimeCtx} ctx */
async function detectDesktop(ctx) {
  const desktop = engineAnswer(await run(ctx, 'docker', [...ENGINE_VERSION_ARGS]))
  if (desktop.kind === 'silent') return null
  ctx.log(`windows: reusing Docker Desktop ${desktop.version}`)
  return /** @type {Ready} */ ({ kind: 'ready', engine: 'docker-desktop', composeArgv: desktopComposeArgv, dockerArgv: desktopDockerArgv })
}

/** Kovo's own distro, started when it is there. @param {RuntimeCtx} ctx @returns {Promise<DetectResult>} */
async function detectDistro(ctx) {
  await markWslOobeComplete(ctx)
  const distro = await kovoDistro(ctx)
  // Not `missing`: setup would then make a new, empty distro in the place of one that may be there.
  if (distro.kind === 'unknown') return blocked(distro.reason)
  if (distro.kind === 'there') {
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

/** For a first setup: a Docker Desktop that runs is reused. @param {RuntimeCtx} ctx @returns {Promise<DetectResult>} */
export const detect = async ctx => (await detectDesktop(ctx)) ?? detectDistro(ctx)

/**
 * The Docker that Kovo runs in, for a command that only looks. {@link detect} starts the distro, and so does every other `wsl` command
 * in it: nothing is asked in a distro that is off.
 * @param {RuntimeCtx} ctx @param {import('./last-docker.mjs').LastDocker} last
 * @returns {Promise<Ready | ReturnType<typeof usersDockerMissing> | import('./docker-answer.mjs').NotStarted>}
 */
export async function look(ctx, last) {
  const desktop = last.kind === 'own' ? null : await detectDesktop(ctx)
  if (desktop !== null) return desktop
  if (last.kind === 'users') return usersDockerMissing()
  const isOn = await distroRuns(ctx)
  if (isOn === null) return notStarted("WSL did not say whether Kovo's WSL distro is on")
  if (!isOn) return notStarted("Kovo's WSL distro is off")
  const runtime = wslRuntime()
  const [command, ...args] = runtime.dockerArgv([...ENGINE_VERSION_ARGS])
  return engineAnswer(await run(ctx, command, args)).kind === 'answers'
    ? runtime
    : notStarted("Kovo's WSL distro is on, and its Docker does not answer")
}

/**
 * Uniform runtime port: `detect` already starts the kovo distro's dockerd idempotently (kovo-dockerd-up waits for
 * its socket), and Docker Desktop is the user's own engine, so ensuring it runs is exactly a detect.
 * @param {RuntimeCtx} ctx @returns {Promise<DetectResult>}
 */
export function ensureRunning(ctx) {
  return detect(ctx)
}

/**
 * The bytes of an answer. `onAmount` hears how much is here when the server says how much comes.
 * @param {Response} res @param {(amount: import('./windows-host.mjs').Amount | null) => void} onAmount
 */
async function bodyBytes(res, onAmount) {
  if (!res.body) return new Uint8Array(await res.arrayBuffer())
  // The length of a body that is compressed on the way is not that of the file.
  const total = res.headers.has('content-encoding') ? NaN : Number(res.headers.get('content-length') ?? NaN)
  const known = Number.isFinite(total)
  const chunks = []
  let done = 0
  for await (const chunk of res.body) {
    chunks.push(chunk)
    done += chunk.length
    if (known) onAmount(knownAmount(done, total, 'bytes'))
  }
  return new Uint8Array(Buffer.concat(chunks))
}

/** Fetch a pinned artifact into ~/.kovo/downloads/windows, verifying SHA-256 before it is written or used. */
async function download(ctx, pin, step, label) {
  const tell = amount => tellPart(ctx, step, label, amount)
  tell(null)
  const dest = join(downloadsDir(ctx), basename(new URL(pin.url).pathname))
  let bytes
  try {
    const res = await ctx.fetch(pin.url)
    if (!res.ok) return { kind: 'failed', reason: `Download failed (${res.status}) for ${pin.url}` }
    bytes = await bodyBytes(res, tell)
  } catch (error) {
    return { kind: 'failed', reason: downloadErrorText(pin.url, error) }
  }
  const actual = createHash('sha256').update(bytes).digest('hex')
  if (actual !== pin.sha256) return { kind: 'failed', reason: `SHA-256 mismatch for ${pin.url}: got ${actual}` }
  await ctx.fs.mkdir(downloadsDir(ctx), { recursive: true })
  await ctx.fs.writeFile(dest, bytes)
  return { kind: 'ok', path: dest }
}

/** Import the pinned Alpine rootfs as the `kovo` distro, provision Docker, and start dockerd. */
async function createDistro(ctx) {
  const earlier = await earlierDisk(ctx)
  if (earlier === 'there') return adoptDistro(ctx)
  if (earlier === 'unreachable') {
    return blocked(`Kovo could not check whether the disk of its sandbox is still at ${distroDisk(ctx)}: the folder is a link that ` +
      'leads nowhere. Setup installed nothing. If it is on a drive that is not connected, connect it, then run setup again.')
  }
  const rootfs = await download(ctx, PINS.alpineRootfs[ctx.arch], 2, 'downloading Alpine Linux for the sandbox')
  if (rootfs.kind === 'failed') return blocked(rootfs.reason)
  tellPart(ctx, 2, 'creating the sandbox')
  await ctx.fs.mkdir(distroDir(ctx), { recursive: true })
  const imp = await run(ctx, 'wsl', ['--import', DISTRO, distroDir(ctx), rootfs.path, '--version', '2'])
  if (imp.code !== 0) return blocked(`wsl --import failed (code ${imp.code}): ${wslText(imp.stderr || imp.stdout).trim()}`)
  return provisionDistro(ctx, { title: 'Remove the half-built distro, then retry setup', command: 'kovo uninstall --purge' })
}

/** For a first setup, like {@link detect}. @param {RuntimeCtx} ctx @returns {Promise<InstallResult>} */
export const install = ctx => installUnless(ctx, detect)

/**
 * The runtime for a home whose Kovo already ran in one of the two Dockers: only that one counts, whether or not the other runs.
 * @param {Exclude<import('./last-docker.mjs').LastDocker, { kind: 'none' }>} last @returns {OneDocker}
 */
export function stayIn(last) {
  if (last.kind === 'own') return INSTALLED_DISTRO
  return REUSED_DESKTOP
}

/** @typedef {{ detect: typeof detect, ensureRunning: typeof detect, install: typeof install }} OneDocker */

/** @type {OneDocker} */
const INSTALLED_DISTRO = Object.freeze({
  detect: detectDistro, ensureRunning: detectDistro, install: ctx => installUnless(ctx, detectDistro),
})
/** @type {typeof detect} */
const findDesktop = async ctx => (await detectDesktop(ctx)) ?? usersDockerMissing()
/** @type {OneDocker} */
const REUSED_DESKTOP = Object.freeze({
  detect: findDesktop, ensureRunning: findDesktop, install: async ctx => (await detectDesktop(ctx)) ?? usersDockerBlocked(),
})

/**
 * Install Kovo's distro, unless `find` has a Docker.
 * @param {RuntimeCtx} ctx @param {typeof detect} find @returns {Promise<InstallResult>}
 */
async function installUnless(ctx, find) {
  const found = await find(ctx)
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
      const got = await download(ctx, pin, 1, 'downloading WSL')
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

/** Is Kovo's distro on this computer? Its disk says so, also while it is off. @param {RuntimeCtx} ctx @returns {Promise<boolean>} */
export const ownSandboxHere = ctx => ctx.fs.access(distroDisk(ctx)).then(() => true, () => false)

/**
 * Would a first setup start a distro of Kovo's that is there? Not when Docker Desktop answers, which the setup takes. It starts nothing.
 * @param {RuntimeCtx} ctx
 */
export const setupStartsDistro = async ctx => (await ownSandboxHere(ctx)) && (await detectDesktop(ctx)) === null

/**
 * The Docker that Kovo does not run in, and that may hold a Kovo too: Docker Desktop, or Kovo's distro. It starts neither.
 * @param {RuntimeCtx} ctx @param {Exclude<import('./last-docker.mjs').LastDocker, { kind: 'none' }>} last
 * @returns {Promise<import('./last-docker.mjs').OtherDocker[]>}
 */
export async function otherDockers(ctx, last) {
  if (last.kind === 'own')
    return [{ own: false, engine: 'docker-desktop', seenHome: home => home, docker: args => run(ctx, 'docker', args) }]
  if (!(await ownSandboxHere(ctx))) return []
  const docker = async (/** @type {string[]} */ args) => {
    const [wsl, ...argv] = wslRuntime().dockerArgv(args)
    return run(ctx, wsl, argv)
  }
  return [{ own: true, engine: 'wsl-kovo', seenHome: toWslPath, docker: (await distroRuns(ctx)) ? docker : null }]
}

/** In no other answer of WSL: `Error code: Wsl/Service/E_UNEXPECTED`. The words around it are translated. */
const WSL_ERROR = /\bWsl\//

/**
 * Does the `kovo` distro run? No other `wsl` command can tell: each starts it. Without `--quiet`, WSL also exits with a code when no distro
 * runs, but names no error then. @param {RuntimeCtx} ctx @returns {Promise<boolean | null>} null: the look failed
 */
export async function distroRuns(ctx) {
  const running = await run(ctx, 'wsl', ['--list', '--running', '--quiet'])
  if (running.code === 0) return listsKovo(running)
  if (!WSL_ERROR.test(wslFailure(running))) return false
  ctx.log(`windows: could not list the running distros: ${wslFailure(running)}`)
  return null
}

/**
 * Is the `kovo` distro off for certain? A list that WSL gave, and that does not name it, says so, and else only that this computer has no
 * WSL: a `wsl` that does not start names no error of WSL either ({@link distroRuns}).
 * @param {RuntimeCtx} ctx @returns {Promise<boolean>} false: it runs, or that is not known
 */
export async function distroProvenOff(ctx) {
  const running = await run(ctx, 'wsl', ['--list', '--running', '--quiet'])
  return running.code === 0 ? !listsKovo(running) : wslIsGone(ctx)
}

/**
 * Stop the `kovo` distro and keep it with its disk, so that the next start is of the same distro (`kovo down`, and an uninstall
 * without --purge). Its Docker ends first, in order: `wsl --terminate` is a power cut for what still runs. Only this distro: never
 * `wsl --shutdown`, which would end the user's own distros too.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function stop(ctx) {
  if (await distroRuns(ctx)) await stopDistroDockerd(ctx)
  const runs = await terminateDistro(ctx)
  return runs === null ? { kind: 'stopped' } : { kind: 'failed', reason: `Kovo could not stop its WSL distro "${DISTRO}": ${runs}` }
}

/** Why the `kovo` distro still runs after Kovo stopped it; null when it does not. @param {RuntimeCtx} ctx */
async function terminateDistro(ctx) {
  const end = await run(ctx, 'wsl', ['--terminate', DISTRO], { timeoutMs: TERMINATE_TIMEOUT_MS })
  if (end.code !== 0) {
    // Windows can still list the distro of a WSL that is gone.
    if (await distroProvenOff(ctx)) return null
    // WSL also refuses a distro it does not know, and one that is not registered does not run.
    const distros = await registeredDistros(ctx)
    return distros !== null && !distros.includes(DISTRO) ? null : wslFailure(end)
  }
  return (await distroRuns(ctx)) ? 'it is still running.' : null
}

/** Start the distro of an older Kovo anew, without the drives of Windows. @param {RuntimeCtx} ctx */
export const closeFolders = ctx => folders.closeFolders(ctx, terminateDistro)

/** End the distro so that an older Kovo finds the drives of Windows in it. @param {RuntimeCtx} ctx @param {string} home */
export const openFolders = (ctx, home) => folders.openFolders(ctx, home, terminateDistro)

/**
 * Uninstall without --purge: remove what opens Kovo setup (the logon task, the Start-menu shortcut), then {@link stop}.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function retire(ctx) {
  // `schtasks /delete` fails the same way for a task that is not there and for one it could not delete.
  if ((await unregisterResumeTask(ctx)).kind === 'absent' && (await run(ctx, 'schtasks', ['/query', '/tn', RESUME_TASK])).code === 0) {
    return { kind: 'failed', reason: `Kovo could not delete its scheduled task "${RESUME_TASK}", which opens setup when you sign in.` }
  }
  await removeStartMenu(ctx)
  return stop(ctx)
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
  const again = [{ title: 'Try the uninstall again', command: purge ? 'kovo uninstall --purge' : 'kovo uninstall' }]
  const distro = await kovoDistro(ctx)
  if (distro.kind === 'unknown') return blocked(`${distro.reason} Its disk is in ${distroDir(ctx)}, so nothing there was deleted.`, again)
  if (distro.kind === 'there') {
    const r = await run(ctx, 'wsl', ['--unregister', DISTRO])
    if (r.code !== 0) return blocked(`wsl --unregister ${DISTRO} failed (code ${r.code}): ${wslText(r.stderr).trim()}`, again)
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
