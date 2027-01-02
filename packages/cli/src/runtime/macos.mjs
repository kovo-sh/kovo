// @ts-check
// macOS sandbox runtime for `kovo setup`: reuse a working Docker (Docker Desktop, OrbStack, Colima, DOCKER_HOST,
// the active docker context), else install pinned Colima + Lima + docker CLI + compose and buildx plugins into
// `~/.kovo/runtime/mac` (no admin, no Homebrew) and boot a Kovo-owned Colima profile on Apple virtualization.
// An engine is ready only when `docker buildx version` runs through the client Kovo drives (lab images build only with
// buildx, `lab-build.mjs`): a reused engine whose client lacks it (Docker Desktop links its plugins per user, so a new
// macOS account can have none) gets Kovo's pinned buildx in Kovo's own docker config dir, and Kovo runs that client
// with `DOCKER_CONFIG=<that dir>` and `--host <the user's endpoint>`; the user's `~/.docker` is never written.
// On Kovo's own Colima VM, Kovo also installs the scoped AppArmor profile Chromium's sandbox needs
// (`chromium-userns.mjs`); an engine the user runs is never changed.
// The parts are siblings: `macos-host.mjs` (types, paths, running a command), `macos-programs.mjs` (the pinned programs),
// `macos-engine.mjs` (finding an engine), `macos-client-repair.mjs` (a client without a program), `macos-vm.mjs` (the VM start),
// `macos-folders.mjs` (the VM shares no folders with the Mac) and `macos-vm-files.mjs` (the VM's files, when Kovo's Colima is gone).
// Every process, download and file write goes through the injected `ctx`, so tests never touch the real host.
// This path is first exercised on a real Mac by a human, so every step logs verbosely to `~/.kovo/logs/runtime.log`.
import { join } from 'node:path'
import { assertNever } from '../util.mjs'
import { readUsernsRepair, usernsRepairCommand } from './chromium-userns.mjs'
import { ENGINE_VERSION_ARGS, engineAnswer, NO_CLIENT, notStarted } from './docker-answer.mjs'
import { guestWallCommand } from './lab-wall.mjs'
import { NEVER_RAN, OWN_DOCKER, usersDockerBlocked, usersDockerMissing, usersDockerSilent } from './last-docker.mjs'
import { repairClient } from './macos-client-repair.mjs'
import { availableClis, candidateEndpoints, cliArgv, FRESH, probeEngine, readyFor, reusedVm } from './macos-engine.mjs'
import {
  blocked, COLIMA_PROFILE, errText, exists, firstLine, hardwareArch, kovoEnv, KOVO_ENGINE_SOURCE, log, macPaths, RESUME_COMMAND, run,
} from './macos-host.mjs'
import { closeVm, foldersOfVm, NO_FOLDERS, setToShare } from './macos-folders.mjs'
import {
  BUILDX_VERSION, CLIENT_PROGRAMS, COLIMA_VERSION, COMPOSE_VERSION, DOCKER_VERSION, installAssets, LIMA_VERSION, PINNED_ASSETS,
  replaceBroken, verifyBinaries,
} from './macos-programs.mjs'
import {
  foreignMachineNote, isKovosMachine, noteFoundMachine, removeMachineFiles, signMachine, vmIsOff,
} from './macos-vm-files.mjs'
import { startVm, stopVm, vmIsUp } from './macos-vm.mjs'

export { macDockerSockets } from './macos-engine.mjs'
export { COLIMA_PROFILE, KOVO_ENGINE_SOURCE, macPaths, RESUME_COMMAND } from './macos-host.mjs'
export { PINNED_ASSETS } from './macos-programs.mjs'

/** Oldest macOS major with Colima's `vz` (Apple Virtualization.framework) VM type. */
export const MIN_VZ_MACOS_MAJOR = 13
const VM_ARGS = Object.freeze([
  'start', '--profile', COLIMA_PROFILE, '--vm-type', 'vz', '--cpu', '2', '--memory', '4', '--disk', '30',
])
/** The first start of a VM. */
export const COLIMA_START_ARGS = Object.freeze([...VM_ARGS, ...NO_FOLDERS])

const COLIMA_DELETE_TIMEOUT_MS = 5 * 60_000

/**
 * @typedef {import('./macos-host.mjs').Blocked} Blocked
 * @typedef {import('./macos-host.mjs').CleanupResult} CleanupResult
 * @typedef {import('./macos-host.mjs').DetectResult} DetectResult
 * @typedef {import('./macos-host.mjs').InstallResult} InstallResult
 * @typedef {import('./last-docker.mjs').LastDocker} LastDocker
 * @typedef {import('./macos-host.mjs').MacArch} MacArch
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-host.mjs').PinnedAsset} PinnedAsset
 * @typedef {import('./macos-host.mjs').Reuse} Reuse
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 */

/** @returns {Promise<{ kind: 'ok', major: number, version: string } | { kind: 'unknown', detail: string }>} */
async function macosVersion(ctx) {
  const res = await run(ctx, 'sw_vers', ['-productVersion'])
  const version = res.stdout.trim()
  const major = Number.parseInt(version.split('.')[0] ?? '', 10)
  if (res.code !== 0 || !Number.isInteger(major)) return { kind: 'unknown', detail: firstLine(res.stderr) || version }
  log(ctx, `macOS ${version}`)
  return { kind: 'ok', major, version }
}

/** @returns {Blocked} */
function oldMacosBlocked(version) {
  return {
    kind: 'blocked',
    reason:
      `macOS ${version} is too old for Kovo's built-in sandbox: it needs Apple virtualization (macOS ${MIN_VZ_MACOS_MAJOR} ` +
      'Ventura or newer). On older macOS the VM would need QEMU, which Kovo does not install. Install Docker Desktop ' +
      'or OrbStack (or upgrade macOS), start it, then re-run setup.',
    remediation: [{ title: 'After installing and starting Docker Desktop or OrbStack, re-run setup', command: RESUME_COMMAND }],
  }
}

/**
 * Find a working Docker engine (with compose and buildx) for a first setup to reuse. Never installs or starts anything.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult>}
 */
export const detect = ctx => detectIn(ctx, NEVER_RAN)

/**
 * The runtime for a home whose Kovo already ran in one of the Dockers of this Mac: only that one counts, whatever else runs.
 * @param {Exclude<LastDocker, { kind: 'none' }>} last
 */
export const stayIn = last => ({
  detect: (/** @type {RuntimeCtx} */ ctx) => detectIn(ctx, last),
  ensureRunning: async (/** @type {RuntimeCtx} */ ctx) => prepareVm(ctx, await ensureEngine(ctx, last)),
  install: async (/** @type {RuntimeCtx} */ ctx) => prepareVm(ctx, await installWith(ctx, PINNED_ASSETS, last)),
})

/**
 * The Docker that Kovo runs in, for a command that only looks.
 * @param {RuntimeCtx} ctx @param {LastDocker} last
 * @returns {Promise<import('./macos-host.mjs').Ready | import('./docker-answer.mjs').NotStarted>}
 */
export async function look(ctx, last) {
  const paths = macPaths(ctx)
  const found = await probeEngine(ctx, paths, await availableClis(ctx, paths), last)
  const unlessOff = async (/** @type {string} */ why) => {
    if (await vmRuns(ctx)) return notStarted(`Kovo's virtual machine is on, and ${why}`)
    // Without Kovo's programs {@link vmRuns} says no too.
    const vm = await vmIsOff(ctx)
    return notStarted(vm.kind === 'off' ? "Kovo's virtual machine is off" : `${vm.why}, and ${why}`)
  }
  switch (found.kind) {
    case 'ready':
      return found
    case 'needs_program':
      return found.program === 'docker' ? unlessOff(NO_CLIENT) : readyFor(found.endpoint, found.cli, FRESH)
    case 'none':
      return last.kind === 'users' ? usersDockerSilent() : unlessOff('its Docker does not answer')
    default:
      return assertNever(found, 'engine probe')
  }
}

/** @param {RuntimeCtx} ctx @param {LastDocker} last @returns {Promise<DetectResult>} */
async function detectIn(ctx, last) {
  const paths = macPaths(ctx)
  log(ctx, 'detect: looking for a working Docker engine')
  const found = await probeEngine(ctx, paths, await availableClis(ctx, paths), last)
  switch (found.kind) {
    case 'ready':
      return found
    case 'needs_program':
      if (found.program === 'docker' && !(await exists(ctx, paths.colima))) return noEngine(ctx, paths)
      return {
        kind: 'missing',
        plan: found.program === 'docker'
          ? `The docker program that Kovo runs is missing or damaged; Kovo will install ${CLIENT_PROGRAMS.docker} into ${paths.bin}.`
          : `Docker works (${found.endpoint.source}) but the docker client Kovo runs has no working ${found.program}; Kovo will ` +
            `install docker buildx v${BUILDX_VERSION} and compose ${COMPOSE_VERSION} into ${paths.plugins} (never ~/.docker).`,
      }
    case 'none':
      return last.kind === 'users' ? usersDockerMissing() : noEngine(ctx, paths)
    default:
      throw new Error(`unknown engine probe ${JSON.stringify(found)}`)
  }
}

/**
 * What `detect` reports when no engine answers: macOS too old for Kovo's VM, else the install plan.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @returns {Promise<DetectResult>}
 */
async function noEngine(ctx, paths) {
  const mac = await macosVersion(ctx)
  if (mac.kind === 'ok' && mac.major < MIN_VZ_MACOS_MAJOR) return oldMacosBlocked(mac.version)
  const installed = await exists(ctx, paths.colima)
  return {
    kind: 'missing',
    plan: installed
      ? `Start Kovo's Colima VM (profile "${COLIMA_PROFILE}") from ${paths.root}.`
      : `Download pinned Colima ${COLIMA_VERSION}, Lima ${LIMA_VERSION}, docker CLI ${DOCKER_VERSION}, compose ` +
        `${COMPOSE_VERSION} and buildx v${BUILDX_VERSION} into ${paths.root} (no admin password), then start a Colima VM (profile ` +
        `"${COLIMA_PROFILE}", Apple virtualization, 2 CPU, 4 GiB RAM, 30 GiB disk).`,
  }
}

/**
 * Bring an already installed Kovo Colima VM back (e.g. after a reboot): a working engine is reused, a stopped `kovo`
 * profile is started, one that runs but whose Docker is dead is restarted ({@link startVm}), anything else reports what `detect`
 * reports. The only downloads are the pinned programs of a client that lacks a working one ({@link repairClient}), so every stack
 * command and `kovo setup --json` repair it.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult>}
 */
export async function ensureRunning(ctx) {
  return prepareVm(ctx, await ensureEngine(ctx, NEVER_RAN))
}

/** @param {RuntimeCtx} ctx @param {LastDocker} last @returns {Promise<DetectResult>} */
async function ensureEngine(ctx, last) {
  const paths = macPaths(ctx)
  log(ctx, 'ensureRunning: looking for a working Docker engine')
  const found = await probeEngine(ctx, paths, await availableClis(ctx, paths), last)
  if (found.kind === 'ready') return found
  if (found.kind === 'needs_program' && onlyClient(found, last)) return repairClient(ctx, paths, PINNED_ASSETS, found, last)
  if (last.kind === 'users') return usersDockerMissing()
  if (!(await exists(ctx, paths.colima))) return noEngine(ctx, paths)
  // A new start of the VM brings no program back.
  if (found.kind === 'needs_program') return repairClient(ctx, paths, PINNED_ASSETS, found, last)
  log(ctx, `ensureRunning: starting the Kovo Colima profile "${COLIMA_PROFILE}"`)
  const started = await startVm(ctx, paths, ['start', '--profile', COLIMA_PROFILE], () => askEngine(ctx, paths, last))
  switch (started.kind) {
    case 'blocked':
      return started
    case 'up': {
      const { engine, restart } = started
      const ready = engine.kind === 'ready' ? engine : await repairClient(ctx, paths, PINNED_ASSETS, engine, last)
      if (ready.kind === 'ready') return { ...ready, restart }
      return restart.kind === 'restarted' ? { ...ready, reason: `${restart.notice} ${ready.reason}` } : ready
    }
    default:
      throw new Error(`unknown VM start ${JSON.stringify(started)}`)
  }
}

/**
 * Is a plugin for the docker client all that is missing? On a Docker of the user's that Kovo runs in always, because it answers.
 * @param {import('./macos-engine.mjs').NeedsProgram} found @param {LastDocker} last
 */
const onlyClient = (found, last) => found.program === 'buildx' || last.kind === 'users'

/** One check of Docker in the VM. @param {RuntimeCtx} ctx @param {MacPaths} paths @param {LastDocker} last */
async function askEngine(ctx, paths, last) {
  const probed = await probeEngine(ctx, paths, await availableClis(ctx, paths), last)
  return probed.kind === 'none' ? { kind: /** @type {const} */ ('silent'), reason: '`docker info` fails' } : probed
}

/** Is Kovo's own VM on this Mac? Its files say so, also while it is off. @param {RuntimeCtx} ctx */
export const ownSandboxHere = async (ctx, paths = macPaths(ctx)) =>
  (await exists(ctx, paths.colimaProfileDir)) && (await isKovosMachine(ctx, paths))

/**
 * Would a first setup start a VM of Kovo's that is there: its folder, or only its data disk? Not when a Docker answers, which the setup
 * takes. It starts nothing. @param {RuntimeCtx} ctx
 */
export async function setupStartsVm(ctx) {
  const paths = macPaths(ctx)
  if (!(await exists(ctx, paths.colimaProfileDir)) && !(await exists(ctx, paths.dataDisk))) return false
  const found = await probeEngine(ctx, paths, await availableClis(ctx, paths), NEVER_RAN)
  return found.kind !== 'ready' && !(found.kind === 'needs_program' && onlyClient(found, NEVER_RAN))
}

/**
 * The Dockers of this Mac that Kovo does not run in, and that may hold a Kovo too. It starts nothing.
 * @param {RuntimeCtx} ctx @param {Exclude<LastDocker, { kind: 'none' }>} last @returns {Promise<import('./last-docker.mjs').OtherDocker[]>}
 */
export async function otherDockers(ctx, last) {
  const paths = macPaths(ctx)
  const clis = await availableClis(ctx, paths)
  const others = (await candidateEndpoints(ctx, NEVER_RAN)).filter(({ host, source }) => {
    if (source === KOVO_ENGINE_SOURCE) return last.kind === 'users'
    // Without its address it is not known in which of the user's Kovo runs.
    return last.kind === 'own' || (last.host !== null && last.host !== host)
  })
  const vmIsOff = last.kind === 'users' && !others.some(({ source }) => source === KOVO_ENGINE_SOURCE) &&
    (await ownSandboxHere(ctx, paths))
  const off = vmIsOff ? [{ own: true, engine: KOVO_ENGINE_SOURCE, seenHome: (/** @type {string} */ home) => home, docker: null }] : []
  return [...off, ...others.map(({ host, source }) => ({
    own: source === KOVO_ENGINE_SOURCE,
    engine: source,
    seenHome: (/** @type {string} */ home) => home,
    docker: async (/** @type {string[]} */ args) => {
      let res = { code: 127, stdout: '', stderr: 'no docker client' }
      for (const cli of clis) {
        const [cmd, ...base] = cliArgv(cli, host)
        res = await run(ctx, cmd, [...base, ...args])
        if (res.code === 0) break
      }
      return res
    },
  }))]
}

/** The folders of this Mac that Kovo's running VM sees. @param {RuntimeCtx} ctx */
export const sharedFolders = ctx => foldersOfVm(ctx, macPaths(ctx))

/** Whether Kovo's VM is one that an older Kovo set up to share folders; starts and asks nothing. @param {RuntimeCtx} ctx */
export const setToShareFolders = ctx => setToShare(ctx, macPaths(ctx))

/**
 * Start Kovo's running VM anew so that it shares no folders with this Mac. Whether it may stop now is the caller's to know
 * (`../sandbox-folders.mjs`).
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'up' } | Blocked>}
 */
export async function closeFolders(ctx) {
  const paths = macPaths(ctx)
  return closeVm(ctx, paths, () => askEngine(ctx, paths, OWN_DOCKER))
}

/**
 * Build `install` over an asset table (tests pass fake assets whose bytes they control; production uses the pins).
 * @param {Record<MacArch, PinnedAsset[]>} assets
 * @returns {(ctx: RuntimeCtx) => Promise<InstallResult>}
 */
export function makeInstall(assets) {
  return async ctx => prepareVm(ctx, await installWith(ctx, assets, NEVER_RAN))
}

/** Run a command as root (passwordless sudo) in Kovo's own Colima VM. */
const asVmRoot = (ctx, paths, command) =>
  run(ctx, paths.colima, ['ssh', '--profile', COLIMA_PROFILE, '--', 'sudo', 'sh', '-c', command], { env: kovoEnv(ctx, paths) })

/**
 * What Kovo's own Colima VM needs whenever setup or a stack command gets it ready, created or reused, so an older install gets
 * it too: Chromium's sandbox, and a VM that apps under test cannot connect to (`lab-wall.mjs`). An engine the user runs is
 * returned untouched.
 * @template {DetectResult | InstallResult} R @param {RuntimeCtx} ctx @param {R} result @returns {Promise<R | Blocked>}
 */
async function prepareVm(ctx, result) {
  if (result.kind !== 'ready' || result.engine !== KOVO_ENGINE_SOURCE) return result
  const paths = macPaths(ctx)
  const allowed = await allowChromiumUserns(ctx, paths)
  if (allowed !== null) return allowed
  const wall = await asVmRoot(ctx, paths, guestWallCommand())
  if (wall.code === 0) {
    await signMachine(ctx, paths)
    return result
  }
  const why = firstLine(wall.stderr) || firstLine(wall.stdout) || 'no output'
  return blocked(paths, `Kovo could not close its Colima VM to the apps under test: exit ${wall.code}: ${why}.`)
}

/**
 * In Kovo's own Colima VM, as root: install and load the scoped `kovo-chromium-userns` AppArmor profile when the VM kernel
 * restricts unprivileged user namespaces (Ubuntu 24.04 guests do), so Chromium's sandbox starts in the kovo container.
 * Idempotent: the profile file is written only when absent or different and loaded only when not loaded.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @returns {Promise<Blocked | null>} null when it is allowed
 */
async function allowChromiumUserns(ctx, paths) {
  const repair = readUsernsRepair(await asVmRoot(ctx, paths, usernsRepairCommand()))
  if (repair.kind === 'failed') {
    return blocked(paths, `Kovo could not allow Chromium's sandbox (user namespaces) in its Colima VM: ${repair.reason}.`)
  }
  log(ctx, `Chromium sandbox AppArmor profile in the Kovo VM: ${repair.state}`)
  return null
}

/**
 * Reuse a working engine, else install pinned binaries into `~/.kovo/runtime/mac` and start the Kovo Colima profile.
 * Idempotent: rerunning after a failure re-verifies and re-downloads only what is missing.
 */
export const install = makeInstall(PINNED_ASSETS)

/**
 * @param {RuntimeCtx} ctx @param {Record<MacArch, PinnedAsset[]>} assets @param {LastDocker} last @returns {Promise<InstallResult>}
 */
async function installWith(ctx, assets, last) {
  const paths = macPaths(ctx)
  log(ctx, `install: start (log: ${paths.logFile})`)
  const existing = await probeEngine(ctx, paths, await availableClis(ctx, paths), last)
  if (existing.kind === 'ready') return existing
  if (existing.kind === 'needs_program' && onlyClient(existing, last)) return repairClient(ctx, paths, assets, existing, last)
  if (last.kind === 'users') return usersDockerBlocked()

  const mac = await macosVersion(ctx)
  if (mac.kind === 'unknown') return blocked(paths, `Could not read the macOS version via \`sw_vers\` (${mac.detail}).`)
  if (mac.major < MIN_VZ_MACOS_MAJOR) return oldMacosBlocked(mac.version)
  const arch = await hardwareArch(ctx)
  log(ctx, `arch: ${arch}`)

  try {
    await noteFoundMachine(ctx, paths)
  } catch (error) {
    return blocked(paths, `Kovo could not write into ${paths.colimaProfileDir}: ${errText(error)}`)
  }
  const placed = await installAssets(ctx, paths, assets[arch])
  if (placed.kind === 'failed') return blocked(paths, placed.reason)

  let binaryFailure = await verifyBinaries(ctx, paths, kovoEnv(ctx, paths))
  if (binaryFailure) {
    const replaced = await replaceBroken(ctx, paths, assets[arch], assets[arch])
    if (replaced.kind === 'failed') return blocked(paths, `${binaryFailure}\nInstalling it again failed: ${replaced.reason}`)
    if (replaced.installed.length > 0) binaryFailure = await verifyBinaries(ctx, paths, kovoEnv(ctx, paths))
  }
  if (binaryFailure) return blocked(paths, binaryFailure)

  // `colima start` on an existing profile boots the old VM and reattaches its data disk instead of creating one.
  const reuse = (await exists(ctx, paths.colimaProfileDir)) ? reusedVm(paths, 'was stopped and is started again') : FRESH
  if (reuse.kind === 'reused') log(ctx, reuse.notice)
  log(ctx, `starting Colima (this downloads a VM image the first time; can take several minutes)`)
  /** @type {import('./macos-engine.mjs').DockerCli} */
  const kovoCli = { kind: 'kovo', docker: paths.docker, config: paths.dockerConfig, userConfig: paths.userDockerConfig }
  const endpoint = { host: `unix://${paths.kovoSocket}`, source: KOVO_ENGINE_SOURCE }
  const [cmd, ...base] = cliArgv(kovoCli, endpoint.host)
  // The folders of an earlier VM go once its labs have stopped (`../sandbox-folders.mjs`): they may still read the app there.
  const started = await startVm(ctx, paths, reuse.kind === 'reused' ? VM_ARGS : COLIMA_START_ARGS, async () => {
    const info = await run(ctx, cmd, [...base, ...ENGINE_VERSION_ARGS], { env: kovoEnv(ctx, paths) })
    const engine = engineAnswer(info)
    return engine.kind === 'answers' ? engine : { ...engine, reason: firstLine(info.stderr) || `exit ${info.code}` }
  })
  if (started.kind === 'blocked') return started
  log(ctx, `ready: Docker ${started.engine.version} at ${paths.kovoSocket}`)
  return { ...readyFor(endpoint, kovoCli, reuse), restart: started.restart }
}

/**
 * Stop the Kovo Colima VM in order and keep it, its data disk and its programs, so that the next start is of the same VM (`kovo
 * down`, and an uninstall without --purge). Only Kovo's own profile: the user's other Colima VMs run on. Nothing else starts it:
 * Kovo makes no login item or launch agent on macOS.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function stop(ctx) {
  const paths = macPaths(ctx)
  if (await exists(ctx, paths.colima)) return stopVm(ctx, paths)
  const vm = await vmIsOff(ctx)
  if (vm.kind === 'off') return { kind: 'stopped' }
  const reason = `${vm.why}, and the program that stops it is gone (${paths.colima}). Restart this computer, which ends the VM.`
  return { kind: 'failed', reason }
}

/**
 * Does Kovo's Colima VM run? Also when only its Docker says so: Colima itself may not work.
 * @param {RuntimeCtx} ctx @returns {Promise<boolean>}
 */
export async function vmRuns(ctx) {
  const paths = macPaths(ctx)
  if (await vmIsUp(ctx, paths)) return true
  if (!(await exists(ctx, paths.kovoSocket))) return false
  const found = await probeEngine(ctx, paths, await availableClis(ctx, paths), OWN_DOCKER)
  return found.kind === 'ready' || (found.kind === 'needs_program' && found.program !== 'docker')
}

/**
 * Is Kovo's VM off for certain? {@link vmRuns} also says no when neither Colima nor a docker client works, so the processes have to agree.
 * @param {RuntimeCtx} ctx @returns {Promise<boolean>} false: it runs, or that is not known
 */
export const vmProvenOff = async ctx => !(await vmRuns(ctx)) && (await vmIsOff(ctx)).kind === 'off'

/**
 * Remove only what Kovo installed: the `kovo` Colima profile VM, then `~/.kovo/runtime/mac`. Binaries are kept
 * when the VM delete fails, so the delete can be retried. `purge` also deletes the VM's data disk (`--data`); without
 * it Colima keeps the disk and a reinstall reattaches the old Kovo server database. A purge then looks for the VM's files
 * itself, because Colima may be gone or leave some. A VM that Kovo is not known to have made only stops, when Kovo's Colima ran it,
 * and is named.
 * @param {RuntimeCtx} ctx
 * @param {{ purge: boolean }} opts
 * @returns {Promise<CleanupResult>}
 */
export async function cleanup(ctx, { purge }) {
  const paths = macPaths(ctx)
  log(ctx, 'cleanup: start')
  const removed = []
  const command = purge ? 'kovo uninstall --purge' : 'kovo uninstall'
  const colima = await exists(ctx, paths.colima)
  const kovos = await isKovosMachine(ctx, paths)
  if (colima && !kovos) {
    const stopped = await stopVm(ctx, paths)
    if (stopped.kind === 'failed') return blocked(paths, stopped.reason, { title: 'Retry removing Kovo', command })
  }
  if (colima && kovos) {
    const args = ['delete', '--profile', COLIMA_PROFILE, '-f', ...(purge ? ['--data'] : [])]
    const del = await run(ctx, paths.colima, args, {
      env: kovoEnv(ctx, paths),
      timeoutMs: COLIMA_DELETE_TIMEOUT_MS,
    })
    if (del.code !== 0) {
      const reason = `Deleting the Kovo Colima VM failed (exit ${del.code}): ${firstLine(del.stderr) || 'no output'}`
      return blocked(paths, reason, { title: 'Retry removing Kovo (the VM and its binaries were kept)', command })
    }
    removed.push(purge ? `colima profile ${COLIMA_PROFILE} and its data disk` : `colima profile ${COLIMA_PROFILE}`)
  }
  if (purge && kovos) {
    const files = await removeMachineFiles(ctx, paths, { colimaDeletedIt: colima })
    if (files.kind === 'left') return blocked(paths, files.reason, { title: 'Retry removing Kovo and its VM', command })
    removed.push(...files.removed)
  }
  await ctx.fs.rm(paths.root, { recursive: true, force: true })
  removed.push(paths.root)
  log(ctx, `cleanup: removed ${removed.join(', ')}`)
  return { kind: 'removed', removed, foreignVm: kovos ? null : await foreignMachineNote(ctx, paths) }
}
