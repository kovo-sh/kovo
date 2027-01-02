// The rows of `kovo doctor` that one function each decides: Node.js, the stack files, buildx, the server image, the local lab, the
// lab copy gate, and how the engine runs. Also the titles of the checks that ask Docker or the Kovo server.
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { check, engineHost, FAIL, firstLine, isProbeFailure, LIMITS_TITLE, PASS, SCAN_WORKER_TITLE, WARN } from './doctor-scan-checks.mjs'
import { inspectGate } from './lab-copy-gate.mjs'
import { labsStandingStill } from './lab-standstill.mjs'
import { labFaults } from './lab-now.mjs'
import { listSavedKeys, listSavedModels } from './model-in-use.mjs'
import { resolveConnection, resolveHome } from './rpc.mjs'
import { checkBuildx, updateDockerTool } from './runtime/docker-tools.mjs'
import { engineProcess, SERVICE_NAME } from './runtime/linux.mjs'
import { engineInUse, reusedDockerNote } from './runtime/reused-docker.mjs'
import { KEEPER_BY_HAND, keepWslUp } from './runtime/wsl-guest.mjs'
import { checkServer, describePin, describeRunning, nearestImageWarning, runningFromLabels, serverFixCommand } from './server-pin.mjs'
import { setupLogFile } from './setup-log.mjs'
import { KEY_IN_DASHBOARD, keyStanding } from './setup-kept-key.mjs'
import { personFix } from './setup-person.mjs'
import { loadSetupState, selectedLinuxEngine } from './setup-state.mjs'
import { BUNDLED_COMPOSE, BUNDLED_SECCOMP, MIN_DOCKER_API_VERSION } from './stack.mjs'
import { compareVersions, MIN_NODE_VERSION, nodeRuntimeLabel } from './version.mjs'

/** The checks that ask Docker or the Kovo server. */
export const TITLES = Object.freeze({
  docker: 'Docker CLI & daemon',
  'docker-api': `Docker Engine API >= ${MIN_DOCKER_API_VERSION}`,
  'apparmor-userns': 'Chromium sandbox (user namespaces)',
  compose: 'docker compose v2',
  buildx: 'docker buildx (lab image builds)',
  health: 'Kovo /health',
  isolation: 'Docker isolation (docker-proxy EXEC=0, no docker.sock in kovo)',
  'worker-image': 'kovo-worker image',
  'server-image': 'Kovo server image matches this CLI',
  'scan-worker': SCAN_WORKER_TITLE,
  'container-limits': LIMITS_TITLE,
})

export function parseJson(text) {
  try {
    return JSON.parse(String(text ?? ''))
  } catch {
    return undefined
  }
}

/**
 * The keys in use that the server has lost or that their provider refuses; no row when there is none, or the server does not say.
 * @param {object} ctx @param {string} home @param {{ json?: boolean, url?: string }} flags @param {{ ok: boolean }} health
 */
export async function lostKeyCheck(ctx, home, flags, health) {
  if (!health.ok) return []
  let conn
  let keys
  try {
    conn = resolveConnection(ctx, { url: flags.url, home })
    keys = await keyStanding(ctx, conn, loadSetupState(home, ctx.now()), { listSavedModels, listSavedKeys })
  } catch (error) {
    // The row of the scan worker says why that server cannot be asked.
    if (!isProbeFailure(error)) throw error
    return []
  }
  if (keys.kind === 'fine') return []
  const works = keys.kind === 'named' && keys.works
  // `kovo setup` is about the Kovo in its own folder only.
  const isOfSetup = conn.setupHome !== null && conn.setupHome === resolveHome(ctx)
  const fixes = isOfSetup ? keys.fixes : []
  const ways = flags.json ? fixes : fixes.map(personFix).toReversed()
  const hint = ways.length === 0 ? KEY_IN_DASHBOARD : `${ways.map(({ text, command }) => `${text}: \`${command}\``).join('. ')}.`
  const row = check('model-key', 'Key of the AI model', !works, works ? WARN : FAIL, keys.said, hint)
  return [{ ...row, ...(ways.length === 0 ? {} : { remediation: [ways[0]] }) }]
}

/** @param {object} ctx */
export function nodeCheck(ctx) {
  const nodeOk = compareVersions(ctx.nodeVersion, MIN_NODE_VERSION) >= 0
  return check('node', 'Node.js runtime', true, nodeOk ? PASS : FAIL,
    `v${ctx.nodeVersion} ${nodeRuntimeLabel(ctx)}, need >= ${MIN_NODE_VERSION}`,
    `Install Node.js ${MIN_NODE_VERSION} or newer (https://nodejs.org).`)
}

/** The lab copy gate; no row while this Kovo has none. */
export async function copyGateChecks(home, config, probes) {
  const gate = await inspectGate(home, probes.docker, config.project)
  if (gate === null) return []
  const row = (required, status, detail, hint) => [check('lab-copy-gate', 'Private copies of labs', required, status, detail, hint)]
  switch (gate.kind) {
    case 'ok':
      return row(false, PASS, 'the lab copy gate runs, closed off from everything but the Kovo server')
    case 'not_running':
      return row(false, WARN, `the lab copy gate does not run: ${gate.why}. Scans run without copies`,
        'See `kovo logs --service lab-copy-gate`, then run `kovo up`.')
    case 'open':
      return row(true, FAIL, `the lab copy gate is not closed off: ${gate.problems.join('; ')}`,
        'Remove what changes it from compose.override.yml, then run `kovo up`.')
    default:
      throw new Error(`unhandled copy gate: ${JSON.stringify(gate)}`)
  }
}

/**
 * How the Linux engine Kovo uses runs: information, never a failure (a background process works, it only starts again
 * with the next `kovo` command after a reboot). No row when Kovo's own Docker is not installed on this machine.
 */
export async function engineProcessChecks(ctx, probes) {
  if (ctx.platform !== 'linux') return []
  const row = (status, detail, hint) => [check('engine-process', "How Kovo's Docker engine runs", false, status, detail, hint)]
  try {
    if (selectedLinuxEngine(resolveHome(ctx)) !== 'native') return []
    const engine = await engineProcess(engineHost(ctx))
    const used = engine.kind === 'not_installed' ? null : await engineInUse(probes.docker, ctx.homedir)
    if (used?.kind === 'other') {
      return row(PASS, `Kovo uses another Docker engine of this computer (its data is in ${used.dataRoot}) and does not start or stop `
        + "it; Kovo's own engine is installed but not used")
    }
    switch (engine.kind) {
      case 'not_installed':
        return []
      case 'user_service':
        return row(PASS, `systemd user service (${SERVICE_NAME})`)
      case 'background':
        return row(PASS, `background process (pid ${engine.pid}), not a systemd user service; after a reboot the next kovo `
          + `command starts it. ${setupLogFile(join(ctx.homedir, '.kovo'))} says why`)
      case 'not_running':
        return row(PASS, "Kovo's own engine is installed but not running")
      default:
        throw new Error(`unhandled engine process: ${JSON.stringify(engine)}`)
    }
  } catch (error) {
    if (!isProbeFailure(error)) throw error
    return row(WARN, `could not tell: ${error.message}`, error.hint)
  }
}

/**
 * Inside WSL 2: does the process run that keeps this distro up while Kovo is on? Finding the engine starts it again, so
 * `before` is how it was when doctor began. No row anywhere else.
 * @param {object} ctx @param {import('./runtime/wsl-guest.mjs').KeeperState} before @param {boolean} engineRuns
 */
export async function wslKeeperChecks(ctx, before, engineRuns) {
  const title = 'Windows keeps this Linux running while Kovo is on'
  const row = (status, detail, hint) => [check('wsl-keeper', title, false, status, detail, hint)]
  const stops = 'Windows stops this Linux about 15 seconds after its last window closes, with Kovo and a running scan'
  switch (before.kind) {
    case 'not_wsl':
      return []
    case 'off':
      return row(PASS, 'off since `kovo down`; the next `kovo setup` or `kovo up` turns it on')
    case 'runs':
      return row(PASS, `a small process of Kovo (pid ${before.pids.join(', ')}) keeps it running; \`kovo down\` ends it`)
    case 'missing': {
      if (!engineRuns) {
        return row(WARN, `the process that does this is missing, and Kovo's engine does not answer. ${stops}`, 'Run `kovo setup --json`.')
      }
      const kept = await keepWslUp({ ...engineHost(ctx), sleep: ctx.sleep })
      if (kept.kind === 'failed') return row(WARN, `the process that does this is missing: ${kept.reason}. ${stops}`, `${KEEPER_BY_HAND}.`)
      return row(WARN, 'the process that does this was missing; this command started it again',
        'Nothing to do now. If it goes missing again, look for what ends the processes of this Linux.')
    }
    default:
      throw new Error(`unhandled WSL keeper: ${JSON.stringify(before)}`)
  }
}

/**
 * The labs that run without what Kovo adds to them, or that Kovo cannot use: a row for each.
 * @param {Parameters<typeof labFaults>[0]} ctx @param {string} home @param {import('./lab-now.mjs').Look} look
 */
export const halfLabChecks = async (ctx, home, look) =>
  (await labFaults(ctx, look, home)).map(({ what, next }) =>
    check('lab-part-off', 'Labs run with all their parts', false, WARN, what, next))

/**
 * The labs that stand still with nobody at work on them: a row for each. @param {Parameters<typeof labsStandingStill>[0]} ctx
 * @param {string} home @param {import('./lab-network.mjs').LabEngine['docker']} docker @param {string} kovoProject
 */
export const standingLabChecks = async (ctx, home, docker, kovoProject) =>
  (await labsStandingStill(ctx, () => ({ docker, kovoProject }), home)).map(({ what, next }) =>
    check('lab-stands-still', 'No lab stands still', false, WARN, what, next))

/** Whose Docker answers, for a Kovo that is on this Linux computer and not in its VM. @param {boolean} inUse */
export async function reusedNote(ctx, home, inUse, probes) {
  if (!inUse || selectedLinuxEngine(home) !== 'native') return ''
  const note = await reusedDockerNote(probes.docker, ctx.homedir)
  return note === null ? '' : `. ${note}`
}

/**
 * The pinned vs running server pair: a running server must be the pinned image (required); no running server is a
 * WARN. `pinned` / `running` carry the pair for `--json`.
 */
export function serverImageCheck(config, { kovoId }, kovoInspected, dir) {
  const title = TITLES['server-image']
  const pinned = describePin(config.pin)
  if (!kovoId) {
    const row = check('server-image', title, false, WARN, `pins ${pinned}; server not running`, 'Start it with `kovo up`.')
    return { ...row, pinned: config.pin, running: null }
  }
  const running = kovoInspected
    ? runningFromLabels(kovoInspected.Config?.Labels)
    : { kind: 'unreadable', reason: 'docker inspect failed' }
  const result = checkServer(config.pin, running)
  const fix = serverFixCommand(dir)
  const warning = nearestImageWarning(config.pin)
  const detail = `pins ${pinned}; running ${describeRunning(result.running)}`
  const row = result.kind === 'match'
    ? check('server-image', title, true, warning ? WARN : PASS, detail, warning)
    : check('server-image', title, true, FAIL, detail, `Unset any KOVO_IMAGE override and drop --tag, then run \`${fix}\`.`)
  return { ...row, pinned: config.pin, running: result.running }
}

export function stackFilesCheck(home, paths) {
  const haveCompose = existsSync(paths.compose)
  const haveSeccomp = existsSync(paths.seccomp)
  let seccompValid = false
  if (haveSeccomp) {
    const parsed = parseJson(readFileSync(paths.seccomp, 'utf8'))
    seccompValid = Boolean(parsed && typeof parsed === 'object' && Array.isArray(parsed.syscalls))
  }
  if (!haveCompose && !haveSeccomp) {
    return check('stack-files', 'Stack files', false, WARN, `not materialized in ${home}`,
      'Run `kovo up` to materialize and start the stack.')
  }
  if (!haveCompose || !haveSeccomp || !seccompValid) {
    const missing = [
      !haveCompose && 'docker-compose.yml',
      !haveSeccomp && 'docker/chromium-seccomp.json',
      haveSeccomp && !seccompValid && 'valid chromium-seccomp.json',
    ]
      .filter(Boolean).join(', ')
    return check('stack-files', 'Stack files', true, FAIL, `missing ${missing} in ${home}`,
      'Run `kovo up` to restore the bundled stack files.')
  }
  const drift = [
    readFileSync(paths.compose, 'utf8') !== readFileSync(BUNDLED_COMPOSE, 'utf8') && 'docker-compose.yml',
    readFileSync(paths.seccomp, 'utf8') !== readFileSync(BUNDLED_SECCOMP, 'utf8') && 'chromium-seccomp.json',
  ].filter(Boolean)
  return check('stack-files', 'Stack files', true, drift.length ? WARN : PASS,
    drift.length
      ? `${drift.join(', ')} differ from this CLI's bundled copy`
      : `docker-compose.yml + docker/chromium-seccomp.json in ${home}`,
    'Run `kovo up` to resync (edited files are backed up first).')
}

/**
 * `docker buildx version` through the client Kovo drives: lab boot refuses to build without it, so a missing or broken
 * plugin fails here rather than only at the first lab boot. On macOS setup installs Kovo's pinned buildx for any
 * engine's client (`runtime/macos.mjs`); elsewhere only for Kovo's own engine.
 * @param {{ code: number, stdout?: string, stderr?: string }} res @param {import('./runtime/docker-tools.mjs').KovoPlatform} platform
 * @param {string} composeSaid what `docker compose version --short` printed: a new Compose needs a new buildx
 */
export function buildxCheck(res, platform, composeSaid) {
  const ok = res.code === 0
  const fit = ok ? checkBuildx(String(res.stdout ?? ''), composeSaid) : null
  if (fit?.kind === 'too_old') return check('buildx', TITLES.buildx, true, FAIL, fit.reason, updateDockerTool('buildx', platform))
  // The first error line: docker ends a missing-plugin error with its `Run 'docker --help'` pointer.
  const firstError = String(res.stderr ?? '').trim().split('\n')[0]?.slice(0, 200)
  const detail = ok
    ? firstLine(res.stdout)
    : firstError || firstLine(res.stdout) || `docker buildx version exited ${res.code}`
  return check('buildx', TITLES.buildx, true, ok ? PASS : FAIL, detail, buildxHint(platform))
}

/** @param {string} platform */
function buildxHint(platform) {
  return platform === 'darwin'
    ? 'Run `kovo setup --json`: it installs Kovo\'s pinned buildx plugin for the docker client Kovo runs (in Kovo\'s ' +
        'own docker config dir, never ~/.docker).'
    : 'For Kovo\'s own sandbox engine, run `kovo setup --json` to reinstall its buildx plugin; for a Docker engine you ' +
        'run yourself, install its buildx plugin (https://docs.docker.com/build/install-buildx/).'
}
