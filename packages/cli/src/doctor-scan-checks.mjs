// The rows of `kovo doctor` about scan workers: the container limits the engine reports, and one real worker started through
// the server; and the one about what the sandbox sees of this computer. Also what every doctor row is built from.
import * as fsp from 'node:fs/promises'
import { dirname } from 'node:path'
import { cannotScan, limitNames } from './container-limits.mjs'
import { activeDockerEndpoint } from './docker-socket.mjs'
import { redactText } from './fix-prompt.mjs'
import { resolveConnection } from './rpc.mjs'
import { machineFolders, runtimeCommandContext } from './runtime/index.mjs'
import { identity, runtimeDir } from './runtime/linux-host.mjs'
import {
  CGROUP_INFO_ARGS, engineCgroups, engineLimits, NO_USER_BUS, USER_BUS_HINT, USER_BUS_PACKAGE,
} from './runtime/linux-session.mjs'
import { machineHere } from './runtime/own-machine.mjs'
import { checkScanWorker } from './scan-worker.mjs'
import { stackRuntime } from './stack-engine.mjs'
import { assertNever, CliError, isQuestion } from './util.mjs'

export const PASS = 'PASS'
export const WARN = 'WARN'
export const FAIL = 'FAIL'
export const LIMITS_TITLE = 'Container CPU, memory and pids limits'
export const SCAN_WORKER_TITLE = 'A scan worker starts'

export function check(id, title, required, status, detail, hint) {
  return { id, title, required, status, detail, ...(status === PASS ? {} : hint ? { hint } : {}) }
}

/** The last line a command printed, cut to what a row can show. */
export function firstLine(text) {
  return String(text ?? '').trim().split('\n').filter(Boolean).at(-1)?.slice(0, 200) ?? ''
}

/** A probe that could not run: Kovo's own `CliError` or a child process that failed to spawn (injected runners). */
export const isProbeFailure = error => !isQuestion(error) && (error instanceof CliError || String(error?.syscall ?? '').startsWith('spawn'))

/** The {@link engineProcess} host context. */
export const engineHost = ctx => ({ ...runtimeCommandContext(ctx), fs: fsp, homedir: ctx.homedir, env: ctx.env })

/**
 * The CPU, memory and pids limits every scan worker runs with, as the engine itself reports them (`docker info`). On Linux
 * the same answer also says whether a rootless engine needs the user bus: with the systemd driver and no bus, the daemon
 * answers but no container can start.
 */
export async function containerLimitsChecks(ctx, probes) {
  const row = (required, status, detail, hint) =>
    [check('container-limits', LIMITS_TITLE, required, status, detail, hint)]
  try {
    const info = await probes.docker([...CGROUP_INFO_ARGS])
    // An engine that does not answer already fails the `docker` row.
    if (info.code !== 0) return []
    const cgroups = await localCgroups(ctx, probes, info)
    if (cgroups.kind === 'no_user_bus') return row(true, FAIL, NO_USER_BUS, USER_BUS_HINT)
    const limits = engineLimits(info)
    switch (limits.kind) {
      case 'on':
        return row(true, PASS, 'the engine applies all three')
      case 'unreported':
        return row(false, WARN, 'could not tell: `docker info` did not report the container limits')
      case 'off': {
        const why = `the engine reports that it cannot limit: ${limitNames(limits.off)}. Every scan worker needs these limits`
        return row(true, FAIL, cannotScan(why), limitsHint(cgroups))
      }
      default:
        throw new Error(`unhandled engine limits: ${JSON.stringify(limits)}`)
    }
  } catch (error) {
    if (!isProbeFailure(error)) throw error
    return row(false, WARN, `could not tell: ${error.message}`, error.hint)
  }
}

/** {@link engineCgroups} of an engine on this Linux computer; `unknown` for one in a VM or on another computer. */
async function localCgroups(ctx, probes, info) {
  if (ctx.platform !== 'linux') return { kind: 'unknown' }
  const socket = /^unix:\/\/(\/.+)$/.exec((await activeDockerEndpoint(probes.dockerCtx)) ?? '')?.[1]
  if (socket === undefined) return { kind: 'unknown' }
  const host = engineHost(ctx)
  return engineCgroups(host, info, [dirname(socket), await runtimeDir(host, (await identity(host)).uid)])
}

/** What turns the limits on. @param {Awaited<ReturnType<typeof engineCgroups>>} cgroups */
function limitsHint(cgroups) {
  const setup = 'run `kovo setup --json`: it fixes this or says what this computer is missing.'
  if (cgroups.kind !== 'no_limits') return `R${setup.slice(1)}`
  const bus = cgroups.bus ? '' : `make sure ${USER_BUS_PACKAGE} is installed, then `
  return `The engine runs without the systemd user session. To turn limits on (cgroup v2 is needed), ${bus}`
    + `${setup} It starts Kovo's own Docker again to use them, when no scan is running.`
}

/**
 * Start one real scan worker through the running server, the way a scan does (`scan-worker.mjs`). Never remembered: doctor
 * reports what happens now.
 */
export async function scanWorkerCheck(ctx, home, flags, pin, health) {
  const row = (required, status, detail, hint) => check('scan-worker', SCAN_WORKER_TITLE, required, status, detail, hint)
  if (!health.ok) return row(false, WARN, 'skipped (the Kovo server does not answer)', 'Run `kovo up`, then re-run `kovo doctor`.')
  try {
    const conn = resolveConnection(ctx, { url: flags.url, home })
    if (!conn.token) return row(false, WARN, 'skipped (not signed in to the Kovo server)', 'Run `kovo login`, then re-run `kovo doctor`.')
    const worker = await checkScanWorker(ctx, conn, pin)
    switch (worker.kind) {
      case 'started':
        return row(true, PASS, 'started one, ran a command in it and removed it')
      case 'unchecked':
        return row(false, WARN, `not checked: ${worker.reason}`)
      case 'limits_off':
      case 'refused':
        return row(true, FAIL, worker.reason, 'Run `kovo setup --json`: it fixes this or says why scans cannot run on this computer.')
      case 'failed':
        return row(true, FAIL, worker.reason, 'The Docker engine may be slow or busy: re-run `kovo doctor`.')
      default:
        throw new Error(`unhandled scan worker check: ${JSON.stringify(worker)}`)
    }
  } catch (error) {
    if (!isProbeFailure(error)) throw error
    return row(false, WARN, `could not check: ${error.message}`, error.hint)
  }
}

/**
 * What the sandbox sees of this computer; no row for an engine that this is not known of.
 * @param {object} ctx @param {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} config
 */
export async function foldersCheck(ctx, config) {
  const row = (required, status, detail, hint) =>
    [check('sandbox-folders', 'The sandbox shares no folders', required, status, detail, hint)]
  let folders
  try {
    folders = await machineFolders(ctx, (await stackRuntime(ctx, config)).engine)
  } catch (error) {
    if (!isProbeFailure(error)) throw error
    // An engine that does not run already fails the `docker` row.
    return []
  }
  switch (folders.kind) {
    case 'not_checked':
      return []
    case 'none':
      return row(true, PASS, `${machineHere(ctx)} sees no folder of this computer`)
    case 'shared':
      return row(true, FAIL, `${machineHere(ctx)} ${[
        ...(folders.folders.length > 0 ? [`sees folders of this computer: ${folders.folders.join(', ')}`] : []),
        ...(folders.programs ? ['can start programs of this computer'] : []),
      ].join(', and ')}`,
        'Run `kovo up` when no scan is running: it restarts the sandbox once without them and keeps all data.')
    case 'shares_next':
      return row(true, FAIL, `${machineHere(ctx)} is set to see the folders of this computer again from its next start`,
        'Run `kovo up` when no scan is running: it restarts the sandbox once without them and keeps all data.')
    case 'unknown':
      return row(false, WARN, `could not tell: ${redactText(folders.reason)}`, 'Run `kovo setup --json`, then re-run `kovo doctor`.')
    default:
      return assertNever(folders, 'shared folders')
  }
}
