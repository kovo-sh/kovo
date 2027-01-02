// Can the Linux engine limit containers, and may it stop so that it starts again with limits? Every scan worker needs them.
import { dirname } from 'node:path'
import { LAB_PROJECT_PREFIX, PROJECT_LABEL } from '../lab-network.mjs'
import { endBegunStart, engineEnv, engineProcess, engineStop, isOurPid, stopService } from './linux-engine.mjs'
import { stopEngineProcess } from './linux-engine-stop.mjs'
import { identity, run, runtimeDir } from './linux-host.mjs'
import { blocked } from './linux-probe.mjs'
import { limitsGap } from './linux-root-fixes.mjs'
import { CGROUP_INFO_ARGS } from './linux-session.mjs'

/**
 * @typedef {import('./linux.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {import('./linux.mjs').InstallCtx} InstallCtx
 * @typedef {import('./linux.mjs').Ready} Ready
 * @typedef {import('./linux.mjs').ScanUse} ScanUse
 */

/** `dev.kovo.run`: the label the server puts on every container of a scan (`LAB_LABELS.run`, `runNamespace`). */
const CONTAINER_OWNER = `{{.ID}}|{{.Label "${PROJECT_LABEL}"}}|{{.Label "dev.kovo.run"}}`

/**
 * The engine's own cgroup report, and the runtime dirs whose user bus it can use (this session's first).
 * @param {RuntimeCtx} ctx @param {Ready} engine
 */
export async function cgroupInfo(ctx, engine) {
  const xdg = await runtimeDir(ctx, (await identity(ctx)).uid)
  const [cmd, ...args] = engine.dockerArgv([...CGROUP_INFO_ARGS])
  const socket = /^unix:\/\/(\/.+)$/.exec(engine.dockerHost ?? '')?.[1]
  const dirs = socket === undefined ? [xdg] : [xdg, dirname(socket)]
  return { info: await run(ctx, cmd, args, engineEnv(ctx, engine.dockerHost)), dirs }
}

/** {@link limitsGap} of an answering engine. @param {RuntimeCtx} ctx @param {Ready} engine */
export async function engineLimitsGap(ctx, engine) {
  const { info, dirs } = await cgroupInfo(ctx, engine)
  return limitsGap(ctx, info, dirs)
}

/**
 * Stop Kovo's own engine so it can start with other settings. Never one Kovo did not install, nor one with containers.
 * @param {RuntimeCtx} ctx @param {Ready} engine @returns {Promise<boolean>} stopped
 */
export async function stopIdleEngine(ctx, engine) {
  const own = await engineProcess(ctx)
  if (own.kind !== 'user_service' && own.kind !== 'background') return false
  // Labs that the service still starts run in it too.
  await endBegunStart(ctx)
  const containers = await runningContainers(ctx, engine)
  if (containers === null || containers.length > 0) return false
  await ctx.beforeRestart()
  return stopOwnEngine(ctx, own)
}

/** @param {RuntimeCtx} ctx @param {Extract<Awaited<ReturnType<typeof engineProcess>>, { kind: 'user_service' | 'background' }>} own */
export async function stopOwnEngine(ctx, own) {
  if (own.kind === 'background') {
    // It may have ended while this command waited for its turn, and another program can have its pid by now.
    if (await isOurPid(ctx, own.pid)) await stopEngineProcess(ctx, { pid: own.pid, alive: () => isOurPid(ctx, own.pid) })
    return true
  }
  return (await stopService(ctx, 'stop')).kind === 'stopped'
}

/**
 * The containers that run in the engine, with the compose project and the scan each belongs to; null when it does not say.
 * @param {RuntimeCtx} ctx @param {Ready} engine @returns {Promise<{ project: string, scan: string }[] | null>}
 */
async function runningContainers(ctx, engine) {
  const [cmd, ...args] = engine.dockerArgv(['ps', '--format', CONTAINER_OWNER])
  const listed = await run(ctx, cmd, args, engineEnv(ctx, engine.dockerHost))
  if (listed.code !== 0) return null
  return listed.stdout.split('\n').filter(line => line.trim() !== '').map(line => {
    const [, project = '', scan = ''] = line.trim().split('|')
    return { project, scan }
  })
}

/**
 * May the engine stop for a new start with limits? Also under Kovo's own containers when no scan needs them: setup brings Kovo
 * and its lab back afterwards. Anything else in it stays the user's decision.
 * @param {InstallCtx} ctx @param {Ready} engine @param {string} names the limits it lacks
 * @returns {Promise<{ kind: 'may_stop', own: Parameters<typeof stopOwnEngine>[1] }
 *   | { kind: 'not_ours' | 'other_containers' | 'did_not_stop' }
 *   | { kind: 'scans', scans: Exclude<ScanUse, { kind: 'none' }> }>}
 */
export async function mayStopForLimits(ctx, engine, names) {
  const own = await engineProcess(ctx)
  if (own.kind !== 'user_service' && own.kind !== 'background') return { kind: 'not_ours' }
  await endBegunStart(ctx)
  const containers = await runningContainers(ctx, engine)
  if (containers === null) return { kind: 'did_not_stop' }
  if (containers.length > 0) {
    if (containers.some(({ project, scan }) => project === '' && scan === '')) return { kind: 'other_containers' }
    const { project: server, scans } = await ctx.sandboxUse()
    if (containers.some(({ project, scan }) => scan === '' && project !== server && !project.startsWith(LAB_PROJECT_PREFIX)))
      return { kind: 'other_containers' }
    if (scans.kind !== 'none') return { kind: 'scans', scans }
    ctx.notice({ kind: 'engine_restarting', names })
  }
  return { kind: 'may_stop', own }
}

/**
 * Why the engine that has to start again was not stopped, and what the user decides.
 * @param {InstallCtx} ctx @param {Exclude<Awaited<ReturnType<typeof mayStopForLimits>>, { kind: 'may_stop' }>} left @param {string} names
 */
export async function askEngineRestart(ctx, left, names) {
  const reason = `Docker started before this computer allowed it to limit containers (${names}), and it reads that only when it ` +
    'starts. Scans cannot run until it starts again.'
  const byHand = `When no scan is running, ${await engineStop(ctx)}`
  const byHandOwn = `${byHand}. This stops everything that runs in Kovo's sandbox; setup starts it again`
  switch (left.kind) {
    case 'not_ours':
      return blocked(`${reason} Kovo did not install it, so Kovo does not stop it.`, 'When no scan is running, restart Docker')
    case 'other_containers':
      return blocked(`${reason} Containers are running in it that are not Kovo's, so Kovo did not stop it.`, byHandOwn)
    case 'did_not_stop':
      return blocked(`${reason} Kovo could not stop it.`, byHandOwn)
    case 'scans': {
      const { scans } = left
      if (scans.kind === 'unknown')
        return blocked(`${reason} Kovo could not check whether a scan is running (${scans.reason}), so Kovo did not stop it.`, byHandOwn)
      return blocked(
        `${reason} A scan has not finished (${scans.ids.join(', ')}), so Kovo did not stop it.`,
        'Ask the user: wait until the scan has finished, or stop it (`kovo runs stop <run-id>`). Setup then starts Docker again by itself',
      )
    }
    default:
      throw new Error(`unhandled engine stop: ${JSON.stringify(left)}`)
  }
}
