// Starting Kovo's Colima VM (`macos.mjs`): one start at a time, a wait until its Docker answers, one restart of a VM that runs
// with a dead Docker, and a restart with other settings.
import { takeTurn } from '../setup-lock.mjs'
import { protectDataDisk } from './macos-data-disk.mjs'
import { blocked, COLIMA_PROFILE, errText, kovoEnv, log, RESUME_COMMAND, run } from './macos-host.mjs'
import { holdRestart, NOT_RESTARTED, restarted } from './sick-vm.mjs'

/**
 * @typedef {import('./macos-host.mjs').Blocked} Blocked
 * @typedef {import('./macos-host.mjs').ExecResult} ExecResult
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 */

const COLIMA_START_TIMEOUT_MS = 20 * 60_000
const COLIMA_STOP_TIMEOUT_MS = 5 * 60_000
/** Checks of a Docker in a VM that runs, before the VM counts as sick: a Docker that only starts again needs a moment. */
const DOCKER_CHECKS = 15
const DOCKER_CHECK_MS = 2_000

/** A command on Kovo's Colima profile. */
const colima = (ctx, paths, args, timeoutMs) => run(ctx, paths.colima, args, { env: kovoEnv(ctx, paths), timeoutMs })

/** The end of what a failed Colima command said. @param {ExecResult} res */
const colimaError = res => res.stderr.trim().split('\n').slice(-3).join('\n') || `exit ${res.code}`

/**
 * `colima start`, then wait until Docker answers. Colima leaves a VM that already runs as it is and says that it started, so when
 * its Docker stays silent, the VM is shut down and started again, once; forced to stop only when it does not shut down. One command
 * at a time: another one would take a VM that is just being restarted for a sick one. While only Kovo's way to Docker is dead and a
 * scan may run in the VM, it is left alone ({@link holdRestart}).
 * @template {{ kind: string }} E
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @param {readonly string[]} args of `colima start`
 * @param {() => Promise<E | { kind: 'silent', reason: string }>} ask one check of Docker in the VM
 * @returns {Promise<{ kind: 'up', engine: Exclude<E, { kind: 'silent' }>, restart: import('./sick-vm.mjs').Restart } | Blocked>}
 */
export async function startVm(ctx, paths, args, ask) {
  const turn = await vmTurn(ctx, paths)
  if (turn.kind === 'failed') return blocked(paths, turn.reason)
  const { waited, endTurn } = turn
  try {
    const engine = waited ? await ask() : null
    if (engine !== null && engine.kind !== 'silent') return { kind: 'up', engine: /** @type {any} */ (engine), restart: NOT_RESTARTED }
    return await startInTurn(ctx, paths, args, ask)
  } finally {
    endTurn()
  }
}

/**
 * One command at a time starts or stops the VM.
 * @returns {Promise<{ kind: 'taken', waited: boolean, endTurn: () => void } | { kind: 'failed', reason: string }>}
 */
async function vmTurn(ctx, paths) {
  let waited = false
  try {
    const endTurn = await takeTurn(paths.startLock, ctx.sleep, () => {
      if (!waited) log(ctx, 'waiting for another command that starts or stops the Kovo VM')
      waited = true
    })
    return { kind: 'taken', waited, endTurn }
  } catch (error) {
    return { kind: 'failed', reason: `Kovo could not write ${paths.startLock}: ${errText(error)}` }
  }
}

/** `colima status` succeeds only while the VM runs. @param {RuntimeCtx} ctx @param {MacPaths} paths */
export const vmIsUp = async (ctx, paths) =>
  (await colima(ctx, paths, ['status', '--profile', COLIMA_PROFILE], COLIMA_STOP_TIMEOUT_MS)).code === 0

/**
 * Stop the VM: Colima shuts its Linux down in order.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function stopVm(ctx, paths) {
  const turn = await vmTurn(ctx, paths)
  if (turn.kind === 'failed') return turn
  try {
    return await stopInTurn(ctx, paths)
  } finally {
    turn.endTurn()
  }
}

/** {@link stopVm} for the holder of the start lock. @returns {ReturnType<typeof stopVm>} */
async function stopInTurn(ctx, paths) {
  const stop = await colima(ctx, paths, ['stop', '--profile', COLIMA_PROFILE], COLIMA_STOP_TIMEOUT_MS)
  if (stop.code !== 0) {
    const why = stop.stderr.trim().split('\n').at(-1) || `colima exited with code ${stop.code}`
    return { kind: 'failed', reason: `Kovo could not stop its VM: ${why}` }
  }
  if (await vmIsUp(ctx, paths)) return { kind: 'failed', reason: 'Kovo could not stop its VM: it is still running.' }
  return { kind: 'stopped' }
}

/**
 * Stop a VM that works, in order, and start it with other settings. One that does not stop is left as it is.
 * @template {{ kind: string }} E
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @param {readonly string[]} args of `colima start`
 * @param {() => Promise<E | { kind: 'silent', reason: string }>} ask as for {@link startVm}
 * @returns {Promise<{ kind: 'up' } | Blocked>}
 */
export async function restartVm(ctx, paths, args, ask) {
  const turn = await vmTurn(ctx, paths)
  if (turn.kind === 'failed') return blocked(paths, turn.reason)
  try {
    const stopped = await stopInTurn(ctx, paths)
    if (stopped.kind === 'failed') return blocked(paths, stopped.reason)
    const started = await startOnce(ctx, paths, args, ask)
    return started.kind === 'up' ? { kind: 'up' } : blocked(paths, started.reason)
  } finally {
    turn.endTurn()
  }
}

/** {@link startVm} for the holder of the start lock. @returns {ReturnType<typeof startVm>} */
async function startInTurn(ctx, paths, args, ask) {
  const first = await startOnce(ctx, paths, args, ask)
  if (first.kind === 'up') return { ...first, restart: NOT_RESTARTED }
  if (first.kind === 'not_started') return blocked(paths, first.reason)
  const scans = await ctx.interruptedScans()
  const hold = holdRestart({ why: first.reason, dockerAnswers: await ctx.serverReachesDocker(), scans })
  if (hold !== null) return blocked(paths, hold.reason, hold.remediation)
  const stays = await ctx.beforeRestart()
  const stop = ['stop', '--profile', COLIMA_PROFILE]
  log(ctx, `${first.reason}. Restarting the VM.`)
  const killed = (await colima(ctx, paths, stop, COLIMA_STOP_TIMEOUT_MS)).code !== 0
  if (killed) {
    const forced = await colima(ctx, paths, [...stop, '--force'], COLIMA_STOP_TIMEOUT_MS)
    if (forced.code !== 0) {
      stays()
      const title = 'Restart this computer, then run setup again'
      const reason = `Kovo's VM runs but does not work (${first.reason}), and Kovo could not stop it: ${colimaError(forced)}`
      return blocked(paths, reason, { title, command: RESUME_COMMAND })
    }
  }
  const restart = restarted(ctx.homedir(), { why: first.reason, killed, scans })
  const again = await startOnce(ctx, paths, args, ask)
  if (again.kind === 'up') return { ...again, restart }
  return blocked(paths, `${restart.notice} The VM still does not work: ${again.reason}`)
}

/**
 * One start of {@link startVm}. `silent`: the VM runs, and its Docker does not answer.
 * @returns {Promise<{ kind: 'up', engine: any } | { kind: 'not_started' | 'silent', reason: string }>}
 */
async function startOnce(ctx, paths, args, ask) {
  const disk = await protectDataDisk(ctx, paths)
  if (disk.kind === 'unknown') return { kind: 'not_started', reason: disk.reason }
  const start = await colima(ctx, paths, [...args], COLIMA_START_TIMEOUT_MS)
  const vmLogs = `VM logs: ${paths.colimaLogDir}/ha.stderr.log`
  if (start.code !== 0) {
    const what = `Starting the Kovo Colima VM failed (\`colima ${args.join(' ')}\`, exit ${start.code})`
    return { kind: 'not_started', reason: `${what}:\n${colimaError(start)}\n${vmLogs}` }
  }
  let engine = await ask()
  for (let check = 1; engine.kind === 'silent' && check < DOCKER_CHECKS; check++) {
    await ctx.sleep(DOCKER_CHECK_MS)
    engine = await ask()
  }
  if (engine.kind !== 'silent') return { kind: 'up', engine }
  log(ctx, vmLogs)
  return { kind: 'silent', reason: `Colima reported success but Docker at ${paths.kovoSocket} does not answer: ${engine.reason.replace(/\.$/, '')}` }
}
