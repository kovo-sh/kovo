// What Kovo's engine on Linux is doing (its systemd service, or its process in the background), and the waits for its start and its
// stop, with what they tell the user. `linux-engine.mjs` starts the engine and halts it.
import { ENGINE_VERSION_ARGS, engineAnswer } from './docker-answer.mjs'
import { managedDocker } from './linux-clients.mjs'
import { askEngine, stillRunning, STOPS_LABS, STOPS_REST, writtenStopTimes } from './linux-engine-stop.mjs'
import {
  commandLineOrNull, engineEnv, exists, identity, isKovoEngine, LAB_SLICE, linuxPaths, readOrNull, run, runtimeDir, SERVICE_NAME,
} from './linux-host.mjs'
import { sayChanges, startLine, stopLine } from './stop-wait.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

const ENGINE_START_POLLS = 60
const ENGINE_START_POLL_MS = 1_000
/** How long one `systemctl` command waits for the engine to stop. The stop itself may take longer ({@link stopService}). */
const ENGINE_STOP_TIMEOUT_MS = 60_000
const ENGINE_STOP_POLL_MS = 1_000
/**
 * Ends a service that does not stop, or does not get done with its start, and the containers it leaves: they are not among its own
 * processes. systemd does not start it again when it was told to stop it, and starts it once more when it was starting.
 */
const END_ENGINE = `systemctl --user kill --signal=KILL ${SERVICE_NAME} ${LAB_SLICE}`
/** The service on systemd's bus, which escapes every other character than letters and digits. */
const SERVICE_OBJECT = `/org/freedesktop/systemd1/unit/${SERVICE_NAME.replace(/[^a-zA-Z0-9]/g, c => `_${c.charCodeAt(0).toString(16)}`)}`

/**
 * What systemd says about the service. `starting`: also while it starts the labs again that its last stop ended, when Docker already
 * answers. Between two automatic restarts it is not starting: it has failed, and systemd tries again later.
 * @param {Pick<RuntimeCtx, 'exec' | 'env'>} ctx
 * @returns {Promise<'runs' | 'starting' | 'stopping' | 'not_running'>} `not_running`: also when systemd does not answer
 */
export async function serviceState(ctx) {
  const active = await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
  if (active.code === 0) return 'runs'
  switch (active.stdout.trim()) {
    case 'deactivating':
      return 'stopping'
    case 'activating': {
      const sub = await run(ctx, 'systemctl', ['--user', 'show', SERVICE_NAME, '--property=SubState', '--value'])
      return sub.stdout.trim().startsWith('auto-restart') ? 'not_running' : 'starting'
    }
    default:
      return 'not_running'
  }
}

/**
 * The command that ends the engine at once, whatever it is doing. @param {RuntimeCtx} ctx
 * @returns {Promise<string | null>} null: Kovo does not find its process
 */
export async function endEngineCommand(ctx) {
  if ((await serviceState(ctx)) !== 'not_running') return END_ENGINE
  const pid = (await readOrNull(ctx, linuxPaths(ctx.homedir).pidfile))?.trim()
  return pid !== undefined && /^\d+$/.test(pid) && (await isOurPid(ctx, pid)) ? `kill -KILL ${pid}` : null
}

/**
 * Has the engine Kovo started ended for good, so that waiting longer cannot help? A service is given up by systemd in
 * SubState `failed` or `dead` only: between two automatic restarts it has another SubState. A failed query says nothing.
 * @param {RuntimeCtx} ctx @param {string} mode how it was started (`startEngine`)
 */
export async function engineEnded(ctx, mode) {
  return (await engineProgress(ctx, mode)) === 'ended'
}

/**
 * {@link engineEnded}, and for a service whether systemd says that it is starting.
 * @param {RuntimeCtx} ctx @param {string} mode @returns {Promise<'ended' | 'starting' | 'unknown'>}
 */
async function engineProgress(ctx, mode) {
  if (mode === 'systemd') {
    const state = await run(ctx, 'systemctl', ['--user', 'show', SERVICE_NAME, '--property=SubState', '--value'])
    const now = state.code === 0 ? state.stdout.trim() : ''
    if (['failed', 'dead'].includes(now)) return 'ended'
    return ['start-pre', 'start', 'start-post'].includes(now) ? 'starting' : 'unknown'
  }
  const pid = (await readOrNull(ctx, linuxPaths(ctx.homedir).pidfile))?.trim()
  return pid !== undefined && /^\d+$/.test(pid) && !(await isOurPid(ctx, pid)) ? 'ended' : 'unknown'
}

/**
 * Wait until the engine answers; false at the limit, or as soon as it has ended for good. As long as systemd says that the service
 * is starting no try counts: nothing has failed, and only the user decides that it takes too long.
 * @param {RuntimeCtx} ctx @param {string} endpoint @param {string} mode @returns {Promise<boolean>}
 */
export async function waitForEngine(ctx, endpoint, mode) {
  const [cmd, ...base] = managedDocker(linuxPaths(ctx.homedir))
  const env = engineEnv(ctx, endpoint)
  const tell = sayChanges(ctx)
  let [told, since] = [false, 0]
  for (let left = ENGINE_START_POLLS; left > 0; left--) {
    if (engineAnswer(await run(ctx, cmd, [...base, ...ENGINE_VERSION_ARGS], env)).kind === 'answers') {
      if (told) tell("Kovo's Docker answers; going on")
      return true
    }
    const progress = await engineProgress(ctx, mode)
    if (progress === 'ended') {
      ctx.log(`linux runtime: the engine (${mode}) has stopped; not waiting for it any longer`)
      return false
    }
    if (progress === 'starting') {
      if (!told) since = ctx.now()
      told = true
      tell(await engineStartLine(ctx, since, false))
      left++
    }
    await ctx.sleep(ENGINE_START_POLL_MS)
  }
  return false
}

/**
 * How far systemd is with a start or a stop of the service, and since when; null when it does neither. From its bus and not from
 * `systemctl`, whose times are for people.
 * @param {RuntimeCtx} ctx @returns {Promise<{ now: 'start' | 'stop_script' | 'engine_stop', since: number } | null>}
 */
async function serviceChange(ctx) {
  const manager = 'org.freedesktop.systemd1'
  const asked = await run(ctx, 'busctl', ['--user', 'get-property', manager, SERVICE_OBJECT, `${manager}.Unit`,
    'ActiveState', 'SubState', 'InactiveExitTimestamp', 'ActiveExitTimestamp'])
  const said = /^s "(activating|deactivating)"\ns "([^"]*)"\nt (\d+)\nt (\d+)$/.exec(asked.stdout.trim())
  if (asked.code !== 0 || said === null) return null
  if (said[1] === 'activating') return said[2].startsWith('auto-restart') ? null : { now: 'start', since: Number(said[3]) / 1_000 }
  // A service that never got as far as active has only the first time of this run.
  return { now: said[2] === 'stop' ? 'stop_script' : 'engine_stop', since: Math.max(Number(said[3]), Number(said[4])) / 1_000 }
}

/** {@link askEngine} for the service's engine. @param {RuntimeCtx} ctx */
const askServiceEngine = async ctx => askEngine(ctx, await runtimeDir(ctx, (await identity(ctx)).uid))

/** @param {RuntimeCtx} ctx */
const serviceAnswers = async ctx => (await askServiceEngine(ctx)) !== null

/**
 * One line about the start of the service that goes on ({@link startLine}).
 * @param {RuntimeCtx} ctx @param {number} since when this command began to wait, for a systemd that does not say when the start began
 * @param {boolean} answers does Docker answer?
 */
async function engineStartLine(ctx, since, answers) {
  const change = await serviceChange(ctx)
  return startLine({
    what: "Kovo's Docker to start",
    since: change?.now === 'start' ? change.since : since,
    doing: answers ? 'it starts the labs again that ran when it stopped' : 'Docker does not answer yet',
    usualMs: ENGINE_START_POLLS * ENGINE_START_POLL_MS,
    force: END_ENGINE,
  }, ctx.now())
}

/**
 * One line about the stop of the service that goes on ({@link stopLine}).
 * @param {RuntimeCtx} ctx @param {number} since when this command began to wait, for a systemd that does not say when the stop began
 */
async function engineStopLine(ctx, since) {
  const stop = (await serviceChange(ctx)) ?? { now: 'stop_script', since }
  const about = { what: "Kovo's Docker to stop", since: stop.since, force: END_ENGINE }
  if (stop.now === 'engine_stop') return stopLine({ ...about, doing: STOPS_REST, times: await writtenStopTimes(ctx) }, ctx.now())
  const docker = await askServiceEngine(ctx)
  if (docker === null) {
    const doing = `${STOPS_LABS}, but Docker does not answer`
    return stopLine({ ...about, doing, times: await writtenStopTimes(ctx) }, ctx.now())
  }
  return stopLine({ ...about, doing: `${STOPS_LABS}${stillRunning(docker.labs)}`, times: docker.times }, ctx.now())
}

/**
 * {@link engineStopLine} or {@link engineStartLine} for a command that waits for the one that works on the engine: null in the first
 * minute, because most stops and starts are over in seconds.
 * @param {RuntimeCtx} ctx @returns {Promise<string | null>}
 */
export async function longEngineWait(ctx) {
  const change = await serviceChange(ctx)
  if (change === null || ctx.now() - change.since < ENGINE_STOP_TIMEOUT_MS) return null
  if (change.now !== 'start') return engineStopLine(ctx, change.since)
  return engineStartLine(ctx, change.since, await serviceAnswers(ctx))
}

/**
 * Wait until the service is done with its start, also with the labs it starts again: for what stops them, or asks which of them run.
 * systemd does not run the stop script of a service that still starts, so a stop would end those labs all at once.
 * @param {RuntimeCtx} ctx
 */
export async function endBegunStart(ctx) {
  const tell = sayChanges(ctx)
  let [waited, since] = [false, 0]
  while ((await serviceState(ctx)) === 'starting') {
    if (!waited) since = ctx.now()
    waited = true
    tell(await engineStartLine(ctx, since, await serviceAnswers(ctx)))
    await ctx.sleep(ENGINE_START_POLL_MS)
  }
  if (waited) tell("Kovo's Docker is done with its start; going on")
}

/**
 * A stop of the service that an earlier command began goes on without that command (Ctrl+C). Wait for its end: until then the engine
 * is no longer one to use, and not yet one to start. The caller starts it then.
 * @param {RuntimeCtx} ctx @returns {ReturnType<typeof stopService>}
 */
export async function endBegunStop(ctx) {
  if (!(await exists(ctx, linuxPaths(ctx.homedir).unit))) return { kind: 'stopped' }
  const active = await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
  if (active.stdout.trim() !== 'deactivating') return { kind: 'stopped' }
  const stays = await ctx.beforeRestart()
  const stop = await stopService(ctx, 'stop')
  if (stop.kind === 'failed') stays()
  return stop
}

/**
 * Stop the engine's service and wait until it has ended. It stops the labs in it first, so this can take minutes: as long as
 * systemd says that the service is stopping, nothing has failed, and its own stop time is the only limit. When `systemctl` gives up
 * waiting, the stop goes on, and the same command waits for it again. A service that still starts gets done with that first
 * ({@link endBegunStart}). `disable` turns it off before it stops, so after a wait that was interrupted `restartEngine` turns
 * it on again.
 * @param {RuntimeCtx} ctx @param {'stop' | 'disable'} how `disable`: also for later starts of the computer
 * @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', running: boolean, reason: string }>} `running`: the engine still runs,
 *   or was stopping when systemd was last able to say
 */
export async function stopService(ctx, how) {
  await endBegunStart(ctx)
  const args = ['--user', ...(how === 'stop' ? ['stop'] : ['disable', '--now']), SERVICE_NAME]
  if (how === 'disable') {
    const p = linuxPaths(ctx.homedir)
    await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
    await ctx.fs.writeFile(p.serviceOff, '')
  }
  const tell = sayChanges(ctx)
  let since = 0
  for (let waited = false; ; waited = true) {
    const stop = await ctx.exec('systemctl', args, { env: ctx.env, timeoutMs: ENGINE_STOP_TIMEOUT_MS })
    const active = stop.code === 0 ? null : await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
    const state = active?.stdout.trim()
    // `failed`: its processes ended with an error, and `systemctl stop` calls that stopped too.
    if (active === null || state === 'inactive' || state === 'failed') {
      if (waited) tell("Kovo's Docker has stopped; going on")
      return { kind: 'stopped' }
    }
    if (state !== 'deactivating') {
      return { kind: 'failed', running: waited || active.code === 0, reason: stop.stderr.trim() || `systemctl exited ${stop.code}` }
    }
    if (!waited) since = ctx.now()
    tell(await engineStopLine(ctx, since))
    await ctx.sleep(ENGINE_STOP_POLL_MS)
  }
}

/** Is `pid` our dockerd-rootless (its cmdline names Kovo's runtime dir)? Guards against a recycled pid. */
export async function isOurPid(ctx, pid) {
  const cmdline = await commandLineOrNull(ctx, pid)
  return cmdline !== null && isKovoEngine(linuxPaths(ctx.homedir), cmdline)
}
