// The stop of a Kovo Docker that runs as a background process, on a computer where systemd does not keep it. dockerd ends every
// container at once when it is told to end, so its labs stop first, each in its own order, with the script that systemd's unit runs
// (`linux-lab-shutdown.mjs`). Kovo ends the engine by force only when no container is left to stop in it, or when it no longer
// answers. That the stop goes on is no failure: Kovo waits for it and says so (`stop-wait.mjs`), as it does for the service.
import { join } from 'node:path'
import { LAB_PROJECT_PREFIX, PROJECT_LABEL } from '../lab-network.mjs'
import { managedDocker } from './linux-clients.mjs'
import { askFolder, containersRun, engineProcesses, folderOf, isSideFolder, outermost, sameFolder } from './linux-engine-folder.mjs'
import { engineEnv, exists, identity, linuxPaths, readOrNull, run, runtimeDir, systemPath } from './linux-host.mjs'
import { labsScript, STOP_TIME_FORMAT } from './linux-lab-shutdown.mjs'
import { readStopTimes, sayChanges, stopLine } from './stop-wait.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

/** How often Kovo asks an engine that does not answer, and how often it looks whether one with nothing left to stop has ended. */
const STOP_POLLS = 30
const STOP_POLL_MS = 1_000
const KILL_TIMEOUT_MS = 10_000

/** What an engine does while its labs stop, and after that: the words of both stops, this one and the service's. */
export const STOPS_LABS = 'it first stops what runs in it, each lab in its own order'
export const STOPS_REST = 'the stop of its labs is over, and Docker ends what else runs in it, then itself'
/** @param {string[]} labs that still run */
export const stillRunning = labs => (labs.length === 0 ? '' : ` (still running: ${labs.join(', ')})`)

/**
 * Write the script that stops the labs and starts them again. As another file: a shell reads its script while that runs, so a start
 * under way, of an older Kovo, would go on with lines from the middle of the new text.
 * @param {RuntimeCtx} ctx
 */
export async function writeLabsScript(ctx) {
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  const written = `${p.labsScript}.new`
  await ctx.fs.writeFile(written, labsScript(p), { mode: 0o755 })
  await ctx.fs.chmod(written, 0o755)
  await ctx.fs.rename(written, p.labsScript)
}

/** The environment of that script for the engine whose runtime dir is `xdg`. @param {RuntimeCtx} ctx @param {string} xdg */
export const labsScriptEnv = (ctx, xdg) => ({ ...ctx.env, PATH: systemPath(ctx), XDG_RUNTIME_DIR: xdg })

/**
 * The labs that still run and the stop times of every running container, by Docker itself; null when it does not answer.
 * @param {RuntimeCtx} ctx @param {string} xdg the engine's runtime dir
 */
export async function askEngine(ctx, xdg) {
  const [cmd, ...base] = managedDocker(linuxPaths(ctx.homedir))
  const env = engineEnv(ctx, `unix://${join(xdg, 'docker.sock')}`)
  const listed = await run(ctx, cmd, [...base, 'ps', '--format', `{{.ID}} {{.Label "${PROJECT_LABEL}"}}`], env)
  if (listed.code !== 0) return null
  const containers = listed.stdout.split('\n').filter(Boolean).map(line => line.split(' '))
  const labs = [...new Set(containers.map(([, project]) => project))].filter(name => name?.startsWith(LAB_PROJECT_PREFIX)).sort()
  const written = await writtenStopTimes(ctx)
  if (written.kind === 'known' || containers.length === 0) return { labs, times: written }
  // The stop script is about to write them, or it is of an older Kovo.
  const asked = await run(ctx, cmd, [...base, 'inspect', '--format', STOP_TIME_FORMAT, ...containers.map(([id]) => id)], env)
  return { labs, times: asked.code === 0 ? readStopTimes(asked.stdout) : written }
}

/**
 * What the stop script wrote down: when it began, then the times.
 * @param {RuntimeCtx} ctx @returns {Promise<import('./stop-wait.mjs').StopTimes>}
 */
export async function writtenStopTimes(ctx) {
  const written = await readOrNull(ctx, linuxPaths(ctx.homedir).stopTimes)
  return written === null ? { kind: 'unknown' } : readStopTimes(written.slice(written.indexOf('\n') + 1))
}

/**
 * The runtime dir where the engine on `folder` answers. Another engine can answer on the same socket: the labs in that one are not
 * to stop.
 * @param {RuntimeCtx} ctx @param {string | null} folder null: its process does not say it @returns {Promise<string | null>} null: it does not answer
 */
async function answersIn(ctx, folder) {
  const p = linuxPaths(ctx.homedir)
  const recorded = (await readOrNull(ctx, p.engineDir))?.trim()
  for (const xdg of new Set([recorded, await runtimeDir(ctx, (await identity(ctx)).uid)])) {
    if (!xdg) continue
    const asked = await askFolder(ctx, managedDocker(p), engineEnv(ctx, `unix://${join(xdg, 'docker.sock')}`))
    if (asked.code !== 0) continue
    const served = await folderOf(ctx, asked)
    if (served === null || folder === null || sameFolder(served, folder)) return xdg
  }
  return null
}

/**
 * @typedef {{ pid: string, alive: () => Promise<boolean> }} EngineToStop
 * @typedef {(doing: string, times: import('./stop-wait.mjs').StopTimes) => void} Tell
 */

/**
 * Stop the labs in the engine, each in its own order, however long that takes.
 * @param {RuntimeCtx} ctx @param {EngineToStop} engine @param {Tell} tell
 * @returns {Promise<'over' | 'silent'>} `silent`: the engine did not answer in {@link STOP_POLLS} tries on end, or cannot be asked
 */
async function stopLabs(ctx, { pid, alive }, tell) {
  const p = linuxPaths(ctx.homedir)
  const folder = (await engineProcesses(ctx)).find(engine => engine.pid === pid)?.folder ?? null
  // Nothing of Kovo's can ask an engine that outlived its programs.
  if (!(await exists(ctx, p.docker))) return 'silent'
  let xdg = await answersIn(ctx, folder)
  // It may only be slow, or still start.
  for (let left = STOP_POLLS; xdg === null; left--) {
    if (left === 0) return 'silent'
    await ctx.sleep(STOP_POLL_MS)
    if (!(await alive())) return 'over'
    tell('its labs stop first, but Docker does not answer', { kind: 'unknown' })
    xdg = await answersIn(ctx, folder)
  }
  await writeLabsScript(ctx)
  let over = false
  const script = ctx.exec(p.labsScript, ['stop'], { env: labsScriptEnv(ctx, xdg) }).then(() => void (over = true))
  const pause = () => Promise.race([script, ctx.sleep(STOP_POLL_MS)])
  await pause()
  for (let left = STOP_POLLS; !over; left--) {
    if (left === 0) return 'silent'
    const docker = await askEngine(ctx, xdg)
    if (docker !== null && !over) {
      tell(`${STOPS_LABS}${stillRunning(docker.labs)}`, docker.times)
      left = STOP_POLLS + 1
    }
    await pause()
  }
  return 'over'
}

/**
 * Stop a live background engine, its labs first, and wait for it to exit. SIGKILL comes only after {@link STOP_POLLS} tries in which
 * it had no container left to stop, or did not answer. Throws when it still runs after that.
 * @param {RuntimeCtx} ctx @param {EngineToStop} engine
 */
export async function stopEngineProcess(ctx, engine) {
  const { pid, alive } = engine
  const say = sayChanges(ctx)
  let [told, since] = [false, 0]
  /** @type {Tell} */
  const tell = (doing, times) => {
    if (!told) since = ctx.now()
    told = true
    say(stopLine({ what: "Kovo's Docker to stop", since, doing, times, force: `kill -KILL ${pid}` }, ctx.now()))
  }
  const labs = await stopLabs(ctx, engine, tell)
  const ends = async () => {
    for (let left = STOP_POLLS; left > 0; left--) {
      if (!(await alive())) {
        if (told) say("Kovo's Docker has stopped; going on")
        return true
      }
      // Docker no longer answers once it is told to end: its containers themselves show how far it is.
      if (labs === 'over' && (await containersRun(ctx))) {
        tell(STOPS_REST, await writtenStopTimes(ctx))
        left = STOP_POLLS + 1
      }
      await ctx.sleep(STOP_POLL_MS)
    }
    return false
  }
  if (await alive()) await ctx.exec('kill', ['-TERM', pid], { timeoutMs: KILL_TIMEOUT_MS })
  if (await ends()) return
  const kill = await ctx.exec('kill', ['-KILL', pid], { timeoutMs: KILL_TIMEOUT_MS })
  // A process that waits for a disk ends only after that: a signal that was sent is not yet an end.
  if (kill.code !== 0 ? !(await alive()) : await ended(ctx, alive)) return
  throw new Error(`dockerd (pid ${pid}) is still running${kill.code === 0 ? '' : `: ${kill.stderr.trim()}`}`)
}

/** Has a process that was killed ended? Its containers do not count: they can outlive it. */
async function ended(ctx, alive) {
  for (let i = 0; i < STOP_POLLS; i++) {
    if (!(await alive())) return true
    await ctx.sleep(STOP_POLL_MS)
  }
  return false
}

/**
 * Stop the engines a cut-off trial left behind, also one that no pidfile names. Only the holder of the start lock may: to
 * everyone else a trial that is going on looks the same.
 * @param {RuntimeCtx} ctx
 */
export async function stopSideEngines(ctx) {
  const p = linuxPaths(ctx.homedir)
  const stopped = new Set()
  for (;;) {
    const first = outermost((await engineProcesses(ctx)).filter(({ folder }) => isSideFolder(p, folder)))
    if (first === undefined) return
    const { pid, folder } = first
    if (stopped.has(pid)) throw new Error(`the engine on ${folder} (pid ${pid}) did not stop`)
    stopped.add(pid)
    ctx.log(`linux runtime: stopping the engine that a cut-off check left on ${folder} (pid ${pid})`)
    await stopEngineProcess(ctx, { pid, alive: async () => (await engineProcesses(ctx)).some(engine => engine.pid === pid) })
  }
}
