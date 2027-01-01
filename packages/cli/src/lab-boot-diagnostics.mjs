// What a failed `kovo lab boot` tells the agent, from engine facts only (compose ps state, exit code, log tail, volume
// labels), so the hint names the real problem first:
//   - the entry app stopped (exited, restarting): lead with its exit and its last log line, never the listen address
//   - the app runs but Kovo gets no answer: lead with its last log line, then the address comparison
//   - the boot reused named volumes from an earlier boot of the same repo (compose derives one project name per repo
//     path): a database in them keeps the users and passwords it was first created with, which `kovo lab down` clears
//   - the sandbox ran out of memory (a build or container killed for memory): say so with the sandbox's and the host's
//     memory, never blame the lab file, and give the fixes in order (a lighter build, then a bigger sandbox). A container that
//     Docker was asked to end can have the same exit code (137), so its events say which of the two it was
//   - the engine itself stopped answering (asked, never read from an error text): Kovo's problem, not the lab file's
//   - Docker refused to create or start one container: name its service and show Docker's own error
//   - the connection to an image registry broke (reset, timeout, a 5xx answer), or the registry has had too many requests: a
//     fault to retry, not the lab file
//   - the time for the start was over while a service was still starting, and nothing failed: the same command goes on with it
import { totalmem } from 'node:os'
import { STAND_IN_VOLUME_PREFIX } from './lab-emulate-layer.mjs'
import { APP_FOLDER_VOLUME } from './lab-mount-policy.mjs'
import { boundedLogTail, lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { completedOneShot, ONE_SHOT_LABEL, onceSeeds, oneShotServices, serviceRuns, statesOfStart } from './lab-oneshot.mjs'
import { engineTime } from './lab-start-logs.mjs'
import { insideWsl2Now } from './runtime/wsl-guest.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'
import { elapsedText } from './terminal-progress.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ service: string, state: string, health: string, exitCode: number | null }} ServiceState
 * @typedef {'compose_file' | 'this_computer' | 'kovo' | 'sandbox_memory' | 'build_hosts' | 'network'} LabBootFixBy
 *   `this_computer`: a program Kovo needs is missing or too old, or an image in the user's Docker cannot be used; `build_hosts`: add the
 *   named hosts to `.kovo/lab.json` `buildHosts`;
 *   `network`: a passing network fault, retry unchanged
 * @typedef {{ kind: 'none' } | { kind: 'broken' | 'offline' | 'rate_limit', line: string }} DownloadFault why a download from an
 *   image registry failed, with the line that says it: the connection broke, there is none, or the registry wants no more requests
 * @typedef {{ kind: 'none' } | { kind: 'network', hint: string }} RegistryFaultDiagnosis
 * @typedef {{ kind: 'known', names: string[] } | { kind: 'unknown', reason: string }} LabVolumes
 */

/**
 * Named volumes the lab project already has before `compose up` (left by an earlier boot of this repo), without those of
 * Kovo's stand-ins and the one of the app's folder: no database of the lab is in one.
 * @param {LabEngine} engine @param {string} project @returns {Promise<LabVolumes>}
 */
export async function existingLabVolumes(engine, project) {
  const res = await engine.docker(['volume', 'ls', '-q', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (res.code !== 0) return { kind: 'unknown', reason: lastLine(res) }
  const names = res.stdout.split(/\s+/).filter(name => name !== '' && !name.includes(STAND_IN_VOLUME_PREFIX) && !name.endsWith(`_${APP_FOLDER_VOLUME}`))
  return { kind: 'known', names: names.sort() }
}

/**
 * The sentence a start / health failure ends with when the boot reused volumes; empty when it reused none.
 * @param {LabVolumes} volumes
 */
export function reusedVolumesNote(volumes) {
  if (volumes.kind === 'unknown' || volumes.names.length === 0) return ''
  return (
    ` This boot reused ${volumes.names.length === 1 ? 'the volume' : 'the volumes'} ${volumes.names.join(', ')} from an ` +
    'earlier boot of this repo: a database there keeps the users and passwords it was first created with. If the logs ' +
    'show a login or authentication failure, run `kovo lab down --json` (it deletes the lab volumes), then boot again.'
  )
}

/** How long a live engine may take to say its version, also on a busy machine. */
const ENGINE_ANSWER_TIMEOUT_MS = 30_000

/** Whether the engine's daemon still answers. @param {LabEngine} engine @returns {Promise<boolean>} */
async function engineAnswers(engine) {
  const res = await engine.docker(['version', '--format', '{{.Server.Version}}'], { timeoutMs: ENGINE_ANSWER_TIMEOUT_MS })
  return res.code === 0
}

/** What a failed boot or restart says once {@link engineAnswers} is false, whatever the failed step made of it. */
const ENGINE_STOPPED = Object.freeze({
  fixBy: /** @type {const} */ ('kovo'),
  hint:
    "Kovo's sandbox engine stopped answering while the lab was starting. This is not a mistake in the lab file: change nothing " +
    'there. Run `kovo setup --json` to start the engine again, then boot the lab again. If setup reports that the engine ' +
    'cannot be stopped, ask the user to restart the computer, then run `kovo setup --json` again.',
  fixes: [{ text: "Start Kovo's sandbox engine again", command: 'kovo setup --json' }],
  // The engine comes first, also when the lab file is gone.
  labFileGone: undefined,
})

/**
 * Boot or restart a lab, and blame a dead engine for its failure: a dead engine fails whatever step comes next, so it is
 * asked before that step's own diagnosis is believed. A lab refused before `run` sent the engine any command says nothing
 * about the engine, which is then not asked.
 * @template {{ kind: string }} R
 * @param {LabEngine} engine @param {(engine: LabEngine) => Promise<R>} run gets the engine to send every command to
 * @returns {Promise<{ result: R, stopped: boolean }>} `stopped`: the lab failed and its engine no longer answers
 */
export async function blamingDeadEngine(engine, run) {
  let asked = false
  const watched = send => (args, options) => {
    asked = true
    return send(args, options)
  }
  const result = await run({ ...engine, docker: watched(engine.docker), compose: watched(engine.compose) })
  const stopped = result.kind === 'failed' && asked && !(await engineAnswers(engine))
  return { result: stopped ? { ...result, ...ENGINE_STOPPED } : result, stopped }
}

const quoted = line => `"${line}"`

/**
 * The hint for an entry origin Kovo could not reach, led by what the entry container's own state and logs show.
 * @param {ServiceState | undefined} state the entry service in `compose ps --all` @param {string[]} logTail
 * @param {{ service: string, origin: string }} what
 * @param {{ fixBy: LabBootFixBy, hint: string }} unreachable the address comparison (`unreachableHint`)
 * @returns {{ fixBy: LabBootFixBy, hint: string }}
 */
export function probeFailureHint(state, logTail, what, unreachable) {
  const last = logTail.at(-1)
  if (state === undefined || state.state !== 'running') {
    const exit = state?.exitCode === null || state?.exitCode === undefined ? '' : `, exit code ${state.exitCode}`
    const how = state === undefined ? 'has no container' : `is not running (${state.state}${exit})`
    return {
      fixBy: 'compose_file',
      hint:
        `${what.service} ${how}, so nothing answers at ${what.origin}.` +
        `${last === undefined ? '' : ` Its log ends with ${quoted(last)}.`} Fix the error its log shows (the app, its ` +
        'settings or the lab file), then retry.',
    }
  }
  if (unreachable.fixBy === 'kovo' || last === undefined) return unreachable
  return { fixBy: unreachable.fixBy, hint: `${what.service}'s log ends with ${quoted(last)}. ${unreachable.hint}` }
}

/**
 * The hint when no candidate entry port answered HTTP, led by the first candidate whose container stopped.
 * @param {ServiceState[]} states @param {Map<string, string[]>} logTails by service
 * @param {{ service: string, port: number, reason: string }[]} candidates
 */
export function silentEntryHint(states, logTails, candidates) {
  const tried = candidates.map(c => `${c.service}:${c.port} (${c.reason})`).join(', ')
  const head = `No candidate port answered HTTP from Kovo's network: ${tried}.`
  const stopped = candidates.find(c => states.find(s => s.service === c.service)?.state !== 'running')
  if (stopped !== undefined) {
    const state = states.find(s => s.service === stopped.service)
    const what = { service: stopped.service, origin: `${stopped.service}:${stopped.port}` }
    const lead = probeFailureHint(state, logTails.get(stopped.service) ?? [], what, { fixBy: 'compose_file', hint: '' })
    return `${lead.hint} ${head}`
  }
  return `${head} Make the app listen on 0.0.0.0, or pass --service/--port for the right entry, then retry.`
}

// Fixed messages Docker's Go HTTP client prints when a registry connection breaks or stalls, and the registry answers
// that mean "try again" (5xx).
const BROKEN_CONNECTION = Object.freeze([
  'connection reset by peer',
  'tls handshake timeout',
  'i/o timeout',
  'unexpected eof',
  'broken pipe',
  'client.timeout exceeded',
  'request canceled while waiting for connection',
])
const REGISTRY_5XX = /unexpected (?:http )?status\b.*: 5\d\d\b/
/** The deadline of a request to a registry; without an address, the words can be about anything. */
const REQUEST_TIMED_OUT = /https:\/\/.*context deadline exceeded/
// No way to the registry at all. A mistyped registry looks like that too.
const NO_CONNECTION = Object.freeze([
  'no such host',
  'connection refused',
  'network is unreachable',
  'no route to host',
  'server misbehaving',
  'temporary failure in name resolution',
])
/** The registry's own error code, and its HTTP answer. */
const TOO_MANY_REQUESTS = /toomanyrequests|\b429 too many requests\b/
/** The lines of a build's output BuildKit itself wrote about the failure; a build step's own output is not evidence. */
const BUILDKIT_ERROR = /^(?:#\d+ )?ERROR: |\bfailed to solve: /

/** BuildKit's own error lines of a failed `compose build`. @param {string} text */
export const buildkitErrors = text => text.split(/\r?\n/).filter(line => BUILDKIT_ERROR.test(line)).join('\n')

/** Why a download from an image registry failed. @param {string} text the engine's own output @returns {DownloadFault} */
export function downloadFault(text) {
  // `read unix ...docker.sock` is the client's own connection to the engine, not a registry.
  const lines = boundedLogTail(text)
    .filter(line => !line.includes(' unix '))
    .map(line => ({ line: line.trim(), lower: line.toLowerCase() }))
  const limit = lines.find(({ lower }) => TOO_MANY_REQUESTS.test(lower))
  if (limit !== undefined) return { kind: 'rate_limit', line: limit.line }
  const broken = lines.find(({ lower }) =>
    BROKEN_CONNECTION.some(m => lower.includes(m)) || REGISTRY_5XX.test(lower) || REQUEST_TIMED_OUT.test(lower))
  if (broken !== undefined) return { kind: 'broken', line: broken.line }
  const offline = lines.find(({ lower }) => NO_CONNECTION.some(m => lower.includes(m)))
  return offline === undefined ? { kind: 'none' } : { kind: 'offline', line: offline.line }
}

/**
 * Whether the engine failed because its connection to an image registry broke, or the registry refuses more requests for now. No
 * connection at all is not told as that: the lab file may name a registry that does not exist.
 * @param {string} what e.g. "Starting the lab" @param {string} text the engine's own output, never a container's log
 * @returns {RegistryFaultDiagnosis}
 */
export function diagnoseRegistryFault(what, text) {
  const fault = downloadFault(text)
  if (fault.kind === 'none' || fault.kind === 'offline') return { kind: 'none' }
  if (fault.kind === 'rate_limit') {
    const hint =
      `${what} failed because an image registry has had too many requests from this network and refuses more for a while: ` +
      `${quoted(fault.line)}. This is not a mistake in the lab file: change nothing, wait, then run \`kovo lab boot --json\` again. A ` +
      'Docker that is signed in to that registry may download more.'
    return { kind: 'network', hint }
  }
  const hint =
    `${what} failed because the connection to an image registry broke: ${quoted(fault.line)}. This is a network fault, ` +
    'usually a passing one, not a mistake in the lab file: change nothing and run `kovo lab boot --json` again. If it ' +
    "keeps failing the same way, ask the user to check this machine's network (proxy, VPN, firewall)."
  return { kind: 'network', hint }
}

/**
 * The sandbox Kovo drives on this host, as far as memory advice goes: on Linux the engine setup selected.
 * `wsl2`: Kovo itself runs inside a WSL 2 distro, whose memory limit bounds either engine.
 * @typedef {{ kind: 'linux', engine: 'vm' | 'native' } | { kind: 'wsl2' } | { kind: 'darwin' } | { kind: 'win32' }
 *   | { kind: 'other', platform: string }} SandboxKind
 * @typedef {{ sandbox: SandboxKind, hostMemoryBytes: number }} SandboxHost
 * @typedef {{ kind: 'none' } | { kind: 'out_of_memory', fixBy: 'sandbox_memory', hint: string }
 *   | { kind: 'killed', note: string }} MemoryDiagnosis `killed`: with exit code 137, but not known to be for memory; `note` says
 *   what is known and what to do first, for the hint of whatever else the failure is told as
 * @typedef {{ kind: 'known', bytes: number } | { kind: 'unknown', reason: string }} SandboxMemory
 */

/** This host's sandbox kind and memory. @param {string} kovoHome @returns {SandboxHost} */
export function sandboxHost(kovoHome) {
  const platform = process.platform
  /** @type {SandboxKind} */
  const sandbox =
    platform === 'linux'
      ? insideWsl2Now()
        ? { kind: 'wsl2' }
        : { kind: 'linux', engine: selectedLinuxEngine(kovoHome) }
      : platform === 'darwin' || platform === 'win32'
        ? { kind: platform }
        : { kind: 'other', platform }
  return { sandbox, hostMemoryBytes: totalmem() }
}

// Fixed messages the kernel (ENOMEM) and V8 print when memory runs out, and how BuildKit or a program says that a process was
// killed (exit code 137 = SIGKILL): the OOM killer's signal, but also the one that ends a process nobody waits for any longer.
const ENOMEM = 'cannot allocate memory'
const V8_HEAP = 'JavaScript heap out of memory'
const SIGKILL_EXIT = /\bcode:? 137\b/

/** @param {string[]} texts @param {(line: string) => boolean} shows @returns {string | null} the first such line */
const firstLineThat = (texts, shows) => texts.flatMap(text => text.split(/\r?\n/)).find(shows)?.trim() ?? null
/** @param {string} line */
const saysNoMemory = line => line.toLowerCase().includes(ENOMEM) || line.includes(V8_HEAP)
/** @param {string} line */
const saysKilled = line => SIGKILL_EXIT.test(line)

/**
 * The first line of a build's output that shows memory ran out, else null. Nobody stops a single build step, and Docker keeps no
 * events of one, so there exit code 137 counts too. @param {string[]} texts
 */
export const memoryEvidenceLine = texts => firstLineThat(texts, line => saysNoMemory(line) || saysKilled(line))

/**
 * How each lab container last stopped. Docker keeps `FinishedAt`, and can keep `OOMKilled`, when a container starts
 * again, so a mark counts for this boot only when `FinishedAt` changed since the boot began (the engine's own times are
 * compared with each other: a VM's clock can differ from the host's).
 * @typedef {{ id: string, service: string, oomKilled: boolean, exitCode: string, finishedAt: string }} ContainerStop
 * @typedef {{ kind: 'known', rows: ContainerStop[] } | { kind: 'unknown', reason: string }} ContainerStops
 * @typedef {{ project: string, before: ContainerStops, since: string | null }} BootStops `before`: read just before `compose up`;
 *   `since`: when this start began by the engine's clock, null when it does not say
 */
const STOP_FORMAT =
  '{{.Id}} {{index .Config.Labels "com.docker.compose.service"}} {{.State.OOMKilled}} {{.State.ExitCode}} {{.State.FinishedAt}}'
/** `FinishedAt` of a container that never stopped (Go's zero time). */
const NEVER = '0001-01-01T00:00:00Z'

/** @param {LabEngine} engine @param {string} project @returns {Promise<ContainerStops>} */
export async function containerStops(engine, project) {
  const ids = await engine.docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (ids.code !== 0) return { kind: 'unknown', reason: lastLine(ids) }
  const list = ids.stdout.split(/\s+/).filter(Boolean)
  if (list.length === 0) return { kind: 'known', rows: [] }
  const res = await engine.docker(['inspect', '--format', STOP_FORMAT, ...list])
  if (res.code !== 0) return { kind: 'unknown', reason: lastLine(res) }
  const rows = res.stdout.split(/\r?\n/).map(line => line.trim().split(/\s+/)).filter(row => row.length === 5)
  return {
    kind: 'known',
    rows: rows.map(([id, service, oom, exitCode, finishedAt]) => ({ id, service, oomKilled: oom === 'true', exitCode, finishedAt })),
  }
}

/**
 * Whether the container `id` runs without a stop since it was made, so what it holds in memory since then is still there.
 * `docker ps -q` prints the first 12 characters of the id that `docker inspect` prints in full, so `id` may be that short form.
 * @param {ContainerStops} before from before this boot or restart @param {string} id
 */
export const ranThrough = (before, id) =>
  before.kind === 'known' && before.rows.some(row => row.id.startsWith(id) && row.finishedAt === NEVER)

/**
 * The lab containers that stopped during this boot.
 * @param {LabEngine} engine @param {BootStops} boot @returns {Promise<ContainerStops>}
 */
async function stopsInBoot(engine, { project, before }) {
  if (before.kind === 'unknown') return before
  const after = await containerStops(engine, project)
  if (after.kind === 'unknown') return after
  const old = new Map(before.rows.map(row => [row.id, row.finishedAt]))
  return { kind: 'known', rows: after.rows.filter(row => row.finishedAt !== NEVER && row.finishedAt !== old.get(row.id)) }
}

/**
 * Whether a stopped `service` had already stopped before this boot, which then never got to start it.
 * @param {LabEngine} engine @param {BootStops} boot @param {string} service
 */
export async function stoppedBeforeBoot(engine, boot, service) {
  if (boot.before.kind === 'unknown' || !boot.before.rows.some(row => row.service === service)) return false
  const stops = await stopsInBoot(engine, boot)
  return stops.kind === 'known' && !stops.rows.some(row => row.service === service)
}

/**
 * Who ended a container that has exit code 137, which is signal 9. Every signal through Docker's API leaves a `kill` event, also one
 * that ends nothing (HUP for a reload), so only one with signal 9 explains the end: `docker kill` leaves it, and so does `docker stop`
 * when its time is over. An end by the kernel leaves none. Docker writes the signal as a number, however it was asked for.
 * @typedef {{ kind: 'asked' } | { kind: 'nobody' } | { kind: 'unknown', reason: string }} EndedBy
 * @typedef {{ kind: 'none' } | { kind: 'out_of_memory', evidence: string } | { kind: 'asked', service: string }
 *   | { kind: 'unknown', service: string, reason: string }} KilledContainer
 */
const EVENT_FORMAT = '{{.Actor.ID}} {{.Action}} {{index .Actor.Attributes "signal"}}'

/**
 * Docker keeps only its newest events (256, of all containers together, and each run of a health check makes three), and none from
 * before its own last start. So that there is no such `kill` event says something only when the start of that run is still among them.
 * @param {LabEngine} engine @param {string[]} ids in full @returns {Promise<(id: string) => EndedBy>}
 */
async function endedBy(engine, ids) {
  // Without an end, or with one in the engine's future, `docker events` goes on to wait for new ones.
  const until = await engineTime(engine)
  if (until === null) return () => ({ kind: 'unknown', reason: 'Docker did not say what time it is' })
  const filters = [...['start', 'kill', 'die'].map(event => `event=${event}`), ...ids.map(id => `container=${id}`)]
  const res = await engine.docker(
    ['events', '--since', '0', '--until', until, ...filters.flatMap(filter => ['--filter', filter]), '--format', EVENT_FORMAT])
  if (res.code !== 0) return () => ({ kind: 'unknown', reason: `Docker did not list its events: ${lastLine(res)}` })
  const events = res.stdout.split(/\r?\n/).map(line => line.trim().split(/\s+/))
  return id => {
    const own = events.filter(event => event[0] === id)
    const died = own.findLastIndex(([, action]) => action === 'die')
    const run = own.slice(0, Math.max(died, 0))
    const started = run.findLastIndex(([, action]) => action === 'start')
    if (run.slice(started + 1).some(([, action, signal]) => action === 'kill' && signal === '9')) return { kind: 'asked' }
    return started === -1 ? { kind: 'unknown', reason: 'Docker no longer has the events of that time' } : { kind: 'nobody' }
  }
}

/**
 * The lab container that was killed during this start and says most about memory: one the engine marked (`State.OOMKilled`), then one
 * with exit code 137 that nobody asked Docker to end, then one Docker cannot tell this of, then one it was asked to end.
 * @param {LabEngine} engine @param {BootStops} boot @returns {Promise<KilledContainer>}
 */
async function killedContainer(engine, boot) {
  const stops = await stopsInBoot(engine, boot)
  if (stops.kind === 'unknown') return { kind: 'none' }
  // A boot stops what ran before, which is not of this start.
  const rows = stops.rows.filter(row => !(Date.parse(row.finishedAt) < Date.parse(boot.since ?? '')))
  const oom = rows.find(row => row.oomKilled)
  if (oom !== undefined)
    return { kind: 'out_of_memory', evidence: `the engine killed ${oom.service} for running out of memory (OOMKilled)` }
  const killed = rows.filter(row => row.exitCode === '137')
  if (killed.length === 0) return { kind: 'none' }
  const by = await endedBy(engine, killed.map(row => row.id))
  /** @type {KilledContainer} */
  let found = { kind: 'none' }
  for (const { id, service } of killed) {
    const end = by(id)
    if (end.kind === 'nobody') {
      const evidence = `${service} was killed with exit code 137, and nobody asked Docker to end it: the kernel does that when ` +
        'memory runs out'
      return { kind: 'out_of_memory', evidence }
    }
    if (found.kind === 'none' || (found.kind === 'asked' && end.kind === 'unknown')) found = { ...end, service }
  }
  return found
}

// What `docker compose up` prints (plain progress) when the engine refuses a container: the engine's error alone on the
// last line and, on a create, also after the container's label (`service:web:1`, or `Container <name>` when recreated).
// A refused start has no such label: its container's last event stays `Starting`.
const DAEMON_ERROR = 'Error response from daemon: '
const REFUSED_CONTAINER = /^(?:service:(\S+):\d+|Container (\S+))\s+(?:Error\s+)?Error response from daemon: /
const CONTAINER_EVENT = /^Container (\S+)\s+(\S+)/
const UNFINISHED = new Set(['Creating', 'Recreate', 'Starting'])

/**
 * The services whose container Docker refused to create or start, with Docker's own error.
 * @typedef {{ kind: 'none', port: null } | (Extract<RefusedContainer, { kind: 'refused' }> & {
 *   port: { service: string, published: string } | null, collidedIn: string | null, lostMount: boolean })} Refusal `port`: the
 *   one in the error, when the lab file publishes it; `collidedIn`: the volume that two containers were filling at once
 *   (`lab-shared-volumes.mjs`); `lostMount`: {@link lostMount}
 * @typedef {{ kind: 'none' } | { kind: 'refused', services: string[], error: string }} RefusedContainer `services` has
 *   more than one name only when compose was busy with several and did not say which one was refused
 * @param {string} stderr of `docker compose up` as Compose printed it, which only `labCompose` has (`lab-repo-config.mjs`): with the
 *   lab's secrets hidden, the name of a container can be hidden too
 * @param {string} project @param {{ services: Record<string, { container_name?: string }> }} model @returns {RefusedContainer}
 */
export function refusedContainer(stderr, project, model) {
  const lines = stderr.split(/\r?\n/).map(line => line.trim())
  const at = lines.findIndex(line => line.startsWith(DAEMON_ERROR))
  if (at === -1) return { kind: 'none' }
  const error = lines.slice(at).join('\n').trim()
  /** @param {string} name of a container */
  const serviceOf = name => {
    const named = Object.keys(model.services).find(s => model.services[s].container_name === name)
    if (named !== undefined) return named
    return name.startsWith(`${project}-`) ? name.slice(project.length + 1).replace(/-\d+$/, '') : name
  }
  /** @type {Map<string, string>} */
  const last = new Map()
  for (const line of lines.slice(0, at)) {
    const refused = REFUSED_CONTAINER.exec(line)
    if (refused !== null) return { kind: 'refused', services: [refused[1] ?? serviceOf(refused[2])], error }
    const event = CONTAINER_EVENT.exec(line)
    if (event !== null) last.set(event[1], event[2])
  }
  const services = [...last].filter(([, event]) => UNFINISHED.has(event)).map(([name]) => serviceOf(name)).sort()
  return services.length === 0 ? { kind: 'none' } : { kind: 'refused', services, error }
}

/** A path below a volume that Docker held was gone when it mounted it, in one of two steps, or was not there when it looked. */
const LOST_MOUNTS = [
  /\bfailed to mount resolved path: no such file or directory\b/,
  /\berror mounting "[^"\n]*\/safe-mount\d+" to rootfs at [^\n]*\bno such file or directory\b/,
  /\bcannot access path [^\n]*\/_data\/[^\n]*\bno such file or directory\b/,
]

/**
 * Whether Docker lost a mounted file or folder, as when it is replaced at that moment (`lab-saved-files.mjs`), or found none.
 * @param {string} error as {@link refusedContainer} gives it
 */
export const lostMount = error => LOST_MOUNTS.some(said => said.test(error))

/**
 * The published lab port Docker names in its error: Kovo's gate publishes the lab's ports, so a port it cannot open is one the
 * lab file asked for. @param {{ services: Record<string, any> }} model @param {string} error as {@link refusedContainer} gives it
 * @returns {{ service: string, published: string } | null}
 */
export function refusedPort(model, error) {
  const named = new Set([...error.matchAll(/:(\d+)(?!\d)/g)].map(m => m[1]))
  for (const service of Object.keys(model.services).sort())
    for (const port of model.services[service].ports ?? []) {
      const published = String(port?.published ?? '')
      if (named.has(published)) return { service, published }
    }
  return null
}

/** @param {LabEngine} engine @returns {Promise<SandboxMemory>} */
async function sandboxMemory(engine) {
  const res = await engine.docker(['info', '--format', '{{.MemTotal}}'])
  const bytes = Number(res.stdout.trim())
  if (res.code !== 0) return { kind: 'unknown', reason: lastLine(res) }
  return Number.isSafeInteger(bytes) && bytes > 0
    ? { kind: 'known', bytes }
    : { kind: 'unknown', reason: `docker info reported ${JSON.stringify(res.stdout.trim())}` }
}

const gib = bytes => `${(bytes / 1024 ** 3).toFixed(1)} GiB`

const RAISE_WSL_LIMIT =
  'set `memory=` under `[wsl2]` in `%UserProfile%\\.wslconfig`, run `wsl --shutdown` in Windows (it stops every WSL distro)'

/** How (and whether) the user can give the sandbox more memory. @param {SandboxKind} sandbox */
function biggerSandbox(sandbox) {
  switch (sandbox.kind) {
    case 'linux':
      return sandbox.engine === 'vm'
        ? "Kovo's Linux VM gets half of this host's memory (2-8 GiB) when it starts and has no memory setting. Kovo's " +
            "native Docker sandbox shares all of the host's memory: ask the user before switching to it with " +
            '`kovo setup --runtime native --json`.'
        : "The sandbox is this host's own Docker and already shares all of its memory: free memory on the host (stop " +
            'other programs or containers) or use a machine with more.'
    case 'darwin':
      return "Kovo has no setting for it: Kovo's own Colima VM is created with a fixed 4 GiB, and a Docker engine Kovo " +
        "reuses (such as Docker Desktop) sets its memory in that engine's own settings, which only the user can change."
    case 'win32':
      return `Kovo has no setting for it, but the sandbox runs on WSL2, whose memory limit the user can raise: ${RAISE_WSL_LIMIT}, ` +
        'then run `kovo lab boot --json` again.'
    case 'wsl2':
      return "this Linux runs in WSL 2, and the memory shown above is WSL's own limit (half of the computer's memory unless it is " +
        `set), which the user can raise: ${RAISE_WSL_LIMIT}, then run \`kovo setup --json\` here again.`
    case 'other':
      return `Kovo has no supported way to change it on ${sandbox.platform}.`
    default:
      throw new Error(`unexpected sandbox ${JSON.stringify(sandbox)}`)
  }
}

/** @param {SandboxMemory} memory @param {SandboxHost} host */
const memorySizes = (memory, host) =>
  memory.kind === 'known'
    ? `The sandbox has ${gib(memory.bytes)} of memory; this host has ${gib(host.hostMemoryBytes)}.`
    : `Kovo could not read the sandbox's memory size (${memory.reason}); this host has ${gib(host.hostMemoryBytes)}.`

/**
 * The hint for a lab that ran out of sandbox memory. @param {string} what e.g. "Building web"
 * @param {string} evidence @param {SandboxMemory} memory @param {SandboxHost} host
 */
export function outOfMemoryHint(what, evidence, memory, host) {
  return (
    `${what} ran out of memory in Kovo's sandbox (${evidence}). ${memorySizes(memory, host)} This is not a mistake in the lab file. ` +
    'Fixes, in order: 1) make the lab build lighter: use the prebuilt image the app publishes (`image:` instead of ' +
    '`build:`) if it has one, or skip build steps the app can run without, then retry; 2) give the sandbox more ' +
    `memory: ${biggerSandbox(host.sandbox)}`
  )
}

const BOOT_AGAIN = 'change nothing and run `kovo lab boot --json` again'

/**
 * What to say of a kill that may have been for memory and may have been a stop. The stop comes first: Docker marks a container the
 * kernel killed for memory, and did not mark this one.
 * @param {string} killed what was killed, and how Kovo knows @param {SandboxMemory} memory @param {SandboxHost} host
 */
const unsureNote = (killed, memory, host) =>
  `${killed}. That can be a stop that took too long, or a lack of memory. Look at the stop first, because Docker did not mark a ` +
  `container as out of memory: if someone or something may have stopped it, ${BOOT_AGAIN}. If it is killed again and nobody stopped ` +
  `it, look at the memory. ${memorySizes(memory, host)} To give the sandbox more: ${biggerSandbox(host.sandbox)}`

/** The note of a {@link MemoryDiagnosis} as the next sentences of a hint; empty when it has none. @param {MemoryDiagnosis} diagnosis */
export const killedNote = diagnosis => (diagnosis.kind === 'killed' ? ` ${diagnosis.note}` : '')

/**
 * Whether a failed boot ran out of memory, from the failing output and (with `boot`) the lab containers' state and events.
 * @param {LabEngine} engine
 * @param {{ what: string, texts: string[], boot: BootStops | null, host: SandboxHost }} input `boot` null for a
 *   build (no lab container of this boot exists yet)
 * @returns {Promise<MemoryDiagnosis>}
 */
export async function diagnoseOutOfMemory(engine, { what, texts, boot, host }) {
  /** @param {string} evidence @returns {Promise<MemoryDiagnosis>} */
  const outOfMemory = async evidence => ({
    kind: 'out_of_memory', fixBy: 'sandbox_memory', hint: outOfMemoryHint(what, evidence, await sandboxMemory(engine), host),
  })
  const line = boot === null ? memoryEvidenceLine(texts) : firstLineThat(texts, saysNoMemory)
  if (line !== null) return outOfMemory(`its output shows ${quoted(line)}`)
  if (boot === null) return { kind: 'none' }
  const killed = await killedContainer(engine, boot)
  switch (killed.kind) {
    case 'out_of_memory':
      return outOfMemory(killed.evidence)
    case 'asked': {
      const note = `${killed.service} has exit code 137 because Docker was asked to end it (signal 9), which says nothing about ` +
        `memory. If nothing else failed, ${BOOT_AGAIN}.`
      return { kind: 'killed', note }
    }
    case 'unknown': {
      const how = `${killed.service} was killed with exit code 137, and Kovo cannot tell why (${killed.reason})`
      return { kind: 'killed', note: unsureNote(how, await sandboxMemory(engine), host) }
    }
    case 'none': {
      // A program in a container says that one of its own processes was killed: Docker has no event of that.
      const said = firstLineThat(texts, saysKilled)
      if (said === null) return { kind: 'none' }
      return { kind: 'killed', note: unsureNote(`A process in the lab was killed: ${quoted(said)}`, await sandboxMemory(engine), host) }
    }
    default:
      throw new Error(`unexpected end of a container ${JSON.stringify(killed)}`)
  }
}

/** What `compose up --wait` prints when its time is over: while a service waits for another one, and at the end. */
const COMPOSE_TIME_OVER = /^(?:timeout waiting for dependencies|application not healthy after \S+)$/m

/** Whether Compose itself says that its time ran out. @param {string} stderr of `docker compose up` */
export const ranOutOfTime = stderr => COMPOSE_TIME_OVER.test(stderr.replaceAll('\r', ''))

/**
 * The services of a start that ran out of time whose health check has not passed yet, when that alone is why: no other service failed
 * and none restarts again and again. A stopped container that this start never came to has not failed. When the engine does not say
 * how the containers are, that is `none`.
 * @typedef {{ service: string, exitCode: number | null, restarts: boolean }} EndedService `exitCode`: null while it runs between two
 *   ends; `restarts`: its restart policy starts it again
 * @typedef {{ kind: 'none' } | { kind: 'ended', services: EndedService[] }
 *   | { kind: 'starting', services: string[], again: string[] }} StillStarting `ended`: the services that ended and should not have;
 *   `again`: the one-shots that finished in this start and that the next boot runs again
 * @param {LabEngine} engine @param {BootStops} boot
 * @param {{ model: import('./lab-oneshot.mjs').OneShotModel, added: import('./lab-oneshot.mjs').OneShotModel,
 *   states: import('./lab-oneshot.mjs').ServiceState[] }} lab `model`: the lab file's; `added`: Kovo's override
 * @returns {Promise<StillStarting>}
 */
export async function stillStarting(engine, boot, { model, added, states }) {
  const services = states.filter(s => s.state === 'running' && s.health === 'starting').map(s => s.service)
  const once = onceSeeds(model)
  const declared = Object.keys(model.services ?? {})
  const runs = await serviceRuns(engine, boot.project)
  if (runs.kind === 'unknown') return { kind: 'none' }
  const since = boot.since === null ? Number.NEGATIVE_INFINITY : Date.parse(boot.since)
  const endedNow = (/** @type {string} */ name) => runs.runs.some(run => run.service === name && run.finishedAt >= since)
  const ofStart = await statesOfStart(engine, boot, states, new Set())
  const oneShots = new Set([...oneShotServices(model), ...oneShotServices(added)])
  const ended = ofStart.filter(s => !['running', 'created'].includes(s.state) && (s.state !== 'exited' || endedNow(s.service)))
  // `compose ps` says 0 for a container that waits for its next start, whatever it ended with.
  const codeOf = (/** @type {string} */ name) => {
    const run = runs.runs.find(r => r.service === name)
    return run === undefined || run.state === 'running' ? null : run.exitCode
  }
  /** @type {EndedService[]} */
  const faults = ended.filter(s => !completedOneShot(s, oneShots))
    .map(s => ({ service: s.service, exitCode: codeOf(s.service), restarts: s.state === 'restarting' }))

  // Between two crashes a container reads as running, and as starting when it has a health check.
  const unproven = states.filter(s => s.state === 'running' && s.health !== 'healthy')
  if (unproven.length > 0) {
    const seen = await engine.docker(['inspect', '--type', 'container', '--format', RESTARTS_FORMAT, ...unproven.map(s => s.id)])
    if (seen.code !== 0 && faults.length === 0) return { kind: 'none' }
    const restarts = seen.code !== 0 ? [] : seen.stdout.split(/\r?\n/).map(line => line.trim().split(/\s+/))
    for (const [service, count] of restarts)
      if (Number(count) > 1 && endedNow(service)) faults.push({ service, exitCode: null, restarts: true })
  }
  if (faults.length > 0) return { kind: 'ended', services: faults.sort((a, b) => a.service.localeCompare(b.service)) }
  // A seed that is done for good may have no container. Any other service without one is why the start failed.
  if (declared.some(name => !once.has(name) && !states.some(s => s.service === name))) return { kind: 'none' }
  if (services.length === 0 || states.some(s => s.health === 'unhealthy')) return { kind: 'none' }

  const again = ended.map(s => s.service).filter(name => declared.includes(name) && !once.has(name))
  return { kind: 'starting', services: services.sort(), again: again.sort() }
}

/** The sentence for each service that ended and should not have. @param {EndedService[]} services */
export const endedText = services => services.map(({ service, exitCode, restarts }) => {
  const code = exitCode === null ? '' : ` with exit code ${exitCode}`
  return restarts ? ` ${service} keeps ending${code}, and Docker starts it again each time.` : ` ${service} ended${code}.`
}).join('')

/** How often the restart policy started a container again; a start by Compose sets it back to 0. */
const RESTARTS_FORMAT = `{{index .Config.Labels "${SERVICE_LABEL}"}} {{.RestartCount}}`

/**
 * @param {Extract<StillStarting, { kind: 'starting' }>} slow @param {number} waitedMs
 * @param {import('./lab-network.mjs').RunResult} up the compose call that ended the start
 */
export function stillStartingHint({ services, again }, waitedMs, up) {
  const names = services.join(', ')
  const one = services.length === 1
  const cause = ranOutOfTime(up.stderr) ? '' : ` Docker Compose ended with ${quoted(lastLine(up))}.`
  const checks = one ? 'its health check has' : 'their health checks have'
  const seeds = again.length === 0
    ? ''
    : ` ${again.join(', ')} finished in this start and ${again.length === 1 ? 'runs' : 'run'} again with the next boot; the label ` +
      `\`${ONE_SHOT_LABEL}: 'once'\` prevents that.`
  return `The lab is not ready yet: Kovo waited ${elapsedText(waitedMs)} for ${names}, and ${checks} not ` +
    `passed yet.${cause} No service failed, and this is not a mistake in the lab file. ${names} ${one ? 'goes' : 'go'} on ` +
    `starting. Run \`kovo lab boot --json\` now: it goes on with what runs.${seeds}`
}
