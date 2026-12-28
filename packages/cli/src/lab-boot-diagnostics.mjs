// What a failed `kovo lab boot` tells the agent, from engine facts only (compose ps state, exit code, log tail, volume
// labels), so the hint names the real problem first:
//   - the entry app stopped (exited, restarting): lead with its exit and its last log line, never the listen address
//   - the app runs but Kovo gets no answer: lead with its last log line, then the address comparison
//   - the boot reused named volumes from an earlier boot of the same repo (compose derives one project name per repo
//     path): a database in them keeps the users and passwords it was first created with, which `kovo lab down` clears
//   - the sandbox ran out of memory (a build or container killed for memory): say so with the sandbox's and the host's
//     memory, never blame the lab file, and give the fixes in order (a lighter build, then a bigger sandbox)
//   - the engine itself stopped answering (asked, never read from an error text): Kovo's problem, not the lab file's
//   - the connection to an image registry broke (reset, timeout, a 5xx answer): a network fault to retry, not the lab file
import { totalmem } from 'node:os'
import { boundedLogTail, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ service: string, state: string, health: string, exitCode: number | null }} ServiceState
 * @typedef {'compose_file' | 'kovo' | 'sandbox_memory' | 'build_hosts' | 'network'} LabBootFixBy `build_hosts`: add the
 *   named hosts to `.kovo/lab.json` `buildHosts`; `network`: a passing network fault, retry unchanged
 * @typedef {{ kind: 'none' } | { kind: 'network', hint: string }} RegistryFaultDiagnosis
 * @typedef {{ kind: 'known', names: string[] } | { kind: 'unknown', reason: string }} LabVolumes
 */

/**
 * Named volumes the lab project already has before `compose up` (left by an earlier boot of this repo).
 * @param {LabEngine} engine @param {string} project @returns {Promise<LabVolumes>}
 */
export async function existingLabVolumes(engine, project) {
  const res = await engine.docker(['volume', 'ls', '-q', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (res.code !== 0) return { kind: 'unknown', reason: lastLine(res) }
  return { kind: 'known', names: res.stdout.split(/\s+/).filter(Boolean).sort() }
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
// that mean "try again" (5xx). A refused connection or an unknown host is left out: a mistyped registry looks like that.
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
/** The lines of a build's output BuildKit itself wrote about the failure; a build step's own output is not evidence. */
const BUILDKIT_ERROR = /^(?:#\d+ )?ERROR: |\bfailed to solve: /

/** BuildKit's own error lines of a failed `compose build`. @param {string} text */
export const buildkitErrors = text => text.split(/\r?\n/).filter(line => BUILDKIT_ERROR.test(line)).join('\n')

/**
 * Whether the engine failed because its connection to an image registry broke.
 * @param {string} what e.g. "Starting the lab" @param {string} text the engine's own output, never a container's log
 * @returns {RegistryFaultDiagnosis}
 */
export function diagnoseRegistryFault(what, text) {
  const line = boundedLogTail(text).find(l => {
    const lower = l.toLowerCase()
    // `read unix ...docker.sock` is the client's own connection to the engine, not a registry.
    return !lower.includes(' unix ') && (BROKEN_CONNECTION.some(m => lower.includes(m)) || REGISTRY_5XX.test(lower))
  })
  if (line === undefined) return { kind: 'none' }
  const hint =
    `${what} failed because the connection to an image registry broke: ${quoted(line.trim())}. This is a network fault, ` +
    'usually a passing one, not a mistake in the lab file: change nothing and run `kovo lab boot --json` again. If it ' +
    "keeps failing the same way, ask the user to check this machine's network (proxy, VPN, firewall)."
  return { kind: 'network', hint }
}

/**
 * The sandbox Kovo drives on this host, as far as memory advice goes: on Linux the engine setup selected.
 * @typedef {{ kind: 'linux', engine: 'vm' | 'native' } | { kind: 'darwin' } | { kind: 'win32' } | { kind: 'other', platform: string }} SandboxKind
 * @typedef {{ sandbox: SandboxKind, hostMemoryBytes: number }} SandboxHost
 * @typedef {{ kind: 'none' } | { kind: 'out_of_memory', fixBy: 'sandbox_memory', hint: string }} MemoryDiagnosis
 * @typedef {{ kind: 'known', bytes: number } | { kind: 'unknown', reason: string }} SandboxMemory
 */

/** This host's sandbox kind and memory. @param {string} kovoHome @returns {SandboxHost} */
export function sandboxHost(kovoHome) {
  const platform = process.platform
  /** @type {SandboxKind} */
  const sandbox =
    platform === 'linux'
      ? { kind: 'linux', engine: selectedLinuxEngine(kovoHome) }
      : platform === 'darwin' || platform === 'win32'
        ? { kind: platform }
        : { kind: 'other', platform }
  return { sandbox, hostMemoryBytes: totalmem() }
}

// Fixed messages the kernel (ENOMEM), BuildKit / the engine (exit code 137 = SIGKILL, the OOM killer's signal) and
// V8 print when memory runs out.
const ENOMEM = 'cannot allocate memory'
const V8_HEAP = 'JavaScript heap out of memory'
const SIGKILL_EXIT = /\bcode:? 137\b/

/** The first output line that shows memory ran out, else null. @param {string[]} texts */
export function memoryEvidenceLine(texts) {
  for (const text of texts)
    for (const line of text.split(/\r?\n/)) {
      const lower = line.toLowerCase()
      if (lower.includes(ENOMEM) || line.includes(V8_HEAP) || SIGKILL_EXIT.test(line)) return line.trim()
    }
  return null
}

/**
 * Lab containers the engine killed for memory (`State.OOMKilled`) or with exit code 137.
 * @param {LabEngine} engine @param {string} project @returns {Promise<string | null>} the evidence, else null
 */
async function killedContainers(engine, project) {
  const ids = await engine.docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  const list = ids.code === 0 ? ids.stdout.split(/\s+/).filter(Boolean) : []
  if (list.length === 0) return null
  const format = '{{index .Config.Labels "com.docker.compose.service"}} {{.State.OOMKilled}} {{.State.ExitCode}}'
  const res = await engine.docker(['inspect', '--format', format, ...list])
  if (res.code !== 0) return null
  const rows = res.stdout.split(/\r?\n/).map(line => line.trim().split(/\s+/)).filter(row => row.length === 3)
  const oom = rows.find(([, killed]) => killed === 'true')
  if (oom !== undefined) return `the engine killed ${oom[0]} for running out of memory (OOMKilled)`
  const sigkill = rows.find(([, , code]) => code === '137')
  if (sigkill !== undefined) return `${sigkill[0]} was killed with exit code 137 (SIGKILL, what the out-of-memory killer sends)`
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
      return 'Kovo has no setting for it, but the sandbox runs on WSL2, whose memory limit the user can raise: set ' +
        '`memory=` under `[wsl2]` in `%UserProfile%\\.wslconfig`, run `wsl --shutdown` (it stops every WSL distro), ' +
        'then run `kovo lab boot --json` again.'
    case 'other':
      return `Kovo has no supported way to change it on ${sandbox.platform}.`
    default:
      throw new Error(`unexpected sandbox ${JSON.stringify(sandbox)}`)
  }
}

/**
 * The hint for a lab that ran out of sandbox memory. @param {string} what e.g. "Building web"
 * @param {string} evidence @param {SandboxMemory} memory @param {SandboxHost} host
 */
export function outOfMemoryHint(what, evidence, memory, host) {
  const size =
    memory.kind === 'known'
      ? `The sandbox has ${gib(memory.bytes)} of memory; this host has ${gib(host.hostMemoryBytes)}.`
      : `Kovo could not read the sandbox's memory size (${memory.reason}); this host has ${gib(host.hostMemoryBytes)}.`
  return (
    `${what} ran out of memory in Kovo's sandbox (${evidence}). ${size} This is not a mistake in the lab file. ` +
    'Fixes, in order: 1) make the lab build lighter: use the prebuilt image the app publishes (`image:` instead of ' +
    '`build:`) if it has one, or skip build steps the app can run without, then retry; 2) give the sandbox more ' +
    `memory: ${biggerSandbox(host.sandbox)}`
  )
}

/**
 * Whether a failed boot ran out of memory, from the failing output and (with `project`) the lab containers' state.
 * @param {LabEngine} engine
 * @param {{ what: string, texts: string[], project: string | null, host: SandboxHost }} input `project` null for a
 *   build (no lab container of this boot exists yet)
 * @returns {Promise<MemoryDiagnosis>}
 */
export async function diagnoseOutOfMemory(engine, input) {
  const line = memoryEvidenceLine(input.texts)
  const evidence =
    line !== null ? `its output shows ${quoted(line)}` : input.project === null ? null : await killedContainers(engine, input.project)
  if (evidence === null) return { kind: 'none' }
  const hint = outOfMemoryHint(input.what, evidence, await sandboxMemory(engine), input.host)
  return { kind: 'out_of_memory', fixBy: 'sandbox_memory', hint }
}
