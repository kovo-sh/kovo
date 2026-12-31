// Engine-side helpers shared by `kovo lab boot` (lab-boot.mjs) and the lab restore/liveness check (lab-restore.mjs):
// find the consented Kovo server container, attach it to a lab network WITHOUT an alias (the lab-unique alias lives
// on the app's entry service), probe a lab origin from inside it, and explain a failed probe with resolved vs
// expected addresses so the agent is never told to fix a listener that is not the problem.
import { redactText } from './fix-prompt.mjs'

/**
 * Mirrors of registered server budgets (`src/server/run-safety-budgets.ts`); the CLI is a zero-dependency package
 * that cannot import server TS, so `tests/cli-lab-boot.test.ts` pins each pair equal.
 *   LAB_BOOT_LOG_TAIL_LINES = LAB_BOOT_LOG_TAIL_LINES; probe attempt/pause = ORIGIN_RECOVERY_PROBE_BUDGETS.
 */
export const LAB_BOOT_LOG_TAIL_LINES = 40
export const LAB_PROBE_ATTEMPT_TIMEOUT_MS = 2_500
export const LAB_PROBE_PAUSE_MS = 250
/** Kovo stack service whose container tests the lab (`packages/cli/assets/docker-compose.yml`). */
export const KOVO_SERVICE = 'kovo'
/** Compose project name prefix of every CLI-booted lab (`kovo lab down` and `kovo uninstall` only touch these). */
export const LAB_PROJECT_PREFIX = 'kovo-lab-'
export const PROJECT_LABEL = 'com.docker.compose.project'
export const SERVICE_LABEL = 'com.docker.compose.service'
/** The bridge option that leaves the engine's machine without an IPv4 address on a network (why: `lab-host-wall.mjs`). */
export const NO_HOST_IPV4 = Object.freeze({ 'com.docker.network.bridge.inhibit_ipv4': 'true' })
/** The server's documented local-lab consent flag as it appears in the container env. */
const LOCAL_LAB_ENV = 'KOVO_ALLOW_LOCAL_LAB=1'
/**
 * Whether an address is the computer that asks. A lab's service never has one, but its name can lead there: for a container that
 * does not run, Docker passes the name on, and `*.localhost` then is this computer, where Kovo's own server answers. This also
 * runs, as text, inside the Kovo server container.
 * @param {string} ip
 */
const isThisComputer = ip => ['::', '::1', '0.0.0.0'].includes(ip) || ip.startsWith('127.') || ip.startsWith('::ffff:127.')
/**
 * `node -e` probe run inside the Kovo server container: any HTTP answer counts, redirects are not followed. `fetch` connects to what
 * this one lookup says; a name that leads to this computer is one the lab does not have (now).
 */
const PROBE_SCRIPT =
  `const here=${isThisComputer},dns=process.getBuiltinModule("dns"),{lookup}=dns;` +
  'dns.lookup=(name,options,done)=>lookup(name,options,(error,found,...more)=>' +
  '!error&&[found].flat().some(a=>here(a.address??a))?done(Object.assign(new Error("not in the lab"),{code:"ENOTFOUND"}))' +
  ':done(error,found,...more));' +
  'fetch(process.argv[1],{redirect:"manual",signal:AbortSignal.timeout(Number(process.argv[2]))})' +
  '.then(r=>console.log(r.status),e=>{console.error(String(e?.cause?.code??e?.name??e));process.exit(1)})'
/** `node -e` name lookup inside the Kovo server container: prints the JSON list of addresses the alias resolves to. */
const RESOLVE_SCRIPT =
  'import("node:dns").then(d=>d.promises.lookup(process.argv[1],{all:true}))' +
  '.then(a=>console.log(JSON.stringify(a.map(x=>x.address))),()=>console.log("[]"))'
/** ANSI CSI / OSC escape sequences (BuildKit and compose progress output) stripped from log tails. */
export const ANSI_ESCAPES = /\u001b\[[0-?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u001b[@-Z\\-_]/g

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} RunResult
 * @typedef {{ input?: Buffer, timeoutMs?: number, onLine?: (line: string) => void, newestLines?: number,
 *   reply?: (line: string) => string | null, gives?: { folder: string, files: string[] } }} RunOptions `onLine`: each
 *   output line as the command prints it (the result still carries the output); `newestLines`: capture this many lines from the
 *   end of each stream instead of its start (`newest-lines.mjs`); `reply`: stdin stays open, and gets what this returns for each line
 *   of stdout (null: nothing); `gives`: files that compose reads and `args` does not name, in a folder of the Kovo home
 * @typedef {{
 *   kovoProject: string,
 *   kovoPort: number,
 *   docker: (args: string[], options?: RunOptions) => Promise<RunResult>,
 *   compose: (args: string[], options?: RunOptions) => Promise<RunResult>,
 *   sandbox: { homedir: string, runner: (cmd: string, args: string[], options?: RunOptions & { env?: NodeJS.ProcessEnv }) =>
 *     Promise<RunResult>, env: NodeJS.ProcessEnv, now: () => number, sleep: (ms: number) => Promise<void>, err: (line: string) => void },
 * }} LabEngine the user's sandbox engine (`kovoProject` is the Kovo stack's compose project, `kovoPort` the port of
 *   its dashboard on this computer). `sandbox`: the home folder with the
 *   files of Kovo's own engine, how to run a command there, and how to wait for one and say so
 * @typedef {{ text: string, command: string }} KovoFix a command that resolves a failure of Kovo's own server
 * @typedef {() => Promise<{ kind: 'enabled' } | { kind: 'failed', reason: string, fixes: KovoFix[] }>} EnableLocalLab
 * @typedef {{ kind: 'found', id: string } | { kind: 'failed', reason: string, fixes: KovoFix[] }} KovoLookup
 * @typedef {{ kind: 'found', id: string } | { kind: 'failed', reason: string }} ContainerLookup
 * @typedef {{ kind: 'none' } | { kind: 'service', project: string, service: string }} ProbeWatch what a probe wait
 *   watches: `service` ends the wait early once that lab service has no running container
 * @typedef {{ kind: 'resolves_to_app', alias: string, resolved: string[], expected: string }
 *   | { kind: 'resolves_elsewhere', alias: string, resolved: string[], expected: string | null }
 *   | { kind: 'unknown', alias: string, detail: string }} ReachDiagnosis
 */

/**
 * Close a `compose up` override to the engine's machine, in place: no address of the machine on an internal network and no IPv6
 * there, and no raw sockets for a service that does not drop capabilities in the override already (Kovo's own drop all). A lab an older
 * Kovo booted recorded an override without them, so a restart passes that one through here too.
 * @param {{ services?: Record<string, any>, networks?: Record<string, any> }} doc
 */
export function closeToHost(doc) {
  for (const net of Object.values(doc.networks ?? {}))
    if (net.internal === true) Object.assign(net, { enable_ipv6: false, driver_opts: { ...NO_HOST_IPV4 } })
  for (const service of Object.values(doc.services ?? {})) service.cap_drop ??= ['NET_RAW']
}

/**
 * The last {@link LAB_BOOT_LOG_TAIL_LINES} non-empty lines of engine output, ANSI escapes stripped, each redacted.
 * @param {unknown} text @returns {string[]}
 */
export function boundedLogTail(text) {
  const lines = String(text ?? '')
    .replace(ANSI_ESCAPES, '')
    .split(/\r?\n|\r/)
    .filter(line => line.trim() !== '')
  return lines.slice(-LAB_BOOT_LOG_TAIL_LINES).map(line => redactText(line))
}

/**
 * Whether a build tool itself marks this line of a step as an error: it begins with `error` or `ERR`, or the tool's name stands before
 * that (`npm error code EUSAGE`, `npm ERR! …`, `ERR_PNPM_…`, `error TS2322: …`). Says nothing of which error it is. @param {string} line
 */
const isMarkedError = line => /^(?:#\d+ (?:\d+\.\d+ )?)?\s*(?:[\w.@/-]+ )?err(?:or\b|!|_)\W*\w/i.test(line)
const MARKED_AFTER = '[... of the lines after these, the first that the build marks as errors ...]'

/**
 * A failed `compose build` log: the first {@link LAB_BOOT_LOG_TAIL_LINES} lines of the failing BuildKit step (plain
 * progress numbers every line of a step `#<n> `, and the step that failed prints `#<n> ERROR: `), where the app's first
 * build error usually is, then the last {@link LAB_BOOT_LOG_TAIL_LINES} lines, with a line saying how many were left
 * out between them. When lines that the build marks as errors ({@link isMarkedError}) are among those left out, the first of them take
 * the place of up to half of the first lines. Without a failing step (or when the tail already holds its first lines) it is the plain tail.
 * @param {unknown} text @returns {string[]}
 */
export function buildFailureLog(text) {
  const lines = String(text ?? '')
    .replace(ANSI_ESCAPES, '')
    .split(/\r?\n|\r/)
    .filter(line => line.trim() !== '')
  const tailStart = Math.max(0, lines.length - LAB_BOOT_LOG_TAIL_LINES)
  const failed = lines.map(line => /^#(\d+) ERROR: /.exec(line)?.[1]).find(step => step !== undefined)
  const step = failed === undefined ? [] : lines.flatMap((line, i) => (line.startsWith(`#${failed} `) && i < tailStart ? [i] : []))
  const half = LAB_BOOT_LOG_TAIL_LINES / 2
  const isLeftOut = step.slice(LAB_BOOT_LOG_TAIL_LINES).some(i => isMarkedError(lines[i]))
  const errors = isLeftOut ? step.slice(half).filter(i => isMarkedError(lines[i])).slice(0, half - 1) : []
  // The line that says so takes one place too.
  const first = step.slice(0, LAB_BOOT_LOG_TAIL_LINES - (isLeftOut ? errors.length + 1 : 0))
  const marked = errors.filter(i => !first.includes(i))
  const head = [...first, ...marked]
  const tail = lines.slice(tailStart).map(line => redactText(line))
  if (head.length === 0) return tail
  const skipped = tailStart - head.length
  const gap = skipped > 0 ? [`[... ${skipped} more build log line(s) before the last ${tail.length} ...]`] : []
  const shown = (/** @type {number[]} */ some) => some.map(i => redactText(lines[i]))
  return [...shown(first), ...(marked.length > 0 ? [MARKED_AFTER] : []), ...shown(marked), ...gap, ...tail]
}

/** @param {RunResult} res */
export const output = res => `${res.stdout ?? ''}\n${res.stderr ?? ''}`
/** @param {RunResult} res */
export const lastLine = res => boundedLogTail(res.stderr || res.stdout).at(-1) ?? `exit ${res.code}`

/** @param {LabEngine} engine @returns {Promise<KovoLookup>} */
export async function kovoContainer(engine) {
  const res = await engine.docker([
    'ps',
    '-q',
    '--filter',
    `label=${PROJECT_LABEL}=${engine.kovoProject}`,
    '--filter',
    `label=${SERVICE_LABEL}=${KOVO_SERVICE}`,
  ])
  const ids = res.code === 0 ? res.stdout.split(/\s+/).filter(Boolean) : []
  if (ids.length === 1) return { kind: 'found', id: ids[0] }
  return {
    kind: 'failed',
    reason:
      res.code !== 0
        ? `Kovo could not list its server container: ${lastLine(res)}. Run \`kovo setup --json\`.`
        : `The Kovo server container is not running (${ids.length} found). Run \`kovo setup --json\` to start Kovo, then retry.`,
    fixes: [{ text: 'Start Kovo', command: 'kovo setup --json' }],
  }
}

/** @returns {Promise<string[] | null>} the container's env entries; null when it cannot be read */
async function containerEnv(engine, id) {
  const res = await engine.docker(['inspect', '--format', '{{json .Config.Env}}', id])
  if (res.code !== 0) return null
  const parsed = JSON.parse(res.stdout.trim() || 'null')
  return Array.isArray(parsed) ? parsed.map(String) : []
}

/**
 * The Kovo server container, carrying the local-lab consent flag. When the running server lacks it, enable it once
 * (consent overlay + recreate + /health) and re-read the recreated container; still missing fails closed.
 * @param {LabEngine} engine @param {EnableLocalLab} enableLocalLab @returns {Promise<KovoLookup>}
 */
export async function consentedKovoContainer(engine, enableLocalLab) {
  const first = await kovoContainer(engine)
  if (first.kind === 'failed') return first
  const env = await containerEnv(engine, first.id)
  if (env === null)
    return { kind: 'failed', reason: "Kovo could not inspect its server container's settings.", fixes: [] }
  if (env.includes(LOCAL_LAB_ENV)) return first
  const enabled = await enableLocalLab()
  if (enabled.kind === 'failed') return enabled
  const next = await kovoContainer(engine)
  if (next.kind === 'failed') return next
  if ((await containerEnv(engine, next.id))?.includes(LOCAL_LAB_ENV)) return next
  return {
    kind: 'failed',
    reason:
      'The Kovo server still runs without KOVO_ALLOW_LOCAL_LAB=1 after enabling local labs. ' +
      'Make sure your compose.override.yml in the Kovo home does not override it, then retry.',
    fixes: [],
  }
}

/**
 * @returns {Promise<Record<string, { Aliases?: unknown, DNSNames?: unknown, IPAddress?: unknown }> | null>} the
 *   container's network endpoints by network name; null when they cannot be read
 */
export async function containerNetworks(engine, id) {
  const res = await engine.docker(['inspect', '--format', '{{json .NetworkSettings.Networks}}', id])
  if (res.code !== 0) return null
  const parsed = JSON.parse(res.stdout.trim() || 'null')
  return parsed && typeof parsed === 'object' ? parsed : {}
}

/** Every name the engine's lookup knows a container by on one of its networks. */
export const endpointNames = endpoint =>
  [endpoint?.Aliases, endpoint?.DNSNames].flatMap(list => (Array.isArray(list) ? list : []))

/**
 * Attach the Kovo server to the lab network with NO alias, so the lab-unique alias resolves only to the app's entry
 * service. An attachment that still carries `alias` (an older Kovo put it on its own container) is replaced; any
 * other existing attachment is kept.
 * @param {LabEngine} engine @param {string} id @param {string} network @param {string} alias
 * @returns {Promise<{ kind: 'joined' } | { kind: 'failed', reason: string }>}
 */
export async function joinNetwork(engine, id, network, alias) {
  const current = await containerNetworks(engine, id)
  if (current === null)
    return { kind: 'failed', reason: "Kovo could not inspect its server container's networks." }
  if (Object.hasOwn(current, network)) {
    if (!endpointNames(current[network]).includes(alias)) return { kind: 'joined' }
    const left = await engine.docker(['network', 'disconnect', network, id])
    if (left.code !== 0)
      return { kind: 'failed', reason: `Kovo could not re-join ${network}: ${lastLine(left)}` }
  }
  const res = await engine.docker(['network', 'connect', network, id])
  return res.code === 0
    ? { kind: 'joined' }
    : { kind: 'failed', reason: `Kovo could not join the lab network ${network}: ${lastLine(res)}` }
}

/**
 * Take the Kovo server off every network of a lab: Docker removes no network that a container is on.
 * @param {LabEngine} engine @param {string} id @param {string} project
 * @returns {Promise<{ kind: 'left' } | { kind: 'failed', reason: string }>}
 */
export async function leaveLabNetworks(engine, id, project) {
  const networks = Object.keys((await containerNetworks(engine, id)) ?? {})
  for (const network of networks.filter(name => name.startsWith(`${project}_`))) {
    const left = await engine.docker(['network', 'disconnect', network, id])
    if (left.code !== 0) return { kind: 'failed', reason: `Could not detach Kovo from ${network}: ${lastLine(left)}` }
  }
  return { kind: 'left' }
}

/**
 * Probe from inside the Kovo server container until any HTTP answer or the deadline (at least one attempt). With a
 * `service` watch the wait stops early once the entry service has no running container: an exited app never answers.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {string} id @param {string} origin @param {number} deadline @param {ProbeWatch} watch
 * @returns {Promise<{ kind: 'answered', status: number } | { kind: 'failed', reason: string }>}
 */
export async function probeOrigin(ctx, engine, id, origin, deadline, watch) {
  let last = 'no answer'
  for (let attempt = 0; ; attempt++) {
    const remaining = deadline - ctx.now()
    if (remaining <= 0 && attempt > 0) return { kind: 'failed', reason: last }
    const res = await engine.docker(
      ['exec', id, 'node', '-e', PROBE_SCRIPT, origin, String(LAB_PROBE_ATTEMPT_TIMEOUT_MS)],
      { timeoutMs: Math.max(remaining, LAB_PROBE_ATTEMPT_TIMEOUT_MS) },
    )
    if (res.code === 0 && /^\d{3}$/.test(res.stdout.trim()))
      return { kind: 'answered', status: Number(res.stdout.trim()) }
    last = lastLine(res)
    if (deadline - ctx.now() <= 0) return { kind: 'failed', reason: last }
    if (watch.kind === 'service' && (await serviceRunning(engine, watch.project, watch.service)).kind === 'gone')
      return { kind: 'failed', reason: `${last}; the ${watch.service} container is no longer running` }
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
}

/**
 * Running containers of one lab service; `unknown` when the engine could not be asked (keep waiting, never guess).
 * @returns {Promise<{ kind: 'running', ids: string[] } | { kind: 'gone' } | { kind: 'unknown', reason: string }>}
 */
export async function serviceRunning(engine, project, service) {
  const res = await engine.docker([
    'ps',
    '-q',
    '--filter',
    `label=${PROJECT_LABEL}=${project}`,
    '--filter',
    `label=${SERVICE_LABEL}=${service}`,
  ])
  if (res.code !== 0) return { kind: 'unknown', reason: lastLine(res) }
  const ids = res.stdout.split(/\s+/).filter(Boolean)
  return ids.length > 0 ? { kind: 'running', ids } : { kind: 'gone' }
}

/** The running container of one lab service. @returns {Promise<ContainerLookup>} */
export async function serviceContainer(engine, project, service) {
  const found = await serviceRunning(engine, project, service)
  switch (found.kind) {
    case 'running':
      return { kind: 'found', id: found.ids[0] }
    case 'gone':
      return { kind: 'failed', reason: `no running ${service} container` }
    case 'unknown':
      return { kind: 'failed', reason: found.reason }
    default:
      throw new Error(`unexpected service lookup ${JSON.stringify(found)}`)
  }
}

/**
 * Why a probe failed, from wire facts only: the addresses the alias resolves to from inside Kovo versus the entry
 * service container's address on the lab network.
 * @param {LabEngine} engine
 * @param {{ kovoId: string, project: string, service: string, network: string, alias: string }} where
 * @returns {Promise<ReachDiagnosis>}
 */
export async function diagnoseReach(engine, where) {
  const { alias } = where
  const app = await serviceContainer(engine, where.project, where.service)
  if (app.kind === 'failed') return { kind: 'unknown', alias, detail: app.reason }
  const nets = await containerNetworks(engine, app.id)
  const ip = nets?.[where.network]?.IPAddress
  const expected = typeof ip === 'string' && ip !== '' ? ip : null
  const looked = await engine.docker(['exec', where.kovoId, 'node', '-e', RESOLVE_SCRIPT, alias])
  let resolved
  try {
    const parsed = looked.code === 0 ? JSON.parse(looked.stdout.trim()) : null
    const found = Array.isArray(parsed) ? parsed.map(String) : null
    // To lead to this computer alone is to lead nowhere in the lab.
    resolved = found?.every(isThisComputer) ? [] : found
  } catch {
    resolved = null
  }
  if (resolved === null)
    return { kind: 'unknown', alias, detail: `Kovo could not look up ${alias}: ${lastLine(looked)}` }
  if (expected !== null && resolved.length > 0 && resolved.every(a => a === expected))
    return { kind: 'resolves_to_app', alias, resolved, expected }
  return { kind: 'resolves_elsewhere', alias, resolved, expected }
}
