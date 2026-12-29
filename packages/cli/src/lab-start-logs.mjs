// What the services of a lab logged since this start of it, and what those lines say of a database that was called ready too
// early. A container that is started again keeps its log, so its tail can hold the errors of earlier starts, with nothing that
// says so: Kovo asks for the lines from the moment this start began, in the engine's own time.
import { labDnsNames } from './lab-compose-policy.mjs'
import { boundedLogTail, LAB_BOOT_LOG_TAIL_LINES, output } from './lab-network.mjs'
import { serviceRuns } from './lab-oneshot.mjs'
import { guideAddress } from './version.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-boot-diagnostics.mjs').BootStops} BootStops
 * @typedef {ReturnType<typeof import('./stack.mjs').parseComposePs>[number]} ServiceState
 * @typedef {{ services?: Record<string, any> }} Model normalized compose model
 * @typedef {{ names: string[], addresses: string[], ports: string[] }} Reach how other containers reach a service: its names, its
 *   addresses on the lab's networks and the ports its image or the lab file says it serves
 * @typedef {{ kind: 'none' } | { kind: 'refused', hint: string }} EarlyReady
 */

/**
 * The engine's clock, which can differ from the one of this computer; null when it does not say.
 * @param {LabEngine} engine @returns {Promise<string | null>}
 */
export async function engineTime(engine) {
  const said = await engine.docker(['info', '--format', '{{.SystemTime}}'])
  const time = said.stdout.trim()
  return said.code === 0 && /^\d{4}-\d\d-\d\dT/.test(time) ? time : null
}

/**
 * Reads the log tail of a service since this start began. A container that ran all along shows the lines of its own run, and one
 * that this start never came to shows none.
 * @param {LabEngine} engine @param {BootStops} boot @param {import('./lab-egress.mjs').LabCompose} lab
 * @returns {Promise<(name: string, override?: Buffer) => Promise<string[]>>} `override`: for a service only Kovo's override defines
 */
export async function logsOfStart(engine, { project, since }, lab) {
  const seen = since === null ? null : await serviceRuns(engine, project)
  const runs = seen?.kind === 'known' ? seen.runs : []
  /** @param {string} name */
  const from = name => {
    if (since === null) return []
    const through = runs.find(run => run.service === name && run.state === 'running' && run.startedAt < Date.parse(since))
    return ['--since', through === undefined ? since : new Date(through.startedAt).toISOString()]
  }
  return async (name, override) => {
    const logs = ['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), ...from(name), '--no-color', name]
    return boundedLogTail(output(await (override === undefined ? lab(logs) : lab(['-f', '-', ...logs], { input: override }))))
  }
}

/** The states of a container that ran and ended (`restarting`: its restart policy starts it over and over). */
const ENDED = new Set(['exited', 'restarting', 'dead'])
/** How programs name the error of a connection that nothing listens for: POSIX's name, its text, or its number on Linux. */
const REFUSED = /\bECONNREFUSED\b|\bconnection\b.*\brefused\b|\(111\)/i
const IPV4 = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)/g
const LOOPBACK_NAME = /\blocalhost\b|(?<![\w:])::1(?![\w:])/i
/** What `docker compose logs` puts before each line. */
const LOG_PREFIX = /^\S+\s+\| ?/

/** The services that were healthy before `name` started, because it, or one it waited for, waits for that. */
function healthyBefore(/** @type {Model} */ model, /** @type {string} */ name) {
  const found = new Set()
  const seen = new Set()
  /** @param {string} service */
  const follow = service => {
    if (seen.has(service)) return
    seen.add(service)
    for (const [target, wait] of Object.entries(model.services?.[service]?.depends_on ?? {})) {
      if (wait?.condition === 'service_healthy') found.add(target)
      follow(target)
    }
  }
  follow(name)
  return [...found].sort()
}

/** @param {LabEngine} engine @param {Model} model @param {ServiceState} state @returns {Promise<Reach>} */
async function reachOf(engine, model, { service, id }) {
  const format = '{"networks":{{json .NetworkSettings.Networks}},"ports":{{json .Config.ExposedPorts}}}'
  const names = labDnsNames(service, model.services?.[service] ?? {}).map(({ dns }) => dns)
  const said = await engine.docker(['inspect', '--type', 'container', '--format', format, id])
  if (said.code !== 0) return { names, addresses: [], ports: [] }
  const { networks, ports } = JSON.parse(said.stdout.trim() || '{}')
  const addresses = Object.values(networks ?? {}).map(network => network?.IPAddress).filter(Boolean)
  return { names, addresses, ports: Object.keys(ports ?? {}).map(port => port.split('/')[0]) }
}

/**
 * The place a line says refused the connection, when it is the service of `reach`; null when it is another one, or the line does
 * not tell. A line with an address is judged by that alone: a service's name can stand anywhere.
 * @param {string} line @param {Reach} reach @returns {{ at: string, port: string | null } | null}
 */
function refusedAt(line, { names, addresses }) {
  const text = line.replace(LOG_PREFIX, '')
  if (!REFUSED.test(text)) return null
  const portAfter = (/** @type {number} */ end) => /^:(\d+)/.exec(text.slice(end))?.[1] ?? /\bport\W{1,3}(\d+)/i.exec(text)?.[1] ?? null
  const numbers = [...text.matchAll(IPV4)]
  if (numbers.length > 0) {
    const own = numbers.find(match => addresses.includes(match[0]))
    return own === undefined ? null : { at: own[0], port: portAfter(own.index + own[0].length) }
  }
  if (LOOPBACK_NAME.test(text)) return null
  for (const name of names) {
    const quoted = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const found = new RegExp(`(?<![\\w.-])${quoted}(?=:\\d)|(?<=\\b(?:at|host|on|to)\\W{1,3})${quoted}(?![\\w.-])`, 'i').exec(text)
    if (found !== null) return { at: name, port: portAfter(found.index + found[0].length) }
  }
  return null
}

/**
 * Whether a service ended after one that is healthy by its own check refused it: then that check passes before the service takes
 * connections. Several database images first run a server for their own setup that only the container reaches, so the same lab
 * starts the next time, and fails again on the next empty database.
 * @param {LabEngine} engine
 * @param {{ model: Model, shown: string, retry: string, states: ServiceState[], services: { name: string, logTail: string[] }[] }} start
 *   `services`: the log tails of this start alone; `retry`: how the hint ends
 * @returns {Promise<EarlyReady>}
 */
export async function calledReadyTooEarly(engine, { model, shown, retry, states, services }) {
  for (const { name, logTail } of services) {
    const refusals = logTail.filter(line => REFUSED.test(line))
    if (refusals.length === 0 || !states.some(s => s.service === name && ENDED.has(s.state))) continue
    for (const target of healthyBefore(model, name)) {
      const state = states.find(s => s.service === target && s.state === 'running' && s.health === 'healthy')
      if (state === undefined) continue
      const reach = await reachOf(engine, model, state)
      const refusal = refusals.map(line => refusedAt(line, reach)).findLast(at => at !== null)
      // At a port the service does not say it serves, the app's setting may be wrong instead.
      if (refusal === undefined || refusal === null || (refusal.port !== null && !reach.ports.includes(refusal.port))) continue
      const at = refusal.port === null ? refusal.at : `${refusal.at}:${refusal.port}`
      const hint =
        `${name} stopped after ${target} refused its connection (${at}), although ${target} was healthy by its own check. So that ` +
        `check passes before ${target} takes connections from other containers: on an empty volume, database images first run a ` +
        `server for their own setup that only the container itself reaches. In ${shown}, let the \`healthcheck\` of ${target} ask ` +
        'over the network address, not `localhost` or a socket: `-h 127.0.0.1` for MySQL, MariaDB and Postgres; "The app\'s ' +
        `database" in ${guideAddress('lab-file')} has an example for each. Starting the same file again may work, but the next empty ` +
        `database fails the same way. If the log of ${name} ends with another error, fix that one too, ${retry}.`
      return { kind: 'refused', hint }
    }
  }
  return { kind: 'none' }
}
