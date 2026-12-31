// Which lab service + port `kovo lab boot` tests. When the lab file leaves several matching ports (for example the app
// on 3000 next to a database that `expose`s 3306), the running lab decides: every candidate gets its lab-unique alias,
// Kovo probes each one from inside its own container, and the single candidate that answers HTTP is the entry. Two or
// more HTTP answers are a question for the human; never a guess.
import { LAB_PROBE_PAUSE_MS, probeOrigin, serviceRunning } from './lab-network.mjs'

/**
 * @typedef {import('./lab-compose-policy.mjs').LabEntryCandidate} LabEntryCandidate
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ key: string, name: string }} EntryNetwork compose network key and engine network name
 * @typedef {{ service: string, port: number, network: EntryNetwork, alias: string, origin: string }} EntryTarget
 * @typedef {{ service: string, port: number, reason: string }} SilentCandidate
 * @typedef {{ kind: 'entry', target: EntryTarget }
 *   | { kind: 'ambiguous', reason: string, candidates: LabEntryCandidate[] }
 *   | { kind: 'silent', candidates: SilentCandidate[] }} EntrySettlement
 */

/**
 * Probe failure codes (printed by the in-Kovo probe) that mean the port does not accept connections yet, so a later
 * attempt may still get an HTTP answer. Any other failure is a listener that accepted and did not speak HTTP.
 */
const NOT_LISTENING_YET = new Set(['ECONNREFUSED', 'EHOSTUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'TimeoutError'])
const NO_WATCH = /** @type {const} */ ({ kind: 'none' })

/**
 * The network the entry service answers on (its `default` network first): compose key and engine name.
 * @returns {EntryNetwork | null}
 */
export function entryNetwork(model, service) {
  const nets = model.services[service]?.networks
  const keys = nets && typeof nets === 'object' ? Object.keys(nets) : []
  const key = keys.includes('default') ? 'default' : keys.sort()[0]
  const name = key === undefined ? undefined : model.networks?.[key]?.name
  return typeof name === 'string' ? { key, name } : null
}

/**
 * The origin Kovo opens a lab service at, as a browser sends it in `Origin`: without a default port, which an app's exact
 * CORS or CSRF list would not match. @param {string} alias the service's lab-unique name @param {number} port
 */
export const entryOrigin = (alias, port) => new URL(`http://${alias}:${port}`).origin

/**
 * Every candidate as a probe target. A candidate on no lab network fails closed as unreachable instead of being dropped:
 * Kovo cannot probe it, so dropping it would let the remaining candidate(s) become the entry by elimination, a guess.
 * @param {any} model @param {LabEntryCandidate[]} candidates @param {(service: string) => string} aliasOf
 * @returns {{ kind: 'targets', targets: EntryTarget[] } | { kind: 'unreachable', service: string }}
 */
export function entryTargets(model, candidates, aliasOf) {
  const targets = []
  for (const { service, port } of candidates) {
    const network = entryNetwork(model, service)
    if (network === null) return { kind: 'unreachable', service }
    const alias = aliasOf(service)
    targets.push({ service, port, network, alias, origin: entryOrigin(alias, port) })
  }
  return { kind: 'targets', targets }
}

/**
 * Compose override (JSON is YAML) giving each target service its lab-unique alias on its lab network, fed to
 * `docker compose -f -` on stdin so it needs no file the engine (e.g. inside the WSL distro) would have to see.
 * @param {EntryTarget[]} targets
 */
export function aliasesOverride(targets) {
  /** @type {Record<string, { networks: Record<string, { aliases: string[] }> }>} */
  const services = {}
  for (const t of targets) services[t.service] = { networks: { [t.network.key]: { aliases: [t.alias] } } }
  return JSON.stringify({ services })
}

/**
 * Give every service on a lab network its lab-unique names there too: a second address of the app (`lab-address.mjs`) has to lead
 * to this lab's container, and any other lab may have a service of the same name.
 * @param {string} aliases {@link aliasesOverride} JSON @param {any} model @param {(service: string) => string[]} namesOf `labHosts`
 */
export function withLabNames(aliases, model, namesOf) {
  const parsed = JSON.parse(aliases)
  for (const [name, service] of Object.entries(model.services)) {
    const keys = Object.keys(service?.networks ?? {})
    if (keys.length === 0) continue
    const own = (parsed.services[name] ??= {})
    own.networks = { ...own.networks, ...Object.fromEntries(keys.map(key => [key, { aliases: namesOf(name) }])) }
  }
  return JSON.stringify(parsed)
}

const shown = t => `${t.service}:${t.port}`

/**
 * Probe every target from inside the Kovo container until each one answered HTTP, accepted without speaking HTTP, or
 * lost its container, or until the deadline. Exactly one HTTP answer is the entry.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {string} kovoId @param {string} project @param {EntryTarget[]} targets @param {number} deadline
 * @returns {Promise<EntrySettlement>}
 */
export async function settleEntry(ctx, engine, kovoId, project, targets, deadline) {
  /** @type {Set<EntryTarget>} */
  const answered = new Set()
  /** @type {Map<EntryTarget, string>} the last failure of each target that has not answered */
  const failures = new Map()
  /** @type {Set<EntryTarget>} */
  const settled = new Set()
  for (;;) {
    for (const t of targets.filter(x => !settled.has(x))) {
      const res = await probeOrigin(ctx, engine, kovoId, t.origin, ctx.now(), NO_WATCH)
      if (res.kind === 'answered') {
        answered.add(t)
        settled.add(t)
        failures.delete(t)
      } else {
        failures.set(t, res.reason)
        if (!NOT_LISTENING_YET.has(res.reason)) settled.add(t)
      }
    }
    const pending = targets.filter(t => !settled.has(t))
    for (const service of new Set(pending.map(t => t.service))) {
      if ((await serviceRunning(engine, project, service)).kind !== 'gone') continue
      for (const t of pending.filter(x => x.service === service)) {
        settled.add(t)
        failures.set(t, `${failures.get(t)}; the ${service} container is no longer running`)
      }
    }
    if (settled.size === targets.length || deadline - ctx.now() <= 0) break
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
  const http = targets.filter(t => answered.has(t))
  if (http.length === 1) return { kind: 'entry', target: http[0] }
  if (http.length > 1) {
    return {
      kind: 'ambiguous',
      reason: `${http.map(shown).join(', ')} all answer HTTP. Say which service and port Kovo should test.`,
      // Every declared candidate, not only the ports that answered in time: the list is the same on every boot.
      candidates: targets.map(({ service, port }) => ({ service, port })),
    }
  }
  return {
    kind: 'silent',
    candidates: targets.map(t => ({ service: t.service, port: t.port, reason: failures.get(t) ?? 'no answer' })),
  }
}
