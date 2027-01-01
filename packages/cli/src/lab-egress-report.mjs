// What the egress gates blocked (`lab-egress.mjs`): reading the events a gate logged, grouping them by host, and telling the
// agent what they mean for the boot or the build.
import { EGRESS_SERVICE, sortedUnique } from './lab-egress-gate.mjs'
import { isPublicDnsShape } from './lab-compose-policy.mjs'
import { lastLine } from './lab-network.mjs'
import { isHostName } from './lab-repo-config.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {'build' | 'runtime'} EgressPhase
 * @typedef {'proxy' | 'dns' | 'tls' | 'http'} GateEntrance how the blocked request reached the gate (`GateEntrance` in
 *   `assets/lab-egress/gate.mjs`): a proxy request, a name lookup, TLS by SNI or plain HTTP by Host header
 * @typedef {{ host: string, phase: EgressPhase, via: GateEntrance }} BlockedAttempt one refusal the gate recorded
 * @typedef {{ host: string, container: string }} Asker a container of the running lab that asked for a refused host
 *   (`<container>.<network>`, as Docker names it)
 * @typedef {{ host: string, count: number, phases: EgressPhase[], via: GateEntrance[], by?: string[] }} BlockedHost every refusal of
 *   one host: how many, in which phases and at which entrances; `by`: the services of the failed lab that asked for it while it
 *   ran, absent when the gate cannot tell
 * @typedef {{ kind: 'none' } | { kind: 'build_hosts_blocked', hosts: string[], hint: string }
 *   | { kind: 'vendor_blocked', hosts: string[], hint: string }} BuildBlockDiagnosis `build_hosts_blocked`: a failed
 *   build's gate blocked hosts `.kovo/lab.json` `buildHosts` can open; `vendor_blocked`: it blocked a faked vendor host
 *   (`hosts`), a build-time vendor call the lab's build must avoid
 * @typedef {{ host: string, vendor: string, label: string }} FakedHost a host of a vendor the lab fakes
 * @typedef {import('./lab-news.mjs').FoundAgain<'egress_log_unread'>
 *   | import('./lab-news.mjs').Happened<'build_redirect_followed'>} EgressWarning
 *   `egress_log_unread`: the gate ran but Kovo could not read which hosts it blocked, so `blockedHosts` may be incomplete;
 *   `build_redirect_followed`: the build gate let a build follow a plain HTTP redirect from an allowed host to another one; the next
 *   build can have that layer already
 * @typedef {{ attempts: BlockedAttempt[], askers: Asker[], warnings: EgressWarning[] }} EgressReport `attempts` in the order the
 *   gate recorded them
 * @typedef {import('./lab-network.mjs').RunOptions & { model?: { services: Record<string, any> } }} LabComposeOptions `model`: the lab
 *   file as compose reads it, to learn which container Docker refused
 * @typedef {RunResult & { refused: import('./lab-boot-diagnostics.mjs').Refusal }} LabComposeResult
 * @typedef {(args: string[], options?: LabComposeOptions) => Promise<LabComposeResult>} LabCompose compose bound to the lab project
 */

/** Every entrance the gate records a block at. */
const GATE_ENTRANCES = Object.freeze(['proxy', 'dns', 'tls', 'http'])

/**
 * What the runtime gate has blocked since it started (`compose logs` of the gate service). The gate service exists
 * only in the `compose up` override, so the read passes that same override on stdin: without it compose knows no
 * `kovo-egress` service.
 * @param {LabCompose} lab @param {string} override the `egressOverride` text `compose up` ran with
 * @returns {Promise<EgressReport>}
 */
export async function runtimeEgressReport(lab, override) {
  const logs = await lab(['-f', '-', 'logs', '--no-color', '--no-log-prefix', EGRESS_SERVICE], {
    input: Buffer.from(override),
  })
  return egressReport(logs, 'runtime')
}

/** @param {RunResult} logs @param {EgressPhase} phase @returns {EgressReport} */
export function egressReport(logs, phase) {
  if (logs.code !== 0) {
    const message =
      `Kovo could not read which hosts its ${phase} egress gate blocked (${lastLine(logs)}), ` +
      'so blockedHosts may be incomplete.'
    return { attempts: [], askers: [], warnings: [{ code: 'egress_log_unread', message }] }
  }
  const events = gateEvents(logs.stdout)
  const asked = events.filter(e => e.kovoEgress === 'asked' && typeof e.host === 'string' && typeof e.by === 'string')
  const askers = asked.map(e => ({ host: e.host, container: e.by }))
  return { attempts: blockedAttempts(events, phase), askers, warnings: followedRedirects(events) }
}

/** The redirects the build gate let through, as one warning (none: no warning). @param {any[]} events @returns {EgressWarning[]} */
function followedRedirects(events) {
  const hops = sortedUnique(events.filter(e => e.kovoEgress === 'redirected').map(e => `${e.from} to ${e.host}`))
  if (hops.length === 0) return []
  const past = `While images built, Kovo let the build follow a redirect from an allowed host to another one: ${hops.join(', ')}.`
  const message = `${past} Only that request was allowed, and the running lab cannot reach those hosts. Nothing to do.`
  return [{ code: 'build_redirect_followed', message, past }]
}

/** The gate's JSON event lines in its stdout. @param {string} stdout @returns {any[]} */
export function gateEvents(stdout) {
  const out = []
  for (const line of String(stdout).split('\n')) {
    const at = line.indexOf('{"kovoEgress"')
    if (at === -1) continue
    try {
      out.push(JSON.parse(line.slice(at)))
    } catch {
      // A line cut by the engine's log rotation is not an event.
    }
  }
  return out
}

/** The gate's refusals in a phase, in log order. @param {any[]} events @param {EgressPhase} phase @returns {BlockedAttempt[]} */
function blockedAttempts(events, phase) {
  return events
    .filter(e => e.kovoEgress === 'blocked' && e.phase === phase && typeof e.host === 'string' && e.host !== '')
    .filter(e => GATE_ENTRANCES.includes(e.via))
    .map(e => ({ host: e.host, phase, via: e.via }))
}

/**
 * Blocked hosts, one entry per host. After a failed boot they come by their last attempt, latest first; after a ready boot, by name.
 * @param {BlockedAttempt[]} attempts in the order the gates recorded them (`mergeEgressReports`: build, then runtime)
 * @param {'ready' | 'failed'} outcome @returns {BlockedHost[]}
 */
export function groupBlockedHosts(attempts, outcome) {
  /** @type {Map<string, BlockedHost & { last: number }>} */
  const byHost = new Map()
  attempts.forEach((a, last) => {
    const seen = byHost.get(a.host) ?? { host: a.host, count: 0, phases: [], via: [], last }
    byHost.set(a.host, {
      ...seen,
      count: seen.count + 1,
      phases: sortedUnique([...seen.phases, a.phase]),
      via: sortedUnique([...seen.via, a.via]),
      last,
    })
  })
  const order = outcome === 'failed' ? (a, b) => b.last - a.last : (a, b) => a.host.localeCompare(b.host)
  return [...byHost.values()].sort(order).map(({ last, ...host }) => host)
}

/**
 * The blocked hosts with the services that asked for each while the lab ran.
 * @param {BlockedHost[]} hosts @param {Asker[]} askers
 * @param {{ service: string, name: string }[]} containers of the lab, as `compose ps` lists them @returns {BlockedHost[]}
 */
export function withAskers(hosts, askers, containers) {
  return hosts.map(blocked => {
    const asked = askers.filter(a => a.host === blocked.host).map(a => a.container)
    // Docker allows a dot in the name of a container and in the one of a network.
    const by = containers.filter(c => asked.some(name => name === c.name || name.startsWith(`${c.name}.`))).map(c => c.service)
    return by.length === 0 ? blocked : { ...blocked, by: sortedUnique(by) }
  })
}

/**
 * What the blocked hosts mean for this boot, in one paragraph for the agent; null when none were blocked. No host gets special
 * treatment. One may be why the boot failed when what failed asked for it: the build, or a container that is down.
 * @param {BlockedHost[]} hosts as {@link groupBlockedHosts} ordered them
 * @param {{ kind: 'ready' } | { kind: 'failed', stage: string, down: string[] }} outcome `down`: the services that are not healthy
 * @returns {string | null}
 */
export function blockedHostsSummary(hosts, outcome) {
  if (hosts.length === 0) return null
  const names = (/** @type {BlockedHost[]} */ some) => some.map(h => h.host).join(', ')
  const listing =
    'If the lab needs one, list it in .kovo/lab.json (`buildHosts` for a host only an image build downloads from, ' +
    '`externalServices` for one the running app calls), then retry `kovo lab boot --json`.'
  if (outcome.kind === 'ready')
    return `Kovo's egress gate blocked ${names(hosts)} without stopping the boot: the lab is ready. ${listing} Otherwise nothing to do.`
  if (outcome.stage === 'build')
    return (
      `The boot failed at its build stage, and Kovo's egress gate had blocked ${names(hosts)} (latest attempt ` +
      `first). One of them may be why: check the logs for a failed download or call to it. ${listing}`
    )
  const askedBy = (/** @type {BlockedHost} */ host) => (host.by ?? []).filter(service => outcome.down.includes(service))
  const suspects = hosts.filter(host => askedBy(host).length > 0)
  const others = hosts.filter(host => !suspects.includes(host))
  const rest = others.length === 0
    ? ''
    : `Kovo's egress gate also blocked ${names(others)}, but no container that failed is known to have asked for ` +
      `${others.length === 1 ? 'it' : 'them'}: look for the cause elsewhere first. `
  if (suspects.length === 0) return `${rest.replace(' also', '')}${listing}`
  return (
    `The boot failed at its ${outcome.stage} stage, and Kovo's egress gate had blocked ${names(suspects)} (latest attempt first), ` +
    `which ${sortedUnique(suspects.flatMap(askedBy)).join(' and ')} asked for. ${suspects.length === 1 ? 'It' : 'One of them'} may be ` +
    `why if the log shows a failed download or call to it; if the log ends with another error, fix that one. ${rest}${listing}`
  )
}

/**
 * Whether a blocked name is a host `buildHosts` can open: a public host name. A lab service or another private name is
 * not reachable from any build, and `_service._proto.<host>` is a lookup for a host's service record, not a host.
 * @param {string} name
 */
const canListForBuild = name => isHostName(name) && isPublicDnsShape(name) && !name.startsWith('_')

/**
 * Why a build failed, from what its gate blocked. No host gets special treatment: any blocked public host is a build
 * network block, fixed by the exact `buildHosts` value in the hint, never by editing the lab file. A block on a faked
 * vendor host is a build-time vendor call, which the install guide says how to avoid; it leads, with the other blocked
 * hosts and their `buildHosts` value beside it.
 * @param {EgressReport} report the build gate's (`stopLabBuild`)
 * @param {{ service: string, log: string, faked: FakedHost[], buildHosts: string[] }} build `service`: the one that
 *   failed; `log`: its build output; `faked`: every host of a vendor the lab fakes (`fakedVendorHosts`); `buildHosts`:
 *   what `.kovo/lab.json` lists already
 * @returns {BuildBlockDiagnosis}
 */
export function diagnoseBuildBlocks(report, { service, log, faked, buildHosts }) {
  const blocked = sortedUnique(report.attempts.filter(b => b.phase === 'build').map(b => b.host))
  const vendorHosts = blocked.filter(h => faked.some(f => f.host === h))
  const hosts = blocked.filter(h => !vendorHosts.includes(h) && canListForBuild(h))
  const listing =
    `set \`"buildHosts": ${JSON.stringify(sortedUnique([...buildHosts, ...hosts]))}\` in .kovo/lab.json (keep its other ` +
    'keys)'
  if (vendorHosts.length > 0) {
    const labels = sortedUnique(faked.filter(f => vendorHosts.includes(f.host)).map(f => f.label))
    const hint =
      `Building ${service} failed after Kovo's build egress gate blocked ${vendorHosts.join(', ')}: the build calls ` +
      `${labels.join(', ')}, which the lab fakes, and the fakes do not run while images build. Avoid that build-time ` +
      'vendor call as the install guide\'s "Faked vendor hosts (transparent mode)" section says (the build-time vendor ' +
      `calls part).${hosts.length === 0 ? '' : ` The gate also blocked ${hosts.join(', ')}: ${listing}.`}` +
      ' Then retry `kovo lab boot --json`.'
    return { kind: 'vendor_blocked', hosts: vendorHosts, hint }
  }
  if (hosts.length === 0) return { kind: 'none' }
  const named = hosts.filter(h => log.includes(h))
  const hint =
    `Building ${service} failed after Kovo's build egress gate blocked ${hosts.join(', ')}` +
    `${named.length === 0 ? '' : ` (the build log names ${named.join(', ')})`}. Image builds reach only the common ` +
    `package registries and the hosts .kovo/lab.json lists: ${listing}, then retry \`kovo lab boot --json\`. If the log ` +
    'tail shows an error that is not a failed download or call, fix that instead.'
  return { kind: 'build_hosts_blocked', hosts, hint }
}

/** Several reports as one, attempts kept in report order. @param {EgressReport[]} reports @returns {EgressReport} */
export function mergeEgressReports(reports) {
  return {
    attempts: reports.flatMap(r => r.attempts),
    askers: reports.flatMap(r => r.askers),
    warnings: reports.flatMap(r => r.warnings),
  }
}
