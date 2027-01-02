// Which services of a lab file lead to which, and which of them a seed can write to. The lab file does not say what a seed fills, and
// Kovo guesses it neither from a name nor from an image. Leaf module: no I/O.
import { labDnsNames } from './lab-compose-policy.mjs'

/** The `depends_on` condition that makes the service waited on a one-shot. */
export const COMPLETED = 'service_completed_successfully'

/**
 * @typedef {Record<string, any>} Services of a normalized compose model
 * @typedef {{ names: string[], waitsFor: (name: string) => string[], surely: Map<string, string[]>, maybe: Map<string, string[]> }} Links
 *   `surely`: the services it waits for, or whose address is in its settings; `maybe`: also those whose name is a mere word there
 */

/** Every name `next` leads to from `from`, without it. @param {string} from @param {(name: string) => string[]} next */
export function reached(from, next) {
  const seen = new Set(next(from))
  // A set visits what is added to it meanwhile.
  for (const name of seen) for (const other of next(name)) seen.add(other)
  seen.delete(from)
  return seen
}

/** What a service is told in its settings, lower case. @param {any} service @returns {string[]} */
const settings = service =>
  [Object.values(service.environment ?? {}), service.command ?? [], service.entrypoint ?? []].flat()
    .map(value => String(value ?? '').toLowerCase())

/** The hosts in the addresses (`<scheme>://<host>`, `<host>:<port>`) among a service's settings. @param {any} service */
export const hostsIn = service =>
  new Set(settings(service).flatMap(text => text.split(/[\s,]+/)).flatMap(word => {
    const port = /^([a-z0-9._-]+):\d+$/.exec(word)
    return port !== null ? [port[1]] : URL.canParse(word) ? [new URL(word).hostname] : []
  }))

/** Everything in a service's settings that could be a host. @param {any} service */
const wordsIn = service => new Set(settings(service).flatMap(text => text.split(/[^a-z0-9._-]+/)))

/** @param {Services} services @returns {Links} */
export function serviceLinks(services) {
  const names = Object.keys(services)
  const dns = new Map(names.map(name => [name, labDnsNames(name, services[name]).map(known => known.dns.toLowerCase())]))
  const waitsFor = (/** @type {string} */ name) => Object.keys(services[name].depends_on ?? {}).filter(other => names.includes(other))
  const named = (/** @type {Set<string>} */ hosts) => names.filter(name => dns.get(name)?.some(known => hosts.has(known)))
  return {
    names, waitsFor,
    surely: new Map(names.map(name => [name, [...waitsFor(name), ...named(hostsIn(services[name]))]])),
    maybe: new Map(names.map(name => [name, [...waitsFor(name), ...named(wordsIn(services[name]))]])),
  }
}

/**
 * The services a seed can write to: each one it waits for or names in its settings, theirs in turn, and one that nothing in the lab
 * file connects to anything. A service that starts after the seed ended is none, and neither is another one-shot.
 * @param {Services} services @param {Links} links @param {Set<string>} oneShots @param {string} seed
 * @returns {{ written: string[], further: (name: string) => string[] }} `further`: what a service surely leads to, without those
 *   that start after the seed
 */
export function writtenBy(services, { names, waitsFor, surely, maybe }, oneShots, seed) {
  const waiting = (/** @type {string} */ name) => names.filter(other => waitsFor(other).includes(name))
  const afterSeed = waiting(seed).filter(name => services[name].depends_on[seed].condition === COMPLETED)
  const late = new Set(afterSeed.flatMap(name => [name, ...reached(name, waiting)]))
  const edges = (/** @type {Map<string, string[]>} */ of) => (/** @type {string} */ name) =>
    (of.get(name) ?? []).filter(other => !late.has(other))
  const reach = reached(seed, edges(maybe))
  const alone = (/** @type {string} */ name) =>
    maybe.get(name)?.length === 0 && !names.some(other => other !== name && maybe.get(other)?.includes(name))
  return {
    written: names.filter(name => !oneShots.has(name) && !late.has(name) && (reach.has(name) || alone(name))),
    further: name => [...reached(name, edges(surely))],
  }
}

/**
 * Whether a service passes what it is given on to another one (an app in front of its database), as far as the lab file shows. A mere
 * word (`POSTGRES_USER: web`) may be a service's name by chance, so it leads nowhere when that service surely leads back.
 * @param {Links} links @param {string} name @param {Set<string>} ignored services that count for nothing here
 */
export const leadsOn = ({ surely, maybe }, name, ignored) =>
  (maybe.get(name) ?? []).some(other =>
    other !== name && !ignored.has(other)
    && (surely.get(name)?.includes(other) || !reached(other, from => surely.get(from) ?? []).has(name)))
