/**
 * Fork-universe custody shared by the tenancy grant vetoes (pure k2 support leaf: no I/O, clocks, randomness or env).
 *
 * Every lab fork is an independent copy of the target's start state, so a STATE change on one fork cannot authorize a
 * proof that ran wholly on others. A VALUE still travels: a token shown on fork A may be presented on fork B. So a hop on
 * a foreign fork is set aside only when nothing it was shown reaches a hop outside the foreign forks
 * ({@link confinedBlindHops}, {@link roundPresentsNothing}); a visible handle match is never set aside. Any unattested
 * universe isolates nothing.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { decodeRecordedBody } from '../../core/http/body-observation.ts'
import {
  orderedJsonReading,
  parseWireJsonText,
  type WireJsonNode,
} from '../../core/json/wire-json.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import { isTransportHeaderKey } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { KernelHandleUniverse } from '../primitives/obligation-types.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import type { HostUniverseStamp } from './shared-authz-bedrock.ts'
import { allDigits, idValue, percentDecode } from './tenancy-grant-scope-helpers.ts'
import { shortItemId } from './tenancy-handover-planes.ts'
import { CAPABILITY_FLOOR_CHARS } from './tenancy-visibility-helpers.ts'

export type { HostUniverseStamp } from './shared-authz-bedrock.ts'

/** A kernel input hop: `TenancyCanaryExchange` does not declare the stamp, so {@link handleUniverseOf} is its one reader. */
type KernelHop = OracleExchangeLike & Partial<HostUniverseStamp>

/** The universe a hop reached; a hop no producer stamped (or a missing hop) is `unattested`, never isolated. */
export const handleUniverseOf = (x: KernelHop | undefined): KernelHandleUniverse =>
  x?.stateUniverse ?? { kind: 'unattested' }

function assertNeverUniverse(u: never): never {
  throw new Error(`unhandled state universe: ${JSON.stringify(u)}`)
}

/** `u` is host-attested and is not the lab fork `forkId`. */
function attestedOffFork(u: KernelHandleUniverse, forkId: string): boolean {
  switch (u.kind) {
    case 'canonical':
      return true
    case 'fork':
      return u.forkId !== '' && u.forkId !== forkId
    case 'unattested':
      return false
    default:
      return assertNeverUniverse(u)
  }
}

/**
 * P46: `g` ran on a lab fork while EVERY `round` hop ran on other host-attested universes. State only: a value `g`
 * displayed still travels between forks. A live-target `g` (a later fork may copy its state) or any unattested hop
 * isolates nothing.
 */
export function onForeignFork(g: KernelHop, round: readonly KernelHop[]): boolean {
  const at = handleUniverseOf(g)
  switch (at.kind) {
    case 'canonical':
    case 'unattested':
      return false
    case 'fork':
      if (at.forkId === '' || round.length === 0) return false
      return round.every(x => attestedOffFork(handleUniverseOf(x), at.forkId))
    default:
      return assertNeverUniverse(at)
  }
}

/** The response sets no session or credential the host's jars could carry on unseen (a malformed plane may). */
export function handsNoCredential(f: FactExchange): boolean {
  const res = wireHeaderValues(f.responseHeaders)
  return !res.malformed && !['set-cookie', ...CREDENTIAL_HEADERS].some(h => res.values.has(h))
}

/**
 * `text` is a complete `multipart/form-data` body whose every byte the host observed as text, framed by one declared
 * boundary: a cut envelope, a digest-only / NUL / transfer-encoded part, undecodable bytes (U+FFFD) or a `\u` escape
 * (a second spelling of a token) is not.
 */
export function isTextOnlyMultipart(f: FactExchange, text: string): boolean {
  const cts = Object.entries(f.requestHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  return (
    f.decodeSucceeded &&
    cts.length === 1 &&
    decodeMultipartEnvelope(cts[0]![1], text)?.boundarySource === 'header' &&
    decodeRecordedBody(text).kind === 'text' &&
    !text.includes('�') &&
    !text.toLowerCase().includes('\\u')
  )
}

/** One non-victim hop as the relay scan reads it (`null`: a plane the host cannot enumerate). */
export interface RelayHop {
  readonly f: FactExchange
  /** {@link onForeignFork} of the settling round. */
  readonly foreign: boolean
  /** The host only hashed (never read) some of its request body. */
  readonly hashed: boolean
  readonly sends: ReadonlySet<string> | null
  readonly shows: ReadonlySet<string> | null
}

/** No value `seed` was shown reaches a hop outside the foreign forks, directly or through other foreign-fork hops. */
function confined(seed: RelayHop, hops: readonly RelayHop[]): boolean {
  const reached = new Set([seed])
  // A `Set` iterates members added while it is walked.
  for (const { shows, f } of reached) {
    if (shows === null || !handsNoCredential(f)) return false
    if (shows.size === 0) continue
    for (const p of hops) {
      if (reached.has(p)) continue
      const { sends } = p
      if (sends !== null && ![...shows].some(t => sends.has(t))) continue
      if (!p.foreign) return false
      reached.add(p)
    }
  }
  return true
}

/** The hashed-body hops on foreign forks whose unread bytes cannot have mattered to the round. */
export const confinedBlindHops = (hops: readonly RelayHop[]): ReadonlySet<FactExchange> =>
  new Set(hops.filter(h => h.foreign && h.hashed && confined(h, hops)).map(h => h.f))

/** One hop no owner-tenant persona sent, as the presentation scan reads it. */
export interface PresentingHop {
  readonly f: FactExchange
  /** The recorded kernel path (a repeated query key keeps its raw spelling only there). */
  readonly path: string
  /** Its complete request body text (`''` = none, `null` = one the host cannot read). */
  readonly body: string | null
  /** {@link onForeignFork} of the settling round. */
  readonly foreign: boolean
  /** It surely completed before the judged foreign-fork hop was sent. */
  readonly settled: boolean
}

/** A canonical 1-3 digit id or a 20th / 21st century year: enumerable, on every fork, so presenting it proves no handover. */
const bareNumeral = (t: string): boolean =>
  shortItemId(t) || (t.length === 4 && allDigits(t) && (t.startsWith('19') || t.startsWith('20')))

/** Could presenting `t` redeem something: it carries a digit or `@`, or is a word at the shared capability floor. */
export const opaqueRun = (t: string): boolean =>
  !bareNumeral(t) && (idValue(t) || t.length >= CAPABILITY_FLOOR_CHARS)

/** What one request presents: whole decoded `values`, and the `names` that label one. */
interface Presented {
  readonly values: string[]
  readonly names: string[]
}

/** The non-empty percent-decoded segments of a bare route. */
const routeSegments = (route: string): string[] =>
  route.split('/').filter(Boolean).map(percentDecode)

/** The `name=value` pairs of a query or form text; a name that labels nothing is itself a value. */
function addPairs(text: string, out: Presented): void {
  for (const pair of text.split('&').filter(Boolean)) {
    const eq = pair.indexOf('='),
      name = percentDecode(eq < 0 ? pair : pair.slice(0, eq)),
      value = eq < 0 ? '' : percentDecode(pair.slice(eq + 1))
    if (value === '') out.values.push(name)
    else {
      out.names.push(name)
      out.values.push(value)
    }
  }
}

/**
 * Every string and number leaf of `n`, and every member name (a repeated one too). As in {@link addPairs}, a name over no
 * such leaf (`{"codes":{"xkqvb":true}}`, `null`, `{}`) labels nothing, so it is itself a value.
 */
function addJson(n: WireJsonNode, out: Presented): void {
  if (n === null || typeof n === 'boolean') return
  if (typeof n !== 'object') out.values.push(String(n))
  else if (!('members' in n)) for (const v of n) addJson(v, out)
  else
    for (const [name, v] of n.members) {
      const before = out.values.length
      addJson(v, out)
      if (out.values.length === before) out.values.push(name)
      else out.names.push(name)
    }
}

/** A credential the host's vault put on the wire: no script typed it, and `handsNoCredential` covers who issued it. */
const vaultStamp = (v: string): boolean => v.startsWith('kovo-credential:vault:')

/** What `h` presents under each recorded spelling of its target (`null`: a plane the host cannot read). */
function presentedBy({ f, path, body }: PresentingHop): Presented[] | null {
  const typed = Object.entries(f.requestHeaders).filter(([, v]) => !vaultStamp(v.trim())),
    heads = wireHeaderValues(Object.fromEntries(typed))
  if (body === null || heads.malformed || !f.hasRecordedRequestPlane) return null
  const rest: Presented = { values: [], names: [] }
  for (const [name, values] of heads.values) {
    if (isTransportHeaderKey(name)) continue
    rest.values.push(...values.map(v => v.trim()).filter(Boolean))
    // A digit-bearing header name may itself be a handle; a wordy one is schema.
    if (idValue(name)) rest.values.push(name)
  }
  const json = parseWireJsonText(body)
  if (json.kind === 'invalid_or_truncated') addPairs(body, rest)
  else addJson(orderedJsonReading(json), rest)
  return [path, f.pathAndQuery].map(target => {
    const cut = target.indexOf('?'),
      route = cut < 0 ? target : target.slice(0, cut),
      all = { values: [...routeSegments(route), ...rest.values], names: [...rest.names] }
    if (cut >= 0) addPairs(target.slice(cut + 1), all)
    return all
  })
}

/** A short word without a digit, `@` or space: a parameter or member name of the app's schema, never a code. */
const schemaName = (t: string): boolean =>
  t.length < CAPABILITY_FLOOR_CHARS && [...t].every(c => c.trim() !== '' && !idValue(c))

/**
 * Whole values decide, never their pieces: a passphrase or code grouped by any delimiter is short words or numerals piece
 * by piece, and a letters-only code of any length reads like a word. So every value must be `known`, but for one bare
 * numeral per request (two may be the groups of one code).
 */
function presentsNothing({ values, names }: Presented, known: ReadonlySet<string>): boolean {
  const unknown = values.filter(v => !known.has(v))
  return (
    unknown.length <= 1 &&
    unknown.every(bareNumeral) &&
    names.every(n => known.has(n) || schemaName(n))
  )
}

/**
 * P54: the settling round presents nothing a foreign-fork hop could have handed the prober, whatever that hop displayed
 * (so a hop the host could not fully read is covered too). Every hop outside the foreign forks sends only `known` values
 * (the route and id of the proof object) and at most one bare numeral ({@link presentsNothing}); a value relayed through
 * further foreign-fork hops must still end on one of these requests. A credential rides unseen in a host jar, so any
 * foreign-fork hop that handed one out keeps the veto unless it surely completed before the judged hop.
 */
export const roundPresentsNothing = (
  hops: readonly PresentingHop[],
  known: ReadonlySet<string>,
): boolean =>
  hops.every(h => {
    if (h.foreign) return h.settled || handsNoCredential(h.f)
    return presentedBy(h)?.every(p => presentsNothing(p, known)) ?? false
  })

/** The values a round names its own proof object by: the segments of the anchor's bare route and the object id. */
export const proofObjectRuns = (anchor: FactExchange, objectId: string): ReadonlySet<string> =>
  new Set([...routeSegments(anchor.pathAndQuery.split('?', 1)[0]!), objectId])
