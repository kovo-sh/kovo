/**
 * Fork-universe custody shared by the tenancy grant vetoes (pure k2 support leaf: no I/O, clocks, randomness or env).
 *
 * Every lab fork is an independent copy of the target's start state, so a STATE change on one fork cannot authorize a
 * proof that ran wholly on others. A VALUE still travels: a token shown on fork A may be presented on fork B. So a hop on
 * a foreign fork is set aside only when nothing it was shown reaches a hop outside the foreign forks
 * ({@link confinedBlindHops}); a visible token match is never set aside. Any unattested universe isolates nothing.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { decodeRecordedBody } from '../../core/http/body-observation.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { KernelHandleUniverse } from '../primitives/obligation-types.ts'
import { wireHeaderValues } from '../wire-leaves.ts'

/**
 * P46: the state universe the host's dispatch ledger attests a hop reached (the live target or one lab fork), or an
 * explicit `unattested`: the hop may have touched any universe, so nothing is isolated (fail closed). Every host producer
 * and the replay hydrator must state it; leaving it out is a compile error.
 */
export interface HostUniverseStamp {
  readonly stateUniverse: KernelHandleUniverse
}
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
