/**
 * Whether a write's answer is a stored one: a server that keeps answers by `Idempotency-Key`, or a cache in front of it,
 * repeats what it told an earlier caller and runs nothing. Such an answer shows what that caller was told, never what this
 * request reached, so it is no fresh disclosure (`thin-wire-effect.ts`). The headers that say so are shown to the
 * reviewer as recorded (`blindness.ts`). Pure over the sealed facts.
 */
import { isDeepStrictEqual } from 'node:util'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { foldStatus, outcomeIsRedirect } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isScrubPlaceholder } from '../replay/kis-fingerprint.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import { surelyBefore } from './recorded-window.ts'
import { claimReferencedIds, decodedRequestOf } from './wire-facts.ts'

/** The request key a stored answer is kept under (IETF draft-ietf-httpapi-idempotency-key-header, and its `X-` spelling). */
const KEY_HEADERS = ['idempotency-key', 'x-idempotency-key'] as const
/** The answer's own statement that it is a stored one. */
// @syntactic-regex: wire-grammar de-facto HTTP replay / cache status field names
const REPLAY_HEADERS = [
  'idempotency-replayed',
  'x-idempotency-replayed',
  'idempotent-replayed',
  'x-idempotent-replayed',
  'x-served-from-cache',
  'x-cache',
] as const
/** One status says yes: a replay flag's `true`, or a cache's `hit`, whatever follows it (`Hit from edge`). */
const saysStored = (status: string): boolean => {
  const [word] = status.trim().toLowerCase().split(' ')
  return word === 'true' || word === 'hit'
}

export type RecordedHeader = readonly [name: string, value: string]

/** The replay headers of one side of an exchange: a closed list, so no credential header can be among them. */
export const replayHeadersOf = (headers: HeaderBag): readonly RecordedHeader[] =>
  [...KEY_HEADERS, ...REPLAY_HEADERS].flatMap(name => {
    const value = headerCI(headers, name)
    return value === '' ? [] : [[name, value] as const]
  })

/**
 * The response headers a reader is shown: the replay ones, and where a `3xx` sent its caller. A redirect is often the whole
 * answer of a form handler, and its target tells a completed write from a bounce.
 */
export const shownResponseHeadersOf = (
  f: Pick<KisFact, 'status' | 'responseHeaders'>,
): readonly RecordedHeader[] => {
  const location = outcomeIsRedirect(foldStatus(f.status))
    ? headerCI(f.responseHeaders, 'location')
    : ''
  return [
    ...replayHeadersOf(f.responseHeaders),
    ...(location === '' ? [] : [['location', location] as const]),
  ]
}

/** The keys a request sent; a redacted one equals nothing. */
const keysOf = (f: KisFact): readonly string[] =>
  KEY_HEADERS.map(name => headerCI(f.requestHeaders, name)).filter(
    key => key !== '' && !isScrubPlaceholder(key),
  )

/** The answer says it is a stored one; a chain of caches states one status each (`MISS, HIT`). */
const declaresReplay = (f: KisFact): boolean =>
  REPLAY_HEADERS.some(name => headerCI(f.responseHeaders, name).split(',').some(saysStored))

/** `a` and `b` were answered with the same recorded, non-empty body. */
function hasSameBody(a: KisFact, b: KisFact): boolean {
  if (a.responseBinary !== undefined || b.responseBinary !== undefined)
    return isDeepStrictEqual(a.responseBinary, b.responseBinary)
  const [mine, theirs] = [a, b].map(f => f.responseBody ?? JSON.stringify(f.responseJson))
  return mine !== undefined && mine !== '' && mine === theirs
}

/**
 * The write `probe` was answered with the very body another principal's write got before it, and either reuses that
 * write's key or says itself that its answer is a stored one. The prober's own earlier answer does not count: what it
 * leaked then, it leaked to the prober. A write the host cannot place after the probe may be the one replayed; one on a
 * lab fork the probe never ran on cannot.
 */
export function replaysEarlierAnswer(snapshot: KernelInputSnapshotV1, probe: KisFact): boolean {
  const keys = new Set(keysOf(probe))
  const isDeclared = declaresReplay(probe)
  if (keys.size === 0 && !isDeclared) return false
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const isInRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  return snapshot.facts.some(
    f =>
      f !== probe &&
      f.origin === probe.origin &&
      f.actorPersona !== probe.actorPersona &&
      hasSameBody(f, probe) &&
      (isDeclared || keysOf(f).some(key => keys.has(key))) &&
      !decodedRequestOf(f).isReadOperation &&
      !surelyBefore(probe, f, isInRound(probe) && isInRound(f)) &&
      !ranOnForeignFork(f, [probe]),
  )
}
