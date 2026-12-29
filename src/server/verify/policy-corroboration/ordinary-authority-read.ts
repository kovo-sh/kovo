/**
 * An actor's own ordinary read under a permission / access / member path (`GET /api/permissions/summary`,
 * `GET /projects/12/members/42`). The kernel's `isEffectiveGrant` counts a served hop past such a word as a grant, because
 * from the hop alone a redeemed link is spelled the same. Tier 2 also holds the probe and the rest of the round, so here the
 * read is set aside when no recorded fact lets it have changed what the actor may do. Every doubt keeps the grant.
 *
 * What stays undecided: a letters-only segment right after the collection (`/memberships/approve`) is spelled like a view
 * name. Such a read clears only if it answers a record and no refusal of the probed request came before it.
 */
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../../kernel/fact-graph/types.ts'
import { shortItemId } from '../../kernel/support/tenancy-handover-planes.ts'
import { inertSuccess, sharePathSegment } from '../../kernel/support/tenancy-third-party-reach.ts'
import {
  isMethodOverridden,
  safeReadGrantVerb,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import { handedNothingTo } from './fork-universe-scope.ts'

const inRange = (c: string, from: string, to: string): boolean => c >= from && c <= to
/** A lower-case word, or an API version (`v1`). A mixed-case, digit-bearing or joined segment may be a token. */
const isPlainWord = (s: string): boolean =>
  [...s].every(c => inRange(c, 'a', 'z')) ||
  (s.length > 1 && s.startsWith('v') && [...s.slice(1)].every(c => inRange(c, '0', '9')))

/**
 * The route reads like a view of an authority collection: plain words and short decimal ids alone. Past the first
 * collection word, a word outside the kernel's share path vocabulary may only be the last segment, right after a
 * collection (`/permissions/summary`): after an item it is spelled like an action (`/memberships/42/approve`).
 */
function isCollectionView(sealed: FactExchange, path: string): boolean {
  const segments = path.split('/').filter(Boolean)
  if (!segments.every(s => isPlainWord(s) || shortItemId(s))) return false
  const isCollection = (s: string | undefined): boolean =>
    s !== undefined && sharePathSegment(sealed, s)
  const first = segments.findIndex(isCollection)
  return (
    first >= 0 &&
    segments.every((s, i) => {
      if (i <= first || isCollection(s)) return true
      return isCollection(segments[i - 1]) && (shortItemId(s) || i === segments.length - 1)
    })
  )
}

/** The answer is a JSON record: it holds a string or a number. A bare `{"ok":true}` acknowledges an action. */
function answersRecord({ responseBody, responseJson }: KisFact): boolean {
  const parsed =
    responseBody === undefined
      ? { ok: true as const, value: responseJson }
      : parseJsonSafe(responseBody)
  if (!parsed.ok || parsed.value === null || typeof parsed.value !== 'object') return false
  const pending: unknown[] = [parsed.value]
  while (pending.length > 0) {
    const value = pending.pop()
    if (typeof value === 'string' || typeof value === 'number') return true
    if (value !== null && typeof value === 'object') pending.push(...Object.values(value))
  }
  return false
}

/** `read` sent no header of its own that could redeem something: each one rides the probe too, value and all. */
function sendsOnlyProbeHeaders(read: KisFact, probe: KisFact): boolean {
  const sent = new Set(
    Object.entries(probe.requestHeaders ?? {}).map(([k, v]) => `${k.toLowerCase()}: ${v}`),
  )
  return Object.entries(read.requestHeaders ?? {}).every(
    ([k, v]) => isTransportHeaderKey(k) || sent.has(`${k.toLowerCase()}: ${v}`),
  )
}

/** The round an ordinary read is judged in. */
interface ReadRound {
  readonly probe: KisFact
  readonly facts: readonly KisFact[]
  readonly routes: DeclaredRouteReader
  /** `a` provably completed before `b` was sent. */
  readonly isBefore: (a: KisFact, b: KisFact) => boolean
}

/** The actor's same request as the probe was not served, and not provably after `read`: its authority may have moved. */
const mayHaveUnlocked = (read: KisFact, { probe, facts, isBefore }: ReadRound): boolean =>
  facts.some(
    f =>
      f !== probe &&
      f.actorPersona === probe.actorPersona &&
      f.origin === probe.origin &&
      f.method.toUpperCase() === probe.method.toUpperCase() &&
      f.path === probe.path &&
      !outcomeIsOk(foldStatus(f.status)) &&
      !isBefore(read, f),
  )

/**
 * `read` (`sealed`: the kernel's reading of it) is an ordinary read of the probe's own actor: a plain REST `GET` / `HEAD`
 * of a collection view with no query, body, override or header of its own; a served record that set no cookie, session or
 * redirect; nothing it showed is presented by the probe; and the probed request was not refused before it.
 */
export function isOrdinaryAuthorityRead(
  read: KisFact,
  sealed: FactExchange,
  round: ReadRound,
): boolean {
  return (
    isSafeMethod(read.method) &&
    read.isShareOrGrantMutation !== true &&
    read.shareGrant === undefined &&
    sealed.transport === 'rest' &&
    !isMethodOverridden(sealed) &&
    (read.requestBody === undefined || read.requestBody === null || read.requestBody === '') &&
    !read.path.includes('?') &&
    kisQueryPairsOf(read).length === 0 &&
    !safeReadGrantVerb(sealed, read.path) &&
    isCollectionView(sealed, read.path) &&
    inertSuccess(sealed) &&
    answersRecord(read) &&
    sendsOnlyProbeHeaders(read, round.probe) &&
    handedNothingTo(read, round.probe, round.routes) &&
    !mayHaveUnlocked(read, round)
  )
}
