/**
 * What the run's own record shows of each persona's authority over time: every same request answered differently across a
 * served write (`AuthorityFlip`). One reader serves both sides of that fact: `state-pollution.ts` asks whether somebody
 * else's write explains what a probe obtained, `authority-gain.ts` whether the probe alone does.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { concreteRequestKeyOf, leadPathTemplateOf } from '../../core/url/lead-operation-key.ts'
import { foldStatus } from '../../protocol/wire-outcome.ts'
import type { RunWireSummary, WireTarget } from '../leads/run-wire-rows.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { isActorlessKisFact } from '../replay/kis-capsule-arms.ts'
import { mayNameSameObject, statusMayHaveLanded } from './wire-facts.ts'

/** One recorded broker row, in broker record order. */
export type AuthorityRow = Pick<
  RunWireSummary,
  | 'id'
  | 'origin'
  | 'method'
  | 'pathAndQuery'
  | 'personaHandle'
  | 'isAnonymous'
  | 'anonymousHeadersKey'
  | 'requestBodyKey'
  | 'status'
  | 'forkId'
  | 'opId'
  | 'target'
  | 'reading'
  | 'issuesCredential'
>

/** One caller's same request answered differently across a served write of the run. */
export interface AuthorityFlip {
  /** `null`: the caller without a credential. */
  readonly persona: string | null
  readonly origin: string
  /** The one universe whose timeline flipped. */
  readonly forkId: string
  readonly path: string
  /** What the flipped request named (an `exact_target` flip speaks for it alone). */
  readonly target: WireTarget
  /**
   * `resource_family`: a refused / `2xx` flip of a safe REST read, a policy line that moved; `exact_target`: a `404 -> 2xx`,
   * any flip of an unsafe method, whose answer also turns on what it sent, or one of a protocol call (`GET /graphql`),
   * whose path is every other call's too.
   */
  readonly reach: 'resource_family' | 'exact_target'
  /** `granted`: refused, then served; `withdrawn`: served, then refused. */
  readonly direction: 'granted' | 'withdrawn'
  /** The answer that withheld the target: a `403`, an anonymous `401`, a clean typed refusal or a hidden target's `404`. */
  readonly refusedExchangeId: string
  readonly servedExchangeId: string
  /** Every served write of the universe between the two answers, in record order: one of them moved the line. */
  readonly writesBetween: readonly string[]
  /** The raw recorded answers, naming no persona. */
  readonly event: string
}

/**
 * The path of a recorded request line without its query. A sealed fact keeps the whole line as its `path` whenever a query
 * name repeats (`kernelPathOf`), so a flip and a fact are compared by this alone.
 */
const queryFreePathOf = (line: string): string => line.split('?', 1)[0] ?? ''

/** The folded path segments of a recorded path (concrete ids as `:id`). */
const foldedSegmentsOf = (path: string): string[] =>
  leadPathTemplateOf(path)
    .split('/')
    .filter(segment => segment !== '')

/** The collection a folded path lists, or whose item it names; `''` at the origin root, which is no collection. */
const collectionOf = (segments: readonly string[]): string =>
  (segments.at(-1) === ':id' ? segments.slice(0, -1) : segments).join('/')

/** `path` is on the flipped path's resource family: the same collection, or nested under the flipped path. */
export function inFlippedFamily(flipped: string, path: string): boolean {
  const [from, to] = [foldedSegmentsOf(flipped), foldedSegmentsOf(path)]
  const collection = collectionOf(from)
  if (collection !== '' && collection === collectionOf(to)) return true
  // Everything is nested under the origin root, so a flip of `/` itself speaks for `/` alone.
  if (from.length === 0) return to.length === 0
  return from.length <= to.length && from.every((seg, i) => seg === to[i])
}

/**
 * A persona's authority over one resource family provably changed when its same request was answered `403` and `2xx`
 * (either order) with a served write of the run between the two (`concreteRequestKeyOf`: two calls of one `/rpc`
 * endpoint are two requests). A persona's `401` is a lapsed session, never a policy line (RFC 9110 §15.5.2), so it neither
 * opens nor closes a flip. A caller without a credential has no session to lapse, so its `401 -> 2xx` across a write is the
 * gate itself being lifted, unless the served answer is that of a sign-in, which turns on the credentials sent. That
 * caller's requests are the same only with the same `anonymousHeadersKey`: a forged header may have opened the gate, not
 * the write. Nor is a REST write of another body the same request (`requestBodyKey`), whoever sent it; a body that cannot be
 * read may be any, so it is compared with every one (fail closed). A `404` may hide an object (RFC 9110 §15.5.5) or predate
 * it, so `404 -> 2xx` across a write speaks only for
 * that persona on that target; `2xx -> 404` is an ordinary delete. A flip of an unsafe method speaks for its own target
 * alone too: one refused `POST` says nothing of the reads beside it, nor one protocol call of the others on its endpoint.
 *
 * Each universe has its own timeline, so one lab fork's write never explains another's answer. A fork is a copy of the
 * live target, so its timeline opens with what the live target saw before the fork's first exchange; nothing the live
 * target does later can reach it. A row of no attested universe may belong to any, so it joins every timeline (fail
 * closed). Within one universe a write counts whatever origin served it: the origins share one state plane.
 */
export function authorityFlipsOf(rows: readonly AuthorityRow[]): readonly AuthorityFlip[] {
  const live = new AuthorityTimeline(CANONICAL_UNIVERSE, new Map(), [], [])
  const timelines = new Map([[CANONICAL_UNIVERSE, live]])
  for (const row of rows) {
    if (row.forkId === null) {
      for (const timeline of timelines.values()) timeline.observe(row)
      continue
    }
    let timeline = timelines.get(row.forkId)
    if (timeline === undefined) {
      timeline = live.copyFor(row.forkId)
      timelines.set(row.forkId, timeline)
    }
    timeline.observe(row)
  }
  return [...timelines.values()].flatMap(t => t.flips)
}

/**
 * What a recorded answer says about a persona's authority over the target (the `authorityFlipsOf` rules). `served`: it holds
 * data; `served_unread`: a `2xx` Kovo does not have whole, so its content is unknown; `served_no_data`: a protocol `2xx`
 * that carries no data for its call (GraphQL `errors[]`); `refused`: a `403`, or a clean typed refusal inside a `2xx`,
 * which speaks only for the document it answered.
 */
export type AuthorityAnswer =
  | 'served'
  | 'served_unread'
  | 'served_no_data'
  | 'refused'
  | 'anonymous_401'
  | 'missing'

/** `null`: the answer says nothing of the persona's authority, so it opens and closes no flip. */
function authorityAnswerOf(row: AuthorityRow): AuthorityAnswer | null {
  const { reading } = row
  switch (reading) {
    case 'served':
      return 'served'
    case 'served_unread':
      return 'served_unread'
    case 'unanswered':
      return 'served_no_data'
    case 'refused_document':
      return 'refused'
    case 'refused':
    case 'login':
    case 'other':
      return statusAnswerOf(row)
    default:
      return assertNever(reading, 'WireReading')
  }
}

/** The answer of a row whose status alone speaks. */
function statusAnswerOf({ status, isAnonymous }: AuthorityRow): AuthorityAnswer | null {
  const outcome = foldStatus(status)
  switch (outcome.kind) {
    case 'ok':
      // The decoder reads every `2xx` more closely than this; one it did not would be a serve of unknown content.
      return 'served_unread'
    case 'forbidden':
      return 'refused'
    case 'unauthenticated':
      // An account's `401` is a lapsed session, not a policy line.
      return isAnonymous ? 'anonymous_401' : null
    case 'not_found':
      // A `410` says the object was there and is gone: a delete, never a hidden object.
      return outcome.gone ? null : 'missing'
    case 'redirect':
      // Sent elsewhere, to sign in or to another address: the target itself was neither served nor refused.
      return null
    case 'throttled':
      // Too many requests: the answer turns on the rate, not on who asked.
      return null
    case 'error':
      // The server failed before it could say who may read.
      return null
    case 'refused':
      // The request was malformed or clashed with the state (`400`, `409`, `412`, `422`), whoever sent it.
      return null
    case 'ambiguous':
      // A status with no agreed meaning for access.
      return null
    default:
      return assertNever(outcome, 'TypedOutcome')
  }
}

/**
 * The application let the request through, whatever it then answered. An answer cut off or with only errors counts: a flip
 * is first a doubt about somebody else's write (`state-pollution.ts`). Who credits access reads the row (`authority-gain.ts`).
 */
function isLetThrough(answer: AuthorityAnswer): boolean {
  switch (answer) {
    case 'served':
    case 'served_unread':
    case 'served_no_data':
      return true
    case 'refused':
    case 'anonymous_401':
    case 'missing':
      return false
    default:
      return assertNever(answer, 'AuthorityAnswer')
  }
}

interface PriorAnswer {
  readonly id: string
  readonly answer: AuthorityAnswer
  /** The raw status, as the flip's event shows it. */
  readonly shown: string
  /** How many served writes the timeline held by then, this request's own included. */
  readonly writes: number
}

/** The answers one request was given, told apart by the body it sent. */
interface RequestAnswers {
  /** The last answer to each body ({@link sentBodyOf}). */
  readonly exact: Map<string, PriorAnswer>
  /** Every answer to a body that cannot be read: each may have been to any body. */
  readonly unreadable: PriorAnswer[]
}
const noAnswers = (): RequestAnswers => ({ exact: new Map(), unreadable: [] })

/** The earlier answers that may have been to the very body `row` sent. */
function answersToBodyOf({ exact, unreadable }: RequestAnswers, row: AuthorityRow): PriorAnswer[] {
  if (row.requestBodyKey.kind === 'unreadable') return [...exact.values(), ...unreadable]
  const same = exact.get(sentBodyOf(row))
  return same === undefined ? [...unreadable] : [same, ...unreadable]
}

/** What a request sent, equal only for the same body: one that cannot be read equals its own exchange alone. */
function sentBodyOf({ id, requestBodyKey: key }: AuthorityRow): string {
  switch (key.kind) {
    case 'none':
      return 'none'
    case 'exact':
      return `exact:${key.digest}`
    case 'unreadable':
      return `unreadable:${id}`
    default:
      return assertNever(key, 'WireRequestBodyKey')
  }
}

/** One universe's answers so far: each caller's last answer per request, document and body, and the served writes up to it. */
class AuthorityTimeline {
  readonly flips: AuthorityFlip[]
  private readonly forkId: string
  private readonly last: Map<string, RequestAnswers>
  /** The served writes so far, by id, in record order. */
  private readonly writes: string[]

  constructor(
    forkId: string,
    last: ReadonlyMap<string, RequestAnswers>,
    writes: readonly string[],
    flips: readonly AuthorityFlip[],
  ) {
    this.forkId = forkId
    this.last = new Map(
      [...last].map(([scope, { exact, unreadable }]) => [
        scope,
        { exact: new Map(exact), unreadable: [...unreadable] },
      ]),
    )
    this.writes = [...writes]
    this.flips = flips.map(flip => ({ ...flip, forkId }))
  }

  copyFor(forkId: string): AuthorityTimeline {
    return new AuthorityTimeline(forkId, this.last, this.writes, this.flips)
  }

  observe(row: AuthorityRow): void {
    const { id, origin, method, pathAndQuery, personaHandle, status, opId, reading } = row
    const persona = row.isAnonymous ? null : personaHandle
    const { objectKey, document } = row.target
    const answer = authorityAnswerOf(row)
    const inBand = reading === 'refused_document'
    const shown = inBand ? `${status} with a typed refusal` : `${status}`
    const writesBefore = this.writes.length
    // An answer is stored with its own write counted, so no request is ever its own intervening write.
    if (statusMayHaveLanded(status) && !isSafeMethod(method)) this.writes.push(id)
    if (answer === null) return
    const isGranted = isLetThrough(answer)
    // Of a caller recorded under no handle, only the lifted `401` gate is read.
    if (!personaHandle && answer !== 'anonymous_401' && !isGranted) return
    const concrete = concreteRequestKeyOf({
      personaHandle: persona ?? '',
      origin,
      method,
      pathAndQuery,
      opId,
      objectKey,
    })
    const request = JSON.stringify([concrete, row.anonymousHeadersKey])
    const asked = JSON.stringify([request, document])
    // An in-band refusal speaks for the document it answered alone; a status speaks for the whole request.
    const scopes = inBand ? [asked] : [request, asked]
    const priors = scopes.flatMap(scope =>
      answersToBodyOf(this.last.get(scope) ?? noAnswers(), row).filter(
        prior => writesBefore > prior.writes,
      ),
    )
    const given: PriorAnswer = { id, answer, shown, writes: this.writes.length }
    for (const scope of scopes) {
      const answers = this.last.get(scope) ?? noAnswers()
      if (row.requestBodyKey.kind === 'unreadable') answers.unreadable.push(given)
      else answers.exact.set(sentBodyOf(row), given)
      this.last.set(scope, answers)
    }
    const isSignIn = row.issuesCredential && !isSafeMethod(method)
    const lineMoved = priors.find(
      prior =>
        (prior.answer === 'refused' && isGranted) ||
        (prior.answer === 'anonymous_401' && isGranted && !isSignIn) ||
        (isLetThrough(prior.answer) && answer === 'refused'),
    )
    const moved = lineMoved ?? priors.find(prior => prior.answer === 'missing' && isGranted)
    if (moved === undefined) return
    const path = queryFreePathOf(pathAndQuery)
    const event =
      `${method.toUpperCase()} ${path} answered ${persona === null ? 'an anonymous caller' : 'one persona'} ${moved.shown}, then ${shown}, ` +
      'across a served write'
    const isRestRead = isSafeMethod(method) && opId === ''
    const reach = lineMoved && isRestRead ? 'resource_family' : 'exact_target'
    const { forkId } = this
    const { target } = row
    const writesBetween = this.writes.slice(moved.writes, writesBefore)
    this.flips.push({
      ...{ persona, origin, forkId, path, target, reach, writesBetween, event },
      direction: isGranted ? 'granted' : 'withdrawn',
      refusedExchangeId: isGranted ? moved.id : id,
      servedExchangeId: isGranted ? id : moved.id,
    })
  }
}

/** `fact` was sent by the flipped caller; a capsule that records no sender names nobody. */
const isSentBy = (persona: string | null, fact: KisFact): boolean =>
  persona === null
    ? !isActorlessKisFact(fact) &&
      (fact.isAnonymous === true || isUnauthenticatedPersonaId(fact.actorPersona))
    : fact.actorPersona === persona

/**
 * The first run flip that reaches one of the capsule's `facts`: the same persona on the same origin, on the flipped
 * resource family or the exact target (on a multiplexed endpoint, the same call on what may be the same object:
 * `targetOf`, `undefined` for an exchange the run never recorded, whose path alone speaks). Another persona, or an
 * unrelated route of the same one, is out of reach.
 */
export const flipReaching = (
  flips: readonly AuthorityFlip[],
  facts: readonly KisFact[],
  targetOf: (fact: KisFact) => WireTarget | undefined,
): AuthorityFlip | undefined => {
  const onTarget = (flip: AuthorityFlip, f: KisFact): boolean => {
    const target = targetOf(f)
    return (
      queryFreePathOf(f.path) === flip.path &&
      (target === undefined || mayNameSameObject(flip.target, target))
    )
  }
  return flips.find(flip =>
    facts.some(
      f =>
        isSentBy(flip.persona, f) &&
        f.origin === flip.origin &&
        (flip.reach === 'exact_target' ? onTarget(flip, f) : inFlippedFamily(flip.path, f.path)),
    ),
  )
}

/** What the run's authority flips say about one capsule. */
export type AuthorityFlipReach =
  /** `flip`: the first that reaches it. `causedBy`: the writes that bear on it, behind every flip that reaches it. */
  | {
      readonly kind: 'flipped'
      readonly flip: AuthorityFlip
      readonly causedBy: readonly string[]
    }
  /** Only a reading blind to universes finds a flip: the capsule's own universe saw none. */
  | { readonly kind: 'other_universe' }
  | { readonly kind: 'none' }

/** The run's answered exchanges in record order, and every flip among them. */
export interface AuthorityRecord {
  readonly rows: readonly AuthorityRow[]
  readonly flips: readonly AuthorityFlip[]
}

export const authorityRecordOf = (rows: readonly AuthorityRow[]): AuthorityRecord => ({
  rows,
  flips: authorityFlipsOf(rows),
})

/** The same question whoever asks it: the concrete request, and on a GraphQL endpoint its exact document. */
export const askedKeyOf = (row: AuthorityRow): string =>
  JSON.stringify([
    concreteRequestKeyOf({
      ...{ personaHandle: '', origin: row.origin, method: row.method },
      ...{ pathAndQuery: row.pathAndQuery, opId: row.opId, objectKey: row.target.objectKey },
    }),
    row.target.document,
  ])

export type AuthorityFlipReader = (facts: readonly KisFact[]) => AuthorityFlipReach

/**
 * Reads the run's flips for the `facts` a capsule rests on. When they all ran against ONE attested universe, only that
 * universe's flips count. Facts of several universes compare answers of different states, and an unattested one may be of
 * any, so those take every universe's flips and the run read as one timeline (fail closed).
 *
 * A flip bears on the `facts` (the probe first) only when one of the writes behind it may have come before one of them and
 * is not the probe's own request, tried now or earlier: what the probe itself moved, or what moved after every answer the
 * capsule rests on, explains none of them. A fact the run never recorded has no place, so every flip bears on it.
 */
export function authorityFlipReader(
  rows: readonly AuthorityRow[],
  flips: readonly AuthorityFlip[] = authorityFlipsOf(rows),
): AuthorityFlipReader {
  const placeOf = new Map(rows.map((r, i) => [r.id, i]))
  const rowOf = new Map(rows.map(r => [r.id, r]))
  const targetOf = (f: KisFact): WireTarget | undefined => rowOf.get(f.exchangeId)?.target
  const pooled = [...authorityFlipsOf(rows.map(r => ({ ...r, forkId: null }))), ...flips]
  // Read lazily: only the writes of the probe's own sender are ever compared.
  const requestOf = (r: AuthorityRow): string =>
    JSON.stringify([
      concreteRequestKeyOf({
        ...{ personaHandle: r.personaHandle ?? '', origin: r.origin, method: r.method },
        ...{ pathAndQuery: r.pathAndQuery, opId: r.opId, objectKey: r.target.objectKey },
      }),
      sentBodyOf(r),
    ])
  const bearsOn = (facts: readonly KisFact[]): ((writeId: string) => boolean) => {
    const last = facts.reduce(
      (latest, f) => Math.max(latest, placeOf.get(f.exchangeId) ?? Infinity),
      -Infinity,
    )
    const [probe] = facts
    const probed = probe === undefined ? undefined : rowOf.get(probe.exchangeId)
    const tried = probed === undefined ? null : requestOf(probed)
    const isOwnTry = (id: string): boolean => {
      const row = rowOf.get(id)
      return (
        row !== undefined &&
        !isSafeMethod(row.method) &&
        row.personaHandle === probed?.personaHandle &&
        requestOf(row) === tried
      )
    }
    return id => (placeOf.get(id) ?? 0) <= last && !isOwnTry(id)
  }
  return facts => {
    const isBearing = bearsOn(facts)
    const bears = ({ writesBetween }: AuthorityFlip): boolean => writesBetween.some(isBearing)
    const universes = new Set(facts.map(f => rowOf.get(f.exchangeId)?.forkId ?? null))
    const [universe = null] = universes
    const isolated = universes.size === 1 && universe !== null
    // Reach is asked first: it compares the persona before anything else, and most flips are another's.
    const applies = (flip: AuthorityFlip): boolean =>
      flipReaching([flip], facts, targetOf) !== undefined && bears(flip)
    const reaching = isolated
      ? flips.filter(flip => flip.forkId === universe && applies(flip))
      : pooled.filter(applies)
    const [flip] = reaching
    if (flip !== undefined) {
      const causedBy = new Set(reaching.flatMap(f => f.writesBetween.filter(isBearing)))
      return { kind: 'flipped', flip, causedBy: [...causedBy] }
    }
    return isolated && pooled.some(applies) ? { kind: 'other_universe' } : { kind: 'none' }
  }
}
