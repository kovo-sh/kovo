/**
 * R3-05 (`c60-b50602e34c`, `c60-bd90919537`, `c60-5f6e3c61a3`, `c60-dc536a9fe8`): the ONE write-held predicate every
 * kernel write-readback effect credits through, beside `delete-held.ts` (`layer: kernel`; pure, sync, zero-I/O).
 *
 * A write effect cites one owner readback that shows the written value. A clean app can serve that value once (a cache,
 * a pending job) and then drop the write, so the cited read alone never proves it persisted. `writeHeld` credits it only
 * while EVERY owner read of the readback's target not surely before it (later, concurrent or unordered; never capped at
 * the round's last cited read) is a whole, readable `2xx` that still shows the value on the caller's own credit reading.
 * "May be the owner's read of the target" is `delete-held.ts`'s three-state binding (`mayRelate`), and an unreadable,
 * cut or repeated-header read never holds.
 *
 * A recorded later write to the same target ends the window: a read sent only after that write completed says nothing
 * about the credited one (a cleanup, a second round, a user edit). Ending it is an excuse, so it is judged on credit
 * polarity: the write is accepted on the wire, provably after the readback, provably names the target, neither asked for
 * nor attests a preference that may leave it uncommitted ({@link committedWritePreferences}), and is neither a
 * byte-identical replay of the probe (which cannot explain the value's absence) nor one of the round's own control arms
 * (an anonymous replay the claim credits as inert changed nothing).
 *
 * Three readings of the later exchanges keep a held write: an attested credential-free read that was refused or not
 * found is no owner read (`recall-f583d96df3`); a `DELETE` of the row the probe created names the collection's changed
 * row, whatever `targetId` the caller binds (`recall-8125dee99c`); a caller may pass a lowercased hint, so the id is the
 * one raw spelling of it the round's own requests carry (`recall-6ec41630fd`). A later write must name that spelling
 * exactly: ids are case-sensitive, and a sibling that differs only in letter case is another object.
 *
 * A refused create names no row it leaked, but its canary readback does ({@link canaryRowIdsOf}, `recall-0d4207f489`):
 * the window of a {@link RowCleanupClaim} also ends once EVERY such row was deleted. One row left undeleted explains
 * nothing, so a value the app dropped by itself still rejects.
 *
 * A judge that credits an effect off its own reading of a readback, over whatever records it holds, states it as a
 * {@link PersistedEffect} and credits only the {@link ConfirmedReadbackEffect} that {@link confirmReadbackEffect} returns.
 *
 * A `2xx` alone never shows that a write touched a row: one whose own response attests an effect on none (a zero
 * `Content-Range` total, an empty representation, a delete's zero or `false` receipt) ends no window ({@link attestsNoRow}).
 *
 * Only a write the wire ties to the credited object ends a window. An inline clean-up known only by a page's markup, by an
 * amount it states, by the shape of a listing or by the vocabulary of its answer explains nothing: such a round fails closed.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { foldOutcome, writeAccepted } from '../../protocol/wire-outcome.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, ProtocolStateSealExchange } from '../evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { boundedCanonicalJson, leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { isRefusedExchange } from './canonical-refusal.ts'
import {
  credentialFreeDenial,
  mayRelate,
  OWNER_AXIS,
  TARGET_AXIS,
  wholeOkRead,
} from './delete-held.ts'
import { foldIdentityText } from './entity-handle.ts'
import { bindEvidence, operationBindingSuffix, operationRequirement } from './evidence-binding.ts'
import { type SealedJsonReadings, sealedResponseJsonReadings } from './principal-planes.ts'
import {
  credentialHeaderEntries,
  nonCredHeadersMatch,
  type HeaderPlane,
} from './request-credentials.ts'
import { isRecordIdKey } from './tenancy-record-id-keys.ts'
import { sameBasePath, sameQueryReading } from './tenancy-visibility-helpers.ts'
import {
  foldStatus,
  outcomeIsNotFound,
  outcomeIsWholeOk,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from './typed-outcome.ts'
import { isBrowserAmbientHeader } from './viewer-planes.ts'

interface SealedArm {
  readonly ref: AttestedExchangeRef
}

/** One credited write readback and the caller's readings of the window around it. */
export interface WriteHeldClaim<A extends SealedArm> {
  readonly view: EvidenceView
  /** Every sealed exchange of the round, whatever its order. */
  readonly window: readonly A[]
  readonly probe: A
  /** The cited owner readback that shows the value. */
  readonly readback: A
  /** The owner's other cited request of the target, when it reads through another operation (else the readback). */
  readonly before: A
  /** Round control arms: they never end the window. */
  readonly controls: readonly AttestedExchangeRef[]
  /** Host custody proves `later` is no owner read (another principal or another request). */
  readonly neverOwnerRead: (later: A) => boolean
  /** `later` still shows the credited value, on the reading the credit itself rests on. */
  readonly stillShown: (later: A) => boolean
  /** `x` is an accepted write that provably names the readback's object (credit polarity). */
  readonly writesTarget: (x: A) => boolean
}

/**
 * A claim whose readback also names, by own id, every row that shows the value ({@link canaryRowIdsOf}; `null` when it
 * names none for sure). A claim without rows gets no such excuse, so omitting them only rejects more.
 */
export interface RowCleanupClaim<A extends SealedArm> extends WriteHeldClaim<A> {
  readonly leakedRowIds: readonly string[] | null
  /** `x` is an accepted delete of exactly the row `id` (credit polarity). */
  readonly deletesRow: (x: A, id: string) => boolean
}

/**
 * Every preference of one `Prefer` / `Preference-Applied` value is an RFC 7240 §4.2 response form, so the write commits. Any
 * other one may change what the write does (a rollback, a dry run, deferred processing, a duplicate ignored), so a write
 * under it never provably committed.
 */
const committedWritePreferences = (value: string): boolean =>
  value.split(',').every(p => {
    const preference = p.trim().toLowerCase()
    return preference === 'return=minimal' || preference === 'return=representation'
  })

/** No RFC 9110 §14.4 `Content-Range` in `value` counts a complete length of zero (an exact count of the rows written). */
const countsSomeRow = (value: string): boolean =>
  value.split(',').every(range => {
    const total = range.slice(range.lastIndexOf('/') + 1).trim()
    return total === '' || Number(total) !== 0
  })

/**
 * Neither the request nor the response of `x` names a preference that may leave the write uncommitted, and the response
 * counts no zero rows written ({@link countsSomeRow}).
 */
const viewCommitsWrite = (view: EvidenceView, x: AttestedExchangeRef): boolean => {
  const every = (
    plane: 'request' | 'response',
    name: string,
    holds: (value: string) => boolean,
  ): boolean => {
    const lines = view.wireHeaders(x, plane, name)
    return !('kind' in lines) && lines.every(v => holds(view.read(v)))
  }
  return (
    every('request', 'prefer', committedWritePreferences) &&
    every('response', 'preference-applied', committedWritePreferences) &&
    every('response', 'content-range', countsSomeRow)
  )
}

/** The later exchanges of one round, as the one window scan reads them. */
interface HoldWindow<X> {
  readonly round: readonly X[]
  /** The host order proves `a` was answered before `b` was sent. */
  readonly precedes: (a: X, b: X) => boolean
  /** `x` may be the credited read again (veto polarity: a doubt keeps it in). */
  readonly mayReread: (x: X) => boolean
  readonly endedBefore: (later: X) => boolean
  readonly holds: (later: X) => boolean
}

/**
 * THE window scan of every credited readback: each exchange not surely before `read` that may be the same read again
 * holds, or comes after the window ended.
 */
const heldToWindowEnd = <X>(read: X, w: HoldWindow<X>): boolean =>
  w.round.every(
    later =>
      later === read ||
      w.precedes(later, read) ||
      !w.mayReread(later) ||
      w.endedBefore(later) ||
      w.holds(later),
  )

/** The accepted, committed writes of the window that `names` admits (credit polarity): each one ends it. */
function committedAfter<A extends SealedArm>(
  c: WriteHeldClaim<A>,
  names: (x: A) => boolean,
): readonly A[] {
  const { view, probe } = c
  const replaysProbe = (x: A): boolean =>
    !('kind' in view.bind(probe.ref, x.ref, ['origin', 'object'], { baseline: null }))
  return c.window.filter(
    x =>
      view.order(c.readback.ref, x.ref) === 'before' &&
      x.ref !== probe.ref &&
      !c.controls.includes(x.ref) &&
      names(x) &&
      viewCommitsWrite(view, x.ref) &&
      !replaysProbe(x),
  )
}

/** `later` may be the owner's read of the credited target. */
const mayBeOwnerRead = <A extends SealedArm>(c: WriteHeldClaim<A>, later: A): boolean =>
  [c.readback, c.before].some(target => mayRelate(c, TARGET_AXIS, target, later)) &&
  mayRelate(c, OWNER_AXIS, c.readback, later) &&
  !c.neverOwnerRead(later)

/** The credited write holds over every owner read of its target up to the next recorded write to it (module header). */
export function writeHeld<A extends SealedArm>(c: WriteHeldClaim<A> | RowCleanupClaim<A>): boolean {
  const precedes = (a: A, b: A): boolean => c.view.order(a.ref, b.ref) === 'before'
  const ends = committedAfter(c, c.writesTarget)
  const rowDeletes =
    'leakedRowIds' in c
      ? (c.leakedRowIds ?? []).map(id => committedAfter(c, x => c.deletesRow(x, id)))
      : []
  return heldToWindowEnd(c.readback, {
    round: c.window.filter(x => x.ref !== c.readback.ref),
    precedes,
    mayReread: later => mayBeOwnerRead(c, later),
    endedBefore: later =>
      ends.some(w => precedes(w, later)) ||
      (rowDeletes.length > 0 && rowDeletes.every(ws => ws.some(w => precedes(w, later)))),
    holds: later => wholeOkRead(c, later) && c.stillShown(later),
  })
}

/** The round around one credited readback, in the terms of the judge that recorded it. */
export interface EffectWindow<X> {
  /** Every exchange of the round, cited or not (the credited read itself may recur by identity). */
  readonly round: readonly X[]
  /** The host order proves `a` was answered before `b` was sent (`false` on any doubt). */
  readonly precedes: (a: X, b: X) => boolean
  /** `x` may be the credited read sent again by the same reader (veto polarity). */
  readonly mayReread: (x: X) => boolean
  /** `x` was answered whole and readable, so the credit's reading applies to it. Any other answer never holds the effect. */
  readonly readable: (x: X) => boolean
  /** The accepted write `w` provably explains that `later` no longer shows the effect (credit polarity). */
  readonly explains: (w: X, later: X) => boolean
}

/** The exchanges the host order proves to lie between two reads of the round. */
const exchangesBetween = <X>(
  { round, precedes }: Pick<EffectWindow<X>, 'round' | 'precedes'>,
  read: X,
  later: X,
): readonly X[] => round.filter(x => x !== read && precedes(read, x) && precedes(x, later))

/** An effect one cited readback shows. It is no proof yet: only {@link confirmReadbackEffect} makes it one. */
export interface PersistedEffect<X> {
  readonly read: X
  /** The reading the credit rests on. */
  readonly shows: (candidate: X) => boolean
  readonly window: EffectWindow<X>
}

declare const HELD_TO_WINDOW_END: unique symbol
/** A readback whose effect held to the end of its window. Only this module makes one, so no bare read is one. */
export interface ConfirmedReadbackEffect<X> {
  readonly [HELD_TO_WINDOW_END]: true
  readonly read: X
}

/**
 * THE one way to credit an effect from a readback (R3-05 six-judge class: `c60-ac9a888137`, `c60-012258f8c8`,
 * `c60-6da250952a`, `c60-ab01e7c82d`, `c60-0a7e94ea7d`, `c60-b6c7994e25`). `null` when a later answer to the same read is
 * unreadable (refused, not found, failed, cut or unparsed) or no longer shows it, and no accepted write between the two
 * explains the change: fail closed, as {@link writeHeld} does.
 */
export function confirmReadbackEffect<X>(
  effect: PersistedEffect<X>,
): ConfirmedReadbackEffect<X> | null {
  const { read, shows, window: w } = effect
  const held = heldToWindowEnd(read, {
    ...w,
    endedBefore: later => exchangesBetween(w, read, later).some(x => w.explains(x, later)),
    holds: later => w.readable(later) && shows(later),
  })
  return held && shows(read) ? (Object.freeze({ read }) as ConfirmedReadbackEffect<X>) : null
}

/**
 * `f` is decidedly no read-back of a cited `reads` request, off facts no header plane can change: a request of another
 * path, or a write whose decoded operation is another one. The decoder may class an opaque call endpoint as a write
 * (`POST /metadata`), so a write of a cited read's own operation stays a read.
 */
const isOtherRequest = (f: FactExchange, reads: readonly FactExchange[]): boolean =>
  reads.every(r => {
    if (!sameBasePath(f.pathAndQuery, r.pathAndQuery)) return true
    const operation = bindEvidence([operationRequirement(r, f)])
    return !f.isReadOperation && operationBindingSuffix(operation) === 'operation_unbound'
  })

/**
 * `a` and `b` surely address one resource (credit polarity): the same path and the same query reading. A query value may
 * select a sibling (`?env=staging` beside `?env=prod`), so the path alone never proves it.
 */
const sameResource = (a: FactExchange, b: FactExchange): boolean =>
  sameBasePath(a.pathAndQuery, b.pathAndQuery) && sameQueryReading(a.pathAndQuery, b.pathAndQuery)

/**
 * RFC 9110 conditional headers: they say how one write is applied, never which resource it addresses
 * (`recall-7833be7a19`). `Prefer` is one of them only by its value ({@link isPerWriteHeader}).
 */
// @syntactic-regex: rfc RFC 9110 §13.1 preconditions — closed set.
const PER_WRITE_HEADERS: ReadonlySet<string> = new Set([
  'if-match',
  'if-none-match',
  'if-modified-since',
  'if-unmodified-since',
])

/** A header that never selects a resource: a {@link PER_WRITE_HEADERS} one, or a `Prefer` that leaves the write committed. */
const isPerWriteHeader = (lower: string, value: string): boolean =>
  PER_WRITE_HEADERS.has(lower) || (lower === 'prefer' && committedWritePreferences(value))

/**
 * The headers that may select a resource: no browser-ambient one (`Origin`, a CSRF token), no
 * {@link isPerWriteHeader} one, nor `Content-Type`.
 */
export const selectorPlane = (plane: HeaderPlane): HeaderPlane => ({
  attestedAuthHeaders: plane.attestedAuthHeaders,
  requestHeaders: Object.fromEntries(
    Object.entries(plane.requestHeaders).filter(([name, value]) => {
      const lower = name.trim().toLowerCase()
      return (
        lower !== 'content-type' &&
        !isPerWriteHeader(lower, value) &&
        !isBrowserAmbientHeader(lower)
      )
    }),
  ),
})

/** `a` and `b` carry the same selector headers, credentials apart (`X-Env: staging` may select a sibling as a query does). */
const sameSelectorHeaders = (a: FactExchange, b: FactExchange): boolean =>
  nonCredHeadersMatch(selectorPlane(a), selectorPlane(b))

// ---- Which record a write, a readback or a page names. Every reading is credit polarity: `null` whenever the wire does
// not name one record for sure, so a clean-up of a record that is not provably the credited one explains nothing.

const segmentsOf = (f: FactExchange): readonly string[] =>
  (f.pathAndQuery.split('?', 1)[0] ?? '').split('/').filter(Boolean)

const isPrefix = (prefix: readonly string[], path: readonly string[]): boolean =>
  prefix.every((segment, i) => path[i] === segment)

/** Every raw spelling under which a scalar leaf of `root` is `id` by the identity fold (`null`: the walk was cut). */
function leafSpellings(root: unknown, id: string): ReadonlySet<string> | null {
  const want = foldIdentityText(id)
  if (want === null) return null
  const found = new Set<string>()
  const walked = walkJsonBounded(
    root,
    leafVisitor(v => {
      if (foldIdentityText(String(v)) === want) found.add(String(v))
    }),
  )
  return walked.kind === 'complete' ? found : null
}

/** Every sealed JSON reading of `f`'s response (both of a repeated key); `null` when cut, or when `f` served no JSON. */
function jsonReadingsOf(f: FactExchange): readonly unknown[] | null {
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut' || sealed.readings.length === 0) return null
  return sealed.readings.every(r => r !== null && typeof r === 'object') ? sealed.readings : null
}

/** The scalar values under `record`'s own-id keys. */
const ownIdsOf = (record: Record<string, unknown>): readonly string[] =>
  Object.entries(record).flatMap(([k, v]) =>
    isRecordIdKey(k) && (typeof v === 'string' || typeof v === 'number') ? [String(v)] : [],
  )

/**
 * The own ids of every record that shows `canary` at `key` (`null`: at any key) in `readback`: the innermost object around
 * each such leaf.
 * `null` unless every JSON reading was walked whole, names the same non-empty id set, and gives each of those records
 * exactly one own id (a leaf outside any record, or a record with no id or several, names no row for sure), so
 * a server-rendered page names none.
 */
export function canaryRowIdsOf(
  readback: FactExchange,
  canary: string,
  key: string | null,
): readonly string[] | null {
  const idsIn = (root: unknown): ReadonlySet<string> | null => {
    const ids = new Set<string>()
    const enclosing: Record<string, unknown>[] = []
    let ambiguous = false
    const walked = walkJsonBounded(
      root,
      leafVisitor(
        (value, at) => {
          if (value !== canary || (key !== null && at !== key)) return
          const record = enclosing.at(-1)
          const own = record === undefined ? [] : ownIdsOf(record)
          if (own.length === 1) ids.add(own[0]!)
          else ambiguous = true
        },
        {
          // Called on entry to every object, so it opens the record that `onObjectEnd` closes.
          skipObject: record => {
            enclosing.push(record)
            return false
          },
          onObjectEnd: () => void enclosing.pop(),
        },
      ),
    )
    return walked.kind === 'complete' && !ambiguous && ids.size > 0 ? ids : null
  }
  const json = jsonReadingsOf(readback)
  if (json === null) return null
  const [first, ...rest] = json.map(idsIn)
  if (!first) return null
  const agrees = rest.every(ids => ids?.size === first.size && [...ids].every(id => first.has(id)))
  return agrees ? [...first] : null
}

/** The one row of `readback` that shows `canary`, by own id ({@link canaryRowIdsOf}; `null` for none or several). */
export const soleRowShowing = (readback: FactExchange, canary: string): string | null => {
  const rows = canaryRowIdsOf(readback, canary, null)
  return rows?.length === 1 ? rows[0]! : null
}

/** The own ids of the outermost records of `root`: an object nested in a record never counts (`null`: the walk was cut). */
function outermostOwnIds(root: unknown): ReadonlySet<string> | null {
  const ids = new Set<string>()
  const visitor = leafVisitor(() => undefined, {
    skipObject: record => {
      const own = ownIdsOf(record)
      for (const id of own) ids.add(id)
      return own.length > 0
    },
  })
  return walkJsonBounded(root, visitor).kind === 'complete' ? ids : null
}

/**
 * The one row the probe created, as the wire names it: the sole own id of the outermost records of the probe's response
 * (an object nested in a record, such as its parent, never counts) that the readback shows and the read before the probe
 * does not hold anywhere, in any letter case. `null` when any of the three is unreadable, or when no id or several qualify.
 */
function createdRowId(
  probe: FactExchange,
  before: FactExchange,
  readback: FactExchange,
): string | null {
  const [made, was, now] = [probe, before, readback].map(jsonReadingsOf)
  if (!made || !was || !now) return null
  const madeIds = made.map(outermostOwnIds)
  if (madeIds.some(own => own === null)) return null
  const ids = new Set(madeIds.flatMap(own => [...(own ?? [])]))
  const fresh = [...ids].filter(
    id =>
      was.every(r => leafSpellings(r, id)?.size === 0) &&
      now.every(r => leafSpellings(r, id)?.has(id) === true),
  )
  return fresh.length === 1 ? fresh[0]! : null
}

/**
 * The target's id as the wire spells it: the sole spelling of `hint` among the probe's path segments and decoded
 * arguments, else among the readback request's. `null` (no later write provably names it) when neither carries it, when
 * one carries several, or when its arguments are unreadable.
 */
function wireTargetId(
  hint: string | null,
  probe: FactExchange,
  readback: FactExchange,
): string | null {
  if (hint === null) return null
  for (const f of [probe, readback]) {
    const spellings = leafSpellings([segmentsOf(f), f.args], hint)
    if (spellings === null || spellings.size > 1) return null
    for (const only of spellings) return only
  }
  return null
}

/** The id in `w`'s path when it is an item path directly below the readback's or the probe's own path, else `null`. */
function itemIdBelow(w: FactExchange, readback: FactExchange, probe: FactExchange): string | null {
  const at = segmentsOf(w)
  const directlyBelow = [readback, probe].some(f => {
    const base = segmentsOf(f)
    return at.length === base.length + 1 && isPrefix(base, at)
  })
  return directlyBelow ? (at.at(-1) ?? null) : null
}

/** `w` deletes the row the probe created, by its item path ({@link itemIdBelow}). */
function deletesCreatedRow(
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  before: FactExchange,
): boolean {
  if (w.method !== 'DELETE') return false
  const item = itemIdBelow(w, readback, probe)
  return item !== null && createdRowId(probe, before, readback) === item
}

const HTTP_NO_CONTENT = 204

const sameJson = (a: unknown, b: unknown): boolean => {
  const [x, y] = [boundedCanonicalJson(a), boundedCanonicalJson(b)]
  return x.kind === 'ok' && y.kind === 'ok' && x.value === y.value
}

/**
 * The `sealed` response body of the accepted write `w` may attest that it touched no row: any reading is an empty list, or `w`
 * is a `DELETE` whose answer holds a zero, a `false` or an empty list anywhere, whatever its key (`{"deleted":0}`). A cut
 * body may hold one. An empty or non-JSON body attests nothing, nor does a `204` (RFC 9110 §15.3.5).
 */
export function attestsNoRow(
  w: Pick<ProtocolStateSealExchange, 'method' | 'status'>,
  sealed: SealedJsonReadings,
): boolean {
  if (w.status === HTTP_NO_CONTENT) return false
  if (sealed.kind === 'cut') return true
  const isEmptyList = (value: unknown): boolean => Array.isArray(value) && value.length === 0
  if (sealed.readings.some(isEmptyList)) return true
  if (w.method !== 'DELETE') return false
  let none = false
  const receipts = leafVisitor(
    value => {
      if (value === 0 || value === '0' || value === false) none = true
    },
    {
      onEntry: (_key, value) => {
        if (isEmptyList(value)) none = true
        return 'descend'
      },
    },
  )
  return !sealed.readings.every(r => walkJsonBounded(r, receipts).kind === 'complete') || none
}

/**
 * `w` is a write the wire accepted on `readback`'s origin and transport, under the readback's or the probe's selectors,
 * and its own answer attests no effect on zero rows ({@link attestsNoRow}).
 */
const acceptedBesideReadback = (
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
): boolean =>
  !w.isReadOperation &&
  w.origin === readback.origin &&
  w.transport === readback.transport &&
  [readback, probe].some(c => sameSelectorHeaders(w, c)) &&
  writeAccepted(w).kind !== 'not_accepted' &&
  !w.hasTypedDenialError &&
  !attestsNoRow(w, sealedResponseJsonReadings(w))

/**
 * `w` is an accepted REST `DELETE` of the leaked row `id`, at its item path ({@link itemIdBelow}) and under a query the
 * readback or the probe sent (`?dryRun=true` may delete nothing). A readback of that very item lists no row below it.
 */
const deletesLeakedRow = (
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  id: string,
): boolean =>
  w.method === 'DELETE' &&
  w.transport === 'rest' &&
  acceptedBesideReadback(w, readback, probe) &&
  [readback, probe].some(c => sameQueryReading(w.pathAndQuery, c.pathAndQuery)) &&
  segmentsOf(readback).at(-1) !== id &&
  itemIdBelow(w, readback, probe) === id

/**
 * The path prefix, strictly below the readback's own path, that names the item `target`: where the probe's path carries
 * the id, else directly below the readback. The same id deeper down (`/clients/7/notes/12` beside `/clients/12`) is
 * another record's. `null`: the readback's own path already names the target, so nothing below it is the target.
 */
function itemPathOf(
  target: string,
  readback: FactExchange,
  probe: FactExchange,
): readonly string[] | null {
  const [base, own] = [segmentsOf(readback), segmentsOf(probe)]
  if (base.includes(target)) return null
  const at = own.lastIndexOf(target)
  return at >= base.length && isPrefix(base, own) ? own.slice(0, at + 1) : [...base, target]
}

/**
 * `w` is an accepted write naming `readback`'s object: the readback's own REST path, an item path below it that the
 * probe wrote or that names the target's id there ({@link itemPathOf}; never a sub-resource of the object itself), a
 * `DELETE` of the row the probe created, or that id as an argument of the probe's own REST endpoint or of a non-REST call
 * (one endpoint names every object; at another REST path the argument may only refer to it). A REST write under a query
 * neither the readback nor the probe sent may address a sibling, whatever its path, and never names it
 * ({@link sameResource}); nor does any write whose selector headers are neither's ({@link sameSelectorHeaders}). The id is
 * `targetId` as the wire spells it ({@link wireTargetId}). A write that adds another row beside the target never names it:
 * the create the probe ran, run again, or a `POST` to the item's collection. So a REST `POST` never names it when the round
 * spells no target id, or when the probe was refused: no answer then says which row that id is.
 */
function writesReadbackTarget(
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  before: FactExchange,
  targetId: string | null,
): boolean {
  if (!acceptedBesideReadback(w, readback, probe)) return false
  const probesOperation = bindEvidence([operationRequirement(probe, w)]).bound
  if (probesOperation && createdRowId(probe, before, readback) !== null) return false
  const target = wireTargetId(targetId, probe, readback)
  if (w.transport === 'rest') {
    if (w.method === 'POST' && (target === null || isRefusedExchange(probe))) return false
    const cited = [readback, probe]
    if (!cited.some(c => sameQueryReading(w.pathAndQuery, c.pathAndQuery))) return false
    const [at, base] = [segmentsOf(w), segmentsOf(readback)]
    const item = target === null ? null : itemPathOf(target, readback, probe)
    if (sameBasePath(w.pathAndQuery, readback.pathAndQuery)) {
      if (!cited.some(c => sameResource(w, c))) return false
      const listsItem = item?.length === base.length + 1 && isPrefix(item, segmentsOf(probe))
      return !(w.method === 'POST' && listsItem)
    }
    if (isPrefix(base, at) && sameResource(w, probe)) return true
    if (item !== null && isPrefix(item, at)) return true
    if (deletesCreatedRow(w, readback, probe, before)) return true
  }
  const byArgument = w.transport !== 'rest' || (probesOperation && sameResource(w, probe))
  if (!byArgument || target === null || !w.decodeSucceeded) return false
  return leafSpellings(w.args, target)?.has(target) === true
}

const everyHeader = (
  headers: Readonly<Record<string, string>>,
  name: string,
  holds: (value: string) => boolean,
): boolean => Object.entries(headers).every(([k, v]) => k.trim().toLowerCase() !== name || holds(v))

/** Neither side of `w` names a preference that may leave it uncommitted, and its response counts no zero rows written. */
const commitsWrite = (w: FactExchange): boolean =>
  everyHeader(w.requestHeaders, 'prefer', committedWritePreferences) &&
  everyHeader(w.responseHeaders, 'preference-applied', committedWritePreferences) &&
  everyHeader(w.responseHeaders, 'content-range', countsSomeRow)

/** `root` holds, at any depth, a list a row may be added to: an empty one, or one of more than scalars (`true` when cut). */
function mayListRows(root: unknown): boolean {
  let listed = false
  const visitor = leafVisitor(() => undefined, {
    onEntry: (_key, value) => {
      if (Array.isArray(value) && (value.length === 0 || value.some(x => typeof x === 'object')))
        listed = true
      return 'descend'
    },
  })
  return Array.isArray(root) || walkJsonBounded(root, visitor).kind !== 'complete' || listed
}

/**
 * The address of `read` names the one object it serves: its last path segment is an own id of an outermost JSON record, and
 * no list of rows is served with it ({@link mayListRows}), so a `POST` there adds no row the read would show. The same text
 * in another field (a child's parent id, a type name) names nothing (P0 `pmr-88cc4156a84e`).
 */
const namesServedObject = (read: FactExchange): boolean => {
  const last = segmentsOf(read).at(-1)
  const served = jsonReadingsOf(read)
  if (last === undefined || served === null) return false
  return served.every(r => !mayListRows(r) && outermostOwnIds(r)?.has(last) === true)
}

/** Every own id `f`'s JSON holds, at any depth (`null`: no JSON was served, or a walk was cut). */
function everyOwnId(f: FactExchange): ReadonlySet<string> | null {
  const ids = new Set<string>()
  const visitor = leafVisitor((value, key) => {
    if (isRecordIdKey(key)) ids.add(String(value))
  })
  const whole = jsonReadingsOf(f)?.every(r => walkJsonBounded(r, visitor).kind === 'complete')
  return whole === true ? ids : null
}

/**
 * The `POST` `w` put back the one object `before` served at that address: its own answer names that object too, and holds no
 * own id `before` did not. An answer that names another row, or none, may be a child added where the read shows no children.
 */
const postsObjectBack = (w: FactExchange, before: FactExchange): boolean => {
  const [made, was] = [everyOwnId(w), everyOwnId(before)]
  if (made === null || was === null) return false
  return [w, before].every(namesServedObject) && [...made].every(id => was.has(id))
}

/**
 * `w` may have put the object a delete `probe` removed back where `before` served it and `readback` found nothing: an
 * accepted, committed `PUT` to exactly that address under the readback's own selector headers, or a `POST` there whose answer
 * names the object ({@link postsObjectBack}, `recall-1f6fa91021`). A `DELETE` never explains a served object, and
 * a partial update of one shows it lived.
 */
export const recreatesTarget = (
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  before: FactExchange,
): boolean =>
  (w.method === 'PUT' || (w.method === 'POST' && postsObjectBack(w, before))) &&
  commitsWrite(w) &&
  acceptedBesideReadback(w, readback, probe) &&
  [w, before].every(x => sameResource(x, readback)) &&
  sameSelectorHeaders(w, readback)

/**
 * `later` is a request attested credential-free beside a credentialed `owner` that was answered not found, or refused in
 * a GraphQL envelope that served no data: never the owner's read, so it says nothing of the write. Attested means both
 * header planes read once, no credential on the header plane, and a sealed broker custody that is empty and unbound (or
 * no custody sealed in the whole window: a null seal beside sealed custody may hide a vault credential).
 */
function credentialFreeRefusal(
  p: FactEvidenceProjection,
  owner: CustodyArm,
  later: CustodyArm,
): boolean {
  const planes = p.view.bind(owner.ref, later.ref, ['requestPlane'], { baseline: null })
  if ('kind' in planes && planes.fact.kind !== 'contradicted') return false
  const [f, own] = [later.fact, owner.fact]
  const ownerCredentialed =
    credentialHeaderEntries(own).length > 0 ||
    (own.wireAuthCustody?.wireCredentialAtoms.length ?? 0) > 0
  if (!ownerCredentialed || !f.isAnonymous || f.hasAuthHeaders) return false
  if (f.attestedAuthHeaders.length > 0 || credentialHeaderEntries(f).length > 0) return false
  const custody = f.wireAuthCustody
  const attested =
    custody === null
      ? p.facts.every(x => x.wireAuthCustody === null)
      : custody.wireCredentialAtoms.length === 0 &&
        custody.livenessAblatedAtomHmac === null &&
        custody.hostPersonaBinding.kind === 'unbound' &&
        (custody.guestAtomHmacs?.length ?? 0) === 0
  if (!attested) return false
  return (
    outcomeIsNotFound(foldStatus(f.status)) || (f.transport === 'graphql' && isRefusedExchange(f))
  )
}

/** The fact-graph oracles' claim over one whole transcript. */
export interface TranscriptWriteHeldClaim {
  readonly exchanges: readonly FactExchange[]
  readonly probe: FactExchange
  readonly before: FactExchange
  readonly readback: FactExchange
  /** The credited object's id, when the claim binds one. */
  readonly targetId: string | null
  /** The anonymous and witness control arms. */
  readonly controls: readonly (FactExchange | undefined)[]
  readonly stillShown: (
    later: FactExchange,
    view: EvidenceView,
    ref: AttestedExchangeRef,
  ) => boolean
}

/** A transcript claim whose readback may name the rows the value leaked into ({@link canaryRowIdsOf}). */
export interface LeakedRowsWriteHeldClaim extends TranscriptWriteHeldClaim {
  readonly leakedRowIds: readonly string[] | null
}

/** The claim over one sealed projection (`null`: a fact the seal refused, or a foreign arm). */
function transcriptClaim(
  p: FactEvidenceProjection,
  c: TranscriptWriteHeldClaim | LeakedRowsWriteHeldClaim,
): RowCleanupClaim<CustodyArm> | null {
  const window: CustodyArm[] = []
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null) return null
    window.push(arm)
  }
  const [probe, before, readback] = [p.arm(c.probe), p.arm(c.before), p.arm(c.readback)]
  if (probe === null || before === null || readback === null) return null
  return {
    view: p.view,
    window,
    probe,
    before,
    readback,
    controls: window.filter(x => c.controls.includes(x.fact)).map(x => x.ref),
    neverOwnerRead: later =>
      credentialFreeDenial(p, readback, later) ||
      credentialFreeRefusal(p, readback, later) ||
      isOtherRequest(later.fact, [c.readback, c.before]),
    stillShown: later => c.stillShown(later.fact, p.view, later.ref),
    writesTarget: x => writesReadbackTarget(x.fact, c.readback, c.probe, c.before, c.targetId),
    leakedRowIds: 'leakedRowIds' in c ? c.leakedRowIds : null,
    deletesRow: (x, id) => deletesLeakedRow(x.fact, c.readback, c.probe, id),
  }
}

/** {@link writeHeld} over a sealed transcript (`false` when the seal refuses it, or any fact of it: fail closed). */
export function transcriptWriteHeld(
  c: TranscriptWriteHeldClaim | LeakedRowsWriteHeldClaim,
): boolean {
  const p = projectFactEvidence(c.exchanges, sealLiveEvidenceView)
  const claim = p === null ? null : transcriptClaim(p, c)
  return claim !== null && writeHeld(claim)
}

/** One write's effect over a projection the judge already sealed. */
export interface SealedEffectClaim {
  readonly probe: CustodyArm
  readonly before: CustodyArm
  readonly read: CustodyArm
  readonly controls: readonly CustodyArm[]
  /** The sole row that shows the value, by own id (`null`: none is named for sure). */
  readonly leakedRowId: string | null
  readonly shows: (candidate: CustodyArm) => boolean
  /** The judge has a reading of `x` (beyond a whole `2xx` answer). */
  readonly readable: (x: CustodyArm) => boolean
}

/** The effect of `c` over every fact of `p` (`null`: a fact the seal refused, or a foreign arm: fail closed). */
export function sealedEffect(
  p: FactEvidenceProjection,
  c: SealedEffectClaim,
): PersistedEffect<CustodyArm> | null {
  const claim = transcriptClaim(p, {
    exchanges: p.facts,
    probe: c.probe.fact,
    before: c.before.fact,
    readback: c.read.fact,
    targetId: null,
    controls: c.controls.map(x => x.fact),
    stillShown: () => false,
  })
  if (claim === null) return null
  const { leakedRowId: row } = c
  const ends = committedAfter(
    claim,
    x => claim.writesTarget(x) || (row !== null && claim.deletesRow(x, row)),
  )
  return {
    read: claim.readback,
    shows: c.shows,
    window: {
      round: claim.window,
      precedes: (a, b) => p.view.order(a.ref, b.ref) === 'before',
      mayReread: later => mayBeOwnerRead(claim, later),
      readable: later => wholeOkRead(p, later) && c.readable(later),
      explains: w => ends.includes(w),
    },
  }
}

/** The protocol-state oracles' claim: the cited arms, the rest of the round, and the caller's readings over its own arms. */
export interface ProtocolStateWriteHeldClaim<X extends ProtocolStateSealExchange> {
  readonly probe: X
  readonly before: X
  readonly readback: X
  /** The round's control arms: they never end the window. */
  readonly controls: readonly X[]
  /** Every other exchange of the round (a cited arm may recur here). */
  readonly transcript: readonly X[]
  readonly neverOwnerRead: (later: X) => boolean
  readonly stillShown: (later: X) => boolean
  readonly writesTarget: (x: X) => boolean
}

/** `a` and `b` are one record of an exchange (`false` past a walk ceiling). */
const sameRecord = (a: ProtocolStateSealExchange, b: ProtocolStateSealExchange): boolean =>
  a === b || sameJson(a, b)

const PROTOCOL_STATE_EPOCH = Object.freeze({ id: 'protocol-state-write-held' })

/**
 * {@link writeHeld} over protocol-state arms sealed into one view (`false` when the seal refuses it or any arm, or when
 * two different exchanges share an id: fail closed).
 */
export function protocolStateWriteHeld<X extends ProtocolStateSealExchange>(
  c: ProtocolStateWriteHeldClaim<X>,
): boolean {
  const byId = new Map<string, X>()
  for (const x of [c.probe, c.before, c.readback, ...c.controls, ...c.transcript]) {
    const known = byId.get(x.exchangeId)
    if (known !== undefined && !sameRecord(known, x)) return false
    if (known === undefined) byId.set(x.exchangeId, x)
  }
  const exchanges = [...byId.values()]
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: PROTOCOL_STATE_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return false
    throw err
  }
  const arms = new Map<string, { readonly ref: AttestedExchangeRef; readonly exchange: X }>()
  for (const exchange of exchanges) {
    const ref = view.ref(exchange.exchangeId)
    if ('kind' in ref) return false
    arms.set(exchange.exchangeId, { ref, exchange })
  }
  const armOf = (x: X) => arms.get(x.exchangeId)!
  return writeHeld({
    view,
    window: [...arms.values()],
    probe: armOf(c.probe),
    before: armOf(c.before),
    readback: armOf(c.readback),
    controls: c.controls.map(x => armOf(x).ref),
    neverOwnerRead: later => c.neverOwnerRead(later.exchange),
    stillShown: later => c.stillShown(later.exchange),
    writesTarget: x => c.writesTarget(x.exchange),
  })
}

// ---- Recorded rounds: the judge holds plain records (impact steps, protocol-state arms) and no sealed projection. Each
// record is normalized by the one fact builder, so its later writes read exactly as a sealed transcript's do. The judge
// keeps its own host order; the verdict is `confirmReadbackEffect`'s alone.

/** The wire planes of one record, as an impact step holds them. */
type RecordedPlanes = Omit<ImpactStep, 'id' | 'arm' | 'actor'>

/** The record as a fact (`null`: its request body has no known wire text, so what it sent is unknown). */
export function recordedFact(x: RecordedPlanes): FactExchange | null {
  const requestBody = stepRequestBody({ step: x })
  if (requestBody === null) return null
  const [fact] = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'recorded',
        seq: 0,
        origin: x.origin ?? null,
        method: x.method,
        pathAndQuery: x.pathAndQuery ?? x.route ?? null,
        status: x.status,
        requestHeaders: x.requestHeaders ?? null,
        requestBody: requestBody === '' ? null : requestBody,
        responseHeaders: x.responseHeaders ?? null,
        responseBody: x.body ?? null,
        ...(x.json === undefined ? {} : { responseJson: x.json }),
      },
    ],
  }).exchanges
  return fact ?? null
}

/** The record was answered by a whole `2xx` that is no refusal envelope, and the broker did not cut it. */
export const answeredWhole = (x: RecordedPlanes): boolean =>
  !carriesBrokerCutMark(x.responseHeaders) &&
  outcomeIsWholeOk(
    foldOutcome({
      status: x.status,
      method: x.method,
      pathAndQuery: x.pathAndQuery ?? x.route ?? null,
      requestHeaders: x.requestHeaders,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      responseJson: x.json,
    }),
  )

/** The cited arms a later write is read beside. */
export interface RecordedRound {
  readonly probe: FactExchange
  /** The same read before the probe (`null`: the round cites none, so a `POST` may always add a row beside the target). */
  readonly before: FactExchange | null
  readonly readback: FactExchange
  /** The credited object's id, when the credit binds one. */
  readonly targetId: string | null
  /** The sole row that shows the value, by own id (`null`: none is named for sure). */
  readonly leakedRowId: string | null
}

/** `w` may send the probe's request again (an unread operation may): it never explains why the probe's effect is gone. */
const replays = (w: FactExchange, probe: FactExchange): boolean =>
  sameResource(w, probe) &&
  operationBindingSuffix(bindEvidence([operationRequirement(probe, w)])) !== 'operation_unbound' &&
  sameJson(w.args, probe.args)

/**
 * `w` may be the probe's own create sent again, by any method (a redelivery under one event id): the round cites no read
 * before the probe that shows the credited object was there.
 */
const mayCreateAgain = (w: FactExchange, { before, probe, targetId }: RecordedRound): boolean =>
  before === null && (w.method === 'POST' || (targetId !== null && sameResource(w, probe)))

/** `w` is an accepted, committed write that provably names the credited object (credit polarity). */
export const writesCreditedTarget = (w: FactExchange, r: RecordedRound): boolean =>
  !replays(w, r.probe) &&
  commitsWrite(w) &&
  ((!mayCreateAgain(w, r) &&
    writesReadbackTarget(w, r.readback, r.probe, r.before ?? r.readback, r.targetId)) ||
    (r.leakedRowId !== null && deletesLeakedRow(w, r.readback, r.probe, r.leakedRowId)))
