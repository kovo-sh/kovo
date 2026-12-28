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
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { htmlDomTokens } from '../../core/http/html-dom-codec.ts'
import { decodeHtmlWireCharRefs } from '../../core/http/html-wire-codec.ts'
import { ENVELOPE_SLOT_FOLD } from '../../protocol/operation-ir.ts'
import { foldOutcome, writeAccepted } from '../../protocol/wire-outcome.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, ProtocolStateSealExchange } from '../evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  boundedCanonicalJson,
  collectJsonLeavesBounded,
  type JsonLeaf,
  leafVisitor,
  walkJsonBounded,
} from './bounded-json-walk.ts'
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
import { htmlElementSpans, type HtmlElementSpan } from './html-element-spans.ts'
import { principalPlanesOf, sealedResponseJsonReadings } from './principal-planes.ts'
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

/** The preferences under which an accepted write still commits: response forms, counts, an upsert merge, a commit. */
// @syntactic-regex: rfc RFC 7240 §4.2 `return` and the PostgREST `Prefer` tokens — closed set.
const COMMITTED_WRITE_PREFERENCES: ReadonlySet<string> = new Set([
  'return=minimal',
  'return=representation',
  'return=headers-only',
  'count=exact',
  'count=planned',
  'count=estimated',
  'count=none',
  'resolution=merge-duplicates',
  'missing=default',
  'tx=commit',
])

/**
 * Every RFC 7240 preference of one `Prefer` / `Preference-Applied` value leaves the write committed (`recall-ee253ad20c`).
 * Any other one may change what the write does (a rollback, a dry run, deferred processing, a duplicate ignored), so a
 * write under it never provably committed: an unknown or parameterized (`;`) preference is never read as harmless.
 */
const committedWritePreferences = (value: string): boolean =>
  value.split(',').every(p => COMMITTED_WRITE_PREFERENCES.has(p.trim().toLowerCase()))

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
  /** `x` was answered whole and readable. A refused, failed, cut or unparsed answer says nothing of the effect. */
  readonly readable: (x: X) => boolean
  /** The accepted write `w` provably explains that `later` no longer shows the effect (credit polarity). */
  readonly explains: (w: X, later: X) => boolean
}

/** The exchanges the host order proves to lie between two reads of the round. */
export const exchangesBetween = <X>(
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
 * `c60-6da250952a`, `c60-ab01e7c82d`, `c60-0a7e94ea7d`, `c60-b6c7994e25`). `null` when a later readable answer to the
 * same read no longer shows it and no accepted write between the two explains the change. Unlike {@link writeHeld}, a
 * later answer that is not readable says nothing either way (`recall-c631b296e1`).
 */
export function confirmReadbackEffect<X>(
  effect: PersistedEffect<X>,
): ConfirmedReadbackEffect<X> | null {
  const { read, shows, window: w } = effect
  const held = heldToWindowEnd(read, {
    ...w,
    endedBefore: later => exchangesBetween(w, read, later).some(x => w.explains(x, later)),
    holds: later => !w.readable(later) || shows(later),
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
 * RFC 9110 conditional headers and the idempotency key: they say how one write is applied, never which resource it
 * addresses (`recall-7833be7a19`). `Prefer` is one of them only by its value ({@link isPerWriteHeader}).
 */
// @syntactic-regex: rfc RFC 9110 §13.1 preconditions and the `Idempotency-Key` field — closed set.
const PER_WRITE_HEADERS: ReadonlySet<string> = new Set([
  'if-match',
  'if-none-match',
  'if-modified-since',
  'if-unmodified-since',
  'idempotency-key',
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

/** The HTML elements that hold one row of a listing. */
// @syntactic-regex: wire-grammar WHATWG HTML §4.4.8 `li` and §4.9.8 `tr` — closed set
const ROW_ELEMENTS: ReadonlySet<string> = new Set(['li', 'tr'])

/** The id the link `s` of `page` names: an item directly or further below the page's own path (`null`: no item link). */
function linkedItemOf(page: FactExchange, s: HtmlElementSpan): string | null {
  const href = s.name === 'a' ? s.attributes.find(a => a.name === 'href')?.value : undefined
  if (href === undefined) return null
  let url: URL
  try {
    url = new URL(decodeHtmlWireCharRefs(href), new URL(page.pathAndQuery, page.origin))
  } catch {
    return null // an unparseable link names no item
  }
  const [base, at] = [segmentsOf(page), url.pathname.split('/').filter(Boolean)]
  if (url.origin !== page.origin || !isPrefix(base, at)) return null
  return at[base.length] ?? null
}

/** The whole text and elements of a server-rendered `page` (`null`: cut, unbalanced, or it sets its own link base). */
function renderedPage(
  page: FactExchange,
): { readonly text: string; readonly spans: readonly HtmlElementSpan[] } | null {
  const { response } = principalPlanesOf(page)
  if (response.kind !== 'whole') return null
  const spans = htmlElementSpans(response.text)
  if (spans === null || spans.some(s => s.name === 'base')) return null
  return { text: response.text, spans }
}

/**
 * The ids of the rows that show `canary` on a server-rendered `page` (`recall-e53bf073c9`), as its own links spell them
 * ({@link linkedItemOf}). Each occurrence of `canary` must sit in the text or attributes of an item link, or else in the
 * innermost row element, which must nest no other row, whose item links must all name one id, and one of whose item links
 * shows `canary` itself. `null` for a page {@link renderedPage} cannot read, or any occurrence that no row names (a flash
 * message beside the list). A link that shows no `canary`, or an id that another row links too, may be a reference to another
 * record, never the row's own for sure (a pending row that links a related contact, listed on no page the round read).
 */
function linkedRowIdsOf(page: FactExchange, canary: string): readonly string[] | null {
  const rendered = renderedPage(page)
  if (rendered === null || canary === '') return null
  const { text, spans } = rendered
  const isRow = (s: HtmlElementSpan): boolean => ROW_ELEMENTS.has(s.name)
  const holds = (outer: HtmlElementSpan, s: HtmlElementSpan): boolean =>
    s.start >= outer.start && s.end <= outer.end
  const links = spans.flatMap(s => {
    const id = linkedItemOf(page, s)
    return id === null ? [] : [{ s, id, inRow: spans.some(row => isRow(row) && holds(row, s)) }]
  })
  const ids = new Set<string>()
  for (let at = text.indexOf(canary); at >= 0; at = text.indexOf(canary, at + 1)) {
    const around = spans.filter(s => s.start <= at && at + canary.length <= s.end)
    const holder = around.findLast(s => isRow(s) || links.some(l => l.s === s))
    if (holder === undefined) return null
    if (spans.some(s => s !== holder && holds(holder, s) && isRow(s))) return null
    const named = new Set(links.flatMap(l => (holds(holder, l.s) ? [l.id] : [])))
    if (named.size !== 1) return null
    const [id] = [...named] as [string]
    const row = around.findLast(isRow) ?? holder
    if (links.some(l => l.id === id && l.inRow && !holds(row, l.s))) return null
    if (!links.some(l => holds(row, l.s) && text.slice(l.s.start, l.s.end).includes(canary)))
      return null
    ids.add(id)
  }
  return ids.size > 0 ? [...ids] : null
}

/**
 * The own ids of every record that shows `canary` at `key` (`null`: at any key) in `readback`: the innermost object around
 * each such leaf.
 * `null` unless every JSON reading was walked whole, names the same non-empty id set, and gives each of those records
 * exactly one own id (a leaf outside any record, or a record with no id or several, names no row for sure). A
 * server-rendered page names its rows by their links ({@link linkedRowIdsOf}).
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
  // A page has no keys, so only a claim over any key reads one.
  if (json === null) return key === null ? linkedRowIdsOf(readback, canary) : null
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
  const ids = new Set<string>()
  const ownIds = leafVisitor(() => undefined, {
    skipObject: record => {
      const own = ownIdsOf(record)
      for (const id of own) ids.add(id)
      return own.length > 0
    },
  })
  if (!made.every(r => walkJsonBounded(r, ownIds).kind === 'complete')) return null
  const fresh = [...ids].filter(
    id =>
      was.every(r => leafSpellings(r, id)?.size === 0) &&
      now.every(r => leafSpellings(r, id)?.has(id) === true),
  )
  return fresh.length === 1 ? fresh[0]! : null
}

/** The own ids of each outermost record of `root`, and whether a list holds a record beside or above one (`null`: cut). */
function outermostRecords(
  root: unknown,
): { readonly records: readonly (readonly string[])[]; readonly listed: boolean } | null {
  const records: (readonly string[])[] = []
  let listed = Array.isArray(root)
  const walked = walkJsonBounded(
    root,
    leafVisitor(() => undefined, {
      onEntry: (_key, value) => {
        if (Array.isArray(value) && value.some(x => x !== null && typeof x === 'object'))
          listed = true
        return 'descend'
      },
      skipObject: record => {
        const own = ownIdsOf(record)
        if (own.length > 0) records.push(own)
        return own.length > 0
      },
    }),
  )
  return walked.kind === 'complete' ? { records, listed } : null
}

/**
 * The own ids of the sole outermost record of `root` when no list holds a record beside or above it (a list inside the
 * record never counts). `null` for a collection, for several records, for none, or when the walk was cut.
 */
function singletonIds(root: unknown): readonly string[] | null {
  const outer = outermostRecords(root)
  return outer !== null && !outer.listed && outer.records.length === 1 ? outer.records[0]! : null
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

/** The decoded markup and text runs of a server-rendered `page`, and its elements (`null`: {@link renderedPage} reads none). */
function pageTextOf(page: FactExchange): {
  readonly markup: string
  readonly runs: readonly string[]
  readonly spans: readonly HtmlElementSpan[]
} | null {
  const rendered = renderedPage(page)
  if (rendered === null) return null
  const runs = htmlDomTokens(rendered.text).tokens.flatMap(t => {
    if (t.kind === 'text') return [decodeHtmlWireCharRefs(t.raw)]
    return t.kind === 'rawText' ? [decodeHtmlWireCharRefs(t.text)] : []
  })
  return { markup: decodeHtmlWireCharRefs(rendered.text), runs, spans: rendered.spans }
}

/**
 * `w` puts back the text the probe replaced on one server-rendered record (`recall-3991293d0d`): it sends the probe's own
 * operation again, and the page before the probe is the readback with each text the probe sent replaced by the one `w`
 * sends in the same field. Both pages have the same elements and no row element ({@link ROW_ELEMENTS}), so nothing was
 * added or pushed off. Any other text of `w` may be a newer row on a page that shows only the newest one. The readback
 * must show the restored text nowhere, in any letter case: a page with a fixed number of slots whose entries share one text
 * reads the same whether the canary replaced that text or took a slot of its own.
 */
function restoresPageText(
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  before: FactExchange,
): boolean {
  if (!sameResource(w, probe) || !bindEvidence([operationRequirement(probe, w)]).bound) return false
  const [was, now] = [pageTextOf(before), pageTextOf(readback)]
  if (was === null || now === null || !sameResource(before, readback)) return false
  const sameElements =
    was.spans.length === now.spans.length &&
    was.spans.every((s, i) => s.name === now.spans[i]!.name && !ROW_ELEMENTS.has(s.name))
  if (!sameElements || was.runs.length !== now.runs.length) return false
  const swaps = argLeavesOf(w).flatMap(l => {
    const written = String(argLeafAt(probe, l.path)?.value ?? '')
    const restored = String(l.value)
    const isShown = written !== '' && now.runs.some(run => run.includes(written))
    return isShown && restored && written !== restored ? [{ written, restored }] : []
  })
  const markup = now.markup.toLowerCase()
  if (swaps.some(({ restored }) => markup.includes(restored.toLowerCase()))) return false
  const undone = now.runs.map(run =>
    swaps.reduce((text, { written, restored }) => text.replaceAll(written, () => restored), run),
  )
  return (
    undone.every((run, i) => run === was.runs[i]) && now.runs.some((run, i) => run !== was.runs[i])
  )
}

/**
 * `w` may only add a row beside the credited one: a `POST` where the readback lists records, after a probe that was refused
 * or that names no `target`, so its answer names no created row ({@link createdRowId} cannot tell the rows apart then). A
 * readback that was not found lists nothing, so the read `before` the probe says what its address holds
 * (`recall-1f6fa91021`). A server-rendered page may always be a listing when the round names no `target`, unless `w`
 * provably restores its text ({@link restoresPageText}).
 */
function mayAddListedRow(
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  before: FactExchange,
  target: string | null,
): boolean {
  if (w.method !== 'POST' || (target !== null && !isRefusedExchange(probe))) return false
  const gone = outcomeIsNotFound(foldStatus(readback.status)) && sameResource(before, readback)
  const json = jsonReadingsOf(gone ? before : readback)
  if (json !== null) return json.some(r => outermostRecords(r)?.listed !== false)
  return target === null && !restoresPageText(w, readback, probe, before)
}

/**
 * The probe replaced a singleton in place and minted it a new row id (`recall-0fb4689cf4`): a REST `PUT` to the
 * readback's own path and query, where the read before it and the readback each show one unlisted record, the latter `created`.
 * The method alone proves nothing (a `PUT` may add a row to a collection), nor does the shape (a `POST` may add a row
 * to a log that shows its newest one). `created` is absent from `before` ({@link createdRowId}), so the record changed.
 */
function replacedInPlace(
  created: string,
  readback: FactExchange,
  probe: FactExchange,
  before: FactExchange,
): boolean {
  if (probe.transport !== 'rest' || probe.method !== 'PUT') return false
  if (![readback, before].every(r => sameResource(probe, r))) return false
  const [was, now] = [before, readback].map(f => jsonReadingsOf(f)?.map(singletonIds))
  return (
    was?.every(ids => ids !== null) === true && now?.every(ids => ids?.includes(created)) === true
  )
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

/** Every record of `f`'s JSON readings under each of its own ids. */
function recordsById(f: FactExchange): ReadonlyMap<string, readonly Record<string, unknown>[]> {
  const byId = new Map<string, Record<string, unknown>[]>()
  const collect = leafVisitor(() => undefined, {
    skipObject: record => {
      for (const id of ownIdsOf(record)) byId.set(id, [...(byId.get(id) ?? []), record])
      return false
    },
  })
  for (const root of jsonReadingsOf(f) ?? []) walkJsonBounded(root, collect)
  return byId
}

const sameJson = (a: unknown, b: unknown): boolean => {
  const [x, y] = [boundedCanonicalJson(a), boundedCanonicalJson(b)]
  return x.kind === 'ok' && y.kind === 'ok' && x.value === y.value
}

/** An envelope member that states success by itself: `ok` / `success: true`, or an `error` that is `false` or zero. */
const statesSuccess = (key: string, value: unknown): boolean => {
  const slot = ENVELOPE_SLOT_FOLD.get(key.toLowerCase())
  if (slot === 'ok' || slot === 'success') return value === true
  return slot === 'error' && (value === false || value === 0 || value === '0')
}

/**
 * A member of `envelope` that reports no error, so it counts no rows: `error: false`, `errors: []`, or a zero `code`
 * beside a member that {@link statesSuccess}. Alone, a zero `code` may be the failure value (`1` for success). A member
 * that only `echoesRow` data (the `success` column of the row the answer names) states nothing of the write.
 */
const reportsNoError = (
  envelope: Record<string, unknown>,
  key: string,
  value: unknown,
  echoesRow: (key: string, value: unknown) => boolean,
): boolean => {
  const slot = ENVELOPE_SLOT_FOLD.get(key.toLowerCase())
  if (slot === 'errors') return Array.isArray(value) && value.length === 0
  if (slot === 'error') return statesSuccess(key, value)
  if (slot !== 'code' || (value !== 0 && value !== '0')) return false
  return Object.entries(envelope).some(([k, v]) => statesSuccess(k, v) && !echoesRow(k, v))
}

/**
 * The response body of the accepted write `w` may attest that it touched no row: any reading of it is an empty list, or `w`
 * is a `DELETE` whose answer holds a zero, a `false` or an empty list anywhere, whatever its key (`{"deleted":0}`). Only
 * a member the `readback` shows alike on the record of the same own id is that row's own data (`"archived":false` of a
 * returned representation), never a receipt, and only when the answer returns that row whole: `{"id":7,"deleted":false}`
 * may be the receipt of a row that has a `deleted` column. The root object's own {@link reportsNoError} members are none
 * either. A cut body may hold one. An empty or non-JSON body attests nothing, nor does a `204` (RFC 9110 §15.3.5).
 */
function attestsNoRow(w: FactExchange, readback: FactExchange): boolean {
  if (w.status === HTTP_NO_CONTENT) return false
  const sealed = sealedResponseJsonReadings(w)
  if (sealed.kind === 'cut') return true
  if (sealed.readings.some(r => Array.isArray(r) && r.length === 0)) return true
  if (w.method !== 'DELETE') return false
  const shown = recordsById(readback)
  return sealed.readings.some(root => {
    const enclosing: Record<string, unknown>[] = []
    let none = false
    /** The shown records of the innermost answered object's own ids that hold this very member. */
    const rowsShowing = (key: string, value: unknown): readonly Record<string, unknown>[] =>
      ownIdsOf(enclosing.at(-1) ?? {}).flatMap(id =>
        (shown.get(id) ?? []).filter(row => Object.hasOwn(row, key) && sameJson(row[key], value)),
      )
    const echoesRow = (key: string, value: unknown): boolean => rowsShowing(key, value).length > 0
    const isRowData = (key: string, value: unknown): boolean => {
      const answered = enclosing.at(-1) ?? {}
      return rowsShowing(key, value).some(row =>
        Object.keys(row).every(k => Object.hasOwn(answered, k)),
      )
    }
    const walked = walkJsonBounded(
      root,
      leafVisitor(
        value => {
          if (value === 0 || value === '0' || value === false) none = true
        },
        {
          onEntry: (key, value) => {
            if (isRowData(key, value)) return 'skip'
            const envelope = enclosing.at(-1)
            if (
              envelope !== undefined &&
              envelope === root &&
              reportsNoError(envelope, key, value, echoesRow)
            )
              return 'skip'
            if (Array.isArray(value) && value.length === 0) none = true
            return 'descend'
          },
          // Called on entry to every object, so it opens the record that `onObjectEnd` closes.
          skipObject: record => {
            enclosing.push(record)
            return false
          },
          onObjectEnd: () => void enclosing.pop(),
        },
      ),
    )
    return none || walked.kind !== 'complete'
  })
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
  !attestsNoRow(w, readback)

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

/** Every scalar leaf of `f`'s decoded arguments (none when they were not read whole). */
const argLeavesOf = (f: FactExchange): readonly JsonLeaf[] => {
  const leaves = f.decodeSucceeded ? collectJsonLeavesBounded(f.args) : null
  return leaves?.kind === 'ok' ? leaves.value : []
}

/** The scalar `f` sends at the argument path `path`. */
const argLeafAt = (f: FactExchange, path: string): JsonLeaf | undefined =>
  argLeavesOf(f).find(l => l.path === path)

/** The place of a leaf, whatever list position its row holds: a listing may move a row between two reads. */
// @syntactic-regex: wire-grammar the `[0]` list positions of a `JsonLeaf` path.
const placeOf = (l: JsonLeaf): string => l.path.replace(/\[\d+\]/g, '[]')

/**
 * `before` already held the record `row` at every place where the `readback` names it by own id (list positions apart), so
 * the probe changed that record and did not create it. An unread or server-rendered read shows no such place.
 */
const heldRowBefore = (before: FactExchange, readback: FactExchange, row: string): boolean => {
  const placesIn = (root: unknown): ReadonlySet<string> => {
    const leaves = collectJsonLeavesBounded(root)
    const named = leaves.kind === 'ok' ? leaves.value : []
    return new Set(
      named.flatMap(l => (isRecordIdKey(l.key) && String(l.value) === row ? [placeOf(l)] : [])),
    )
  }
  const [was, now] = [before, readback].map(f => jsonReadingsOf(f)?.map(placesIn) ?? [])
  const shown = [...new Set(now!.flatMap(places => [...places]))]
  return (
    shown.length > 0 &&
    was!.length > 0 &&
    was!.every(places => shown.every(place => places.has(place)))
  )
}

/** The cited arms that say which record a later write changed. */
type ShownRowArms = Pick<RecordedRound, 'probe' | 'before' | 'readback'>

/**
 * `w` is an accepted write to the very record the probe wrote and the readback shows as `row`, whatever path reads it back
 * (`recall-3cb592a9af`: `PATCH /users/7` beside `GET /me`): both went to one resource whose path ends in `row`, or whose
 * same operation takes `row` in the same own-id argument. Where the probe may have created the record, `w` may be that
 * create sent again (a redelivery under one event id), which never explains why the record is gone: the read before the
 * probe must hold the record ({@link heldRowBefore}), unless both are a `PATCH` of its own path.
 */
const rewritesShownRow = (
  w: FactExchange,
  { probe, before, readback }: ShownRowArms,
  row: string,
): boolean => {
  if (!acceptedBesideReadback(w, readback, probe) || !sameResource(w, probe)) return false
  const byPath = segmentsOf(probe).at(-1) === row
  const patches = byPath && [w, probe].every(f => f.method === 'PATCH')
  if (!patches && (before === null || !heldRowBefore(before, readback, row))) return false
  if (byPath) return true
  if (!bindEvidence([operationRequirement(probe, w)]).bound) return false
  const named = (f: FactExchange): readonly string[] =>
    argLeavesOf(f).flatMap(l => (isRecordIdKey(l.key) && String(l.value) === row ? [l.path] : []))
  const own = named(probe)
  return named(w).some(path => own.includes(path))
}

/**
 * `row` is the id of an item link on a server-rendered readback, and the page before the probe may have linked it already
 * while the probe never named it: the credited row may then only refer to that older record, whose own row a new one
 * pushed off the page.
 */
const mayBeOlderRecord = ({ probe, before, readback }: ShownRowArms, row: string): boolean => {
  if (before === null || jsonReadingsOf(readback) !== null) return false
  const page = renderedPage(before)
  if (page !== null && page.spans.every(s => linkedItemOf(before, s) !== row)) return false
  return !segmentsOf(probe).includes(row) && argLeavesOf(probe).every(l => String(l.value) !== row)
}

/** `w` cleans up the row `row` the readback shows: it deletes it, or writes it again where the probe changed it. */
const changesShownRow = (w: FactExchange, arms: ShownRowArms, row: string): boolean =>
  (deletesLeakedRow(w, arms.readback, arms.probe, row) && !mayBeOlderRecord(arms, row)) ||
  rewritesShownRow(w, arms, row)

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
 * the create the probe ran, run again, or a `POST` to the item's collection ({@link mayAddListedRow} when no answer names it).
 * A `PUT` that replaced a singleton in place adds none, whatever row id it minted ({@link replacedInPlace}).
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
  const created = probesOperation ? createdRowId(probe, before, readback) : null
  if (created !== null && !replacedInPlace(created, readback, probe, before)) return false
  const target = wireTargetId(targetId, probe, readback)
  if (w.transport === 'rest') {
    const cited = [readback, probe]
    if (!cited.some(c => sameQueryReading(w.pathAndQuery, c.pathAndQuery))) return false
    const [at, base] = [segmentsOf(w), segmentsOf(readback)]
    const item = target === null ? null : itemPathOf(target, readback, probe)
    const mayAdd = mayAddListedRow(w, readback, probe, before, target)
    if (sameBasePath(w.pathAndQuery, readback.pathAndQuery)) {
      if (!cited.some(c => sameResource(w, c)) || mayAdd) return false
      const listsItem = item?.length === base.length + 1 && isPrefix(item, segmentsOf(probe))
      return !(w.method === 'POST' && listsItem)
    }
    if (isPrefix(base, at) && sameResource(w, probe) && !mayAdd) return true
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

/**
 * `w` may have put the object a delete `probe` removed back at `readback`'s own address: an accepted `PUT` / `POST` naming
 * it ({@link writesReadbackTarget}) under no preference that may leave it uncommitted ({@link committedWritePreferences}),
 * whose response counts no zero rows written ({@link countsSomeRow}). A `DELETE` never explains a served object, and a
 * partial update of one shows it lived.
 */
export const recreatesTarget = (
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  before: FactExchange,
): boolean =>
  (w.method === 'PUT' || w.method === 'POST') &&
  commitsWrite(w) &&
  writesReadbackTarget(w, readback, probe, before, null)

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
  const arms = { probe: c.probe.fact, before: c.before.fact, readback: c.read.fact }
  const ends = committedAfter(
    claim,
    x => claim.writesTarget(x) || (row !== null && changesShownRow(x.fact, arms, row)),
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
    (r.leakedRowId !== null && changesShownRow(w, r, r.leakedRowId)))

/** `f` is an action directly below the readback's own path (`/wallets/7/credit` of `/wallets/7`). */
const actsOn = (f: FactExchange, readback: FactExchange): boolean => {
  const [at, base] = [segmentsOf(f), segmentsOf(readback)]
  return at.length === base.length + 1 && isPrefix(base, at)
}

/** The amount a leaf states: a JSON number, or its plain decimal spelling (a form field, a quoted or padded amount). */
const amountOf = ({ value }: JsonLeaf): number | null => {
  if (typeof value === 'number') return value
  // @syntactic-regex: rfc RFC 8259 §6 number without an exponent.
  return typeof value === 'string' && /^-?\d+(?:\.\d+)?$/.test(value.trim()) ? Number(value) : null
}

/** `a` and `b` are one amount, up to the rounding of a decimal balance. */
const sameAmount = (a: number, b: number): boolean =>
  Math.abs(Math.abs(a) - Math.abs(b)) <= 1e-9 * Math.max(1, Math.abs(b))

/** `w` is another accepted action on the readback's object, beside the probe's own. */
const actsBesideProbe = (w: FactExchange, r: RecordedRound): boolean =>
  !replays(w, r.probe) &&
  commitsWrite(w) &&
  [w, r.probe].every(f => f.transport === 'rest' && actsOn(f, r.readback)) &&
  acceptedBesideReadback(w, r.readback, r.probe)

/** The amount `f` states at the argument path `path` (`null`: none there, or its arguments were not read whole). */
const amountAt = (f: FactExchange, path: string): number | null => {
  const leaf = argLeafAt(f, path)
  return leaf === undefined ? null : amountOf(leaf)
}

/**
 * `w`, one of the writes `between` the credited read and a later one, compensates the very amount the value moved by
 * (`recall-b30c5e1e01`, `recall-a3862d6f15`): in one of the `fields` where the probe states its own amount, and in any
 * encoding, all accepted actions `between` on `w`'s path add up to it. The same number in any other field (a limit, a
 * page size) is no amount. An action that states none there, or an unread one among them, explains no move.
 */
export function compensatesMove(
  w: FactExchange,
  between: readonly FactExchange[],
  r: RecordedRound,
  move: number,
  fields: readonly string[],
): boolean {
  if (!Number.isFinite(move) || move === 0 || !actsBesideProbe(w, r)) return false
  const actions = between.filter(x => sameResource(x, w) && actsBesideProbe(x, r))
  return fields.some(path => {
    const own = amountAt(r.probe, path)
    if (own === null) return false
    // An unread amount makes the sum `NaN`, which equals no move.
    const sum = actions.reduce((total, x) => total + (amountAt(x, path) ?? Number.NaN), 0)
    // On the probe's own endpoint the probe's sign moves the value further on, never back.
    return sameAmount(sum, move) && !(sameResource(w, r.probe) && sum * own > 0)
  })
}

/** The numbers `f` states in its arguments, a record's own id apart (`null`: its arguments were not read whole). */
const statedNumbers = (f: FactExchange): readonly JsonLeaf[] | null => {
  const leaves = f.decodeSucceeded ? collectJsonLeavesBounded(f.args) : null
  if (leaves?.kind !== 'ok') return null
  return leaves.value.filter(l => !isRecordIdKey(l.key) && amountOf(l) !== null)
}

/** Every number `f` answers, by {@link placeOf} (`null`: its JSON was not read whole). */
const answeredNumbers = (f: FactExchange): readonly (readonly [string, number])[] | null => {
  const walks = (jsonReadingsOf(f) ?? []).map(collectJsonLeavesBounded)
  if (walks.length === 0) return null
  const numbers: (readonly [string, number])[] = []
  for (const walk of walks) {
    if (walk.kind !== 'ok') return null
    for (const leaf of walk.value) {
      const n = amountOf(leaf)
      if (n !== null) numbers.push([placeOf(leaf), n])
    }
  }
  return numbers
}

/**
 * `move` may be the app taking back what the probe and its repeats added: it is no smaller than what one attempt changed in
 * some number of the readback (or a read is unread). A smaller loss leaves part of the repeated effect in place. A number is
 * compared with every one at its place, in any row: the credited row may have moved in the listing.
 */
const mayUndoAttempts = ({ before, readback }: RecordedRound, move: number): boolean => {
  const was = before === null ? null : answeredNumbers(before)
  const now = answeredNumbers(readback)
  if (was === null || now === null) return true
  return now.some(([place, n]) =>
    was.some(([at, m]) => {
      const added = Math.abs(n - m)
      return at === place && added > 0 && (Math.abs(move) >= added || sameAmount(added, move))
    }),
  )
}

/**
 * {@link compensatesMove} for a probe that states no amount at all, such as a coupon code (`recall-354cb7af94`): no field of
 * it says where an amount goes. So the accepted actions `between` must leave no choice: all of them were read, every number
 * they state sits in one field of `w`'s own endpoint, which is not the probe's, and those numbers add up to the move. A loss
 * of one attempt's worth or more never counts ({@link mayUndoAttempts}): the app voiding one grant or all of them looks the
 * same, and a setting may hold that number by chance.
 */
function solelyStatesMove(
  w: FactExchange,
  between: readonly FactExchange[],
  r: RecordedRound,
  move: number,
): boolean {
  if (!Number.isFinite(move) || move === 0 || !actsBesideProbe(w, r)) return false
  if (sameResource(w, r.probe) || mayUndoAttempts(r, move)) return false
  const [field, ...others] = statedNumbers(w) ?? []
  if (field === undefined || others.length > 0) return false
  let sum = 0
  for (const x of between.filter(b => actsBesideProbe(b, r))) {
    const stated = statedNumbers(x)
    if (stated === null) return false
    const onEndpoint = sameResource(x, w)
    if (stated.length !== (onEndpoint ? 1 : 0)) return false
    // A number in another field than `w`'s makes the sum `NaN`, which equals no move.
    if (onEndpoint) sum += amountAt(x, field.path) ?? Number.NaN
  }
  return sameAmount(sum, move)
}

/**
 * {@link compensatesMove} for a probe whose amount the judge does not know: any number it states may be it. A probe that was
 * read whole and states none is judged by {@link solelyStatesMove}.
 */
export const statesMove = (
  w: FactExchange,
  between: readonly FactExchange[],
  r: RecordedRound,
  move: number,
): boolean =>
  statedNumbers(r.probe)?.length === 0
    ? solelyStatesMove(w, between, r, move)
    : compensatesMove(
        w,
        between,
        r,
        move,
        argLeavesOf(r.probe).map(l => l.path),
      )

/**
 * The sole argument path where a unit-dose `probe` states one unit, a record's own id apart. None when it states no unit,
 * or states one in two fields: nothing on the wire then says which of them is the amount.
 */
export function unitFieldOf(probe: FactExchange): readonly string[] {
  const units = argLeavesOf(probe).filter(
    leaf => !isRecordIdKey(leaf.key) && Math.abs(amountOf(leaf) ?? 0) === 1,
  )
  return units.length === 1 ? units.map(l => l.path) : []
}

/** One accepted attempt of a repeated write, between the reads around it. */
export interface RecordedAttempt {
  readonly before: FactExchange
  readonly probe: FactExchange
  readonly readback: FactExchange
}

/**
 * How many of the rows the `attempts` created ({@link createdRowId}) `later` lacks because a write `between` deleted exactly
 * that row (`recall-259727434d`). Zero when any of them is gone with no such delete: the app dropped that one itself.
 */
export function cleanedUpRows(
  attempts: readonly RecordedAttempt[],
  between: readonly FactExchange[],
  later: FactExchange,
): number {
  const shown = jsonReadingsOf(later)
  if (shown === null) return 0
  const gone = attempts.flatMap(({ probe, before, readback }) => {
    const id = createdRowId(probe, before, readback)
    const isGone = id !== null && shown.every(r => leafSpellings(r, id)?.size === 0)
    return isGone ? [{ id, probe, readback }] : []
  })
  const isDeleted = ({ id, probe, readback }: (typeof gone)[number]): boolean =>
    between.some(
      w => !replays(w, probe) && commitsWrite(w) && deletesLeakedRow(w, readback, probe, id),
    )
  return gone.every(isDeleted) ? gone.length : 0
}
