/**
 * BH61: economic_conservation readback object binding. A refund amount or a conserving benign control counts only when
 * the host readbacks the equation reads (paidAmount, baseline / final balances) observe the concrete object the action
 * addresses: the readback reads the action's exact REST target on every sealed request plane (`restReadbackOnTarget`,
 * c60-96d53360f6 G4: never a route family) or cites one of its concrete entity ids, AND the readback's path is the
 * action's object path (the entity arm alone binds any echoed id). A missing host entry fails closed.
 *
 * C60-BATCH-6-ECON-CONSERVATION: host order and request bodies are read only through a sealed `EvidenceView`
 * (`transcript-host-view.ts`, legacy host-window custody): never raw `seq` / `requestJson`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'
import { routeFamily } from '../../oracle-invariants.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import { sameImpactTarget, type BindingStep } from '../invariants/impact-step-binding.ts'
import { isVolatileTransportHeader } from './request-credentials.ts'
import { entryPairPlanes, sameTargetExceptValue } from './evidence-binding.ts'
import { hostBefore, reqPlane, sealHost } from './transcript-host-view.ts'

type Entry = HydratableEntry
interface Ref {
  readonly id: string
}
interface RefundReadbacks {
  readonly baseRec?: Ref | undefined
  readonly finRec?: Ref | undefined
  readonly idx: { readonly entriesById: ReadonlyMap<string, Entry> }
}

/** Sum of a readback balance map; `null` when empty or any value is non-finite. */
export const sumBalance = (m: Readonly<Record<string, number>> | undefined): number | null => {
  const v = m ? Object.values(m) : []
  return v.length > 0 && v.every(Number.isFinite) ? v.reduce((a, b) => a + b, 0) : null
}

/**
 * Every exchange of any method or status from the earliest to the latest of `span` (an untimed one counts) is a
 * readback, an action every readback binds just as well, or a readback's exact read: a scope switched by server-side
 * state (a session store, a cookie jar the transcript does not record) between the reads never rides an identical
 * request.
 */
function windowBound(rbs: readonly Entry[], span: readonly Entry[], all: Iterable<Entry>): boolean {
  const es = [...all],
    strictlyBefore = orderOf([...es, ...span])
  return es.every(
    e =>
      span.every(m => strictlyBefore(e, m)) ||
      span.every(m => strictlyBefore(m, e)) ||
      rbs.every(rb => readsActionObject(rb, e, () => true)) ||
      rbs.some(rb => e === rb || ctlRead(e, rb)),
  )
}
const readbacksOf = (c: RefundReadbacks): readonly Entry[] | null => {
  const refs = [c.baseRec, c.finRec].filter(r => r !== undefined)
  const rbs = refs.map(r => c.idx.entriesById.get(r.id)).filter(r => r !== undefined)
  return rbs.length > 0 && rbs.length === refs.length ? rbs : null
}

/**
 * over_refund readbacks observe one object in one scope: each has a host entry, the baseline is the final readback's
 * exact read (`ctlRead`: request, actor, scope headers), and the window between them is bound (`windowBound`). The
 * paid amount, the baseline refund total and the final refund total all come from these reads, so a baseline of
 * another store, account or session never pairs with a final read of this one. None, or a missing entry, fails closed.
 */
export function rbPair(c: RefundReadbacks): boolean {
  const rbs = readbacksOf(c)
  return (
    rbs !== null &&
    rbs.every(rb => ctlRead(rb, rbs[rbs.length - 1])) &&
    windowBound(rbs, rbs, c.idx.entriesById.values())
  )
}

/**
 * over_refund: refund `action` counts `amount` (its echoed refund) only when every present readback (baseline and
 * final, the records paidAmount and the refund totals come from) reads the concrete object the action addresses, the
 * action's body carries no number but `amount` itself, once (a numeric id may select another payment or order, even
 * one equal to the amount), and the
 * window from the earliest to the latest of them and the refund is bound (`windowBound`). A refund on another order
 * never sums against this order's paid amount; no readback, or a readback without a host entry, fails closed
 * (`undefined`).
 */
export function refundOn(
  c: RefundReadbacks,
  action: Ref,
  amount: number | undefined,
): number | undefined {
  const target = c.idx.entriesById.get(action.id),
    rbs = readbacksOf(c)
  return target !== undefined &&
    amount !== undefined &&
    rbs !== null &&
    atMostOneNumber(target) &&
    rbs.every(rb => readsActionObject(rb, target, v => v === amount)) &&
    windowBound(rbs, [...rbs, target], c.idx.entriesById.values())
    ? amount
    : undefined
}

/**
 * The decoded request body through the sealed view (`reqPlane`: raw wire text first, BH67). `{ body: undefined }`: no
 * body recorded (or an empty one); `null`: a recorded body with no exact text (lossy record) or a parser-ambiguous one
 * (a repeated JSON key), which binds nothing; otherwise the one parser reading (a JSON value, or non-JSON form text).
 */
function requestBodyOf(e: Entry): { readonly body: unknown } | null {
  const p = reqPlane(e)
  if (!p.recorded || p.text === '') return { body: undefined }
  return p.readings.length === 1 ? { body: p.readings[0] } : null
}

/**
 * At most one numeric value in a flat request body (JSON number leaves, or urlencoded values spelled as numbers; an
 * unreadable body fails closed): a refund body
 * carries the counted amount once, so a numeric id that equals the amount never passes as the amount.
 */
function atMostOneNumber(e: Entry): boolean {
  const r = requestBodyOf(e)
  if (r === null) return false
  const b = r.body
  const n =
    typeof b === 'string'
      ? [...new URLSearchParams(b)].filter(([, v]) => /^-?\d+(\.\d+)?$/.test(v)).length
      : b !== null && typeof b === 'object'
        ? Object.values(b).filter(v => typeof v === 'number').length
        : 0
  return n <= 1
}

/**
 * The concrete object a path addresses, as its normalized path through the object's `:id` slot: a readback's object
 * is its whole path when that ends on an `:id` slot; an action's is its path through its deepest `:id` slot when at
 * most one verb segment follows it (deeper segments, or a digit-bearing one such as a short literal sub-id, address a
 * sub-object the parser may not classify). Literal
 * segments are part of the address, so order 1001 is not invoice 1001, nor order 1001 of another store, and ids keep
 * their case. The raw query (encoded, in order) is part of the address too: an object's scope may ride it, and servers
 * pick a repeated key by position. `null`
 * when the path names no object, does not align with its route family, has a segment beyond unreserved characters (a
 * dot-segment, percent-encoding, backslash or `;` matrix parameter may route or normalize onto another object), or (a
 * readback) addresses it only by query. A fragment is not origin-form: a target carrying `#` addresses nothing.
 */
function objectAddress(e: Entry, verbs: number): string | null {
  const pq = e.step.pathAndQuery ?? e.step.route ?? '',
    q = pq.indexOf('?')
  if (pq.includes('#')) return null
  const path = q >= 0 ? pq.slice(0, q) : pq
  const raw = (path.replace(/\/{2,}/g, '/').replace(/\/+$/, '') || '/').split('/')
  // S1-RK3: `routeFamily`'s 4-char id floor (a short literal stays a segment there) does not bind an object address:
  // an all-digit segment (`/orders/1`) is an `:id` slot here too, so the address stays the literal path through it.
  const fam = routeFamily(path)
      .split('/')
      .map(g => (g !== '' && [...g].every(ch => ch >= '0' && ch <= '9') ? ':id' : g)),
    last = fam.lastIndexOf(':id')
  if (!raw.slice(1).every(g => /^[\w~-][\w.~-]*$/.test(g))) return null
  const tail = raw.slice(last + 1)
  return raw.length === fam.length && last >= 0 && tail.length <= verbs && !/\d/.test(tail.join(''))
    ? `${raw.slice(0, last + 1).join('/')}?${q >= 0 ? pq.slice(q + 1) : ''}`
    : null
}
const entityOf = (e: Entry): string => e.entityId?.trim() ?? ''
const originOf = (e: Entry): string => e.origin?.trim().toLowerCase() ?? ''
const headerOf = (e: Entry, name: string): string =>
  Object.entries(e.step.requestHeaders ?? {})
    .filter(([k]) => k.trim().toLowerCase() === name)
    .map(([, v]) => String(v).trim().toLowerCase())
    .join('\n')

/**
 * Message framing headers: they shape how the body is carried, never which object or scope it addresses. A
 * `content-type` carrying any parameter but `charset` is a scope header (a parameter may select one).
 */
const FRAMING_HEADERS: readonly string[] = [
  'content-type',
  'content-length',
  'content-encoding',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'te',
  'expect',
  'upgrade',
]
/**
 * Scope- and principal-selecting request headers (a store, account, locale or tenant may ride any header, a vendor or
 * negotiation one, a cookie, a routing header or the credential itself): every header but exact framing names,
 * volatile transport and rotating anti-forgery tokens, case variants joined.
 */
function scopeHeaders(e: Entry): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    const n = k.trim().toLowerCase()
    if (isVolatileTransportHeader(n) || ANTI_FORGERY_HEADER_NAMES.includes(n)) continue
    const bare =
      n !== 'content-type' || /^[\w.+-]+\/[\w.+-]+(\s*;\s*charset="?[\w-]+"?)?$/i.test(`${v}`)
    if (FRAMING_HEADERS.includes(n) && bare) continue
    out.set(n, [out.get(n), String(v).trim()].filter(x => x !== undefined).join('\n'))
  }
  return out
}
/** Both requests carry exactly the same scope headers, credentials and cookies included; a one-sided one differs. */
function sameScopeHeaders(a: Entry, b: Entry): boolean {
  const x = scopeHeaders(a),
    y = scopeHeaders(b)
  return x.size === y.size && [...x].every(([k, v]) => y.get(k) === v)
}

/**
 * A request's body (the action's, or the readback's own) selects nothing beyond its path: a flat JSON object, or a
 * declared urlencoded form with plain-token keys, whose values are all booleans (flags) or numbers `num` admits (the
 * counted amount; a numeric id selects as well as a string). Any string value (a store, wallet or tenant selector the
 * readback cannot be shown to honour), any other number, any other raw body, a declared but unrecorded body, a null or
 * nested value fails closed.
 */
const SCALAR = /^-?\d+(\.\d+)?$|^(true|false)$/
function bodySelectsNothing(e: Entry, num: (v: number) => boolean): boolean {
  const r = requestBodyOf(e),
    ct = headerOf(e, 'content-type')
  if (r === null) return false
  const body = r.body
  if (body === undefined) return !ct
  if (typeof body === 'string') {
    const form = [...new URLSearchParams(body)]
    return (
      ct.startsWith('application/x-www-form-urlencoded') &&
      !body.includes(';') &&
      form.every(
        ([k, v]) =>
          /^[\w.-]+$/.test(k) && SCALAR.test(v) && (/^(true|false)$/.test(v) || num(Number(v))),
      )
    )
  }
  return (
    body !== null &&
    typeof body === 'object' &&
    !Array.isArray(body) &&
    Object.values(body).every(v => (typeof v === 'number' && num(v)) || typeof v === 'boolean')
  )
}

const OBJECT_READ = Object.freeze({
  kind: 'any_operation',
  principal: 'same',
  body: 'free',
} as const)

/**
 * c60-96d53360f6 G4: `rb` reads the object `action` addresses on every other sealed request plane (origin, selector
 * headers, every cookie and credential by value), never by its route family alone. The caller binds the object path
 * and query (`objectAddress`: the action's path less its trailing verb), so the action's planes are re-targeted at the
 * readback's request-target before `sameTargetExceptValue` compares the rest.
 */
function readsObjectPlanes(rb: Entry, action: Entry): boolean {
  const [r, a] = entryPairPlanes(rb, action)
  return sameTargetExceptValue({ ...a, pathAndQuery: r.pathAndQuery }, r, OBJECT_READ)
}

/** `rb` and `action` address one object: the same path / query object address, every plane bound, no entity conflict. */
function sameObject(rb: Entry, action: Entry): boolean {
  const own = objectAddress(rb, 0),
    ents = [entityOf(rb), entityOf(action)]
  return (
    own !== null &&
    own === objectAddress(action, 1) &&
    originOf(rb) === originOf(action) &&
    (!ents[0] || !ents[1] || ents[0] === ents[1]) &&
    readsObjectPlanes(rb, action)
  )
}

/**
 * `rb` reads the concrete object `action` addresses, in the same scope: `sameObject`, the same actor, exactly the same
 * scope headers (credentials and cookies included), and bodies that select nothing beyond the path (the action's
 * numbers by `num`; the readback's carry none). A parent collection, a query-addressed or batch
 * read, a shared parent-scope id, a sub-object, another principal, or the same id under another collection or scope
 * (path, query, header or body) never binds.
 */
function readsActionObject(rb: Entry, action: Entry, num: (v: number) => boolean): boolean {
  return (
    sameObject(rb, action) &&
    rb.step.actor.handle === action.step.actor.handle &&
    sameScopeHeaders(rb, action) &&
    bodySelectsNothing(action, num) &&
    bodySelectsNothing(rb, () => false)
  )
}

/** Route family and raw query of a request target, `null` for a fragment (the routed operation is ambiguous). */
const opKey = (e: Entry): string | null => {
  const pq = e.step.pathAndQuery ?? e.step.route ?? '',
    q = pq.indexOf('?')
  return pq.includes('#')
    ? null
    : `${routeFamily(q >= 0 ? pq.slice(0, q) : pq)}?${q >= 0 ? pq.slice(q + 1) : ''}`
}

/** Decoded transport; an over-budget body (`OVERSIZED_OP_ID`) is unobserved, never a REST operation. */
const transportOf = (e: Entry): string | null => {
  const r = requestBodyOf(e)
  if (r === null) return null
  const d = decodeProtocolRequest({
    origin: e.origin ?? '',
    method: e.step.method,
    path: e.step.pathAndQuery ?? e.step.route ?? '/',
    headers: e.step.requestHeaders ?? undefined,
    body: r.body,
  })
  return d.opId === OVERSIZED_OP_ID ? null : d.transport
}
/** Both requests decode as REST, where method and route family name the operation (BH86). */
const restPair = (a: Entry, b: Entry): boolean =>
  transportOf(a) === 'rest' && transportOf(b) === 'rest'

const bindingStep = (e: Entry): BindingStep => ({
  ...e.step,
  actor: { handle: e.step.actor.handle ?? null },
})

/**
 * Conserving benign control: readback `rb` can measure a control only as the final readback's exact read: the same
 * request (`sameImpactTarget`: method, concrete target, decoded operation and payload), actor, credentials and scope
 * headers, so the reads around the control and the final read observe one account.
 */
export function ctlRead(rb: Entry, finalReadback: Entry | undefined): boolean {
  return (
    finalReadback !== undefined &&
    originOf(rb) === originOf(finalReadback) &&
    sameImpactTarget(bindingStep(rb), bindingStep(finalReadback)) &&
    rb.step.actor.handle === finalReadback.step.actor.handle &&
    sameScopeHeaders(rb, finalReadback)
  )
}

/** Key paths of a JSON body's leaves (of type `only`). */
const leafPaths = (v: unknown, only?: string, at = ''): string[] =>
  v !== null && typeof v === 'object'
    ? Object.entries(v).flatMap(([k, x]) => leafPaths(x, only, `${at}/${JSON.stringify(k)}`))
    : !only || typeof v === only
      ? [at]
      : []
/**
 * Key paths of `e`'s decoded request body (`strings`: only those holding a string; a form value that is not a number or
 * boolean is one); no body has none; a raw body other than a declared urlencoded form decodes to nothing (`null`).
 */
const bodyKeys = (e: Entry, strings: boolean): string[] | null => {
  const r = requestBodyOf(e)
  if (r === null) return null
  const b = r.body
  if (b === undefined) return []
  if (typeof b !== 'string') return leafPaths(b, strings ? 'string' : undefined)
  if (
    !headerOf(e, 'content-type').startsWith('application/x-www-form-urlencoded') ||
    b.includes(';')
  )
    return null
  return [...new URLSearchParams(b)]
    .filter(([, v]) => !strings || !SCALAR.test(v))
    .map(([k]) => `/${JSON.stringify(k)}`)
}
const timed = (e: Entry): boolean =>
  typeof e.timestampMs === 'number' && Number.isFinite(e.timestampMs) && e.timestampMs > 0
/**
 * Strict host order over one sealed view of `es`: `a` precedes `b` only when both are timed and `view.order` says so
 * under a host clock that never inverts it (`hostBefore`). An untimed entry precedes nothing and follows nothing; a
 * completion straddle, a mixed sequenced / unsequenced pair or a view the seal rejects never orders (fail closed).
 */
function orderOf(es: readonly Entry[]): (a: Entry, b: Entry) => boolean {
  const before = hostBefore(sealHost(es))
  return (a, b) => timed(a) && timed(b) && before(a, b)
}

/**
 * The readbacks `rbs` (`[before, after]` control `ctrl`, balances by `bal`) show the control conserved: the control is
 * the only entry of any kind or status between the reads (`entries`; an untimed one counts), so its own authorized
 * credit (`credit`) is the window's cap and the delta stays within it; the control's credit lands on the read (delta
 * above `tol`: a read that never saw it, such as a gift routed anywhere else, shows 0); nothing precedes the window but
 * exact reads of the balance, so no earlier exchange, of any method, status or encoding, can hold a credit that
 * settles inside it and stands in for a credit routed elsewhere; from the control's window through the last exact
 * read (the final readback), every exchange is an exact read or a listed action (`acts`) sent in the reads' origin,
 * actor and scope headers that addresses the reads' object (or, for reads naming none, is the control's operation:
 * method, route family and raw query; BH86: off REST, the same request by `sameImpactTarget`) and carries no string body value at a key the control's body lacks, so a session
 * or account switch between the reads, listed, labelled a probe or selected in a body, never measures another account;
 * the control is sent in the reads' origin and scope headers; and reads naming an object read the control's object.
 */
export function ctlBound(
  rbs: readonly [Entry, Entry],
  ctrl: Entry,
  entries: readonly Entry[],
  bal: (e: Entry) => number | null,
  tol: number,
  credit: (es: readonly Entry[]) => number,
  acts: ReadonlySet<string>,
): boolean {
  const [before, after] = rbs,
    delta = (bal(after) ?? NaN) - (bal(before) ?? NaN),
    strictlyBefore = orderOf([...entries, before, after, ctrl])
  // R3-05: past every timed exact read, never past a reduce-picked "last" one: under a partial host order a later
  // exact read straddling another stops the reduce early and would excuse an exchange it does not follow.
  const reads = entries.filter(e => ctlRead(e, after)),
    pastReads = (e: Entry): boolean =>
      [after, ...reads].every(r => !timed(r) || strictlyBefore(r, e))
  const act = (e: Entry): boolean =>
    acts.has(e.exchangeId) &&
    originOf(e) === originOf(after) &&
    e.step.actor.handle === after.step.actor.handle &&
    sameScopeHeaders(e, after) &&
    (sameObject(after, e) ||
      (objectAddress(after, 0) === null &&
        e.step.method === ctrl.step.method &&
        opKey(e) === opKey(ctrl) &&
        (restPair(e, ctrl) || sameImpactTarget(bindingStep(e), bindingStep(ctrl))))) &&
    (bodyKeys(e, true)?.every(k => bodyKeys(ctrl, false)?.includes(k)) ?? false)
  const sole = entries.every(
    e =>
      e === ctrl ||
      e === before ||
      e === after ||
      strictlyBefore(e, before) ||
      strictlyBefore(after, e),
  )
  const other =
    objectAddress(ctrl, 1) !== null &&
    rbs.some(r => objectAddress(r, 0) !== null) &&
    !rbs.every(r => sameObject(r, ctrl))
  return (
    delta > tol &&
    delta <= credit([ctrl]) + tol &&
    entries.every(e => !strictlyBefore(e, before) || ctlRead(e, before)) &&
    entries.every(e => !strictlyBefore(after, e) || pastReads(e) || reads.includes(e) || act(e)) &&
    sole &&
    !other &&
    rbs.every(r => originOf(r) === originOf(ctrl) && sameScopeHeaders(r, ctrl))
  )
}
