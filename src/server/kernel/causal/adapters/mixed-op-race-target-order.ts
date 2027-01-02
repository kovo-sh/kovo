/**
 * `mixed_op_race` order coverage (`layer: kernel` k2; pure, sync, zero-I/O): do the sequential twins send the burst's own
 * operations on the burst's own objects, each going first in some twin? A run on its own fresh object counts only when
 * identical, alike-answered setups created it ({@link SetupWrite.minted}). Read by `./auth-lifecycle-causal-adapter.ts`; imports nothing from it.
 */
import {
  decodeAddressPlanes,
  foldRequestHeaders,
  responseUriLocal,
} from '../../support/object-address-planes.ts'
import {
  exchangeNamesCreatedLocation,
  foldOutcome,
  foldSealedOutcome,
  outcomeIsOk,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { collectJsonLeavesBounded } from '../../support/bounded-json-walk.ts'
import { isOpaqueCustodyValue } from '../../support/custody-token.ts'
import {
  idempotencyHeaders,
  keysIn,
  namesIdempotency,
} from '../../support/request-idempotency-keys.ts'
import {
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
} from '../../support/host-order.ts'
import { isSessionCaptureHeader } from '../../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../../../core/http/header-read.ts'
import type { MixedOpRaceEffectInput, RaceReadback } from '../effects/event-plane-race-effect.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import { codecDocumentOf } from '../sealed-owner-read.ts'
import { decodeComponentOrNull, sealedBodyText } from '../../wire-leaves.ts'
import { ledgerPoisonArms } from './ledger-write-floor.ts'

export interface MixedOpRaceEvidence {
  readonly family: 'mixed_op_race'
  /** The sealed burst slots in the leaf's order (the first is the probe). */
  readonly racers: readonly [CustodyArm, CustodyArm, ...CustodyArm[]]
  /** The sealed slots of each sequential twin, in the leaf's run and slot order. */
  readonly twins: readonly (readonly CustodyArm[])[]
  /** The `mixed_op_race` leaf input: barrier-aligned burst, sequential single-winner twins, invariant. */
  readonly race: MixedOpRaceEffectInput
  /** QA-36471066E n4: the sealed arm of every readback and other write the leaf names by id (resolved by the sealer). */
  readonly leafArms: readonly CustodyArm[]
  /** PPIR-W0: the sealed ledger's unnamed poisoning exchanges (the sealer's `ledgerPoisonArms` write floor). */
  readonly ledgerWrites: readonly CustodyArm[]
  readonly premises: readonly PremiseHandoff[]
}

/** The arm's validated host send / done stamps (`null`: unstamped; a leaf tick is one of them, never a caller's). */
export const stampsOf = (
  arm: CustodyArm,
): { readonly sent: number; readonly done: number } | null => arm.fact.hostOrder

/** The sealed whole raw request body (`''`: bodiless; `null`: lossy, truncated or unobserved). */
export const sealedBody = (p: FactEvidenceProjection, arm: CustodyArm): string | null =>
  sealedBodyText(p.view, arm.ref, 'request')

/** The raw request body is on the wire whole (a bodiless request is lossless; any other unobserved read is lossy). */
export function losslessBody(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  return sealedBody(p, arm) !== null
}

/** One decoded value a race slot sends: where it sits, its text (own canary folded), whether it can name an object. */
interface SlotAtom {
  readonly at: string
  readonly value: string
  readonly names: boolean
}
interface SentCookie {
  readonly name: string
  readonly value: string
  readonly origin: 'issued' | 'kept' | 'unseen'
}
/** `issued`: every `name=value` a sealed response set; `kept`: every one two runs sent ({@link keptByTwo}). */
interface CookieLedger {
  readonly issued: ReadonlySet<string>
  readonly kept: ReadonlySet<string>
}
interface KeyedRequest extends HostOrderArm {
  readonly id: string
  readonly keys: readonly string[]
}
interface RaceOperation {
  readonly origin: string
  readonly key: string
  readonly atoms: readonly SlotAtom[]
  readonly actor: string | null
  /** Its cookies in name order, each with where its value comes from ({@link CookieLedger}). */
  readonly cookies: readonly SentCookie[]
  /** The header plane ({@link shapingHeaders}); `null`: unread, so it equals no other request's. */
  readonly headers: ReadonlyMap<string, string> | null
  /** Its atoms, then every header and cookie value: all that may name an object ({@link namesAnotherObject}). */
  readonly stated: readonly Pick<SlotAtom, 'value'>[]
  /** The idempotency keys its headers carry, on its host span ({@link twinReplaysKey}). */
  readonly keyed: KeyedRequest
  /** The sealed whole request body (`null`: lossy), read by {@link bodiesMisnamed}. */
  readonly body: string | null
  /** The request names several list elements, or no plane grammar reads it: it may tell objects apart by position. */
  readonly listed: boolean
  /** The operation on its exact target (`operationKey` folds id segments and reads no query, body or header value). */
  readonly exact: string
  readonly sent: number
}

/**
 * Every request header that may shape what the app does, own canary folded. Left out: transport noise, `Cookie` and the
 * session's credential and anti-forgery headers (the cookies and the actor are compared, {@link sameSender}). An
 * idempotency key only tells one send from the next, so its presence is kept here and its reuse is {@link twinReplaysKey}.
 */
function shapingHeaders(
  { fact }: CustodyArm,
  fold: (text: string) => string,
): RaceOperation['headers'] {
  const plane = foldRequestHeaders(fact.requestHeaders)
  if (!fact.hasRecordedRequestPlane || plane.kind !== 'folded') return null
  const shaping = [...plane.entries].filter(
    ([name]) =>
      name !== 'cookie' && !isSessionCaptureHeader(name) && !isVolatileTransportHeader(name),
  )
  return new Map(shaping.map(([k, v]) => [k, namesIdempotency(k) ? '' : fold(v)]))
}

const keyedRequest = (arm: CustodyArm): KeyedRequest => ({
  id: arm.fact.exchangeId,
  keys: idempotencyHeaders(arm.fact.requestHeaders)
    .flatMap(keysIn)
    .filter(k => k !== ''),
  span: hostSpanOf(stampsOf(arm)?.sent, stampsOf(arm)?.done),
})

/**
 * A header or cookie value as {@link namesAnotherObject} reads it. A number inside a longer one is left out: the `1` of
 * `Origin: http://127.0.0.1:3000` or the `9` of `q=0.9` is no object, so only a value that is a number whole may be one.
 */
const statedValue = (value: string): string =>
  readsAsNumber(value)
    ? value
    : wordsOf(value)
        .words.map(w => (readsAsNumber(w) ? '' : w))
        .join(' ')

/** A form or query key that indexes a list (`items[1][seats]`), as a JSON array does by position. */
const indexesList = (key: string): boolean =>
  key
    .split('[')
    .slice(1)
    .some(part => part.includes(']') && readsAsNumber(part.split(']', 1)[0]!))

/** The slot's own request: every path, query, body and header value. A request no plane grammar reads stays whole. */
function raceOperation(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  canary: string | undefined,
  jar: CookieLedger,
): RaceOperation {
  const { fact } = arm
  const fold = (t: string) => (canary ? t.split(canary).join('\u0002') : t)
  const body = sealedBody(p, arm)
  const planes = decodeAddressPlanes(
    {
      method: fact.method,
      target: fact.pathAndQuery,
      headers: foldRequestHeaders(fact.requestHeaders),
      attestedAuthHeaders: fact.attestedAuthHeaders,
      body,
    },
    () => false,
  )
  const atoms: SlotAtom[] =
    planes.kind === 'decoded'
      ? planes.slots.map(({ carrier, exact, valueType }) => ({
          at: JSON.stringify([carrier, valueType]),
          value: fold(exact),
          names: valueType !== 'json_literal' && valueType !== 'graphql_document',
        }))
      : [fact.pathAndQuery, body ?? ''].map((t, i) => ({
          at: `raw:${i}`,
          value: fold(t),
          names: false,
        }))
  atoms.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0))
  const headers = shapingHeaders(arm, fold)
  const listed =
    planes.kind !== 'decoded' ||
    planes.slots.some(({ carrier }) =>
      carrier.plane === 'body_json'
        ? carrier.listed
        : 'foldedKey' in carrier && indexesList(carrier.foldedKey),
    )
  const sentHeaders = [...(headers ?? [])].sort(([a], [b]) => (a < b ? -1 : 1))
  const cookies = cookiesOf(arm, jar)
  const beside = [...sentHeaders.map(([, v]) => v), ...cookies.map(c => c.value)]
  return {
    origin: fact.origin,
    key: fact.operationKey,
    atoms,
    actor: fact.canonicalActor,
    cookies,
    headers,
    stated: [...atoms, ...beside.map(v => ({ value: statedValue(v) }))],
    keyed: keyedRequest(arm),
    body,
    listed,
    exact: JSON.stringify([
      fact.origin,
      fact.operationKey,
      atoms.map(a => [a.at, a.value]),
      sentHeaders,
    ]),
    sent: stampsOf(arm)?.sent ?? Infinity,
  }
}

/**
 * The burst's objects renamed one to one into a twin's. A value both runs send is no renaming, so a request constant
 * (`quantity: 1`) may equal the id of the twin's object, never the burst's own ({@link namesAnotherObject}); `at` keeps
 * every position one to one on its own.
 */
interface Renaming {
  /** Each renamed value only (`x !== y`), with its inverse (`from`). */
  readonly to: ReadonlyMap<string, string>
  readonly from: ReadonlyMap<string, string>
  /** Every value pair at its position, changed or not: the burst's value there to the twin's, and back. */
  readonly at: ReadonlyMap<string, string>
  readonly ops: readonly (readonly [burst: RaceOperation, twin: RaceOperation])[]
}
const NO_RENAMING: Renaming = { to: new Map(), from: new Map(), at: new Map(), ops: [] }

/** The word `w` is `v` with a renamed object: the whole word, or an id no number spells set off by `-` or `_`. */
function renamedWord(v: string, w: string, to: Renaming['to']): boolean {
  if (v === w || to.get(v) === w) return true
  return [...to].some(([x, y]) => {
    const parts = v.split(x)
    const apart = (c: string | undefined) => c === undefined || c === '-' || c === '_'
    const setOff = parts.every(
      (part, i) => (i === 0 || apart(part[0])) && (i === parts.length - 1 || apart(part.at(-1))),
    )
    return !readsAsNumber(x) && parts.length > 1 && setOff && parts.join(y) === w
  })
}

/** The `name=value` pairs `arm` sent as cookies, in name order. */
function cookiePairs({ fact }: CustodyArm): readonly string[] {
  const plane = foldRequestHeaders(fact.requestHeaders)
  const line = plane.kind === 'folded' ? (plane.entries.get('cookie') ?? '') : ''
  return line
    .split(';')
    .map(x => x.trim())
    .filter(x => x !== '')
    .sort()
}

const cookiesOf = (arm: CustodyArm, { issued, kept }: CookieLedger): readonly SentCookie[] =>
  cookiePairs(arm).map(pair => {
    const at = pair.indexOf('=')
    const [name, value] = at < 0 ? [pair, ''] : [pair.slice(0, at), pair.slice(at + 1)]
    return { name, value, origin: kept.has(pair) ? 'kept' : issued.has(pair) ? 'issued' : 'unseen' }
  })

/**
 * The same actor with the same cookies. A cookie value may differ only as an opaque one the app rotated itself (a rolling
 * session): a readable one it set (`seats=2`, `mode=waitlist`) is state, whoever issued it. So is one that two runs kept
 * and a third did not: length alone never tells a session from a long or encoded mode (`mode=overbooking-allowed`).
 */
const sameSender = (b: RaceOperation, t: RaceOperation): boolean =>
  b.actor === t.actor &&
  b.cookies.length === t.cookies.length &&
  b.cookies.every((x, i) => {
    const y = t.cookies[i]!
    if (x.name !== y.name) return false
    if (x.value === y.value) return true
    return (
      [x, y].some(c => c.origin === 'issued') &&
      [x, y].every(c => c.origin !== 'kept' && isOpaqueCustodyValue(c.value))
    )
  })

/** `other` is `value` with nothing but renamed objects changed, read word by word. */
function sameWords(value: string, other: string, to: Renaming['to']): boolean {
  const [xs, ys] = [wordsOf(value), wordsOf(other)]
  return xs.gaps === ys.gaps && xs.words.every((v, i) => renamedWord(v, ys.words[i]!, to))
}

/** Both requests send the same headers, a renamed object read word by word (`Referer: /shifts/7`). */
function sameHeaders(b: RaceOperation, t: RaceOperation, to: Renaming['to']): boolean {
  if (b.headers === null || t.headers === null || b.headers.size !== t.headers.size) return false
  return [...b.headers].every(([name, value]) => {
    const other = t.headers?.get(name)
    return other !== undefined && sameWords(value, other, to)
  })
}

/**
 * The two requests relate different objects. One value sent unchanged that names the BURST's own object is never a
 * constant: `transfer(2, to: 2)` against `transfer(1, to: 2)` reads the same as a `quantity: 2`, and the app may treat an
 * object's request on itself apart. One that names the twin's object only is another object (`cancel(1)` in both runs,
 * beside `approve(2)` renamed to `approve(1)`) unless the same request also carries that object's renaming. A value names
 * an object inside a longer text too ({@link wordsOf}): `to: '/accounts/2'` or `'account:2'`, sent unchanged or renamed
 * to anything but the twin's object. So does a header or a cookie (`X-Overbook-Shift: <the burst's shift>` in every run).
 */
function namesAnotherObject(
  b: RaceOperation['stated'],
  t: RaceOperation['stated'],
  { to, from }: Pick<Renaming, 'to' | 'from'>,
): boolean {
  const carried = (y: string) => b.some((a, i) => a.value === from.get(y) && t[i]?.value === y)
  const apart = (x: string, y: string) =>
    (to.get(x) ?? y) !== y || ((from.get(y) ?? x) !== x && !(x === y && carried(y)))
  return b.some(({ value }, i) => {
    const other = t[i]?.value
    if (other === undefined) return false
    const [xs, ys] = [wordsOf(value), wordsOf(other)]
    const aligned = xs.gaps === ys.gaps
    return apart(value, other) || (aligned && xs.words.some((x, j) => apart(x, ys.words[j]!)))
  })
}

/** `known` extended so that `b` reads as `t`, every value pair admitted and one to one (`null`: they do not relate). */
function relateOperation(
  b: RaceOperation,
  t: RaceOperation,
  known: Renaming,
  admits: (x: SlotAtom, y: SlotAtom) => boolean,
): Renaming | null {
  if (t.key !== b.key || t.atoms.length !== b.atoms.length) return null
  const [to, from, at] = [new Map(known.to), new Map(known.from), new Map(known.at)]
  const pairs = (map: Map<string, string>, key: string, value: string) => {
    if ((map.get(key) ?? value) !== value) return false
    map.set(key, value)
    return true
  }
  const related = b.atoms.every((x, i) => {
    const y = t.atoms[i]!
    if (x.at !== y.at || !admits(x, y)) return false
    if (!pairs(at, JSON.stringify(['to', x.at, x.value]), y.value)) return false
    if (!pairs(at, JSON.stringify(['from', x.at, y.value]), x.value)) return false
    return x.value === y.value || (pairs(to, x.value, y.value) && pairs(from, y.value, x.value))
  })
  const ops = [...known.ops, [b, t] as const]
  // A later request may rename what an earlier one sent unchanged, so every pair is read again.
  if (!related || ops.some(([x, y]) => namesAnotherObject(x.stated, y.stated, { to, from })))
    return null
  if (!sameSender(b, t) || !sameHeaders(b, t, to)) return null
  return { to, from, at, ops }
}

/**
 * `twin` is `burst` slot for slot, its objects renamed one to one: slots that share an object in one run share it in the
 * other.
 */
function sameObjectRelation(
  burst: readonly RaceOperation[],
  twin: readonly RaceOperation[],
): Renaming | null {
  // One key may be sent by several actors (two members redeem one code), so a slot's twin has its sender too.
  const pairs = (x: RaceOperation, y: RaceOperation) => x.key === y.key && sameSender(x, y)
  if (twin.length !== burst.length) return null
  const matched = new Set<number>()
  let known: Renaming | null = NO_RENAMING
  for (const b of burst) {
    const at = twin.findIndex((o, i) => !matched.has(i) && pairs(b, o))
    if (at < 0) return null
    matched.add(at)
    known = relateOperation(b, twin[at]!, known, (x, y) => x.names || x.value === y.value)
    if (known === null) return null
  }
  return known
}

const readsAsNumber = (v: string) => v.trim() !== '' && Number.isFinite(Number(v))

/**
 * One request or answer renames one number at two positions, and no twin on a third object repeats it: an id and a
 * quantity that moved in step (order 2 claims 2, order 1 claims 1) read the same as an id sent twice.
 */
type MovesInStep = (b: readonly { value: string }[], t: readonly { value: string }[]) => boolean
const movesInStepOver =
  (relations: readonly Renaming[]): MovesInStep =>
  (b, t) => {
    const renamed = b.flatMap(({ value }, i) =>
      value !== t[i]?.value && readsAsNumber(value) ? [value] : [],
    )
    return renamed.some(
      (v, i) =>
        renamed.indexOf(v) !== i && new Set(relations.flatMap(r => r.to.get(v) ?? [])).size < 2,
    )
  }

/** One state-changing exchange between the preceding run and a run's first slot. */
interface SetupWrite {
  readonly op: RaceOperation
  /** The request's body is on the wire whole (a lossy setup never equals another run's). */
  readonly whole: boolean
  /** The scalars its accepted response served, each under its exact request and response slot. */
  readonly served: readonly (readonly [slot: string, value: string])[]
  /** The served values that name an object this request created ({@link createdHere}): the only ones a twin may rename. */
  readonly minted: readonly (readonly [slot: string, value: string])[]
  readonly path: readonly string[]
  readonly answer: SetupAnswer
}

/**
 * One fact a setup's response states. `text` may name something minted for the run; a `quantity` (a number, or text that
 * reads as one) may only name a renamed object; a `literal` (a flag, a body no JSON codec reads) names nothing. A
 * `clock_ms` or `clock_s` is a plain decimal number stating, in that unit, when this very response was made
 * ({@link clockUnit}): no state of the object.
 */
interface AnsweredFact {
  readonly at: string
  readonly value: string
  readonly reads: 'text' | 'quantity' | 'clock_ms' | 'clock_s' | 'literal'
}
/** A setup's whole sealed response (`facts: null`: not whole, so it never equals another run's). */
interface SetupAnswer {
  readonly status: number | null
  readonly facts: readonly AnsweredFact[] | null
}

/** Earliest `Date` read as a real wall-clock epoch (excludes near-epoch clocks where small counts match). */
const MIN_CLOCK_MS = Date.UTC(2000, 0, 1)
/** How long before its response's `Date` a create may have stamped its object. */
const STAMP_LEAD_MS = 2_000

const isClock = (reads: AnsweredFact['reads']): boolean =>
  reads === 'clock_ms' || reads === 'clock_s'

/** The instant of the response's one `Date` line (RFC 9110 IMF-fixdate, exact round trip; `null`: absent or not one). */
function answeredAt(p: FactEvidenceProjection, { ref }: CustodyArm): number | null {
  const lines = p.view.wireHeaders(ref, 'response', 'date')
  if ('kind' in lines || lines.length !== 1) return null
  const text = p.view.read(lines[0]!)
  const at = Date.parse(text)
  return Number.isFinite(at) && at >= MIN_CLOCK_MS && new Date(at).toUTCString() === text
    ? at
    : null
}

/** Plain unsigned decimal digits with at most one fractional dot and no leading zero (excludes `0x...`, spaces, `e`). */
function isPlainDecimal(text: string): boolean {
  const parts = text.split('.')
  return (
    parts.length <= 2 &&
    parts.every(part => part.length > 0 && [...part].every(c => within(c, '0', '9'))) &&
    parts[0]![0] !== '0'
  )
}

/**
 * The unit (`clock_ms` or `clock_s`) in which `value` is the epoch time at which its own response was made: never after
 * the second its `Date` names, and at most {@link STAMP_LEAD_MS} before it (`null` otherwise). Digits alone prove no
 * time (a capacity and a counter differ per run too), and a deadline lies later, so both stay quantities.
 */
function clockUnit(value: number, date: number | null): 'clock_ms' | 'clock_s' | null {
  if (date === null) return null
  const inWindow = (ms: number) => ms >= date - STAMP_LEAD_MS && ms < date + 1000
  if (inWindow(value)) return 'clock_ms'
  if (inWindow(value * 1000)) return 'clock_s'
  return null
}

function setupAnswer(p: FactEvidenceProjection, arm: CustodyArm): SetupAnswer {
  const { ref } = arm
  const { status } = arm.fact
  const unread: SetupAnswer = { status, facts: null }
  const body = sealedBodyText(p.view, ref, 'response')
  const lines = p.view.wireHeaders(ref, 'response', 'location')
  const locations = 'kind' in lines ? [] : lines.map(l => p.view.read(l))
  if (body === null || locations.length > 1) return unread
  const located = locations.map(value => ({ at: 'location', value, reads: 'text' }) as const)
  const document = codecDocumentOf(p, arm)
  if (document.kind !== 'json') {
    // A redirect page repeats its own target; every other byte must be the same in both runs.
    const value = locations.reduce((t, l) => (l === '' ? t : t.split(l).join('\u0002')), body)
    return { status, facts: [...located, { at: 'body', value, reads: 'literal' }] }
  }
  const leaves = collectJsonLeavesBounded(document.root)
  if (leaves.kind !== 'ok') return unread
  const date = answeredAt(p, arm)
  const facts = leaves.value.map(({ path, value }): AnsweredFact => {
    const at = JSON.stringify([typeof value, path])
    if (typeof value === 'boolean') return { at, value: String(value), reads: 'literal' }
    const quantity = typeof value === 'number' || readsAsNumber(value)
    const decimal = typeof value === 'number' || isPlainDecimal(value)
    const clock = decimal ? clockUnit(Number(value), date) : null
    return { at, value: String(value), reads: clock ?? (quantity ? 'quantity' : 'text') }
  })
  // The walk visits no `null` and no empty container, yet both state something (`limit: null` is no limit at all).
  const shape = JSON.stringify(document.root, (_, v: unknown) =>
    typeof v === 'string' || typeof v === 'number' ? typeof v : v,
  )
  return { status, facts: [...located, ...facts, { at: 'shape', value: shape, reads: 'literal' }] }
}

const within = (c: string, lo: string, hi: string) => c >= lo && c <= hi

/** The words of a text (ASCII letters, digits, `-`, `_` and all non-ASCII) and the separators around them. */
function wordsOf(text: string): { readonly words: readonly string[]; readonly gaps: string } {
  const words = ['']
  let gaps = ''
  for (const c of text) {
    const inWord =
      within(c, 'a', 'z') || within(c, 'A', 'Z') || within(c, '0', '9') || c === '-' || c === '_'
    if (inWord || c > '\u007f') words[words.length - 1] += c
    else {
      gaps += c
      words.push('')
    }
  }
  return { words, gaps }
}

/** An RFC 3339 date-time and nothing else: it names an instant, so its parts are never read as words. */
function isInstant(text: string): boolean {
  const form = 'dddd-dd-ddTdd:dd:dd'
  return (
    text.length >= form.length &&
    [...text].every((c, i) => {
      const want = form[i]
      if (want === undefined) return within(c, '0', '9') || '.:+-Z'.includes(c)
      return want === 'd' ? within(c, '0', '9') : c === want || (want === 'T' && c === ' ')
    })
  )
}

/** The JSON scalars and the `Location` terminal an accepted non-read exchange served (`[]`: none, or not whole). */
function servedValues(p: FactEvidenceProjection, arm: CustodyArm): SetupWrite['served'] {
  const { fact, ref } = arm
  const body = sealedBody(p, arm)
  const op = p.view.decodedOperation(ref)
  const sealed = foldSealedOutcome(p.view, ref)
  if (body === null || !op.ok || op.value.isReadOperation || sealed.kind === 'unsealed') return []
  const o = sealed.outcome
  if (!outcomeIsOk(o) && !(o.kind === 'redirect' && o.redirect !== 'auth_sink')) return []
  const request = [fact.origin, fact.operationKey, fact.pathAndQuery, body, fact.canonicalActor]
  const slot = (plane: 'json' | 'location', path: string) =>
    JSON.stringify([...request, plane, path])
  const out: (readonly [string, string])[] = []
  const document = codecDocumentOf(p, arm)
  const leaves = document.kind === 'json' ? collectJsonLeavesBounded(document.root) : null
  for (const { path, value } of leaves?.kind === 'ok' ? leaves.value : [])
    if (typeof value === 'string' || Number.isSafeInteger(value))
      out.push([slot('json', path), String(value)])
  const locations = p.view.wireHeaders(ref, 'response', 'location')
  if (!('kind' in locations) && locations.length === 1) {
    const path = responseUriLocal(p.view.read(locations[0]!)).split('#', 1)[0]!.split('?', 1)[0]!
    const segment = path.split('/').findLast(x => x !== '')
    const value = segment === undefined ? null : decodeComponentOrNull(segment)
    if (value !== null) out.push([slot('location', ''), value])
  }
  return out
}

/** The decoded non-empty path segments of a request target or URI reference (`null` for a malformed escape). */
const segmentsOf = (target: string): readonly (string | null)[] =>
  target
    .split('#', 1)[0]!
    .split('?', 1)[0]!
    .split('/')
    .filter(x => x !== '')
    .map(decodeComponentOrNull)

/**
 * The wire proof that `arm` CREATED the object `value`, not that it handed out one that already existed (a `claim-next`
 * route answers with a fresh id too, and that object may have any capacity): a `POST` to a collection, answered `201`
 * or with a post/redirect/get, whose object is addressed as that collection's own member (`POST /shifts`, then
 * `/shifts/<id>`): by the answer's `Location`, or after a `201` by a request of the run (`paths`). When every run started
 * on its own equal copy (`onForks`, {@link onOwnForks}), an opaque value of a `201` needs no such address (an invite token
 * sent in a body): equal copies hand the same request the same existing object, so a value that differs was drawn anew.
 */
function createdHere(
  arm: CustodyArm,
  value: string,
  paths: readonly string[],
  onForks: boolean,
): boolean {
  const { fact } = arm
  if (fact.method.toUpperCase() !== 'POST') return false
  // A `201` without a `Location` still says "created": the run's own request then supplies the address it would name.
  const answeredCreated = (path: string) =>
    outcomeIsOk(foldOutcome(fact)) &&
    exchangeNamesCreatedLocation({ ...fact, responseHeaders: { location: path } }) !== null
  if (onForks && isOpaqueCustodyValue(value) && answeredCreated('/')) return true
  const collection = segmentsOf(fact.pathAndQuery)
  const name = collection.at(-1)
  if (name === undefined || collection.includes(null)) return false
  const location = exchangeNamesCreatedLocation(fact)
  const addressed = paths.filter(answeredCreated)
  // Nested creates answer with the canonical route too (`POST /teams/1/shifts`, then `/shifts/<id>`).
  return [...(location ? [location.target.pathname] : []), ...addressed]
    .map(segmentsOf)
    .some(path =>
      path.some(
        (segment, k) =>
          k < collection.length &&
          segment === name &&
          path[k + 1] === value &&
          path.slice(0, k).every((x, i) => x === collection[i]),
      ),
    )
}

/**
 * Every run started on its own fresh lab fork of one frozen start state. The host alone stamps `fork:<forkId>` as a run's
 * `freshStateId`, from its own dials; an id a response served is stamped `served:<value>`. The leaf has already proven the
 * ids distinct and the baselines equal.
 */
function onOwnForks({ race }: MixedOpRaceEvidence): boolean {
  const stamp = 'fork:'
  return (
    race.stateCustody.kind === 'forked_equal' &&
    [race.invariant.burst, ...race.invariant.sequential].every(
      ({ freshStateId: id }) => id.startsWith(stamp) && id.length > stamp.length,
    )
  )
}

/**
 * One run's setup writes. `opens`: no run settled before it. On one shared target its earliest writes are then in force
 * for every run; a write on one run's own fork (`forked`) reaches no other run.
 */
interface RunSetup {
  readonly opens: boolean
  readonly forked: boolean
  readonly writes: readonly SetupWrite[]
}
const NO_SETUP: RunSetup = { opens: false, forked: false, writes: [] }

/** The cookies (`name=value`) that requests of two different runs sent. */
function keptByTwo(runs: readonly (readonly CustodyArm[])[]): ReadonlySet<string> {
  const sent = runs.map(run => new Set(run.flatMap(cookiePairs)))
  return new Set(
    sent.flatMap((run, i) =>
      [...run].filter(pair => sent.some((other, j) => j !== i && other.has(pair))),
    ),
  )
}

function cookieLedger(p: FactEvidenceProjection, e: MixedOpRaceEvidence): CookieLedger {
  const issued = p.facts.flatMap(f => {
    const arm = p.arm(f)
    const lines = arm === null ? [] : p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
    return 'kind' in lines ? [] : lines.map(l => p.view.read(l).split(';', 1)[0]!.trim())
  })
  return { issued: new Set(issued), kept: keptByTwo([e.racers, ...e.twins]) }
}

/**
 * Each run's own setup (the burst first, then the twins), in send order: the ledger's poisoning exchanges sealed
 * strictly after the preceding run settled and strictly before the run's first slot was sent.
 */
function setupWrites(
  p: FactEvidenceProjection,
  e: MixedOpRaceEvidence,
  jar: CookieLedger,
): readonly RunSetup[] {
  const byId = new Map(e.leafArms.map(a => [a.fact.exchangeId, a] as const))
  const inv = e.race.invariant
  const runs = [inv.burst, ...inv.sequential]
  const stamp = (r: RaceReadback) => {
    const arm = r.kind === 'unobserved' ? undefined : byId.get(r.id)
    return arm === undefined ? null : stampsOf(arm)
  }
  const spans = runs.map(({ baseline, slots, settled }) => {
    const first = Math.min(...slots.map(s => s.sentTick))
    const last = Math.max(...slots.map(s => s.doneTick))
    return { lo: stamp(baseline)?.sent ?? first, first, hi: stamp(settled)?.done ?? last }
  })
  const cited = runs.flatMap(r => [
    ...r.slots.map(s => s.id),
    ...[r.baseline, r.settled].flatMap(x => (x.kind === 'unobserved' ? [] : [x.id])),
  ])
  const ledger = p.facts.flatMap(f => p.arm(f) ?? [])
  const writes = ledgerPoisonArms(p, ledger, new Set(cited))
    .flatMap(arm => {
      const h = stampsOf(arm)
      return h === null ? [] : [{ arm, h }]
    })
    .sort((a, b) => a.h.sent - b.h.sent)
  const slotPaths = [e.racers, ...e.twins].map(run => run.map(a => a.fact.pathAndQuery))
  const onForks = onOwnForks(e)
  const owned = spans.map(({ lo, first }) => {
    const settled = Math.max(-Infinity, ...spans.map(s => s.hi).filter(hi => hi < lo))
    const arms = writes.flatMap(({ arm, h }) => (h.sent > settled && h.done < first ? [arm] : []))
    return { opens: settled === -Infinity, arms }
  })
  // Only one operation's own requests are read together: a rolling session hands one run's last cookie to the next run.
  const jars = new Map<string, CookieLedger>()
  for (const { operationKey: key } of owned.flatMap(o => o.arms.map(a => a.fact)))
    if (!jars.has(key)) {
      const kept = keptByTwo(owned.map(o => o.arms.filter(a => a.fact.operationKey === key)))
      jars.set(key, { issued: jar.issued, kept: new Set([...jar.kept, ...kept]) })
    }
  return owned.map(({ opens, arms }, run) => ({
    opens,
    forked: onForks,
    writes: arms.map((arm): SetupWrite => {
      const served = servedValues(p, arm)
      return {
        op: raceOperation(p, arm, undefined, jars.get(arm.fact.operationKey) ?? jar),
        whole: losslessBody(p, arm),
        served,
        minted: served.filter(([, v]) => createdHere(arm, v, slotPaths[run] ?? [], onForks)),
        path: segmentsOf(arm.fact.pathAndQuery).map(String),
        answer: setupAnswer(p, arm),
      }
    }),
  }))
}

/**
 * The response slot of one identical setup request that created `x` for the burst's run alone and `y` for the twin's
 * alone: the wire proof that both name the run's own fresh object (`null`: neither may be renamed).
 */
function freshSlot(
  burst: readonly SetupWrite[],
  twin: readonly SetupWrite[],
  x: string,
  y: string,
): string | null {
  const has = (
    run: readonly SetupWrite[],
    of: 'served' | 'minted',
    slot: string,
    value: string,
  ): boolean => run.some(w => w[of].some(([s, v]) => s === slot && v === value))
  const slots = burst.flatMap(w => w.minted.flatMap(([s, v]) => (v === x ? [s] : [])))
  const only = (s: string) =>
    has(twin, 'minted', s, y) && !has(twin, 'served', s, x) && !has(burst, 'served', s, y)
  return slots.find(only) ?? null
}

/**
 * Two aligned setups were answered alike: the same status and the same facts, where a fact may differ only as the run's
 * own identity (no other run was served either value there). A default the app served to two runs and changed for the
 * third (the burst object's larger capacity) is state, and so is any quantity that is not a renamed object. A text is
 * read word by word, so an identity never hides the state beside it (`/shifts/7?seats=2`). A word that names no renamed
 * object is state however many runs differ there: `solo` / `duo` / `crew` reads like three join codes. Two numbers that
 * each state their own response's time are alike, also when two runs share a second.
 */
function answeredAlike(
  b: SetupAnswer,
  t: SetupAnswer,
  { to, from }: Renaming,
  runs: readonly RunSetup[],
): boolean {
  if (b.status !== t.status || b.facts === null || t.facts === null) return false
  const renamed = new Set([...to.keys(), ...from.keys()])
  /** Each run's readings (`read`) of the fact at `at`. */
  const readings = (at: string, read: (value: string) => string | undefined) =>
    runs.map(r =>
      r.writes.flatMap(w =>
        (w.answer.facts ?? []).flatMap(f => (f.at === at ? [read(f.value)] : [])),
      ),
    )
  const once = (served: readonly (readonly (string | undefined)[])[], value: string) =>
    served.filter(vs => vs.includes(value)).length === 1
  const { facts } = t
  return (
    b.facts.length === facts.length &&
    b.facts.every((x, i) => {
      const y = facts[i]!
      if (x.at !== y.at) return false
      if (x.value === y.value) return true
      if (x.reads === 'literal' || y.reads === 'literal') return false
      if (
        isClock(x.reads) &&
        x.reads === y.reads &&
        (!(renamed.has(x.value) || renamed.has(y.value)) || to.get(x.value) === y.value)
      )
        return true
      const whole = readings(x.at, v => v)
      if (!once(whole, x.value) || !once(whole, y.value)) return false
      if (to.get(x.value) === y.value) return true
      if (x.reads !== 'text' || y.reads !== 'text') return false
      if (isInstant(x.value) && isInstant(y.value)) return true
      const [xs, ys] = [wordsOf(x.value), wordsOf(y.value)]
      return (
        xs.gaps === ys.gaps &&
        xs.words.every((v, j) => {
          const w = ys.words[j]!
          if (v === w) return true
          const served = readings(x.at, text => wordsOf(text).words[j])
          return once(served, v) && once(served, w) && renamedWord(v, w, to)
        })
      )
    })
  )
}

/**
 * Paired non-clock quantity facts in aligned positions: filtering each side alone would shift later positions whenever
 * one run's constant timestamp happens to match that run's own `Date` and not another run's.
 */
function alignedQuantities(
  b: SetupWrite,
  t: SetupWrite,
): readonly [readonly AnsweredFact[], readonly AnsweredFact[]] {
  const [bf, tf] = [b.answer.facts ?? [], t.answer.facts ?? []]
  if (bf.length !== tf.length) return [[], []]
  const bs: AnsweredFact[] = []
  const ts: AnsweredFact[] = []
  for (const [i, x] of bf.entries()) {
    const y = tf[i]!
    if (x.reads === 'quantity' || y.reads === 'quantity') {
      bs.push(x)
      ts.push(y)
    }
  }
  return [bs, ts]
}

/** The write sends or was answered one of `objects`. */
function namesAny(w: SetupWrite, objects: ReadonlySet<string>): boolean {
  const texts = [...w.op.atoms, ...(w.answer.facts ?? [])].map(x => x.value)
  return [...texts, ...(w.op.headers?.values() ?? []), ...w.served.map(([, v]) => v)].some(
    text => objects.has(text) || wordsOf(text).words.some(word => objects.has(word)),
  )
}

/**
 * The write may put one run's object in a state of its own: it names a run's object, lists several elements (a pool with
 * a capacity per position), or is addressed to or below a collection `run` creates its objects in.
 */
const setsObjectsApart = (
  w: SetupWrite,
  run: readonly SetupWrite[],
  objects: ReadonlySet<string>,
): boolean =>
  w.op.listed ||
  namesAny(w, objects) ||
  run.some(m => m.minted.length > 0 && m.path.every((x, i) => w.path[i] === x))

/**
 * Aligned at the first exchange that minted a renamed object, both runs' setups are the same requests by the same
 * actors, the objects renamed. A write only one run sends voids the twin, before the mint (raising a default limit) as
 * after it (raising the fresh object's own). Only the run that opens the round may send more before its mint: those
 * writes precede every run, so they are in force for all of them, unless one may tell the runs' objects apart
 * ({@link setsObjectsApart}). Each pair must send the same headers and cookies and be answered alike too. A write can name an object
 * only after the exchange that minted it: a value that differs before that is another parameter (`max: 2` against
 * `max: 1`), and one sent unchanged after it must not name either run's object alone ({@link namesAnotherObject}).
 */
function setupsDiverge(
  { opens: burstOpens, forked, writes: burst }: RunSetup,
  { opens: twinOpens, writes: twin }: RunSetup,
  known: Renaming,
  runs: readonly RunSetup[],
  inStep: MovesInStep,
): boolean {
  const renamed = [...known.to]
  if (renamed.length === 0) return false
  const mints = (run: readonly SetupWrite[], side: 0 | 1) =>
    renamed.map(pair => {
      const slot = freshSlot(burst, twin, pair[0], pair[1])
      return run.findIndex(w => w.served.some(([s, v]) => s === slot && v === pair[side]))
    })
  const mintedAt = mints(burst, 0)
  const lead = Math.min(...mintedAt) - Math.min(...mints(twin, 1))
  if ((lead > 0 && (forked || !burstOpens)) || (lead < 0 && (forked || !twinOpens))) return true
  const objects = new Set(renamed.flat())
  const ahead = lead > 0 ? burst.slice(0, lead) : twin.slice(0, -lead)
  const opening = lead > 0 ? burst : twin
  if (ahead.some(w => setsObjectsApart(w, opening, objects))) return true
  const [bs, ts] = [burst.slice(Math.max(0, lead)), twin.slice(Math.max(0, -lead))]
  /** The objects minted before the aligned write `i`: the only ones it can name. */
  const mintedBefore = (i: number) => {
    const pairs = renamed.filter((_, k) => mintedAt[k]! - Math.max(0, lead) < i)
    return { to: new Map(pairs), from: new Map(pairs.map(([x, y]) => [y, x])) }
  }
  const same = (b: SetupWrite, t: SetupWrite, { to, from }: Pick<Renaming, 'to' | 'from'>) =>
    b.whole &&
    t.whole &&
    b.op.origin === t.op.origin &&
    b.op.key === t.op.key &&
    sameHeaders(b.op, t.op, to) &&
    sameSender(b.op, t.op) &&
    b.op.atoms.length === t.op.atoms.length &&
    b.op.atoms.every((x, i) => {
      const y = t.op.atoms[i]!
      return x.at === y.at && (x.value === y.value || (x.names && to.get(x.value) === y.value))
    }) &&
    !namesAnotherObject(b.op.stated, t.op.stated, { to, from }) &&
    !inStep(b.op.atoms, t.op.atoms) &&
    !inStep(...alignedQuantities(b, t)) &&
    answeredAlike(b.answer, t.answer, known, runs)
  return bs.length !== ts.length || !bs.every((b, i) => same(b, ts[i]!, mintedBefore(i)))
}

/**
 * Runs on their own equal forks that race one kept object (`/shifts/7` on every copy) rename nothing, so no mint aligns
 * their setups; they still start alike only if each fork took the same writes, each pair one request answered with one
 * status. A write only the opening run shows refuses too: no mark in the ledger tells a write on the start state every
 * fork copies from one on the opening run's own fork (a limit raised there alone).
 */
function forkWritesDiverge(burst: RunSetup, twin: RunSetup, { to }: Renaming): boolean {
  if (!burst.forked || !twin.forked) return false
  if (burst.writes.length !== twin.writes.length) return true
  return !burst.writes.every((b, i) => {
    const t = twin.writes[i]!
    return (
      b.whole &&
      t.whole &&
      b.op.origin === t.op.origin &&
      b.op.key === t.op.key &&
      b.answer.status === t.answer.status &&
      sameHeaders(b.op, t.op, to) &&
      sameSender(b.op, t.op) &&
      b.op.atoms.length === t.op.atoms.length &&
      b.op.atoms.every((x, j) => {
        const y = t.op.atoms[j]!
        return x.at === y.at && (x.value === y.value || (x.names && to.get(x.value) === y.value))
      })
    )
  })
}

/**
 * A twin request carries an idempotency key an earlier request already used. The app may answer it from its store or refuse
 * it as reused, so its refusal shows no single winner. A run on its own fork meets only the keys of that run.
 */
function twinReplaysKey(
  p: FactEvidenceProjection,
  twins: readonly (readonly RaceOperation[])[],
  setupOf: (i: number) => RunSetup,
): boolean {
  const ledger = p.facts.flatMap(f => p.arm(f) ?? []).map(keyedRequest)
  return twins.some((twin, i) => {
    const { forked, writes } = setupOf(i)
    const met = forked ? [...writes.map(w => w.op), ...twin].map(o => o.keyed) : ledger
    // Every other request counts unless host order proves that it came after the twin's.
    return twin.some(({ keyed: t }) =>
      met.some(
        o =>
          o.id !== t.id &&
          o.keys.some(k => t.keys.includes(k)) &&
          !strictlyBeforeByHostOrder(t, o, () => true),
      ),
    )
  })
}

/**
 * The values no twin may rename: every value that cannot name an object, and every value at a position where two burst
 * slots of one key differ. Those tell the competing slots apart, so renaming one would let one order stand for both.
 */
function fixedValues(
  burst: readonly RaceOperation[],
  twins: readonly (readonly RaceOperation[])[],
): ReadonlySet<string> {
  const fixed = new Set(
    [burst, ...twins].flat().flatMap(o => o.atoms.flatMap(a => (a.names ? [] : [a.value]))),
  )
  const valuesAt = (o: RaceOperation, at: string) =>
    o.atoms.flatMap(a => (a.at === at ? [a.value] : []))
  for (const a of burst)
    for (const b of burst)
      if (a.key === b.key)
        for (const { at, value } of a.atoms)
          if (JSON.stringify(valuesAt(a, at)) !== JSON.stringify(valuesAt(b, at))) fixed.add(value)
  return fixed
}

/**
 * Some burst slot's own operation, on its target by its actor, goes first in no twin: a one-way exclusion (a manager may
 * still approve after a member, never the reverse) then reads as a race. The leaf's own coverage counts keys alone.
 */
function slotNeverFirst(burst: readonly RaceOperation[], relations: readonly Renaming[]): boolean {
  const slot = (o: RaceOperation) => JSON.stringify([o.exact, o.actor])
  const firsts = new Set(
    relations.flatMap(({ ops }) => {
      const [first] = [...ops].sort(([, a], [, b]) => a.sent - b.sent)
      return first === undefined ? [] : [slot(first[0])]
    }),
  )
  return !burst.every(o => firsts.has(slot(o)))
}

/**
 * U-20b: a conserved-quantity round whose runs send different bodies, where more than fresh ids differs. No canary marks
 * its slots, so a changed amount would move the quantity by itself. Every renamed value must be fresh, no number (an
 * amount may equal a fresh numeric id), and renamed in every twin (the burst's own request id sent again is answered from
 * the app's store); every other byte of each body stays the same.
 */
function bodiesMisnamed(
  relations: readonly Renaming[],
  isFresh: (i: number, x: string, y: string) => boolean,
): boolean {
  if (relations.every(({ ops }) => ops.every(([b, t]) => b.body !== null && b.body === t.body)))
    return false
  return !relations.every(
    ({ to, ops }, i) =>
      [...to].every(
        ([x, y]) =>
          !readsAsNumber(x) &&
          !readsAsNumber(y) &&
          isFresh(i, x, y) &&
          relations.every(r => r.to.has(x)),
      ) &&
      ops.every(([b, t]) => b.body !== null && t.body !== null && sameWords(b.body, t.body, to)),
  )
}

/**
 * The leaf's order coverage counts distinct `operationKey`s. When one run sends one key to several exact targets (path,
 * query or body values), those are distinct operations too: every twin must send the burst's own targets, and each
 * target must go first in some twin (else a one-way exclusion between two objects reads as a race). A twin on its own
 * fresh object still sends the burst's targets when identical setup requests created both objects ({@link freshSlot})
 * and no other setup write tells the runs apart ({@link setupsDiverge});
 * every other value must be equal ({@link fixedValues}). A run with one target per key keeps the leaf's order reading,
 * and its twins must relate their objects as the burst does (approving one order and cancelling ANOTHER is no race on
 * one order) and send the same literals. Once a setup served any value such a run sends, the wire shows where its objects
 * come from, so every renamed value must be fresh and the setups alike there too (`mode: 'multi'` is no object).
 */
export function targetOrderUncovered(p: FactEvidenceProjection, e: MixedOpRaceEvidence): boolean {
  const inv = e.race.invariant
  const canaries = new Map(
    inv.kind === 'single_winner'
      ? [inv.burst, ...inv.sequential].flatMap(r => r.slots.map(s => [s.id, s.canary.value]))
      : [],
  )
  const jar = cookieLedger(p, e)
  const runOf = (arms: readonly CustodyArm[]) =>
    arms.map(a => raceOperation(p, a, canaries.get(a.fact.exchangeId), jar))
  const burst = runOf(e.racers)
  const twins = e.twins.map(runOf)
  const keysOf = (ops: readonly RaceOperation[]) => new Set(ops.map(o => o.key)).size
  const split = [burst, ...twins].some(ops => new Set(ops.map(o => o.exact)).size !== keysOf(ops))
  const setups = setupWrites(p, e, jar)
  const [burstSetup = NO_SETUP, ...twinSetups] = setups
  const setupOf = (i: number) => twinSetups[i] ?? NO_SETUP
  if (twinReplaysKey(p, twins, setupOf)) return true
  const isFresh = (i: number, x: string, y: string) =>
    freshSlot(burstSetup.writes, setupOf(i).writes, x, y) !== null
  const diverge = (relations: readonly Renaming[], judged: (i: number) => boolean) => {
    if (inv.kind === 'conserved_quantity' && bodiesMisnamed(relations, isFresh)) return true
    const inStep = movesInStepOver(relations)
    return relations.some(
      (known, i) =>
        forkWritesDiverge(burstSetup, setupOf(i), known) ||
        (judged(i) &&
          (known.ops.some(([b, t]) => inStep(b.atoms, t.atoms)) ||
            setupsDiverge(burstSetup, setupOf(i), known, setups, inStep))),
    )
  }
  if (!split) {
    const relations = twins.flatMap(t => sameObjectRelation(burst, t) ?? [])
    if (relations.length !== twins.length) return true
    const served = (i: number) => {
      const values = [burstSetup, setupOf(i)].flatMap(r => r.writes.flatMap(w => w.served))
      const sent = new Set([...burst, ...twins[i]!].flatMap(o => o.atoms.map(a => a.value)))
      return values.some(([, v]) => sent.has(v))
    }
    if (relations.some(({ to }, i) => served(i) && ![...to].every(([x, y]) => isFresh(i, x, y))))
      return true
    return diverge(relations, served) || slotNeverFirst(burst, relations)
  }
  const fixed = fixedValues(burst, twins)
  const relations: Renaming[] = []
  for (const [i, twin] of twins.entries()) {
    const admits = (x: SlotAtom, y: SlotAtom) =>
      x.value === y.value ||
      (x.names &&
        y.names &&
        !fixed.has(x.value) &&
        !fixed.has(y.value) &&
        isFresh(i, x.value, y.value))
    // Burst slots of one key differ only in fixed values, so a slot's twin is unique up to an identical request.
    const matched = new Set<RaceOperation>()
    let known = NO_RENAMING
    for (const b of burst) {
      const hit = twin.flatMap(t => {
        const next =
          matched.has(t) || t.origin !== b.origin ? null : relateOperation(b, t, known, admits)
        return next === null ? [] : [{ t, next }]
      })[0]
      if (hit === undefined) return true
      matched.add(hit.t)
      known = hit.next
    }
    if (matched.size !== twin.length) return true
    relations.push(known)
  }
  return diverge(relations, () => true) || slotNeverFirst(burst, relations)
}
