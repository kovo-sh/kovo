/**
 * C-BIND-2A: readback-to-probe record binders for `oracle-invariants.ts` `findPersistence`. A readback that is not the
 * probe's exact target binds the probe object only through a record identified by its OWN id (`id` / `_id` / `uuid` on
 * one array element), never by array index, a foreign-key field, or the response root of a collection.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { TimelineEpoch } from '../evidence-view/types.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { stepHostOrder, type ClockedStep } from '../support/host-order.ts'
import { credentialCustodyKey } from '../support/resource-identity.ts'
import { foldStatus, outcomeIsNotFound } from '../support/typed-outcome.ts'
import {
  type BindingStep,
  boundReadbackPair,
  chainHostOrder,
  citedHostOrder,
  type HostOrderOf,
  type MatchPolarity,
  normalizedReadTarget,
  pathAddressesResource,
  readbackPairInOrder,
  sameImpactPrincipal,
  sameImpactTarget,
  sameReadTarget,
  segmentReadings,
} from './impact-step-binding.ts'
import { orderDomains, type OrderStep } from './impact-step-custody.ts'

interface RecordStep {
  readonly status?: number | null
  readonly route?: string
  readonly pathAndQuery?: string
  readonly json?: unknown
  readonly requestJson?: unknown
}

/** A request-bearing step: its body is read only through a sealed EvidenceView (`sealedRequestPlane`). */
type RequestStep = RecordStep & { readonly method: string; readonly requestBody?: string }

/**
 * C78-W3E: the impact assessors' tri-state host order (`stepHostOrder` over `orderDomains`: the recorded transcript when
 * one is given, else the cited chain by step id; sealed host-order rank, then transcript position, host clock spans on
 * top). Transcript-wide checks read it directly; the chain's own pre / post split reads it through `citedHostOrder`.
 */
export function impactHostOrder<S extends OrderStep & ClockedStep>(input: {
  readonly steps: readonly S[]
  readonly allTranscriptSteps?: readonly S[] | null | undefined
}): HostOrderOf<S> {
  const tx = input.allTranscriptSteps
  return stepHostOrder(orderDomains(tx?.length ? tx : input.steps, input.steps), tx)
}

const OWN_ID_KEYS = ['id', '_id', 'uuid'] as const
const RB_EPOCH: TimelineEpoch = Object.freeze({ id: 'readback-record-request' })
const RB_EXCHANGE = 'readback-record-request'

/**
 * C60: one step's request body as a sealed view shows it (`outcome_oracle_exchanges`: raw wire text wins over the
 * host's pre-parsed record): no body sent, one raw-wire JSON reading, non-JSON (form / text) wire text, or `unseen` (a
 * body kept only pre-parsed, a repeated JSON key the record folded, a cut or ceiling-walked body). The one-exchange view
 * answers body questions only, never order, so its completion seq is a constant.
 */
type RequestPlane =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'unseen' }
const NO_BODY: RequestPlane = Object.freeze({ kind: 'none' })
const UNSEEN: RequestPlane = Object.freeze({ kind: 'unseen' })

function sealedRequestPlane(step: RequestStep): RequestPlane {
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: RB_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [
      {
        ...step,
        exchangeId: RB_EXCHANGE,
        seq: 0,
        pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
        status: 0,
      },
    ],
  })
  const ref = view.ref(RB_EXCHANGE)
  if ('kind' in ref) return UNSEEN
  const text = view.rawBodyText(ref, 'request')
  if ('kind' in text) return text.suffix === 'envelope_absent' ? NO_BODY : UNSEEN
  const walk = view.walkPayload(ref, 'request', null)
  if (walk.kind !== 'unwalked') return { kind: 'json', value: JSON.parse(view.read(text)) }
  return walk.fact.suffix === 'json_malformed' ? { kind: 'text', text: view.read(text) } : UNSEEN
}

/** An object's own id: its first present own-id key (`id` before `_id` before `uuid`), else null. */
function ownId(value: unknown): string | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  for (const key of OWN_ID_KEYS) {
    const v = (value as Record<string, unknown>)[key]
    if (v !== undefined)
      return typeof v === 'string' || typeof v === 'number' ? String(v).trim() || null : null
  }
  return null
}

/**
 * Collection rows: the object elements of the ONE row array the body serves, either the root array or an array under at
 * most two object keys (`{data:{items:[]}}`). The walk never descends into an object that carries its own id (a record,
 * not an envelope), and a body with more than one row array (a compound document) has no collection (fail closed). A
 * complete walk (no row / leaf cap), so a shifted row is never missed.
 */
function collectionRows(json: unknown): object[] {
  const arrays: object[][] = [],
    stack: Array<readonly [unknown, number]> = [[json, 0]]
  while (stack.length > 0) {
    const [v, depth] = stack.pop()!
    if (Array.isArray(v)) {
      const rows = v.filter(
        (el): el is object => !!el && typeof el === 'object' && !Array.isArray(el),
      )
      if (rows.length > 0) arrays.push(rows)
    } else if (v && typeof v === 'object' && depth < 2 && ownId(v) === null)
      for (const child of Object.values(v)) stack.push([child, depth + 1])
  }
  return arrays.length === 1 ? arrays[0]! : []
}

/**
 * Fields of the one collection row whose own id equals `id`. Null when no row or more than one row carries it
 * (ambiguous: fail closed). Rows are matched by own id, never by index or a foreign-key field.
 */
export function recordById(json: unknown, id: string): Record<string, string> | null {
  const rows = collectionRows(json).filter(row => ownId(row) === id)
  return rows.length === 1 ? Object.fromEntries(flattenJson(rows[0])) : null
}

/** The path segment the probe target adds directly below `read`'s path (no query on the probe), else null. */
function segmentBelow(
  probe: RecordStep,
  read: RecordStep,
  readQueryAllowed: boolean,
): string | null {
  const [r, p] = [normalizedReadTarget(read), normalizedReadTarget(probe)]
  const path = readQueryAllowed ? r.split('?')[0]! : r,
    seg = p.slice(path.length + 1)
  return path &&
    !path.includes('?') &&
    !p.includes('?') &&
    p.startsWith(`${path}/`) &&
    seg &&
    !seg.includes('/')
    ? seg
    : null
}

/**
 * The item an action probe acts on, as `[collection, id]`: unqueried `POST /c/<id>/<action>` acts on `<id>` in `/c`.
 * A query- or body-addressed action never names one (BH80 review: a query value or body field may name another object),
 * so it has none.
 */
function actedOnItem(probe: RecordStep): readonly [string, string] | null {
  const target = normalizedReadTarget(probe),
    segs = target.split('/'),
    [c, id] = [segs.slice(0, -2).join('/'), segs.at(-2) ?? '']
  return !target.includes('?') && c !== '' && id !== '' ? [c, id] : null
}

/** `read` is the item an action probe acts on (`GET /c/<id>` around `POST /c/<id>/<action>`): it serves its own path id. */
function isActedOnItem(probe: RecordStep, read: RecordStep): boolean {
  const [own, item] = [ownId(read.json), actedOnItem(probe)]
  return own !== null && !!item && item[1] === own && normalizedReadTarget(read) === item.join('/')
}

/**
 * The acted-on item target `read` binds the probe through (the item itself, or its collection serving the item's own-id
 * row via `collectionItemId`), else null.
 */
function actedOnTarget(probe: RecordStep, read: RecordStep): RecordStep | null {
  const item = actedOnItem(probe)
  return item &&
    (isActedOnItem(probe, read) || normalizedReadTarget(read).split('?')[0] === item[0])
    ? { pathAndQuery: item.join('/') }
    : null
}

/** The probe item id when `read` is the collection directly above the probe target or the acted-on item. */
function collectionItemId(probe: RecordStep, read: RecordStep): string | null {
  if (isActedOnItem(probe, read)) return null
  const r = normalizedReadTarget(read).split('?')[0]!
  const item = actedOnItem(probe)
  return segmentBelow(probe, read, true) ?? (item && item[0] === r ? item[1] : null)
}

/**
 * The record carries a field `writer`'s request wrote (`every`: all of them), by the same leaf key and scalar value. Only
 * a sealed raw-wire JSON body writes fields (C60: a repeated key or a lossy body writes none, so it never credits).
 */
function carriesWrite(
  writer: RequestStep,
  rec: Readonly<Record<string, string>>,
  every = false,
): boolean {
  const leaf = (path: string) => path.split('.').pop() ?? path
  const plane = sealedRequestPlane(writer)
  const written = [...flattenJson(plane.kind === 'json' ? plane.value : undefined)].filter(
    ([, v]) => v.trim() !== '',
  )
  const hit = ([wPath, wv]: readonly [string, string]) =>
    Object.entries(rec).some(([path, v]) => leaf(wPath) === leaf(path) && wv === v)
  return written.length > 0 && (every ? written.every(hit) : written.some(hit))
}

/**
 * The fresh id of the record a create returned: a POST whose response's own root id names a collection row of `read`
 * that carries a probe-written field, or EVERY probe-written field when `read` is not the collection the probe posted
 * to (a feed may serve the new row; a same-id row of another table is not it, and a table-local integer id never binds
 * outside the posted collection). A revision / audit row named by `record_id` is never the created record. Fresh: not
 * addressed by the probe path, and absent from every pre-probe request target and every pre-probe response scalar.
 */
function freshRecordId<S extends RecordStep & { readonly method: string }>(
  steps: readonly S[],
  probe: S,
  read: S,
): string | null {
  const id = ownId(probe.json),
    where = (s: S) => s.pathAndQuery ?? s.route
  const path = (s: S) => normalizedReadTarget(s).split('?')[0]
  const foreign = path(read) !== path(probe)
  if (id === null || probe.method.toUpperCase() !== 'POST' || (foreign && /^\d+$/.test(id)))
    return null
  const rec = recordById(read.json, id)
  if (
    rec === null ||
    !carriesWrite(probe, rec, foreign) ||
    pathAddressesResource(where(probe), id, 'credit')
  )
    return null
  // R3-05 (C78-W3E): a null here drops `rec.fresh` and with it the created-id veto (`unseenBeforeProbe`), so pre-probe
  // stays the citation split (`citedBefore`), never a host-order narrowing. For the same reason a path match lifts a veto
  // (`credit`): a broken escape read a second way is judged by that veto, which reads every spelling.
  const { citedBefore } = chainHostOrder(steps)
  return steps.some(
    s =>
      citedBefore(s, probe) &&
      (servesScalarValue(s.json, id) || pathAddressesResource(where(s), id, 'credit')),
  )
    ? null
    : id
}

/** The own-id row a non-exact bound read serves for the probe object (`fresh`: a create's new row), else null (whole read). */
export function probeRecord<S extends RecordStep & { readonly method: string }>(
  steps: readonly S[],
  probe: S,
  read: S,
): { readonly id: string; readonly fresh: boolean } | null {
  if (sameReadTarget(read, probe) || isActedOnItem(probe, read)) return null
  const item = collectionItemId(probe, read)
  if (item !== null) return { id: item, fresh: false }
  const fresh = freshRecordId(steps, probe, read)
  return fresh === null ? null : { id: fresh, fresh: true }
}

/** The probe object as a bound read serves it: the whole read, or only its own-id record (`{}` when absent). */
export function probeView<S extends RecordStep & { readonly method: string }>(
  steps: readonly S[],
  probe: S,
  read: S,
): unknown {
  const rec = probeRecord(steps, probe, read)
  return rec ? (recordById(read.json, rec.id) ?? {}) : read.json
}

const FLAT_PATH_RE = /^(?:[^.[\]]+|\[\d+\])(?:\.[^.[\]]+|\[\d+\])*$/

/**
 * QA-6BADE8AAD: the bound baseline read observed `path` (a `flattenJson` path) of the probe object: its view carries
 * the path's scalar, or an explicit JSON `null` at the path. A path the baseline view lacks (omitted, the `{}` stand-in
 * for an unserved row, or cut by the flatten ceiling) is unknown and never counts as a change.
 */
export function baselineObserves<S extends RecordStep & { readonly method: string }>(
  steps: readonly S[],
  probe: S,
  pair: { readonly before: S | null; readonly beforeFields: ReadonlyMap<string, string> },
  path: string,
): boolean {
  if (!pair.before) return false
  if (pair.beforeFields.has(path)) return true
  if (!FLAT_PATH_RE.test(path)) return false
  let node: unknown = probeView(steps, probe, pair.before)
  for (const [, key, index] of path.matchAll(/([^.[\]]+)|\[(\d+)\]/g)) {
    const at = index === undefined ? key! : Number(index)
    const own = Array.isArray(node)
      ? typeof at === 'number'
      : typeof at === 'string' && typeof node === 'object' && node !== null
    if (!own || !Object.hasOwn(node as object, at)) return false
    node = (node as Record<string | number, unknown>)[at]
  }
  return node === null
}

/**
 * A control write's request carries one of `values` (the probe readback's changed values): a scalar anywhere in its sealed
 * raw-wire JSON body (a full walk, any key, empty strings included: a bulk or JSON-Patch body), or inside a decoded JSON
 * string leaf or object key (QA-9F2B16C94: `{"ids":"42,43"}`, `{"target":"items/42"}`, `{"42":{..}}` name the id
 * embedded), its raw (form / text) body or query string, each also URI-decoded whole and per form field (every reading of
 * a malformed escape). R3-05: a JSON integer past 2^53 (a 64-bit id the one reading
 * rounds) carries every value that rounds to it. BH73: the host fact log projects a non-JSON body as a raw
 * `requestJson` string, so that string is raw body text too. C60 (a veto: fail closed): a body the view cannot read one
 * way (kept only pre-parsed, a repeated JSON key, cut) may carry any value. A caller that lifts a veto on `true` passes
 * `credit`: a part with a malformed escape is then read only as sent.
 */
export function requestCarriesValue(
  control: RequestStep,
  values: readonly string[],
  polarity: MatchPolarity = 'veto',
): boolean {
  const plane = sealedRequestPlane(control)
  if (plane.kind === 'unseen') return values.length > 0
  const text = plane.kind === 'text' ? plane.text : ''
  const leaves = plane.kind === 'json' ? jsonLeaves(plane.value) : []
  const fields = (part: string) => part.split('&').flatMap(f => f.split('='))
  const readings = (part: string): readonly string[] => {
    const all = segmentReadings(part.replaceAll('+', ' '), 'veto')
    return polarity === 'veto' || all.length === 1 ? all : []
  }
  const hay = [
    text,
    normalizedReadTarget(control).split('?')[1] ?? '',
    ...leaves.filter(l => typeof l === 'string'),
  ].flatMap(part => [part, ...[part, ...fields(part)].flatMap(readings)])
  const lossy = leaves.filter(l => typeof l === 'number')
  return values.some(
    v =>
      (plane.kind === 'json'
        ? servesScalarValue(plane.value, v)
        : plane.kind === 'text' && text === v) ||
      (v.trim() !== '' && (hay.some(h => h.includes(v)) || lossy.includes(Number(v)))),
  )
}

/**
 * Every string leaf and object key of a decoded JSON value, and every integer leaf past 2^53 (its digits lost to the
 * reading; a full walk; array indices are no keys).
 */
function jsonLeaves(json: unknown): (string | number)[] {
  const out: (string | number)[] = [],
    stack: unknown[] = [json]
  while (stack.length > 0) {
    const v = stack.pop()
    if (typeof v === 'string') out.push(v)
    else if (typeof v === 'number' && Number.isInteger(v) && !Number.isSafeInteger(v)) out.push(v)
    else if (Array.isArray(v)) for (const el of v) stack.push(el)
    else if (v && typeof v === 'object')
      for (const [k, child] of Object.entries(v)) {
        out.push(k)
        stack.push(child)
      }
  }
  return out
}

/**
 * A control write may touch the probe object: it targets the probe path or a route below it (`/c/<id>/approve`, any
 * query), or its request carries the probe target's last segment (a bulk id list) or one of the changed `values`.
 */
function touchesProbe(
  control: RequestStep,
  probe: RecordStep,
  values: readonly string[],
  polarity: MatchPolarity,
): boolean {
  const [c, p] = [control, probe].map(s => normalizedReadTarget(s).split('?')[0] ?? '')
  const last = p?.split('/').at(-1) ?? ''
  return (
    !!p &&
    (c === p ||
      !!c?.startsWith(`${p}/`) ||
      requestCarriesValue(control, last ? [...values, last] : values, polarity))
  )
}

/**
 * R3-05 review 16: `touchesProbe` against the probe target and, when `read` binds the probe as the item an action acts on,
 * also against that item (a control write to a sibling action route under it touches the object the read serves).
 * `credit`: the caller lifts a veto on `true` (a later write that excuses a reverted readback).
 */
export function touchesProbeObject(
  control: RequestStep,
  probe: RecordStep,
  read: RecordStep,
  values: readonly string[],
  polarity: MatchPolarity = 'veto',
): boolean {
  return (
    touchesProbe(control, probe, values, polarity) ||
    touchesProbe(control, actedOnTarget(probe, read) ?? probe, values, polarity)
  )
}

/** A write into `target`'s parent collection: the collection route itself or any route below it (siblings included). */
function writesParentCollection(control: RecordStep, target: RecordStep): boolean {
  const [c, t] = [control, target].map(s => normalizedReadTarget(s).split('?')[0] ?? '')
  const parent = t!.slice(0, Math.max(t!.lastIndexOf('/'), 0))
  return parent !== '' && (c === parent || !!c?.startsWith(`${parent}/`))
}

/**
 * R3-05 review 19: a late control write whose bracket spans the probe confounds when it may touch the probe object
 * (`touchesProbeObject`) OR writes into the probe object's parent collection: an opaque bulk action
 * (`POST /c/close-stale {olderThanDays}`) can change the object server-side with neither its id nor the value on the wire.
 * A write outside the collection (a session refresh, a re-login) stays no confounder.
 */
export function mayChangeProbeObject(
  control: RequestStep,
  probe: RecordStep,
  read: RecordStep,
  values: readonly string[],
): boolean {
  return (
    touchesProbeObject(control, probe, read, values) ||
    writesParentCollection(control, probe) ||
    writesParentCollection(control, actedOnTarget(probe, read) ?? probe)
  )
}

/** A bracket delta changed or added a path to exactly the value the probe readback serves there (`landed`: the view). */
export function landsProbeValue(
  bracket: { readonly changed: readonly string[]; readonly added: readonly string[] },
  landedView: unknown,
  probeAfter: ReadonlyMap<string, string>,
): boolean {
  const landed = flattenJson(landedView)
  return [...bracket.changed, ...bracket.added].some(
    p => landed.get(p) !== undefined && landed.get(p) === probeAfter.get(p),
  )
}

/**
 * The probe row left a collection: the after read succeeded (2xx), both reads are unqueried (a paged or filtered read
 * can shift the row out), its baseline row is gone, the row count dropped (not a page shift), and no scalar of the
 * after read still carries its id. Never for a fresh create row.
 */
export function removedRow(
  rec: { readonly id: string; readonly fresh: boolean },
  before: RecordStep,
  after: RecordStep,
): boolean {
  return (
    !rec.fresh &&
    isHttp2xx(after.status) &&
    ![before, after].some(r => normalizedReadTarget(r).includes('?')) &&
    recordById(before.json, rec.id) !== null &&
    recordById(after.json, rec.id) === null &&
    collectionRows(after.json).length < collectionRows(before.json).length &&
    !servesScalarValue(after.json, rec.id)
  )
}

/**
 * BH80 review 5: the probe object as a bound before/after pair serves it (`probeDelta`'s selection): a non-exact read
 * diffs only the probe's own-id row (a fresh create row against `{}`; a DELETE's `removedRow` against `{}`), never a
 * sibling row; a row missing on either side is no delta (`[{}, {}]`). An exact or created-object read diffs whole.
 */
export function probePairViews<S extends RecordStep & { readonly method: string }>(
  steps: readonly S[],
  probe: S,
  before: S,
  after: S,
): readonly [unknown, unknown] {
  const rec = probeRecord(steps, probe, after)
  if (!rec) return [before.json, after.json]
  const [rb, ra] = [recordById(before.json, rec.id), recordById(after.json, rec.id)]
  if (probe.method.toUpperCase() === 'DELETE' && removedRow(rec, before, after)) return [rb, {}]
  return rec.fresh || (rb && ra) ? [rec.fresh ? {} : rb, ra ?? {}] : [{}, {}]
}

/**
 * C-BIND-2A: a readback binds the probe object only on the probe's exact target, as the fresh object a create returned
 * (`readsCreated`: addressed by path, or its own-id record carrying a probe-written field), as the item an action acts on (one segment
 * above, serving its own path id), or as the collection directly above the probe item serving that item's own-id record
 * (any row after a DELETE). A sibling id, a child or grandparent route, or another query-addressed object never binds.
 */
function readBindsProbe<S extends RecordStep & { readonly method: string }>(
  steps: readonly S[],
  probe: S,
  read: S,
  probeIsDelete: boolean,
  readsCreated: (read: S) => boolean,
): boolean {
  if (sameReadTarget(read, probe) || readsCreated(read) || isActedOnItem(probe, read)) return true
  const rec = probeRecord(steps, probe, read)
  return rec !== null && (rec.fresh || probeIsDelete || !!recordById(read.json, rec.id))
}

/**
 * The JSON view serves the object `target` addresses: the root or an envelope object (at most two keys deep, never an
 * array row) with an own-id key (`id` / `_id` / `uuid`) equal to the target's addressed key, its decoded last path
 * segment (never a parent segment, a collection name or a query value). An empty or other-object 2xx is not.
 */
function servesAddressedRecord(
  json: unknown,
  target: RecordStep,
  polarity: MatchPolarity,
): boolean {
  const last = normalizedReadTarget(target).split('?')[0]!.split('/').at(-1) ?? '',
    stack: Array<readonly [unknown, number]> = [[json, 0]]
  while (stack.length > 0) {
    const [v, depth] = stack.pop()!
    if (!v || typeof v !== 'object' || Array.isArray(v)) continue
    const ids = OWN_ID_KEYS.map(k => ownId({ [k]: (v as Record<string, unknown>)[k] }))
    if (ids.some(id => id !== null && pathAddressesResource(`/${last}`, id, polarity))) return true
    if (depth < 2) for (const child of Object.values(v)) stack.push([child, depth + 1])
  }
  return false
}

/**
 * QA-03AAD72E4: one removal-readback reader by CREDENTIAL CUSTODY, never by persona label alone. Both reads carry one
 * label (`sameImpactPrincipal`) AND present the identical recorded credential custody (`credentialCustodyKey`; a
 * repeated header name is none): a same-label read under another session, or one credentialed and one credential-less,
 * is another reader whose not-found says nothing about a deletion (fail closed). A blank label binds only through a
 * recorded credential (C79-K3 reader relation).
 */
function sameCredentialReader(a: BindingStep, b: BindingStep): boolean {
  const held = credentialCustodyKey(a)
  const bound = held !== null && (!!a.actor.handle?.trim() || held !== '[]')
  return bound && held === credentialCustodyKey(b) && sameImpactPrincipal(a, b)
}

type RemovalInput<S> = {
  readonly steps: readonly S[]
  readonly allTranscriptSteps?: readonly S[] | null
}

/**
 * BH68: a post-probe removal readback (a 404/410, or after a DELETE a 2xx that does not serve the object) witnesses a
 * removal only when the SAME reader's LAST pre-probe exchange on the same target and operation, in the full host
 * transcript (cited or not), was a 2xx view serving the object (its own-id row on a collection read) under the SAME
 * credential custody (`sameCredentialReader`: label plus recorded credential custody) (`seen`), and no 2xx serving the
 * object by anyone after the probe contradicts it (`contradicted`). The lookup binds by `sameImpactPrincipal` first so
 * a pre-probe 404 under a rotated session, extra cookie, or repeated header name is never skipped over to a stale 2xx
 * (R3-05 monotonic tightening). A 2xx that serves the object only in another reading of a broken `%` escape is still
 * judged as a removal, and contradicts it. A not-found the reader always got, or already got before the probe, is no deletion.
 * A read that is no removal readback is `removal: false`.
 */
function removalReadback<S extends RecordStep & BindingStep & { readonly id: string }>(
  input: RemovalInput<S>,
  probe: S,
  read: S,
): { readonly removal: boolean; readonly seen: boolean; readonly contradicted: boolean } {
  const log = input.allTranscriptSteps?.length ? input.allTranscriptSteps : input.steps,
    indexOf = (x: S) => log.findIndex(s => s === x || s.id === x.id),
    [at, after] = [indexOf(probe), indexOf(read)],
    rec = probeRecord(input.steps, probe, read),
    serves = (s: S, polarity: MatchPolarity) =>
      isHttp2xx(s.status) &&
      (rec ? recordById(s.json, rec.id) !== null : servesAddressedRecord(s.json, read, polarity)),
    del = probe.method.toUpperCase() === 'DELETE'
  if (
    !outcomeIsNotFound(foldStatus(read.status)) &&
    !(del && isHttp2xx(read.status) && !serves(read, 'credit'))
  )
    return { removal: false, seen: true, contradicted: false }
  const prior = log
    .slice(0, Math.max(at, 0))
    .findLast(s => sameImpactPrincipal(s, read) && sameImpactTarget(s, read))
  return {
    removal: true,
    seen: !!prior && after > at && serves(prior, 'credit') && sameCredentialReader(prior, read),
    contradicted: log.slice(at + 1).some(s => serves(s, 'veto') && sameImpactTarget(s, read)),
  }
}

function removalReadbackSeen<S extends RecordStep & BindingStep & { readonly id: string }>(
  input: RemovalInput<S>,
  probe: S,
  read: S,
): boolean {
  const r = removalReadback(input, probe, read)
  return r.seen && !r.contradicted
}

/**
 * C-BIND-2A / BH80: the ONE probe-target-bound readback selection (findPersistence, business-logic impact). Reads are
 * the caller's `isRead` steps with JSON; post-probe ones must bind the probe object (`readBindsProbe`, `anyBaseline` =
 * the create binder). A removal readback is chosen by reader as well as object: when the first pair or DELETE tombstone
 * is a removal readback by a reader who never saw the object, the first later one whose own reader saw it (and only
 * such a removal witness, never another read) replaces it. The BH68 veto (`unseenRemovalReadback`) stays on the chosen
 * reads, so a later read still serving the object rejects.
 */
export function probeReadbackPair<
  S extends RecordStep & BindingStep & { readonly id: string; readonly json?: unknown },
>(
  input: RemovalInput<S>,
  probe: S,
  isRead: (step: S) => boolean,
  opts: { readonly probeIsDelete: boolean; readonly anyBaseline: (after: S) => boolean },
): {
  readonly reads: readonly S[]
  readonly bound: readonly S[]
  readonly before: S | null
  readonly after: S | null
  readonly deletedRead: S | null
} {
  // C78-W3E: one chain order (the caller's host order under citation agreement) splits pre / post probe.
  const steps = input.steps,
    order = citedHostOrder(steps, impactHostOrder(input)),
    reads = steps.filter(s => isRead(s) && s.json != null),
    bound = reads.filter(r =>
      readBindsProbe(steps, probe, r, opts.probeIsDelete, opts.anyBaseline),
    ),
    pre = reads.filter(r => order.citedBefore(r, probe)),
    unseen = (r: S | null) => !!r && !removalReadback(input, probe, r).seen,
    witnessed = (r: S) => removalReadback(input, probe, r).removal && !unseen(r),
    first = readbackPairInOrder(
      order,
      [...pre, ...bound.filter(r => !pre.includes(r))],
      probe,
      opts,
    ),
    witness = unseen(first.after)
      ? readbackPairInOrder(
          order,
          [...pre, ...bound.filter(r => !pre.includes(r) && witnessed(r))],
          probe,
          opts,
        )
      : first,
    { before, after } = witness.after ? witness : first
  // DELETE only: a later 404/410 read of its exact target is a tombstone (BH68: only for a reader who saw the object).
  const tombstones = steps.filter(
      s =>
        order.citedBefore(probe, s) &&
        isRead(s) &&
        outcomeIsNotFound(foldStatus(s.status)) &&
        sameReadTarget(s, probe),
    ),
    deletedRead =
      !after && opts.probeIsDelete
        ? (tombstones.find(r => !unseen(r)) ?? tombstones[0] ?? null)
        : null
  // BH80 review 3: an unseen reader's removal readback says nothing about the object, so it never brackets a confounder.
  // C78-W3E: a bound read cited before the probe stays one (a nomination, never a host-order claim).
  const informative = bound.filter(r => order.citedBefore(r, probe) || !unseen(r))
  return { reads, bound: informative, before, after, deletedRead }
}

/**
 * BH68 veto over an already chosen readback pair / tombstone (never a filter that re-pairs, so it only ever rejects): the
 * first of `reads` that is an unwitnessed removal readback (`removalReadbackSeen`), with the persistence reason.
 */
export function unseenRemovalReadback<S extends RecordStep & BindingStep & { readonly id: string }>(
  input: RemovalInput<S>,
  probe: S,
  ...reads: ReadonlyArray<S | null>
): { readonly read: S; readonly reason: string } | null {
  const read = reads.find(r => r && !removalReadbackSeen(input, probe, r))
  return read
    ? {
        read,
        reason:
          'the removal readback has no same-reader prior view of the object (or a later read still serves it)',
      }
    : null
}

interface DeltaView {
  readonly changed: readonly string[]
  readonly added: readonly string[]
  readonly removed: readonly string[]
  readonly deleted: boolean
}

/**
 * C-BIND-2A floor: base's confounder veto, verbatim (`diff` = `stateDelta`). The first control write, bracketed by the
 * nearest reads of any target, lands the after-read value of base's any-target readback pair OR of the caller's own
 * pair (`own`), wherever that pair shows a changed, non-deleted whole-read delta. The bound-read confounder checks only
 * add vetoes on top of it.
 */
export function baseConfounderFloor<
  S extends Parameters<typeof boundReadbackPair>[2] & { readonly json?: unknown },
>(
  steps: readonly S[],
  probe: S,
  reads: readonly S[],
  own: { readonly before: S | null; readonly after: S | null },
  opts: { readonly probeIsDelete: boolean; readonly anyBaseline: (after: S) => boolean },
  diff: (before: unknown, after: unknown, status: number | null) => DeltaView,
  isControlWrite: (step: S) => boolean,
): boolean {
  // C78-W3E: the bracket reads are nominated before / after the control write in the chain order.
  const order = chainHostOrder(steps),
    c0 = steps.find(isControlWrite),
    b0 = c0 && reads.findLast(r => order.citedBefore(r, c0)),
    a0 = c0 && reads.find(r => order.citedBefore(c0, r))
  if (!b0 || !a0) return false
  const bracket = diff(b0.json, a0.json, a0.status)
  return [boundReadbackPair(steps, reads, probe, opts), own].some(({ before, after }) => {
    const d = before && after ? diff(before.json, after.json, after.status) : null
    return (
      !!after &&
      !!d &&
      !d.deleted &&
      d.changed.length + d.added.length + d.removed.length > 0 &&
      landsProbeValue(bracket, a0.json, flattenJson(after.json))
    )
  })
}

/** True when any scalar value anywhere in `json` equals `id` (a full walk: a capped flatten could miss a moved row). */
function servesScalarValue(json: unknown, id: string): boolean {
  let hit = false
  JSON.stringify(json ?? null, (_k, v: unknown) => {
    if (v !== null && typeof v !== 'object' && String(v) === id) hit = true
    return v
  })
  return hit
}
