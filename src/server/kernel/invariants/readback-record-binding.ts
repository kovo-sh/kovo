/**
 * C-BIND-2A: readback-to-probe record binders for `oracle-invariants.ts` `findPersistence`. A readback that is not the
 * probe's exact target binds the probe object only through a record identified by its OWN id (`id` / `_id` / `uuid` on
 * one array element), never by array index, a foreign-key field, or the response root of a collection.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { foldStatus, outcomeIsNotFound } from '../support/typed-outcome.ts'
import {
  type BindingStep,
  boundReadbackPair,
  normalizedReadTarget,
  pathAddressesResource,
  sameImpactPrincipal,
  sameImpactTarget,
  sameReadTarget,
} from './impact-step-binding.ts'

interface RecordStep {
  readonly status?: number | null
  readonly route?: string
  readonly pathAndQuery?: string
  readonly json?: unknown
  readonly requestJson?: unknown
}

const OWN_ID_KEYS = ['id', '_id', 'uuid'] as const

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

/** `read` is the item an action probe acts on (`GET /c/<id>` around `POST /c/<id>/<action>`): it serves its own path id. */
function isActedOnItem(probe: RecordStep, read: RecordStep): boolean {
  const own = ownId(read.json)
  return (
    own !== null &&
    segmentBelow(probe, read, false) !== null &&
    normalizedReadTarget(read).split('/').at(-1) === own
  )
}

/** The probe item id when `read` is the collection directly above the probe target (a read-side query is allowed). */
function collectionItemId(probe: RecordStep, read: RecordStep): string | null {
  return isActedOnItem(probe, read) ? null : segmentBelow(probe, read, true)
}

/** The record carries a field `writer`'s request wrote (`every`: all of them), by the same leaf key and scalar value. */
function carriesWrite(
  writer: RecordStep,
  rec: Readonly<Record<string, string>>,
  every = false,
): boolean {
  const leaf = (path: string) => path.split('.').pop() ?? path
  const written = [...flattenJson(writer.requestJson)].filter(([, v]) => v.trim() !== '')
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
    at = steps.indexOf(probe),
    where = (s: S) => s.pathAndQuery ?? s.route
  const path = (s: S) => normalizedReadTarget(s).split('?')[0]
  const foreign = path(read) !== path(probe)
  if (id === null || probe.method.toUpperCase() !== 'POST' || (foreign && /^\d+$/.test(id)))
    return null
  const rec = recordById(read.json, id)
  return rec !== null &&
    carriesWrite(probe, rec, foreign) &&
    !pathAddressesResource(where(probe), id) &&
    !steps.some(
      (s, i) => i < at && (servesScalarValue(s.json, id) || pathAddressesResource(where(s), id)),
    )
    ? id
    : null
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

/**
 * A control write's request carries one of `values` (the probe readback's changed values): a scalar anywhere in its JSON
 * body (a full walk, any key, empty strings included: a bulk or JSON-Patch body), or inside its decoded raw (form / text)
 * body or query string. BH73: the host fact log projects a non-JSON body as a raw `requestJson` string, so that string is
 * raw body text too.
 */
export function requestCarriesValue(
  control: RecordStep & { readonly requestBody?: string },
  values: readonly string[],
): boolean {
  const text = typeof control.requestJson === 'string' ? control.requestJson : ''
  let raw = `${control.requestBody ?? ''} ${text} ${normalizedReadTarget(control).split('?')[1] ?? ''}`
  try {
    raw = decodeURIComponent(raw.replaceAll('+', ' '))
  } catch {
    // Keep the undecoded text.
  }
  return values.some(
    v => servesScalarValue(control.requestJson, v) || (v.trim() !== '' && raw.includes(v)),
  )
}

/**
 * A control write may touch the probe object: it targets the probe path or a route below it (`/c/<id>/approve`, any
 * query), or its request carries the probe target's last segment (a bulk id list) or one of the changed `values`.
 */
function touchesProbe(
  control: RecordStep & { readonly requestBody?: string },
  probe: RecordStep,
  values: readonly string[],
): boolean {
  const [c, p] = [control, probe].map(s => normalizedReadTarget(s).split('?')[0] ?? '')
  const last = p?.split('/').at(-1) ?? ''
  return (
    !!p &&
    (c === p ||
      !!c?.startsWith(`${p}/`) ||
      requestCarriesValue(control, last ? [...values, last] : values))
  )
}

/**
 * R3-05 review 16: `touchesProbe` against the probe target and, when `read` binds the probe as the item an action acts on,
 * also against that item (a control write to a sibling action route under it touches the object the read serves).
 */
export function touchesProbeObject(
  control: RecordStep & { readonly requestBody?: string },
  probe: RecordStep,
  read: RecordStep,
  values: readonly string[],
): boolean {
  return (
    touchesProbe(control, probe, values) ||
    (isActedOnItem(probe, read) && touchesProbe(control, read, values))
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
  control: RecordStep & { readonly requestBody?: string },
  probe: RecordStep,
  read: RecordStep,
  values: readonly string[],
): boolean {
  return (
    touchesProbeObject(control, probe, read, values) ||
    writesParentCollection(control, probe) ||
    (isActedOnItem(probe, read) && writesParentCollection(control, read))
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
 * C-BIND-2A: a readback binds the probe object only on the probe's exact target, as the fresh object a create returned
 * (`readsCreated`: addressed by path, or its own-id record carrying a probe-written field), as the item an action acts on (one segment
 * above, serving its own path id), or as the collection directly above the probe item serving that item's own-id record
 * (any row after a DELETE). A sibling id, a child or grandparent route, or another query-addressed object never binds.
 */
export function readBindsProbe<S extends RecordStep & { readonly method: string }>(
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
function servesAddressedRecord(json: unknown, target: RecordStep): boolean {
  const last = normalizedReadTarget(target).split('?')[0]!.split('/').at(-1) ?? '',
    stack: Array<readonly [unknown, number]> = [[json, 0]]
  while (stack.length > 0) {
    const [v, depth] = stack.pop()!
    if (!v || typeof v !== 'object' || Array.isArray(v)) continue
    const ids = OWN_ID_KEYS.map(k => ownId({ [k]: (v as Record<string, unknown>)[k] }))
    if (ids.some(id => id !== null && pathAddressesResource(`/${last}`, id))) return true
    if (depth < 2) for (const child of Object.values(v)) stack.push([child, depth + 1])
  }
  return false
}

/**
 * BH68: a post-probe removal readback (a 404/410, or after a DELETE a 2xx that does not serve the object) witnesses a
 * removal only when the SAME reader's LAST pre-probe exchange on the same target and operation, in the full host
 * transcript (cited or not), was a 2xx view serving the object (its own-id row on a collection read), and no 2xx serving
 * the object by anyone after the probe contradicts it. A not-found the reader always got, or already got before the
 * probe, is no deletion.
 */
function removalReadbackSeen<S extends RecordStep & BindingStep & { readonly id: string }>(
  input: { readonly steps: readonly S[]; readonly allTranscriptSteps?: readonly S[] | null },
  probe: S,
  read: S,
): boolean {
  const log = input.allTranscriptSteps?.length ? input.allTranscriptSteps : input.steps,
    indexOf = (x: S) => log.findIndex(s => s === x || s.id === x.id),
    [at, after] = [indexOf(probe), indexOf(read)],
    rec = probeRecord(input.steps, probe, read),
    serves = (s: S) =>
      isHttp2xx(s.status) &&
      (rec ? recordById(s.json, rec.id) !== null : servesAddressedRecord(s.json, read)),
    del = probe.method.toUpperCase() === 'DELETE'
  if (
    !outcomeIsNotFound(foldStatus(read.status)) &&
    !(del && isHttp2xx(read.status) && !serves(read))
  )
    return true
  const prior = log
    .slice(0, Math.max(at, 0))
    .findLast(s => sameImpactPrincipal(s, read) && sameImpactTarget(s, read))
  return (
    !!prior &&
    after > at &&
    serves(prior) &&
    !log.slice(at + 1).some(s => serves(s) && sameImpactTarget(s, read))
  )
}

/**
 * BH68 veto over an already chosen readback pair / tombstone (never a filter that re-pairs, so it only ever rejects): the
 * first of `reads` that is an unwitnessed removal readback (`removalReadbackSeen`), with the persistence reason.
 */
export function unseenRemovalReadback<S extends RecordStep & BindingStep & { readonly id: string }>(
  input: { readonly steps: readonly S[]; readonly allTranscriptSteps?: readonly S[] | null },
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
  const c0 = steps.find(isControlWrite),
    b0 = c0 && reads.findLast(r => steps.indexOf(r) < steps.indexOf(c0)),
    a0 = c0 && reads.find(r => steps.indexOf(r) > steps.indexOf(c0))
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
