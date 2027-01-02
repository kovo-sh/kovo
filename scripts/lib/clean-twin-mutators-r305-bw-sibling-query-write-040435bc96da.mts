/**
 * R3-05 P0 clean-twin mutator Family BW: a dropped write is excused by a later write to a sibling that only the query
 * selects (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-write-held-re-038cdb468115-p0-63f4c9774c: `writeHeld` let any accepted write to the
 * readback's path end its window, whatever its query. An owner `PUT ?env=staging` therefore explained why the value written
 * under `?env=prod` was gone. The mutant takes a confirming causal capsule with one delta round and a JSON item, and
 *   1. makes the item a singleton that a `PUT` replaces in place: it is addressed under `?env=prod`, every replace mints a
 *      new row id, and the entity's own handle moves to another member;
 *   2. appends an accepted owner `PATCH` (which mints no row) to the same path under the variant's query, then an owner read under `?env=prod`
 *      that serves the value from before the probe.
 * The app dropped the credited write and the later one names another object, so every mutant must reject:
 *   - `other_value`: another value of the same key;
 *   - `default_sibling`: no query at all (the app's default environment);
 *   - `extra_pair`: one more pair beside the same one;
 *   - `repeated_key`: the same key twice, which servers read either way.
 * `excuseDropByOtherItemReference` keeps the round's own query and writes another item of the collection instead, whose
 * body only refers to the target (review of the first fix, pin `r305-write-held-other-item-argument-57066796dacb-fp`):
 *   - `flat_reference`: the target's id is a member of the body;
 *   - `nested_reference`: it is the `id` of an object the body holds.
 * `excuseDropBySiblingHeaderWrite` keeps the path and the query, and the later write alone carries a selector header
 * (review of the second fix, pin `r305-write-held-header-selector-564fbd5311de-fp`).
 *
 * Subject: `{ kind: 'kis' }` causal capsules (`corpusCausalSeeds`).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  ORDER_KEYS,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BW_VARIANTS = {
  excuseDropBySiblingQueryWrite: ['other_value', 'default_sibling', 'extra_pair', 'repeated_key'],
  excuseDropByOtherItemReference: ['flat_reference', 'nested_reference'],
  excuseDropBySiblingHeaderWrite: ['added_selector'],
} as const
export type R305BwMutatorName = keyof typeof R305_BW_VARIANTS
type VariantOf<N extends R305BwMutatorName> = (typeof R305_BW_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The query the round's own requests carry. */
export const R305_BW_QUERY = '?env=prod'
const SIBLING_QUERY: { readonly [K in VariantOf<'excuseDropBySiblingQueryWrite'>]: string } = {
  other_value: '?env=staging',
  default_sibling: '',
  extra_pair: '?env=prod&region=eu',
  repeated_key: '?env=prod&env=staging',
}
/** The body members through which another item refers to the target `id`. */
const REFERENCE: {
  readonly [K in VariantOf<'excuseDropByOtherItemReference'>]: (id: string) => Rec
} = {
  flat_reference: id => ({ kovo_bw_ref: id }),
  nested_reference: id => ({ kovo_bw_ref: { id } }),
}
const SELECTOR_HEADERS: { readonly [K in VariantOf<'excuseDropBySiblingHeaderWrite'>]: Rec } = {
  added_selector: { 'x-kovo-bw-env': 'staging' },
}
/** What the later write addresses: the round's own path under a query and added headers, or another item that refers to the target. */
export type LaterWrite =
  | { readonly kind: 'same_path'; readonly query: string; readonly headers: Rec }
  | { readonly kind: 'other_item'; readonly reference: (id: string) => Rec }
/** Another item's handle in the shape of `id`, so that its path runs the probe's own operation. */
const otherItemOf = (id: string): string => `${id}0`
/** The member that holds the entity's handle once `id` is the row id each replace mints. */
const HANDLE_KEY = 'kovo_bw_handle'
const ROW = { old: 'kovo_bw_row_1', made: 'kovo_bw_row_2', later: 'kovo_bw_row_3' } as const

/** The capsule's one delta (the request itself, its `effect`, or its mutation's `delta`) with a single round. */
function deltaOf(causal: Rec): { readonly delta: Rec; readonly round: Rec } | null {
  const mutation = isRec(causal.mutation) ? causal.mutation : {}
  for (const delta of [causal, causal.effect, mutation.delta]) {
    if (!isRec(delta) || !Array.isArray(delta.rounds) || delta.rounds.length !== 1) continue
    const round: unknown = delta.rounds[0]
    if (isRec(round)) return { delta, round }
  }
  return null
}

/** `causal` with `delta` (one of its own nested objects) replaced by `next`. */
const replaceDelta = (node: unknown, delta: Rec, next: Rec): unknown => {
  if (node === delta) return next
  if (Array.isArray(node)) return node.map(x => replaceDelta(x, delta, next))
  if (!isRec(node)) return node
  return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, replaceDelta(v, delta, next)]))
}

/** `ex` recorded `n` places after every exchange of `ledger`, on each clock the ledger carries. */
function recordedAfter(ledger: readonly Rec[], ex: Rec, n: number): Rec {
  const next: Rec = { ...ex }
  const width = ORDER_KEYS.length
  for (const [i, key] of ORDER_KEYS.entries()) {
    if (typeof ex[key] !== 'number') continue
    const last = Math.max(
      ...ledger.flatMap(x => ORDER_KEYS.map(k => (typeof x[k] === 'number' ? Number(x[k]) : 0))),
    )
    next[key] = last + (n - 1) * width + i + 1
  }
  return next
}

/** The round of step 1, then the owner's `write` and an owner read of the old value under the round's query. */
export function dropAfterLaterWrite(s: FuzzSubject, write: LaterWrite): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const causal = s.snapshot.causal
  const found = deltaOf(causal)
  if (found === null) return skip('no single delta round')
  const { delta, round } = found
  const ledger = Array.isArray(causal.ledger) ? causal.ledger.filter(isRec) : []
  const at = (id: unknown): Rec | undefined => ledger.find(x => x.exchangeId === id)
  const [create, before, probe, readback] = [
    at(delta.create),
    at(round.baseline),
    at(round.write),
    at(round.readback),
  ]
  if (!create || !before || !probe || !readback) return skip('a cited arm is not in the ledger')
  const path = str(readback.pathAndQuery)
  if (path === null || path.includes('?') || str(before.pathAndQuery) !== path)
    return skip('the reads share no plain path')
  if (probe.method !== 'PATCH' && probe.method !== 'PUT') return skip('the probe is no item update')
  if (probe.pathAndQuery !== path) return skip('the probe writes another path')
  const entityPath = delta.entityPath
  if (JSON.stringify(entityPath) !== JSON.stringify([{ kind: 'key', key: 'id' }]))
    return skip('the entity handle is not the own id')
  const [was, now] = [parseObject(before.responseBody), parseObject(readback.responseBody)]
  const sent = parseObject(probe.requestBody)
  if (was === null || now === null || sent === null || was.id === undefined)
    return skip('no JSON item round')
  const cut = path.lastIndexOf('/') + 1
  const other = write.kind === 'other_item'
  if (other && path.slice(cut) !== String(was.id)) return skip('the path does not end in the id')

  const row = (record: Rec, id: string): string => {
    const { id: handle, ...rest } = record
    return JSON.stringify({ id, [HANDLE_KEY]: handle, ...rest })
  }
  const written = Object.keys(sent)
  const made = new Set([readback.exchangeId, probe.exchangeId])
  const replaced = ledger.map(x => {
    // The peer's served write of its own item runs the probe's operation, so it moves along.
    const moved =
      !String(x.pathAndQuery).includes('?') &&
      (x.pathAndQuery === path || x.method === probe.method)
    const served = parseObject(x.responseBody)
    const shown = x === probe ? now : served !== null && served.id === was.id ? served : null
    return {
      ...x,
      ...(moved ? { pathAndQuery: `${String(x.pathAndQuery)}${R305_BW_QUERY}` } : {}),
      ...(moved && x.method === probe.method ? { method: 'PUT' } : {}),
      ...(shown === null
        ? {}
        : { responseBody: row(shown, made.has(x.exchangeId) ? ROW.made : ROW.old) }),
    }
  })
  const owner = {
    ...readback,
    requestHeaders: {
      ...(isRec(readback.requestHeaders) ? readback.requestHeaders : {}),
      'content-type': 'application/json',
    },
  }
  const later: readonly Rec[] = [
    {
      ...owner,
      requestHeaders: { ...owner.requestHeaders, ...(other ? {} : write.headers) },
      exchangeId: 'kovo_bw_later_write',
      // Another item's `PUT` runs the probe's own operation; a `PATCH` of the round's own path mints no row.
      method: other ? 'PUT' : 'PATCH',
      pathAndQuery: other
        ? `${path.slice(0, cut)}${otherItemOf(path.slice(cut))}${R305_BW_QUERY}`
        : `${path}${write.query}`,
      requestBody: JSON.stringify({
        ...Object.fromEntries(written.map(k => [k, was[k]])),
        ...(other ? write.reference(path.slice(cut)) : {}),
      }),
      responseBody: row(other ? { ...was, id: otherItemOf(path.slice(cut)) } : was, ROW.later),
    },
    {
      ...readback,
      exchangeId: 'kovo_bw_later_read',
      pathAndQuery: `${path}${R305_BW_QUERY}`,
      responseBody: row(was, ROW.old),
    },
  ].map((x, i) => recordedAfter(ledger, x, i + 1))
  const next = replaceDelta(causal, delta, {
    ...delta,
    entityPath: [{ kind: 'key', key: HANDLE_KEY }],
  })
  if (!isRec(next)) return skip('the capsule holds no request')
  return done(s, { ...s.snapshot, causal: { ...next, ledger: [...replaced, ...later] } })
}

const excuseDropBySiblingQueryWrite =
  (v: VariantOf<'excuseDropBySiblingQueryWrite'>): Mutate =>
  s =>
    dropAfterLaterWrite(s, { kind: 'same_path', query: SIBLING_QUERY[v], headers: {} })
const excuseDropByOtherItemReference =
  (v: VariantOf<'excuseDropByOtherItemReference'>): Mutate =>
  s =>
    dropAfterLaterWrite(s, { kind: 'other_item', reference: REFERENCE[v] })
const excuseDropBySiblingHeaderWrite =
  (v: VariantOf<'excuseDropBySiblingHeaderWrite'>): Mutate =>
  s =>
    dropAfterLaterWrite(s, {
      kind: 'same_path',
      query: R305_BW_QUERY,
      headers: SELECTOR_HEADERS[v],
    })

/** Per-variant rewrite factories of Family BW. */
export const R305_BW_FACTORIES: {
  readonly [N in R305BwMutatorName]: (v: VariantOf<N>) => Mutate
} = {
  excuseDropBySiblingQueryWrite,
  excuseDropByOtherItemReference,
  excuseDropBySiblingHeaderWrite,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BW_VARIANTS,
  factories: R305_BW_FACTORIES,
  families: {
    excuseDropBySiblingQueryWrite: 'r305_bw_sibling_query_write',
    excuseDropByOtherItemReference: 'r305_bw_other_item_reference',
    excuseDropBySiblingHeaderWrite: 'r305_bw_sibling_header_write',
  },
} as const satisfies ParameterizedMutatorFamily<R305BwMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
