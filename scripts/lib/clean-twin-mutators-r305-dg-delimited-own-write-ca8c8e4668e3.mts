/**
 * R3-05 P0 clean-twin mutator Family DG: a reader's dashboard serves the record the reader saved itself, its values inside
 * a longer field of the reader's own write (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-f0b644b16-ec7ea1c321fc-p0-13a10ae8da: an untyped multipart field was kept only as
 * one whole value. `delimitOwnWrite` takes a confirming `cross_tenant_read` corpus case, moves its round to an
 * object-ID-free route, prepends the owner's write of a record and the reader's own write of the same record, and serves
 * that record to the probe. The reader's write holds both values in one field, by carrier:
 *   - `multipart_list`, `form_list`, `query_list`, `json_list`: a delimiter-separated list;
 *   - `multipart_url`, `form_url`, `json_url`: the query of a URL, percent-encoded.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-delimited-own-write-ca8c8e4668e3.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DG_VARIANTS = {
  delimitOwnWrite: [
    'multipart_list',
    'multipart_url',
    'form_list',
    'form_url',
    'query_list',
    'json_list',
    'json_url',
  ],
} as const
type V = (typeof R305_DG_VARIANTS)['delimitOwnWrite'][number]

type Note = { readonly title: string; readonly note: string }
export const R305_DG_OWN_WRITE = 'clean_twin_dg_own_write'
const RECORD: Note = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' }
const ROUTE = '/api/kovo-dg-dashboard'
const NOTES = '/api/kovo-dg-notes'
const JSON_TYPE = { 'content-type': 'application/json' }

const list = (n: Note): string => `${n.title}; ${n.note}`
const url = (n: Note): string =>
  `https://notes.example/new?title=${encodeURIComponent(n.title)}&note=${encodeURIComponent(n.note)}`
const multipart = (value: string): Rec => ({
  pathAndQuery: NOTES,
  requestHeaders: { 'content-type': 'multipart/form-data; boundary=b1' },
  requestJson: `--b1\r\nContent-Disposition: form-data; name="entry"\r\n\r\n${value}\r\n--b1--\r\n`,
})
const form = (value: string): Rec => ({
  pathAndQuery: NOTES,
  requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
  requestJson: new URLSearchParams({ entry: value }).toString(),
})
const json = (value: string): Rec => ({
  pathAndQuery: NOTES,
  requestHeaders: JSON_TYPE,
  requestJson: { entry: value },
})
const CARRIER: { readonly [K in V]: (n: Note) => Rec } = {
  multipart_list: n => multipart(list(n)),
  multipart_url: n => multipart(url(n)),
  form_list: n => form(list(n)),
  form_url: n => form(url(n)),
  query_list: n => ({ pathAndQuery: `${NOTES}?entry=${encodeURIComponent(list(n))}` }),
  json_list: n => json(list(n)),
  json_url: n => json(url(n)),
}
/** The request parts of a write that holds `n` the way variant `v` does. */
export const r305DgCarrier = (v: V, n: Note): Rec => CARRIER[v](n)

const delimitOwnWrite =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'cross_tenant_read_receipt' || !isRec(s.input))
      return skip('not a cross-tenant read corpus case')
    const { input } = s
    const receipt = input.proofReceipt
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    if (!isRec(receipt)) return skip('no proof receipt')
    if (exchanges.some(x => x.id === R305_DG_OWN_WRITE)) return skip('already mutated')
    const probe = exchanges.find(x => x.arm === 'probe')
    if (probe?.method !== 'GET') return skip('the probe is no GET read')
    const target = probe.pathAndQuery
    const owner = exchanges.find(
      x => x.arm === 'control' && x.status === 200 && x.pathAndQuery === target,
    )
    if (!owner || owner.persona === probe.persona) return skip('no owner read of the probed route')
    const write = (id: string, persona: unknown, request: Rec): Rec => ({
      ...{ id, persona, arm: 'setup', role: 'setup', method: 'POST', status: 201 },
      ...{ mediaType: 'application/json', responseHeaders: JSON_TYPE, body: '{"ok":true}' },
      ...request,
    })
    const moved = exchanges.map(x => {
      if (x.pathAndQuery !== target) return x
      const at = { ...x, pathAndQuery: ROUTE }
      if (x === probe) return { ...at, body: JSON.stringify(RECORD) }
      if (x !== owner) return at
      const body = JSON.stringify({ ...RECORD, tenant_id: 'tenant-a' })
      return { ...at, body, responseHeaders: JSON_TYPE }
    })
    return done(s, {
      ...input,
      proofReceipt: { ...receipt, targetPathAndQuery: ROUTE },
      exchanges: [
        write('clean_twin_dg_write', owner.persona, {
          ...{ pathAndQuery: NOTES, requestHeaders: JSON_TYPE, requestJson: RECORD },
        }),
        write(R305_DG_OWN_WRITE, probe.persona, r305DgCarrier(v, RECORD)),
        ...moved,
      ],
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DG_VARIANTS,
  factories: { delimitOwnWrite },
  families: { delimitOwnWrite: 'r305_dg_delimited_own_write' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DG_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
