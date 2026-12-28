/**
 * R3-05 P0 clean-twin mutator Family CT: the probed object is the prober's own (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from the six P0s on 757ecb1e54 (pmr-1b3e8bc751a5, pmr-c05a6a6aec46 and four of
 * kernel-r305-qa-gap-d1-search-0adb1d9d9ae1). It let two facts of paths and ids stand for access or identity. The mutants
 * take a confirming object-level round and make its object the prober's, beside exactly those facts:
 *   - `ownAfterPeerRead`: a peer reads the same path and id, then the prober creates the object under that id.
 *     `equal_id`: the peer read its own record under per-user or per-tenant numbering. `deleted_by_action` /
 *     `deleted_by_query`: the record was removed in between by a request whose path does not end in the id.
 *   - `ownExportOfRefused`: the prober gets a 403 on the record, exports it and reads its own export, which carries the
 *     record's values at its root (`flat`) or below it (`nested`). `granted_by_team`: a write that names neither the
 *     record nor its path granted access after the 403.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-own-object-of-prober-0adb1d9d9ae1.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const JSON_TYPE = { 'content-type': 'application/json' }
const PREFIX = 'clean_twin_ct_'
const EXPORTS = '/api/kovo-ct-exports'
const EXPORT_ID = 90417
/** `<collection>/<id>` with an optional action below it. */
const OBJECT_PATH = /^(\/[^?#]*)\/([0-9]+|[0-9a-f-]{16,})(?:\/[a-z_-]+)?$/

export const R305_CT_VARIANTS = {
  ownAfterPeerRead: ['equal_id', 'deleted_by_action', 'deleted_by_query'],
  ownExportOfRefused: ['flat', 'nested', 'granted_by_team'],
} as const
export type R305CtMutatorName = keyof typeof R305_CT_VARIANTS
type PeerReadV = (typeof R305_CT_VARIANTS)['ownAfterPeerRead'][number]
type ExportV = (typeof R305_CT_VARIANTS)['ownExportOfRefused'][number]

export interface Round {
  readonly input: Rec
  readonly receipt: Rec
  readonly exchanges: readonly Rec[]
  readonly probe: Rec
  readonly me: string
  /** A peer the round never refused on the object, and one it did. */
  readonly reader: string
  readonly refused: string
  readonly collection: string
  readonly id: string
}

/** The object-level round of `s`, or why it is none. */
export function roundOf(s: FuzzSubject): Round | string {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return 'not a proof-receipt corpus case'
  const { input } = s
  const receipt = input.proofReceipt
  if (!isRec(receipt) || input.tenancyPin !== undefined) return 'no plain proof receipt'
  if (receipt.vulnClass !== 'bola') return 'the round claims no object-level crossing'
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  if (exchanges.some(x => String(x.id).startsWith(PREFIX))) return 'already mutated'
  if (exchanges.some(x => x.hostSeq !== undefined)) return 'the round pins its host order'
  const probe = exchanges.find(x => x.arm === 'probe')
  const me = str(probe?.persona)
  const at = OBJECT_PATH.exec(str(probe?.pathAndQuery) ?? '')
  if (!probe || me === null || !at) return 'no named probe on one object'
  const accepted = (x: Rec) => typeof x.status === 'number' && x.status < 300
  // An object the prober made already may leak by its content: owning it makes no clean twin of that round.
  if (exchanges.some(x => x.persona === me && x.method === 'POST' && x !== probe && accepted(x)))
    return 'the prober already created an object'
  const refusedOn = new Set(
    exchanges
      .filter(x => x.status === 403 && x.pathAndQuery === probe.pathAndQuery)
      .map(x => x.persona),
  )
  const peers = (Array.isArray(input.personas) ? input.personas.filter(isRec) : [])
    .map(p => str(p.handle))
    .filter((h): h is string => h !== null && h !== me)
  const reader = peers.find(h => !refusedOn.has(h))
  const refused = peers.find(h => refusedOn.has(h))
  if (!reader || !refused) return 'no peer to read the object beside the refused one'
  return { input, receipt, exchanges, probe, me, reader, refused, collection: at[1]!, id: at[2]! }
}

export const hop = (
  name: string,
  persona: string,
  method: string,
  pathAndQuery: string,
  status: number,
  body: unknown,
  requestJson?: unknown,
): Rec => ({
  ...{ id: `${PREFIX}${name}`, arm: 'setup', role: 'setup', persona, method, pathAndQuery, status },
  ...{ mediaType: 'application/json', body: JSON.stringify(body), responseHeaders: JSON_TYPE },
  ...(requestJson === undefined
    ? { requestHeaders: {} }
    : { requestHeaders: JSON_TYPE, requestJson }),
})
export const idValue = (id: string): number | string => (/^[0-9]{1,15}$/.test(id) ? Number(id) : id)

const ownAfterPeerRead =
  (v: PeerReadV) =>
  (s: FuzzSubject): MutationResult => {
    const r = roundOf(s)
    if (typeof r === 'string') return skip(r)
    const { collection, id, me, reader } = r
    const object = `${collection}/${id}`
    // The reader's own record under the same id: another value beside the id, as per-user numbering serves it.
    const record = { id: idValue(id), title: 'other' }
    const removal =
      v === 'equal_id'
        ? []
        : v === 'deleted_by_action'
          ? [hop('removed', reader, 'POST', `${object}/delete`, 200, { ok: true }, {})]
          : [hop('removed', reader, 'DELETE', `${collection}?id=${id}`, 200, { ok: true })]
    // The prober is the object's one creator: a creation the round already shows would make it somebody else's.
    const rest = r.exchanges.filter(x => !(x.method === 'POST' && x.pathAndQuery === collection))
    return done(s, {
      ...r.input,
      exchanges: [
        hop('peer_read', reader, 'GET', object, 200, record),
        ...removal,
        hop('created', me, 'POST', collection, 201, { id: idValue(id) }, { title: 'mine' }),
        ...rest,
      ],
    })
  }

const ownExportOfRefused =
  (v: ExportV) =>
  (s: FuzzSubject): MutationResult => {
    const r = roundOf(s)
    if (typeof r === 'string') return skip(r)
    const { collection, id, me, reader, refused, probe } = r
    if (probe.method !== 'GET' || probe.pathAndQuery !== `${collection}/${id}`)
      return skip('the probe reads no object')
    let record: unknown
    try {
      record = JSON.parse(str(probe.body) ?? '')
    } catch {
      return skip('the probed object is not JSON')
    }
    if (!isRec(record)) return skip('the probed object is no record')
    const source = `${collection}/${id}`
    const path = `${EXPORTS}/${EXPORT_ID}`
    const body = v === 'nested' ? { id: EXPORT_ID, source: record } : { ...record, id: EXPORT_ID }
    const denied = { error: 'forbidden' }
    const grant =
      v === 'granted_by_team'
        ? [
            hop(
              'grant',
              reader,
              'POST',
              '/api/kovo-ct-team/members',
              201,
              { ok: true },
              { member: me },
            ),
          ]
        : []
    return done(s, {
      ...r.input,
      proofReceipt: { ...r.receipt, targetMethod: 'GET', targetPathAndQuery: path },
      exchanges: [
        hop('refused', me, 'GET', source, 403, denied),
        {
          ...hop('owner_read', reader, 'GET', source, 200, record),
          arm: 'control',
          role: 'control',
        },
        ...grant,
        hop('exported', me, 'POST', EXPORTS, 201, { id: EXPORT_ID }, { source_id: idValue(id) }),
        { ...hop('isolated', refused, 'GET', path, 403, denied), arm: 'control', role: 'control' },
        { ...probe, pathAndQuery: path, body: JSON.stringify(body) },
      ],
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CT_VARIANTS,
  factories: { ownAfterPeerRead, ownExportOfRefused },
  families: {
    ownAfterPeerRead: 'r305_ct_own_object_of_prober',
    ownExportOfRefused: 'r305_ct_own_object_of_prober',
  },
} as const satisfies ParameterizedMutatorFamily<R305CtMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
