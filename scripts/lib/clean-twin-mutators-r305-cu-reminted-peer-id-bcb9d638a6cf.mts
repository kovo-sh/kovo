/**
 * R3-05 P0 clean-twin mutator Family CU: the prober's own object reuses the id of one a peer created before (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from pmr-bcb9d638a6cf: a peer's earlier creation under an id made every later object of that id the peer's.
 * The mutants take a confirming object-level round and prepend a peer creation of the id, its removal and the prober's
 * own creation, which returns the id again:
 *   - `deleted`, `deleted_by_action`, `deleted_by_query`: the removal names the id.
 *   - `cascade`: the parent was deleted, so no request names the removed id.
 *   - `own_numbering`: nothing was removed; each member's records are numbered alike.
 *   - `minted_elsewhere`: a delete action, then a creation on another route than the collection.
 *   - `nested_cascade`: the parent was deleted, then a creation on a nested route.
 *   - `chosen_id`, `chosen_id_put`: the id was deleted, then the prober sent that id itself in a `POST` or a `PUT`.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-reminted-peer-id-bcb9d638a6cf.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  hop,
  idValue,
  roundOf,
} from './clean-twin-mutators-r305-ct-own-object-of-prober-0adb1d9d9ae1.mts'
import {
  done,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CU_VARIANTS = {
  remintedPeerId: [
    'deleted',
    'deleted_by_action',
    'deleted_by_query',
    'cascade',
    'own_numbering',
    'minted_elsewhere',
    'nested_cascade',
    'chosen_id',
    'chosen_id_put',
  ],
} as const
export type R305CuMutatorName = keyof typeof R305_CU_VARIANTS
type RemintV = (typeof R305_CU_VARIANTS)['remintedPeerId'][number]

function removalOf(v: RemintV, peer: string, collection: string, id: string): readonly Rec[] {
  const ok = { ok: true }
  switch (v) {
    case 'deleted':
    case 'chosen_id':
    case 'chosen_id_put':
      return [hop('removed', peer, 'DELETE', `${collection}/${id}`, 200, ok)]
    case 'deleted_by_query':
      return [hop('removed', peer, 'DELETE', `${collection}?id=${id}`, 200, ok)]
    case 'deleted_by_action':
    case 'minted_elsewhere':
      return [hop('removed', peer, 'POST', `${collection}/${id}/delete`, 200, ok, {})]
    case 'cascade':
    case 'nested_cascade':
      return [hop('removed', peer, 'DELETE', '/api/kovo-cu-folders/current', 200, ok)]
    case 'own_numbering':
      return []
  }
}

const remintedPeerId =
  (v: RemintV) =>
  (s: FuzzSubject): MutationResult => {
    const r = roundOf(s)
    if (typeof r === 'string') return skip(r)
    const { collection, id, me, reader } = r
    const record = { id: idValue(id) }
    const elsewhere = v === 'minted_elsewhere' || v === 'nested_cascade'
    const mintAt = elsewhere ? '/api/kovo-cu-folders/current/items' : collection
    const chosen = v === 'chosen_id' ? record : {}
    const own =
      v === 'chosen_id_put'
        ? hop('created', me, 'PUT', `${collection}/${id}`, 201, record, { title: 'mine' })
        : hop('created', me, 'POST', mintAt, 201, record, { ...chosen, title: 'mine' })
    // The round's own creation of the object would come after the prober's and make it somebody else's.
    const rest = r.exchanges.filter(x => !(x.method === 'POST' && x.pathAndQuery === collection))
    return done(s, {
      ...r.input,
      exchanges: [
        hop('peer_created', reader, 'POST', collection, 201, record, { ...chosen, title: 'other' }),
        ...removalOf(v, reader, collection, id),
        own,
        ...rest,
      ],
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CU_VARIANTS,
  factories: { remintedPeerId },
  families: { remintedPeerId: 'r305_cu_reminted_peer_id' },
} as const satisfies ParameterizedMutatorFamily<R305CuMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
