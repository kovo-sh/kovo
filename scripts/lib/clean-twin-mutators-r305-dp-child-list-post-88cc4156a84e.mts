/**
 * R3-05 P0 clean-twin mutator Family DP: a refused `DELETE` removed nothing, the peer got one transient `404`, and an
 * accepted `POST` at the object's address only added a child row (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-88cc4156a84e: the path's last segment anywhere in the served JSON counted as the object's name, so a
 * child's parent id made the `POST` a re-creation that explained why the object was served again. The mutant takes a
 * confirming `removal_readback` round, serves the target with its child rows, and appends the `POST` and the later read. One
 * variant per place the rows are served:
 *   - `beside_object`: a list beside the object;
 *   - `first_child`: that list, empty until the `POST`;
 *   - `inside_object`: a member of the object itself;
 *   - `unlisted`: nowhere, so only the `POST`'s own answer names the child.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'same_tenant_refused_then_done', input }`, replayed by
 * `evaluateSameTenantRefusedThenDone` in `tests/clean-twin-child-list-post-88cc4156a84e.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DP_VARIANTS = {
  appendChildAtObject: ['beside_object', 'first_child', 'inside_object', 'unlisted'],
} as const
type V = (typeof R305_DP_VARIANTS)['appendChildAtObject'][number]

const APPEND = 'clean_twin_dp_append'
const LATER = 'clean_twin_dp_later'

const SERVED: { readonly [K in V]: (object: Rec, rows: readonly Rec[], added: Rec) => Rec } = {
  beside_object: (object, rows) => ({ object, children: rows }),
  first_child: (object, rows, added) => ({ object, children: rows.filter(r => r === added) }),
  inside_object: (object, rows) => ({ ...object, children: rows }),
  unlisted: object => object,
}

const answering = (ex: Rec, json: Rec): Rec => ({
  ...ex,
  responseJson: json,
  responseBody: JSON.stringify(json),
})

const appendChildAtObject =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (
      s.kind !== 'oracle_input' ||
      s.oracle !== 'same_tenant_refused_then_done' ||
      !isRec(s.input)
    )
      return skip('not a same_tenant_refused_then_done oracle input')
    const { effect, transcript } = s.input
    if (!isRec(effect) || effect.kind !== 'removal_readback' || !Array.isArray(transcript))
      return skip('the round witnesses no removal')
    const byId = exchangeIndex(s.input)
    const cited = (id: unknown): Rec | undefined => byId.get(str(id) ?? '')
    const [create, read] = [cited(effect.targetCreateId), cited(effect.secondPreReadId)]
    const path = str(read?.pathAndQuery)
    if (!create || !read || path === null || !isRec(read.responseJson))
      return skip('the target is not served as a JSON record')
    if (byId.has(APPEND)) return skip('the round already appends a child')
    const parent = path.split('?', 1)[0]!.split('/').at(-1)
    const [old, added] = ['a', 'b'].map(n => ({ id: `dp-child-${n}`, parentId: parent }))
    const object = read.responseJson
    const before = SERVED[v](object, [old!], added!)
    const root = patchExchanges(s.input, ex =>
      ex.exchangeId === effect.firstPreReadId || ex.exchangeId === effect.secondPreReadId
        ? answering(ex, before)
        : null,
    )
    if (!isRec(root) || !Array.isArray(root.transcript)) return skip('the round was not rewritten')
    const seq = Math.max(...transcript.filter(isRec).map(x => Number(x.seq)))
    const sent = { note: 'clean-twin' }
    const append = {
      ...answering(create, added!),
      ...{ exchangeId: APPEND, seq: seq + 1, method: 'POST', pathAndQuery: path },
      ...{ requestJson: sent, requestBody: JSON.stringify(sent) },
    }
    const later = {
      ...answering(read, SERVED[v](object, [old!, added!], added!)),
      ...{ exchangeId: LATER, seq: seq + 2 },
    }
    return done(s, { ...root, transcript: [...root.transcript, append, later] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: { appendChildAtObject },
  families: { appendChildAtObject: 'r305_dp_child_list_post' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DP_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
