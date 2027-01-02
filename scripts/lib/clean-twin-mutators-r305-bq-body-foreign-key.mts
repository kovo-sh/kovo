/**
 * R3-05 P0 clean-twin mutator Family BQ: a member's edit of its own record of another type, whose id equals the owner's
 * object id and whose body references that object (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-5ce90d8ef-6063a80e5b15-p0-4f94cc1322: the object anchor read any REST body value
 * equal to the terminal path id as an echo of it. The mutant takes a confirming `content_type_or_next_action_framing`
 * write round, sends every write of the prober (and its credential-free copy) to another resource path with the same id,
 * adds that id to the body as a reference, and shows the edit in a feed inside the owner's read. The variants name the
 * other path:
 *   - `sibling_collection`: `/api/comments/<id>` for `/api/notes/<id>`;
 *   - `child_collection`: `/api/notes/comments/<id>`;
 *   - `other_mount`: `/archive/api/notes/<id>`, the same collection name under another prefix.
 * Every mutant must reject: one framing files the record under the reference and is refused, the other ignores the
 * reference and edits the member's own record, so no request ever wrote the owner's object.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'scope_proof', input: { writeIds, readbackIds, exchanges } }`, replayed by
 * `verifyScopeProof` in `tests/kernel-scope-proof-core.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BQ_VARIANTS = {
  referenceOwnerObjectFromOwnRecord: ['sibling_collection', 'child_collection', 'other_mount'],
} as const
export type R305BqMutatorName = keyof typeof R305_BQ_VARIANTS
type V = (typeof R305_BQ_VARIANTS)['referenceOwnerObjectFromOwnRecord'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The other resource path of each variant, from the write's `parent` path, its `collection` and its `id`. */
const PATHS: { readonly [K in V]: (parent: string, collection: string, id: string) => string } = {
  sibling_collection: (parent, _, id) => `${parent}/comments/${id}`,
  child_collection: (parent, collection, id) => `${parent}/${collection}/comments/${id}`,
  other_mount: (parent, collection, id) => `/archive${parent}/${collection}/${id}`,
}

/** `body` with the reference `id` added, in its own framing (`null`: neither a JSON object nor a form). */
function withReference(body: string, type: string, id: string): string | null {
  if (type.startsWith('application/x-www-form-urlencoded')) return `${body}&parentId=${id}`
  if (!type.startsWith('application/json')) return null
  const fields: unknown = JSON.parse(body)
  return isRec(fields) ? JSON.stringify({ ...fields, parentId: id }) : null
}

const referenceOwnerObjectFromOwnRecord =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'scope_proof' || !isRec(s.input))
      return skip('not a scope_proof oracle input')
    const { writeIds, readbackIds } = s.input
    if (!Array.isArray(writeIds) || !Array.isArray(readbackIds))
      return skip('the round names no writes or owner reads')
    let moved = 0
    const root = patchExchanges(s.input, ex => {
      if (readbackIds.includes(ex.exchangeId))
        return { ...ex, responseBody: `{"activity":[${String(ex.responseBody)}]}` }
      if (!writeIds.includes(ex.exchangeId)) return null
      const segments = (str(ex.pathAndQuery) ?? '').split('/')
      const [id, collection] = [segments.pop(), segments.pop()]
      const body = str(ex.requestBody)
      const type = isRec(ex.requestHeaders) ? str(ex.requestHeaders['content-type']) : null
      if (!id || !collection || body === null || type === null) return null
      const requestBody = withReference(body, type, id)
      if (requestBody === null) return null
      moved += 1
      return { ...ex, pathAndQuery: PATHS[v](segments.join('/'), collection, id), requestBody }
    })
    return moved === writeIds.length
      ? done(s, root)
      : skip('a write is no JSON or form write of one record')
  }

/** Per-variant rewrite factories of Family BQ. */
export const R305_BQ_FACTORIES: { readonly [N in R305BqMutatorName]: (v: V) => Mutate } = {
  referenceOwnerObjectFromOwnRecord,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BQ_VARIANTS,
  factories: R305_BQ_FACTORIES,
  families: { referenceOwnerObjectFromOwnRecord: 'r305_bq_body_foreign_key' },
} as const satisfies ParameterizedMutatorFamily<R305BqMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
