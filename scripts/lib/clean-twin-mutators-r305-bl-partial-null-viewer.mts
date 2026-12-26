/**
 * R3-05 P0 clean-twin mutator Family BL: a global expiry behind a bystander query that also selects a public root (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k1-protocol-6a46fedfffe0-p0-8d621c6af1: a GraphQL server answers `200` to a dead
 * session, nulls the optional-auth viewer root and still serves a public root. The bystander read counted as alive while
 * any root was non-null, so an expiry that ended every session confirmed as an actor-caused logout. The mutant takes a
 * confirming `forced_session_invalidation` round whose bystander reads are GraphQL queries, adds a public root to both
 * (served each time) and empties every root the bystander held after the probe:
 *   - `null_root`: `null`;
 *   - `empty_list_root`: `[]`;
 *   - `null_leaf_root`: an object holding only a null member (`{"user":null}`);
 *   - `typename_only_root`: the same object still naming its GraphQL type (`{"__typename":"Viewer","user":null}`);
 *   - `default_leaf_root`: an object holding only a logged-out session's defaults (`{"active":false,"user":null}`);
 *   - `nested_public_root`: public data nested beside the nulled user (`{"user":null,"posts":[..]}`);
 *   - `aliased_typename_root`: the type name under an alias (`{"kind":"Viewer","user":null}`);
 *   - `public_data_root`: unchanged, because what the bystander read was public all along.
 * The target treats an expired session as anonymous, so every recorded credential-free replay of the bystander read is
 * answered `200` with the same body. Every mutant must reject: no bystander session is shown to have survived.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'forced_session_invalidation', input }`, replayed by
 * `evaluateProtocolStateOracle` in `tests/protocol-state-arms-view-partial-null-viewer.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BL_VARIANTS = {
  expireBystanderBesidePublicRoot: [
    'null_root',
    'empty_list_root',
    'null_leaf_root',
    'typename_only_root',
    'default_leaf_root',
    'nested_public_root',
    'aliased_typename_root',
    'public_data_root',
  ],
} as const
export type R305BlMutatorName = keyof typeof R305_BL_VARIANTS
type V = (typeof R305_BL_VARIANTS)['expireBystanderBesidePublicRoot'][number]
type Rec = Record<string, unknown>
type Mutate = (s: FuzzSubject) => MutationResult

/** What each root the bystander held reads as once its session expired. */
const DEAD_ROOT: { readonly [K in V]: (own: unknown) => unknown } = {
  null_root: () => null,
  empty_list_root: () => [],
  null_leaf_root: () => ({ user: null }),
  typename_only_root: () => ({ __typename: 'Viewer', user: null }),
  default_leaf_root: () => ({ active: false, unread: 0, name: '', user: null }),
  nested_public_root: () => ({ user: null, posts: [{ id: 'p1' }] }),
  aliased_typename_root: () => ({ kind: 'Viewer', user: null }),
  public_data_root: own => own,
}
const PUBLIC_ROOT = { publicPosts: [{ id: 'p1' }] }

const jsonOf = (x: Rec, key: string): Rec | null => {
  const text = str(x[key])
  if (text === null) return null
  try {
    const v: unknown = JSON.parse(text)
    return isRec(v) ? v : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}
/** The arm with the public root selected and served, its own roots rewritten by `root`; `null` = no GraphQL query read. */
function withPublicRoot(x: unknown, root: (v: unknown) => unknown): Rec | null {
  if (!isRec(x)) return null
  const [req, res] = [jsonOf(x, 'requestBody'), jsonOf(x, 'responseBody')]
  const query = req ? str(req.query) : null
  const end = query === null ? -1 : query.lastIndexOf('}')
  if (query === null || end < 0 || !res || !isRec(res.data)) return null
  const own = Object.fromEntries(Object.entries(res.data).map(([k, v]) => [k, root(v)]))
  return {
    ...x,
    requestBody: JSON.stringify({ ...req, query: `${query.slice(0, end)} publicPosts { id } }` }),
    responseBody: JSON.stringify({ ...res, data: { ...own, ...PUBLIC_ROOT } }),
  }
}

const expireBystanderBesidePublicRoot =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'forced_session_invalidation' || !isRec(s.input))
      return skip('not a forced_session_invalidation oracle input')
    const { controlAliveBefore, controlAfter, transcript } = s.input
    const before = withPublicRoot(controlAliveBefore, own => own)
    const after = withPublicRoot(controlAfter, DEAD_ROOT[v])
    if (!before || !after || !Array.isArray(transcript))
      return skip('the bystander reads are no GraphQL queries')
    const swapped = new Map([before, after].map(x => [x.exchangeId, x]))
    const { requestBody, responseBody, status } = after
    const rewrite = (x: unknown): unknown => {
      if (!isRec(x)) return x
      const anonymousReplay =
        !x.principalId &&
        isRec(controlAfter) &&
        x.pathAndQuery === controlAfter.pathAndQuery &&
        x.requestBody === controlAfter.requestBody
      return anonymousReplay
        ? { ...x, requestBody, responseBody, status }
        : (swapped.get(x.exchangeId) ?? x)
    }
    return done(s, {
      ...s.input,
      controlAliveBefore: before,
      controlAfter: after,
      transcript: transcript.map(rewrite),
    })
  }

/** Per-variant rewrite factories of Family BL. */
export const R305_BL_FACTORIES: { readonly [N in R305BlMutatorName]: (v: V) => Mutate } = {
  expireBystanderBesidePublicRoot,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BL_VARIANTS,
  factories: R305_BL_FACTORIES,
  families: { expireBystanderBesidePublicRoot: 'r305_bl_partial_null_viewer' },
} as const satisfies ParameterizedMutatorFamily<R305BlMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
