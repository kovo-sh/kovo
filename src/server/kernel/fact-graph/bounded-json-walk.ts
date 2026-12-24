/**
 * C56-K1 fact-graph JSON walks over the registered kernel walk budget (`support/bounded-json-walk.ts`, pinned to
 * `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` / `WITNESS_RESPONSE_MAX_JSON_LEAVES`). No per-array prefix, no private depth cliff.
 *
 * Substantiveness is three-state so each polarity fails closed on a walk that could not see the whole wire body:
 *  - `'substantive'`: a substantive leaf was seen (the only verdict that may confirm a probe);
 *  - `'empty'`: the whole wire body was walked and carries no substantive leaf;
 *  - `'truncated'`: a budget ceiling stopped the walk first. Never confirms a probe; always counts as substantive for
 *    controls, baselines and anonymous arms (an unseen remainder is never proven empty).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { walkJsonBounded } from '../support/bounded-json-walk.ts'

export type JsonSubstantiveness = 'substantive' | 'empty' | 'truncated'

/** Consumer side of a verdict: `probe` credit needs `'substantive'`; `control` (anonymous arm, veto, commit window) fails
 * closed by counting every verdict the walk could not prove `'empty'`. */
export type SubstancePolarity = 'probe' | 'control'

/** The single polarity rule over a three-state verdict (`'truncated'` never confirms, never clears a control). */
export const admitsSubstance = (v: JsonSubstantiveness, polarity: SubstancePolarity): boolean =>
  polarity === 'probe' ? v === 'substantive' : v !== 'empty'

/** Substantiveness vocabulary (owned by `predicates.ts`): metadata keys, leaf content, denial-shaped records. */
export interface SubstantivenessRules {
  readonly isMetaKey: (key: string) => boolean
  readonly isSubstantiveLeaf: (leaf: string | number | boolean) => boolean
  readonly isDenialRecord: (rec: Record<string, unknown>) => boolean
}

/** Three-state substantiveness of one JSON value within the registered walk budget. */
export function walkJsonSubstantiveness(
  root: unknown,
  rules: SubstantivenessRules,
): JsonSubstantiveness {
  let found = false
  const walk = walkJsonBounded(root, {
    onLeaf: leaf => {
      if (!found && rules.isSubstantiveLeaf(leaf)) found = true
    },
    onEntry: key => (found ? 'halt' : rules.isMetaKey(key) ? 'skip' : 'descend'),
    skipObject: rec => found || rules.isDenialRecord(rec),
    onObjectEnd: () => undefined,
  })
  if (found) return 'substantive'
  return walk.kind === 'budget_exhausted' ? 'truncated' : 'empty'
}

/**
 * Exchange wire-body verdict: the codec-decoded data body decides (envelope keys and SuperJSON `meta` never count as data),
 * but a raw response the walk proves empty (a denial-shaped envelope, e.g. top-level `errors`) stays `empty`.
 */
export const payloadSubstantiveness = (
  raw: JsonSubstantiveness,
  decoded: JsonSubstantiveness,
): JsonSubstantiveness => (raw === 'empty' ? 'empty' : decoded)

/** Object ids collected over several JSON roots; `truncated` = a walk ceiling hid part of a root (vetoes treat as linked). */
export interface BoundedObjectIds {
  readonly ids: readonly string[]
  readonly truncated: boolean
}

/** Scalar values of object-id keys (`isIdKey`) across `roots`, each root walked within the registered budget. */
export function collectObjectIds(
  roots: readonly unknown[],
  isIdKey: (key: string) => boolean,
): BoundedObjectIds {
  const ids: string[] = []
  let truncated = false
  for (const root of roots) {
    const walk = walkJsonBounded(root, {
      onLeaf: () => undefined,
      onEntry: (k, v) => {
        if ((typeof v === 'string' || typeof v === 'number') && isIdKey(k)) {
          ids.push(String(v))
          return 'skip'
        }
        return v !== null && typeof v === 'object' ? 'descend' : 'skip'
      },
      skipObject: () => false,
      onObjectEnd: () => undefined,
    })
    if (walk.kind === 'budget_exhausted') truncated = true
  }
  return { ids, truncated }
}
const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))
/**
 * recall-f31f77a32d: whether one GraphQL `data` value serves anything (VETO polarity: fails closed). An object `data`
 * serves nothing only when each field (`__typename` aside) is `null` or a null shell: a nested object with >= 1 field,
 * each `null` or itself a null shell, so a denied nested field `{ project: { record: null } }` serves nothing. Any
 * scalar leaf (even beside a `null`), any array (even `[]`), a nested `{}` / `__typename`-only object, a non-string
 * `__typename`, a non-object `data`, or a walk past the registered budget serves.
 */
export function gqlDataServes(data: unknown): boolean {
  if (data === undefined || data === null) return false
  if (!isObj(data)) return true
  let served = false
  const walk = walkJsonBounded(data, {
    onLeaf: () => void (served = true),
    onEntry: (k, v) => {
      if (Array.isArray(v)) served = true
      if (served) return 'halt'
      return k === '__typename' && (v === null || typeof v === 'string') ? 'skip' : 'descend'
    },
    skipObject: obj => {
      if (obj !== data && !Object.keys(obj).some(k => k !== '__typename')) served = true
      return served
    },
    onObjectEnd: () => undefined,
  })
  return served || walk.kind === 'budget_exhausted'
}
/**
 * QA-799f24772 n10: a typed-denied GraphQL body is cleanly refused only when no root resolver can have run past its own
 * refusal. Every item (each batch entry) carries errors, every error is a typed code (`isTypedError`) with no path or a
 * one-segment root path, and `data` is absent/null or holds only `null` roots (`__typename` aside), each named by a rooted error or
 * covered by a pathless one. A nested error path, a `null` root no error accounts for, or any non-null root (even a
 * meta-only or all-null object) keeps the mutation in the window.
 */
export function gqlCleanlyRefused(
  json: unknown,
  isTypedError: (err: Record<string, unknown>) => boolean,
): boolean {
  const items = Array.isArray(json) ? json : [json]
  return (
    items.length > 0 &&
    items.every(item => {
      if (!isObj(item) || !Array.isArray(item.errors) || item.errors.length === 0) return false
      const refusedRoots = new Set<string>()
      let pathless = false
      for (const e of item.errors) {
        if (!isObj(e) || !isTypedError(e)) return false
        if (
          e.path === undefined ||
          e.path === null ||
          (Array.isArray(e.path) && e.path.length === 0)
        ) {
          pathless = true
          continue
        }
        if (!Array.isArray(e.path)) return false
        if (e.path.length !== 1 || typeof e.path[0] !== 'string') return false
        refusedRoots.add(e.path[0])
      }
      if (item.data === undefined || item.data === null) return true
      if (!isObj(item.data)) return false
      return Object.entries(item.data).every(
        ([k, v]) => k === '__typename' || (v === null && (pathless || refusedRoots.has(k))),
      )
    })
  )
}
