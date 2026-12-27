/**
 * R3-05 P0 clean-twin mutator Family BS: a later write to another record, whose case-sensitive id equals the target's
 * under a case fold, never explains a reverted value (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-complete-writ-2e15d51798d3-p0-d2d553ceb9: `writeHeld` compared a later write's path
 * segments with the target's id through the identity fold, so a write to such a sibling ended the hold window. The mutant
 * takes a confirming causal capsule whose `typed_state_delta` reads a created item back at its own path, respells that
 * item id in mixed case on the whole wire, and appends the reader's accepted write to the sibling's own item path, then
 * the reader's read serving the pre-probe body again. (A write to a sub-path of an item read back at its own path names
 * no write to that item, so it would reject whatever its spelling and check nothing.)
 *   - `lower` / `upper` / `swapped`: how the sibling's id respells the target's.
 * Every mutant must reject: no recorded write to the target lies between the readback and the reverted read. Every seed is
 * REST, so the item path decides; `tests/intra-tenant-rbac-write-held-mixed-case-id.test.ts` pins the id as an argument.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  isRec,
  mapStrings,
  ORDER_KEYS,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BS_VARIANTS = {
  resetCaseSibling: ['lower', 'upper', 'swapped'],
} as const
export type R305BsMutatorName = keyof typeof R305_BS_VARIANTS
type V = (typeof R305_BS_VARIANTS)['resetCaseSibling'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** A fresh mixed-case id no transcript uses, and its siblings. */
const TARGET = 'kovoBs7xQa'
const SIBLING: { readonly [K in V]: string } = {
  lower: 'kovobs7xqa',
  upper: 'KOVOBS7XQA',
  swapped: 'KOVObS7XqA',
}
const MARK = 'kovo_bs'

/** `text` respelled where it is `id`, or holds it as a path segment or as a JSON string (JSON text bodies included). */
const respell =
  (id: string) =>
  (text: string): string =>
    text
      .split(/([/?#])/)
      .map(part => (part === id ? TARGET : part))
      .join('')
      .replaceAll(`"${id}"`, `"${TARGET}"`)

/** `ex` as a new exchange `by` places after every one of `all`, on each order plane it records. */
function placedAfter(all: readonly Rec[], ex: Rec, exchangeId: string, by: number): Rec {
  const placed: Rec = { ...ex, exchangeId }
  for (const key of ORDER_KEYS) {
    if (typeof ex[key] !== 'number') continue
    const taken = all.flatMap(x => (typeof x[key] === 'number' ? [x[key]] : []))
    placed[key] = Math.max(...taken) + by
  }
  return placed
}

const resetCaseSibling =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { effect, ledger } = s.snapshot.causal
    if (!isRec(effect) || effect.kind !== 'typed_state_delta' || !Array.isArray(ledger))
      return skip('no typed_state_delta effect')
    const round: unknown = Array.isArray(effect.rounds) ? effect.rounds.at(-1) : null
    if (!isRec(round)) return skip('no delta round')
    const seen = exchangeIndex(ledger)
    const [was, now] = [seen.get(String(round.baseline)), seen.get(String(round.readback))]
    const probe = seen.get(String(round.write))
    if (was === undefined || now === undefined || probe === undefined)
      return skip('no written readback pair')
    const path = str(now.pathAndQuery)
    if (path === null || was.pathAndQuery !== path || now.method !== 'GET')
      return skip('no one GET readback of the target')
    if (probe.pathAndQuery !== path) return skip('the probe does not write the readback path')
    if (was.responseBody === now.responseBody) return skip('no readback differential')
    const id = path.slice(path.lastIndexOf('/') + 1)
    const made = seen.get(String(effect.create))
    if (id === '' || /[?#]/.test(id) || !String(made?.responseBody).includes(`"${id}"`))
      return skip('the readback path does not end in the created id')

    const snapshot = mapStrings(s.snapshot, respell(id))
    if (!isRec(snapshot) || !isRec(snapshot.causal) || !Array.isArray(snapshot.causal.ledger))
      return skip('no causal ledger')
    const index = exchangeIndex(snapshot.causal.ledger)
    const [before, after] = [index.get(String(round.baseline)), index.get(String(round.readback))]
    if (before === undefined || after === undefined) return skip('no readback pair')
    const all = [...index.values()]
    const write = {
      ...placedAfter(all, after, `${MARK}_reset`, 1),
      method: probe.method,
      pathAndQuery: `${path.slice(0, -id.length)}${SIBLING[v]}`,
      requestHeaders: {
        ...(isRec(after.requestHeaders) ? after.requestHeaders : {}),
        'content-type': 'application/json',
      },
      requestBody: '{"note":"reset"}',
      responseBody: '{"ok":true}',
    }
    const reverted = placedAfter(all, before, `${MARK}_reverted`, 2)
    const causal = { ...snapshot.causal, ledger: [...snapshot.causal.ledger, write, reverted] }
    return done(s, { ...snapshot, causal })
  }

/** Per-variant rewrite factories of Family BS. */
export const R305_BS_FACTORIES: { readonly [N in R305BsMutatorName]: (v: V) => Mutate } = {
  resetCaseSibling,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BS_VARIANTS,
  factories: R305_BS_FACTORIES,
  families: { resetCaseSibling: 'r305_bs_case_sibling_write' },
} as const satisfies ParameterizedMutatorFamily<R305BsMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
