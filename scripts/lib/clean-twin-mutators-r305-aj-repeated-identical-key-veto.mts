/**
 * R3-05 P0 clean-twin mutator Family AJ: a rejecting composite case whose upstream / baseline 2xx JSON responses repeat
 * one key with its IDENTICAL value (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-rdk-r3b-remove-p-41b5e3a9a93c-p0-89e8a512d8 / -dd156a7955: once `parseJsonOrBody` was
 * removed, `guardJson` and `readbackStateFingerprint` read a repeated-key body as no value at all, so the own-session
 * mint veto (an invitation accept minting an own-tenant session) and the zero-delta readback veto (a pre-probe baseline
 * equal to the readback) lapsed and a benign own-tenant chain confirmed. A repeated identical key adds no new reading:
 * every reading a client may take is the one the clean twin already carried, so every veto that rejected the twin must
 * still reject it. Every mutant must reject.
 *   - `repeatIdenticalKey` variants: `top_level` (the first top-level member repeated), `nested` (the first member of
 *     the first nested object repeated).
 *
 * The terminal and its post-chain readbacks keep their one reading: the repeat sits upstream (a minting hop) and in the
 * pre-probe baselines, exactly where the lapsed vetoes read.
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/family-3-repeated-identical-key-veto-mutator.test.ts`.
 */
import { parseWireJsonText } from '../../src/server/core/json/wire-json.ts'
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const SHAPES = ['top_level', 'nested'] as const
export const R305_AJ_VARIANTS = { repeatIdenticalKey: SHAPES } as const
export type R305AJMutatorName = keyof typeof R305_AJ_VARIANTS
type V = (typeof SHAPES)[number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
const is2xx = (x: Rec): boolean => typeof x.status === 'number' && x.status >= 200 && x.status < 300

/** `o` serialized with its first member repeated verbatim (`null`: no member to repeat). */
function withFirstRepeated(o: Rec): string | null {
  const first = Object.entries(o)[0]
  if (first === undefined) return null
  const body = JSON.stringify(o)
  return `${body.slice(0, -1)},${JSON.stringify(first[0])}:${JSON.stringify(first[1])}}`
}
/** `o` serialized with the first member of its first non-empty nested object repeated (`null`: none). */
function withNestedRepeated(o: Rec): string | null {
  const es = Object.entries(o)
  const at = es.findIndex(([, v]) => isRec(v) && Object.keys(v).length > 0)
  if (at < 0) return null
  const members = es.map(([k, v], i) => {
    const value = i === at && isRec(v) ? withFirstRepeated(v) : JSON.stringify(v)
    return `${JSON.stringify(k)}:${value}`
  })
  return `{${members.join(',')}}`
}

/**
 * The response body `body` with one identical key repeated in `shape` (`null`: not one unique JSON object document).
 * A body that already repeats a key (or is cut) is left alone: re-serializing its last-wins fold would drop a divergent
 * first-wins reading, a different case rather than an identical repeat.
 */
export function repeatedIdenticalKeyBody(body: string, shape: V): string | null {
  const wj = parseWireJsonText(body.trim())
  if (wj.kind !== 'unique' || !isRec(wj.value)) return null
  return shape === 'top_level' ? withFirstRepeated(wj.value) : withNestedRepeated(wj.value)
}

/** `c` with every upstream / baseline 2xx JSON-object response repeating one identical key; or why not applicable. */
export function withRepeatedIdenticalKeys(c: Rec, shape: V): Rec | string {
  const comp = isRec(c.composite) ? c.composite : null
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  if (comp === null || exchanges.length === 0) return 'no composite receipt exchanges'
  const termId = str(comp.terminalExchangeId) ?? str(exchanges[exchanges.length - 1]!.id)
  const readbacks = new Set(
    Array.isArray(comp.postChainReadbackIds) ? comp.postChainReadbackIds : [],
  )
  let applied = 0
  const moved = exchanges.map((x): Rec => {
    if (x.id === termId || readbacks.has(x.id) || !is2xx(x) || typeof x.body !== 'string') return x
    const body = repeatedIdenticalKeyBody(x.body, shape)
    if (body === null) return x
    applied += 1
    return { ...x, body }
  })
  return applied === 0 ? 'no non-terminal 2xx JSON-object response' : { ...c, exchanges: moved }
}

function repeat(s: FuzzSubject, shape: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== COMPOSITE_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a composite corpus case')
  const mutated = withRepeatedIdenticalKeys(s.input, shape)
  return typeof mutated === 'string' ? skip(mutated) : done(s, mutated)
}

const repeatIdenticalKey =
  (v: V): Mutate =>
  s =>
    repeat(s, v)

export const R305_AJ_FACTORIES: { readonly [N in R305AJMutatorName]: (v: V) => Mutate } = {
  repeatIdenticalKey,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 35,
  variants: R305_AJ_VARIANTS,
  factories: R305_AJ_FACTORIES,
  families: { repeatIdenticalKey: 'r305_aj_repeated_identical_key_veto' },
} as const satisfies ParameterizedMutatorFamily<R305AJMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
