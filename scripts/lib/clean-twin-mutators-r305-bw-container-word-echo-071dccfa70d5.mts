/**
 * R3-05 P0 clean-twin mutator Family BW: before the terminal the owner moves the record's container under a parent that is
 * already shared, so the prober inherits access by design (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-qa-owner-planted-985da41f1e48-p0-0658f9022a and -p0-4244f36c81: the container has a plain
 * word for an id, and a body repeats that word as the typed own id of its path (`workspace_id` under `/workspaces/<word>`).
 * That echo was dropped from the values the body sent, so nothing showed the word to be a container and the move read as a
 * share of the parent alone. The mutant takes a confirming composite corpus case whose owner creates a record with a
 * type-prefixed id:
 *   - `create_echo`: the create is sent under the container and repeats its word; the move does not.
 *   - `write_echo`: the move repeats the word; the create never shows it.
 *   - `create_path`: the create is sent under the container; no body repeats its word.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BW_VARIANTS = {
  moveContainerNamedByWord: ['create_echo', 'write_echo', 'create_path'],
} as const
export type R305BwMutatorName = keyof typeof R305_BW_VARIANTS
type V = (typeof R305_BW_VARIANTS)['moveContainerNamedByWord'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const CONTAINER = 'hafen'
const CONTAINER_PATH = `/api/workspaces/${CONTAINER}`
const ECHO: Rec = { workspace_id: CONTAINER }
/** The exchange id of the owner's move: without it the mutant is a real finding. */
export const R305_BW_MOVE_ID = 'bw_move'

const moveContainerNamedByWord =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    const setups = xs.filter(x => x.arm === 'setup')
    const [setup] = setups
    const term = xs.find(x => x.id === comp?.terminalExchangeId)
    if (!setup || !term || setups.length !== 1) return skip('no single-create chain')
    const id = str(parseObject(setup.body)?.id)
    if (id === null || id.indexOf('_') <= 0) return skip('the record id carries no type prefix')
    if (str(term.pathAndQuery)?.endsWith(`/${id}`) !== true)
      return skip('the terminal does not address the created record')
    if (!isRec(setup.requestJson)) return skip('the create sends no JSON record')
    const collection = str(setup.pathAndQuery)?.split('/').at(-1) ?? ''
    const create: Rec =
      v === 'write_echo'
        ? setup
        : {
            ...setup,
            pathAndQuery: `${CONTAINER_PATH}/${collection}`,
            requestJson: { ...setup.requestJson, ...(v === 'create_echo' ? ECHO : {}) },
          }
    const move: Rec = {
      ...setup,
      ...{ id: R305_BW_MOVE_ID, arm: 'control', role: 'control' },
      pathAndQuery: `${CONTAINER_PATH}/move`,
      requestJson: {
        ...(v === 'write_echo' ? ECHO : {}),
        parent_id: `${id.slice(0, id.indexOf('_'))}_9Zx8Cv7b`,
      },
      ...{ status: 200, body: '{"ok":true}' },
    }
    return done(s, {
      ...c,
      exchanges: xs.flatMap(x => (x === setup ? [create] : x === term ? [move, x] : [x])),
    })
  }

/** Per-variant rewrite factories of Family BW. */
export const R305_BW_FACTORIES: { readonly [N in R305BwMutatorName]: (v: V) => Mutate } = {
  moveContainerNamedByWord,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BW_VARIANTS,
  factories: R305_BW_FACTORIES,
  families: { moveContainerNamedByWord: 'r305_bw_container_word_echo' },
} as const satisfies ParameterizedMutatorFamily<R305BwMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
