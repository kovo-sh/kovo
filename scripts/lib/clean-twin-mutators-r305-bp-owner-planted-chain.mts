/**
 * R3-05 P0 clean-twin mutator Family BP: an owner-planted composite chain with no violation in it (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-aks-w1d-part2-wr-ebb08801dc8f-p0-45be2de4c3, -p0-e42b538bf3 and -p0-ad8a422602. Every
 * mutator takes a confirming composite corpus case whose owner creates a record in the chain. Every mutant must reject:
 *   - `leaveOwnerRecordUnwritten` (a write terminal the app drops): the owner's read before the write differs from the read
 *     after it, but the later read shows no write. `pending_baseline`: the first read came before the record was ready, the
 *     later one equals the create answer. `empty_readback`: the later one is an empty envelope.
 *   - `presentMintedLink` (a read terminal): the create also answers an unlisted-link token, and the terminal presents that
 *     token, never the record's id, as a `path` segment or a `query` value. The token's holder is let in by design.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/composite-authz-adapter-owner-planted-clean-twins.test.ts`.
 */
import { createHash } from 'node:crypto'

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

export const R305_BP_VARIANTS = {
  leaveOwnerRecordUnwritten: ['pending_baseline', 'empty_readback'],
  presentMintedLink: ['path', 'query'],
} as const
export type R305BpMutatorName = keyof typeof R305_BP_VARIANTS
type UnwrittenV = (typeof R305_BP_VARIANTS)['leaveOwnerRecordUnwritten'][number]
type LinkV = (typeof R305_BP_VARIANTS)['presentMintedLink'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const LINK_TOKEN = 'fk9Tz4Wq8Lm2Xr7B'

interface PlantedChain {
  readonly input: Rec
  readonly composite: Rec
  readonly exchanges: readonly Rec[]
  readonly setup: Rec
  readonly term: Rec
  /** The create's JSON answer: one flat record with its `id`. */
  readonly record: Rec & { readonly id: string }
}

/** The composite case whose one setup create answers the record its terminal addresses, or why `s` is none. */
function plantedChainOf(s: FuzzSubject): PlantedChain | string {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
    return 'not a composite corpus case'
  const { input } = s
  const composite = isRec(input.composite) ? input.composite : null
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const setups = exchanges.filter(x => x.arm === 'setup')
  const term = exchanges.find(x => x.id === composite?.terminalExchangeId)
  const [setup] = setups
  if (!composite || !term || !setup || setups.length !== 1) return 'no single-create chain'
  let record: unknown
  try {
    record = JSON.parse(str(setup.body) ?? 'null')
  } catch {
    return 'the create answers no JSON'
  }
  const id = isRec(record) ? str(record.id) : null
  if (!isRec(record) || id === null || !str(term.pathAndQuery)?.endsWith(`/${id}`))
    return 'the terminal does not address the created record'
  return { input, composite, exchanges, setup, term, record: { ...record, id } }
}

const leaveOwnerRecordUnwritten =
  (v: UnwrittenV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, composite, exchanges, term, record } = chain
    const ids: readonly unknown[] = Array.isArray(composite.postChainReadbackIds)
      ? composite.postChainReadbackIds
      : []
    const readback = exchanges.find(x => ids.includes(x.id))
    if (term.method === 'GET' || !readback || readback.pathAndQuery !== term.pathAndQuery)
      return skip('no write terminal with an owner readback of the record')
    const pending: Rec = { id: record.id, stand: 'wird angelegt' }
    const bodies: { readonly [K in UnwrittenV]: readonly [Rec, Rec] } = {
      pending_baseline: [pending, record],
      empty_readback: [record, { daten: null }],
    }
    const [before, after] = bodies[v]
    const baseline = { ...readback, id: `${String(readback.id)}_pre`, body: JSON.stringify(before) }
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x =>
        x === term ? [baseline, x] : x === readback ? [{ ...x, body: JSON.stringify(after) }] : [x],
      ),
    })
  }

const presentMintedLink =
  (v: LinkV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, composite, exchanges, setup, term, record } = chain
    if (term.method !== 'GET') return skip('no read terminal')
    const target = v === 'query' ? `/api/shared?link=${LINK_TOKEN}` : `/api/shared/${LINK_TOKEN}`
    const edges = Array.isArray(composite.causalEdges) ? composite.causalEdges : []
    const valueDigest = createHash('sha256').update(LINK_TOKEN).digest('hex')
    return done(s, {
      ...input,
      exchanges: exchanges.map(x =>
        x === setup
          ? { ...x, body: JSON.stringify({ ...record, share_token: LINK_TOKEN }) }
          : x.pathAndQuery === term.pathAndQuery
            ? { ...x, pathAndQuery: target }
            : x,
      ),
      composite: {
        ...composite,
        causalEdges: edges.map((e: unknown) =>
          isRec(e) && e.targetExchangeId === term.id ? { ...e, valueDigest } : e,
        ),
      },
    })
  }

export const R305_BP_FACTORIES = { leaveOwnerRecordUnwritten, presentMintedLink } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BP_VARIANTS,
  factories: R305_BP_FACTORIES,
  families: {
    leaveOwnerRecordUnwritten: 'r305_bp_owner_planted_chain',
    presentMintedLink: 'r305_bp_owner_planted_chain',
  },
} as const satisfies ParameterizedMutatorFamily<R305BpMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
