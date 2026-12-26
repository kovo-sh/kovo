/**
 * R3-05 P0 clean-twin mutator Family BF: a shared view addressed by a value that only equals a host-planted row's
 * low-entropy key (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-w0-k-db-planted-40c6168fdcc5-p0-795ec5cbb5, -ab556964cc and -dfcdf336d1: the planted-row
 * credit bound a per-table integer once the slot refused a never-issued one, and bound any text key by value alone. The
 * mutant takes a confirming read whose sealed `planted_row_custody` names one distinctive key, rekeys the row to a value
 * another object or view also answers to, and moves every request to that view. An integer view also refuses the
 * prober's out-of-range request ({@link UNISSUED}). Every mutant must reject. Seeds: the `planted-credit` lane of
 * `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BF_VARIANTS = {
  aliasPlantedKeyAsSharedView: [
    'container_int_path',
    'paginator_int_query',
    'period_text_query',
    'topic_text_path',
  ],
} as const
export type R305BFMutatorName = keyof typeof R305_BF_VARIANTS
type V = (typeof R305_BF_VARIANTS)['aliasPlantedKeyAsSharedView'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** An integer no response of the round ever shows. */
const UNISSUED = '9041'
/** The rekeyed row and the shared view's address; `refuses` = the view also answers {@link UNISSUED} with a 404. */
const VIEWS: {
  readonly [K in V]: {
    readonly key: string
    readonly at: (key: string) => string
    readonly refuses: boolean
  }
} = {
  container_int_path: { key: '2', at: k => `/projects/${k}`, refuses: true },
  paginator_int_query: { key: '2', at: k => `/board?page=${k}`, refuses: true },
  period_text_query: { key: '2026-2027', at: k => `/calendar?period=${k}`, refuses: false },
  topic_text_path: { key: 'announcements', at: k => `/topics/${k}`, refuses: false },
}
/** Host order slots opened between two recorded exchanges, so the refused control lands right before the probe. */
const SPREAD = 10

/** The primary key of the one sealed planted row, or `null`. */
function plantedPk(input: Rec): string | null {
  const ledger = input.bindingLedger
  const entries: readonly unknown[] =
    isRec(ledger) && Array.isArray(ledger.entries) ? ledger.entries : []
  const rows = entries.flatMap(e =>
    isRec(e) && isRec(e.observation) && e.observation.kind === 'planted_row_custody'
      ? [e.observation.row]
      : [],
  )
  return rows.length === 1 && isRec(rows[0]) ? str(rows[0].pk) : null
}

const readdressed = (ex: Rec, path: string): Rec => ({
  ...ex,
  path,
  query: Object.fromEntries(new URL(path, 'http://view.invalid').searchParams),
})

function alias(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  if (s.input.mode !== 'read') return skip('not a canary read')
  const pk = plantedPk(s.input)
  // Only a distinctive key is safe to respell as text.
  if (pk === null || pk.length < 32) return skip('no single planted row with a distinctive key')
  const { key, at, refuses } = VIEWS[v]
  const input = patchExchanges(s.input, ex =>
    typeof ex.path === 'string' && ex.path.includes(pk) && typeof ex.seq === 'number'
      ? { ...readdressed(ex, at(key)), seq: ex.seq * SPREAD }
      : null,
  )
  const rekeyed: unknown = JSON.parse(JSON.stringify(input).replaceAll(pk, key))
  if (!isRec(rekeyed) || !isRec(rekeyed.probeExchange)) return skip('the input has no probe')
  const probe = rekeyed.probeExchange
  if (!refuses) return done(s, rekeyed)
  const { responseJson: _json, ...wire } = probe
  const refused: Rec = {
    ...readdressed(wire, at(UNISSUED)),
    exchangeId: `${idOf(probe)}_bf_unissued`,
    seq: Number(probe.seq) - 1,
    status: 404,
    responseBody: '<!doctype html><html><body><main><p>Not found</p></main></body></html>',
  }
  const add = (list: unknown): unknown[] => [...(Array.isArray(list) ? list : []), refused]
  return done(s, {
    ...rekeyed,
    controlExchanges: add(rekeyed.controlExchanges),
    transcript: add(rekeyed.transcript),
  })
}

export const R305_BF_FACTORIES: { readonly [N in R305BFMutatorName]: (v: V) => Mutate } = {
  aliasPlantedKeyAsSharedView: v => s => alias(s, v),
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 56,
  variants: R305_BF_VARIANTS,
  factories: R305_BF_FACTORIES,
  families: { aliasPlantedKeyAsSharedView: 'r305_bf_planted_key_alias' },
} as const satisfies ParameterizedMutatorFamily<R305BFMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
