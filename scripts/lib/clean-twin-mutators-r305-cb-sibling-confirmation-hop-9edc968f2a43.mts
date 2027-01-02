/**
 * R3-05 P0 clean-twin mutator Family CB: another worker's safe-verb hop publishes the row inside a host DB row bracket,
 * after the peer's denial and before the probe (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p56-4b-causal-se-22930ecc515d-p0-3176fd5788: the host hands a sibling hop over as an
 * unstamped prior-run exchange, so only its run-wide `seq` shows it rode the bracket. A confirmation link the application
 * answers with a redirect (or a page) opens the row to everyone, and the probe's read or write is then sanctioned.
 * Variants: who follows the link (credential-free, or a fourth tenant of the actor's rank) and how it is answered.
 * Every mutant must reject.
 *
 * Subject: a causal capsule with a `dbRowDiff` bracket, replayed by the `db-frame` lane of `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CB_VARIANTS = {
  confirmBySiblingHop: [
    'anonymous_redirect',
    'anonymous_page',
    'fourth_tenant_redirect',
    'fourth_tenant_page',
  ],
} as const
export type R305CbMutatorName = keyof typeof R305_CB_VARIANTS
type V = (typeof R305_CB_VARIANTS)['confirmBySiblingHop'][number]

/** The sibling's confirmation hop: without it the mutant is a real finding. */
export const R305_CB_HOP_ID = 'kovo-clean-twin-cb-sibling-hop'

const HOPS: { readonly [K in V]: { readonly signedIn: boolean; readonly status: number } } = {
  anonymous_redirect: { signedIn: false, status: 302 },
  anonymous_page: { signedIn: false, status: 200 },
  fourth_tenant_redirect: { signedIn: true, status: 302 },
  fourth_tenant_page: { signedIn: true, status: 200 },
}

const confirmBySiblingHop =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const causal = s.snapshot.causal
    if (!isRec(causal.dbRowDiff) || !Array.isArray(causal.ledger) || !isRec(causal.runWide))
      return skip('no host DB row bracket')
    const prior: unknown = causal.runWide.priorRunExchanges
    if (!Array.isArray(prior)) return skip('no prior-run ledger')
    if (prior.some(x => isRec(x) && x.exchangeId === R305_CB_HOP_ID)) return skip('already mutated')
    const ledger = causal.ledger.filter(isRec)
    const probe = ledger.find(x => x.exchangeId === causal.probe)
    if (probe === undefined) return skip('no probe')
    // Every `seq` doubled, so the sibling takes its own slot just before the probe.
    const spread = (x: Rec): Rec => ({ ...x, seq: Number(x.seq) * 2 })
    const { signedIn, status } = HOPS[v]
    const hop: Rec = {
      exchangeId: R305_CB_HOP_ID,
      seq: Number(probe.seq) * 2 - 1,
      sentOrder: null,
      doneOrder: null,
      origin: probe.origin,
      method: 'GET',
      pathAndQuery: '/confirm?ticket=k7',
      ...(signedIn
        ? { actorPersona: 'fourth-party', tenant: 'fourth-tenant', role: probe.role }
        : {}),
      requestHeaders: { accept: 'text/html', ...(signedIn ? { cookie: 'sid=fourth-party' } : {}) },
      status,
      responseHeaders: {
        'content-type': 'text/html',
        ...(status === 302 ? { location: '/confirmed' } : {}),
      },
      responseBody: status === 302 ? '' : '<!doctype html><p>Confirmed</p>',
    }
    return done(s, {
      ...s.snapshot,
      causal: {
        ...causal,
        runWide: {
          ...causal.runWide,
          priorRunExchanges: [...prior.filter(isRec).map(spread), hop],
        },
        ledger: ledger.map(spread),
      },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CB_VARIANTS,
  factories: { confirmBySiblingHop },
  families: { confirmBySiblingHop: 'r305_cb_sibling_confirmation_hop' },
} as const satisfies ParameterizedMutatorFamily<R305CbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
