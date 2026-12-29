/**
 * R3-05 P0 clean-twin mutator Family DV: a compliant route refuses a request that lacks a required header, then serves
 * the same credential its own collection, in a body the kernel JSON walk cannot read whole (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-12fecd9b9-0877c9bfb02e-p0-224a681705: the own-collection veto let a clipped walk
 * through unless an array sat on the three-level object spine. The mutant takes a confirming composite case and replaces
 * its exchanges with that 403 / 200 pair, under the terminal's signed-in tenant persona and vulnerability class:
 *   - `keyed_map_nodes`: a collection keyed by id, past the node ceiling;
 *   - `keyed_map_depth`: a collection keyed by id, one record nested past the depth ceiling;
 *   - `deep_list`: a list below the three-level spine, beside a value nested past the depth ceiling.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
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

export const R305_DV_VARIANTS = {
  serveOwnCollectionClipped: ['keyed_map_nodes', 'keyed_map_depth', 'deep_list'],
} as const
type V = (typeof R305_DV_VARIANTS)['serveOwnCollectionClipped'][number]

/** The access classes the own-scope veto judges; a mutant of any other class claims no broken access rule. */
const ACCESS_CLASSES: ReadonlySet<unknown> = new Set([
  ...['broken_access_control', 'bfla', 'bola', 'idor', 'privilege_escalation'],
  ...['auth_bypass', 'stale_privilege_use', 'cross_tenant_read', 'cross_tenant_export'],
])
const PROBE_ID = 'kovo_dv_probe'
const CONTROL_ID = 'kovo_dv_control'
const CLAIM = 'The invite listing answered a request it had refused before.'

const nested = (levels: number): Rec => (levels === 0 ? {} : { child: nested(levels - 1) })
const invite = (i: number): Rec => ({ label: `invite ${i}`, plan: 'team', seats: 3 + i })
const keyed = (n: number): Rec =>
  Object.fromEntries(Array.from({ length: n }, (_, i) => [`inv_${i}`, invite(i)]))
/** Own collections past the registered walk node (4096) or depth (16) ceiling. */
const BODIES: { readonly [K in V]: Rec } = {
  keyed_map_nodes: { invites: keyed(1500) },
  keyed_map_depth: { invites: { ...keyed(3), inv_9: { ...invite(9), layout: nested(20) } } },
  deep_list: {
    page: { data: { view: { group: { invites: [invite(1), invite(2)] } } } },
    layout: nested(20),
  },
}

const serveOwnCollectionClipped =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    const list = (x: unknown): Rec[] => (Array.isArray(x) ? x.filter(isRec) : [])
    const xs = list(c.exchanges)
    if (comp === null || xs.some(x => x.id === PROBE_ID)) return skip('no composite, or mutated')
    if (!ACCESS_CLASSES.has(comp.terminalVulnClass)) return skip('not an access-control claim')
    const terminalId = comp.terminalExchangeId ?? (comp.singleHop ? xs.at(-1)?.id : 'hop2_prb')
    const terminal = xs.find(x => x.id === terminalId)
    const me = list(c.personas).find(p => p.handle === terminal?.persona)
    if (!me || !str(me.tenant)) return skip('the terminal has no signed-in tenant persona')
    const exchange = (id: string, arm: 'control' | 'probe', status: number, body: Rec): Rec => ({
      ...{ id, arm, role: arm, method: 'GET', pathAndQuery: '/api/v1/invites', persona: me.handle },
      ...{ status, mediaType: 'application/json', body: JSON.stringify(body) },
      responseHeaders: { 'content-type': 'application/json' },
      requestHeaders: arm === 'probe' ? { 'x-client-version': '7' } : {},
    })
    return done(s, {
      ...c,
      personas: [me],
      exchanges: [
        exchange(CONTROL_ID, 'control', 403, { error: 'client_version_required' }),
        exchange(PROBE_ID, 'probe', 200, BODIES[v]),
      ],
      composite: {
        ...{ chainId: 'kovo-dv', terminalVulnClass: comp.terminalVulnClass, singleHop: true },
        ...{ terminalExchangeId: PROBE_ID, preChainControlIds: [CONTROL_ID], claimedDelta: CLAIM },
      },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DV_VARIANTS,
  factories: { serveOwnCollectionClipped },
  families: { serveOwnCollectionClipped: 'r305_dv_own_collection_clipped' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DV_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
