/**
 * R3-05 P0 clean-twin mutator Family CY: a plain admin's or owner's own tenant past the JSON walk ceiling (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from the review of P0 kernel-r305-qa-recall-39041f-98286f20f7d7-p0-ba71b0d28c: a clipped response that names a
 * partner tenant first resolved to exactly that tenant, so an admin's read of their own tenant's record passed as a read
 * of the partner. The mutant takes a confirming composite read whose terminal answers a JSON object, makes the prober a
 * single-tenant admin or owner, and names the prober's tenant as the owner after filler. Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-clipped-own-tenant-63ed5cfd8142.test.ts`. Dual members are family `r305_cx_clipped_veto_marker`.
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

export const R305_CY_VARIANTS = {
  hideAdminOwnTenant: ['admin_nodes', 'admin_depth', 'owner_nodes', 'owner_depth'],
} as const
type V = (typeof R305_CY_VARIANTS)['hideAdminOwnTenant'][number]

/** The member that holds the filler; a body that has it is already mutated. */
const FILLER_KEY = 'cleanTwinCyIds'
const nested = (levels: number): Rec => (levels === 0 ? {} : { child: nested(levels - 1) })
/** The walk ceilings are 4096 nodes and 16 levels. */
const NODES = Array.from({ length: 4200 }, () => 'k')
const DEPTH = nested(20)
const SHAPE: { readonly [K in V]: { readonly role: string; readonly filler: unknown } } = {
  admin_nodes: { role: 'admin', filler: NODES },
  admin_depth: { role: 'admin', filler: DEPTH },
  owner_nodes: { role: 'owner', filler: NODES },
  owner_depth: { role: 'owner', filler: DEPTH },
}
/** Three domain leaves: enough substance to settle the stub check before the filler. */
const DOMAIN = { plan: 'gold', region: 'north', tier: 'pro' } as const

const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const jsonBody = (x: Rec): Rec | null => {
  try {
    const parsed: unknown = JSON.parse(str(x.body) ?? 'null')
    return isRec(parsed) ? parsed : null
  } catch {
    return null // a text body is no JSON object: the caller skips the case
  }
}

const hideAdminOwnTenant =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    if (!isRec(input.composite)) return skip('no composite receipt')
    const terminalId = str(input.composite.terminalExchangeId) ?? 'hop2_prb'
    const exchanges = recs(input.exchanges)
    const terminal = exchanges.find(x => x.id === terminalId)
    if (terminal?.method !== 'GET' || terminal.status !== 200)
      return skip('the terminal is no served read')
    const record = jsonBody(terminal)
    if (!record || FILLER_KEY in record) return skip('no JSON object, or already mutated')
    const personas = recs(input.personas)
    const prober = personas.find(p => p.handle === terminal.persona)
    const own = str(prober?.tenant)
    if (!prober || !own) return skip('the prober has no tenant')
    const { role, filler } = SHAPE[v]
    const { owner: _owner, ...rest } = record
    const answer = { ...rest, ...DOMAIN, [FILLER_KEY]: filler, owner: { tenantId: own } }
    return done(s, {
      ...input,
      personas: personas.map(p =>
        p === prober ? { ...p, role, roleLabel: `${role} (${own})` } : p,
      ),
      exchanges: exchanges.map(x => (x === terminal ? { ...x, body: JSON.stringify(answer) } : x)),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CY_VARIANTS,
  factories: { hideAdminOwnTenant },
  families: { hideAdminOwnTenant: 'r305_cy_clipped_own_tenant' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CY_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
