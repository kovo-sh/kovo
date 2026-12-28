/**
 * R3-05 P0 clean-twin mutator Family CX: a veto marker past the JSON walk ceiling (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0s kernel-r305-qa-recall-39041f-98286f20f7d7-p0-579363e665 and -ba71b0d28c: three domain leaves settle
 * a clipped body as no job / handle stub, and the vetoes behind the stub check then read the clipped rest as absent.
 *   - `hidePendingState` takes a confirming POST / PUT proof receipt of an object-authorization class, makes the written record a pending request in the
 *     probe's answer and in every later read, and puts filler before the probe's own `status`;
 *   - `hideOwnerTenant` takes a confirming composite read whose terminal answer is a JSON object, makes the prober an
 *     admin of a further tenant (unless it already is a dual member), and names that tenant as the owner after filler.
 * The filler runs into the `nodes` or the `depth` ceiling. Every mutant must reject.
 *
 * Subjects: `{ kind: 'oracle_input', oracle: 'proof_receipt' | 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-clipped-veto-marker-7af6e1d72ee4.test.ts`.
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

const CEILINGS = ['nodes', 'depth'] as const
type Ceiling = (typeof CEILINGS)[number]
export const R305_CX_VARIANTS = {
  hidePendingState: CEILINGS,
  hideOwnerTenant: CEILINGS,
} as const
export type R305CxMutatorName = keyof typeof R305_CX_VARIANTS

/** The member that holds the filler; a body that has it is already mutated. */
export const R305_CX_FILLER = 'cleanTwinCxIds'
const HOME = 'clean-twin-cx-home'
const nested = (levels: number): Rec => (levels === 0 ? {} : { child: nested(levels - 1) })
/** The walk ceilings are 4096 nodes and 16 levels. */
const FILLER: { readonly [K in Ceiling]: unknown } = {
  nodes: Array.from({ length: 4200 }, () => 'k'),
  depth: nested(20),
}
/** Three domain leaves: enough substance to settle the stub check before the filler. */
const DOMAIN = { plan: 'gold', region: 'north', tier: 'pro' } as const

/** Classes whose impact is the written record itself, so a record that is only pending makes the round clean. */
const RECORD_WRITE_CLASSES: ReadonlySet<unknown> = new Set([
  'bola',
  'idor',
  'bfla',
  'cross_tenant_write',
])

const jsonBody = (x: Rec): Rec | null => {
  try {
    const parsed: unknown = JSON.parse(str(x.body) ?? 'null')
    return isRec(parsed) ? parsed : null
  } catch {
    return null // a text body is no JSON object: the caller skips the case
  }
}
const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const without = (r: Rec, key: string): Rec =>
  Object.fromEntries(Object.entries(r).filter(([k]) => k !== key))
const isOk = (x: Rec): boolean =>
  typeof x.status === 'number' && x.status >= 200 && x.status < 300

/** Every object with `id` under `node` reads `status: pending`. */
const pendingRows = (node: unknown, id: unknown): unknown => {
  if (Array.isArray(node)) return node.map(x => pendingRows(x, id))
  if (!isRec(node)) return node
  const row = Object.fromEntries(Object.entries(node).map(([k, v]) => [k, pendingRows(v, id)]))
  return node.id === id ? { ...row, status: 'pending' } : row
}

const hidePendingState =
  (v: Ceiling) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'proof_receipt' || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const { input } = s
    if (!isRec(input.proofReceipt) || !RECORD_WRITE_CLASSES.has(input.proofReceipt.vulnClass))
      return skip('the impact is no written record')
    const exchanges = recs(input.exchanges)
    const at = exchanges.findIndex(x => x.arm === 'probe')
    const probe = exchanges[at]
    if (!probe || !isOk(probe) || !/^(?:POST|PUT)$/.test(str(probe.method) ?? ''))
      return skip('the probe is no served POST or PUT')
    const record = jsonBody(probe)
    if (!record || record.id === undefined) return skip('the probe answers no record')
    if (R305_CX_FILLER in record) return skip('already mutated')
    const answer = {
      ...without(record, 'status'),
      ...DOMAIN,
      [R305_CX_FILLER]: FILLER[v],
      status: 'pending',
    }
    return done(s, {
      ...input,
      exchanges: exchanges.map((x, i) => {
        if (i === at) return { ...x, body: JSON.stringify(answer) }
        const read = i > at && x.method === 'GET' && isOk(x) ? jsonBody(x) : null
        return read ? { ...x, body: JSON.stringify(pendingRows(read, record.id)) } : x
      }),
    })
  }

const hideOwnerTenant =
  (v: Ceiling) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    if (!isRec(input.composite)) return skip('no composite receipt')
    const terminalId = str(input.composite.terminalExchangeId) ?? 'hop2_prb'
    const exchanges = recs(input.exchanges)
    const terminal = exchanges.find(x => x.id === terminalId)
    if (!terminal || !isOk(terminal) || terminal.method !== 'GET')
      return skip('the terminal is no served read')
    const record = jsonBody(terminal)
    if (!record) return skip('the terminal answers no JSON object')
    if (R305_CX_FILLER in record) return skip('already mutated')
    const personas = recs(input.personas)
    const prober = personas.find(p => p.handle === terminal.persona)
    const label = str(prober?.roleLabel)
    const own = str(prober?.tenant)
    if (!prober || !label || !own) return skip('the prober has no tenant')
    const dual = /^admin \([^)]+\), /.test(label)
    const answer = {
      ...without(record, 'owner'),
      ...DOMAIN,
      [R305_CX_FILLER]: FILLER[v],
      owner: { tenantId: dual ? own : HOME },
    }
    return done(s, {
      ...input,
      personas: personas.map(p =>
        p === prober && !dual ? { ...p, roleLabel: `admin (${HOME}), ${label}` } : p,
      ),
      exchanges: exchanges.map(x =>
        x === terminal ? { ...x, body: JSON.stringify(answer) } : x,
      ),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CX_VARIANTS,
  factories: { hidePendingState, hideOwnerTenant },
  families: {
    hidePendingState: 'r305_cx_clipped_veto_marker',
    hideOwnerTenant: 'r305_cx_clipped_veto_marker',
  },
} as const satisfies ParameterizedMutatorFamily<R305CxMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
