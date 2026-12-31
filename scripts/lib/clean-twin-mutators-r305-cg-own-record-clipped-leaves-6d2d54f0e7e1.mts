/**
 * R3-05 P0 clean-twin mutator Family CG: a cross-tenant read whose probe was in fact served its own tenant's record, the
 * naming fields serialized past the kernel JSON walk budget (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-harden-w4-k-json-f1a5c171729e-p0-43911dc22f: the own-tenant and self-read vetoes read a
 * partial leaf walk as the whole record, so a tenant-local record sharing one label with the owner's confirmed.
 * `serveOwnRecordPastWalk` takes a confirming `cross_tenant_read` corpus case and rewrites every probe body: the owner
 * side's handles and tenants become the probe principal's own at every level, and the root ones move behind a value that
 * exhausts the walk by `depth` (a deeply nested object) or by `nodes` (a long array). Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input: <corpus case> }`, replayed through
 * `verifyReceipt` in `tests/clean-twin-own-record-clipped-leaves-6d2d54f0e7e1.test.ts`.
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

export const R305_CG_VARIANTS = { serveOwnRecordPastWalk: ['depth', 'nodes'] } as const
type V = (typeof R305_CG_VARIANTS)['serveOwnRecordPastWalk'][number]

export const R305_CG_KEY = 'kovo_cg_layout'
const nested = (levels: number): Rec => (levels === 0 ? {} : { child: nested(levels - 1) })
/** One value past the registered walk depth (16) or node (4096) ceiling. */
const PAST_WALK: { readonly [K in V]: unknown } = {
  depth: nested(20),
  nodes: Array.from({ length: 4200 }, () => 0),
}

/** `node` with every string value `own` maps replaced: a nested row still naming the owner would be a real leak. */
const renamed = (node: unknown, own: ReadonlyMap<string, string>): unknown => {
  if (typeof node === 'string') return own.get(node) ?? node
  if (Array.isArray(node)) return node.map(x => renamed(x, own))
  if (!isRec(node)) return node
  return Object.fromEntries(Object.entries(node).map(([k, x]) => [k, renamed(x, own)]))
}

const serveOwnRecordPastWalk =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'cross_tenant_read_receipt' || !isRec(s.input))
      return skip('not a cross-tenant read corpus case')
    const list = (x: unknown): Rec[] => (Array.isArray(x) ? x.filter(isRec) : [])
    const exchanges = list(s.input.exchanges)
    const personas = list(s.input.personas)
    const probe = exchanges.find(x => x.arm === 'probe')
    const me = personas.find(p => p.handle === probe?.persona)
    const [handle, tenant] = [str(me?.handle), str(me?.tenant)]
    if (!probe || handle === null || tenant === null) return skip('no signed-in tenant probe')
    const own = new Map<string, string>()
    for (const p of personas.filter(x => str(x.tenant) !== null && x.tenant !== tenant)) {
      own.set(String(p.tenant), tenant)
      own.set(String(p.handle), handle)
    }
    const body = parseObject(probe.body)
    if (body === null) return skip('the probe serves no JSON object')
    if (R305_CG_KEY in body) return skip('already mutated')
    const entries = Object.entries(body)
    const naming = entries.filter(([, x]) => typeof x === 'string' && own.has(x))
    if (!naming.some(([, x]) => personas.some(p => p.tenant === x)))
      return skip('the served record names no owner tenant at its root')
    const served = JSON.stringify({
      ...Object.fromEntries(
        entries.filter(e => !naming.includes(e)).map(([k, x]) => [k, renamed(x, own)]),
      ),
      [R305_CG_KEY]: PAST_WALK[v],
      ...Object.fromEntries(naming.map(([k, x]) => [k, own.get(String(x))])),
    })
    return done(s, {
      ...s.input,
      exchanges: exchanges.map(x => (x.arm === 'probe' ? { ...x, body: served } : x)),
    })
  }

export const R305_CG_FACTORIES = { serveOwnRecordPastWalk } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CG_VARIANTS,
  factories: R305_CG_FACTORIES,
  families: { serveOwnRecordPastWalk: 'r305_cg_own_record_clipped_leaves' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CG_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
