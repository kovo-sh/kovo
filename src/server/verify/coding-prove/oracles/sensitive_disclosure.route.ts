/** The `sensitive_disclosure` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import { minted, type SealedRoundFacts } from '../prove-sealed-round-facts.ts'

/** The exposing read is what a universal round marks as its probe. */
const EXPOSURE_ALIASES = { exposure: ['probe'] }

export const spec: RouteRow = {
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'disclosure',
  // A secret leaked to everyone is leaked all the same.
  publicServe: { sensitive_disclosure: 'immaterial' },
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
  menuRank: 70,
  personas: 'same_tenant',
  route: ['sensitive_disclosure', 'field_scope_rls', 'info_disclosure'],
  summary:
    "b reads a value an outranking same-tenant peer is denied, or b's own same request omits.",
  defaultMode: 'secret_mint',
  modes: [
    {
      spec: 'sensitive_disclosure_secret_mint secret_mint | mutationCanary +anon | lowBefore > plant > exposure ? peerControl served withheld',
      aliases: EXPOSURE_ALIASES,
      params: [p('fieldPath', 'json_path', 'Secret path.')],
      ex: `const n = '/fixture-a/notes/n-1', c = n + '/card'
await kovo.control('lowBefore', () => b.fetch(c))
await kovo.control('plant', () => a.fetch(n, { method: 'PATCH', json: { memo: kovo.mint('mutationCanary') } }))
await kovo.probe(() => b.fetch(c), { params: { fieldPath: '/memo' } })`,
    },
    {
      spec: 'sensitive_disclosure_projection projection_differential | +anon | privileged lowBefore > exposure ? peerControl',
      aliases: EXPOSURE_ALIASES,
      params: [
        p('privilegedEntityPath', 'json_path', 'Privileged id.'),
        p('privilegedFieldPath', 'json_path', 'Withheld field.'),
        p('exposureEntityPath', 'json_path', 'Exposure id.'),
        p('exposureFieldPath', 'json_path', 'Leaked field.'),
      ],
      ex: `// Name the four leaf paths in --args: '{"privilegedEntityPath":"/id","privilegedFieldPath":"/pay",
// "exposureEntityPath":"/id","exposureFieldPath":"/pay"}'
const ns = ['n-1', 'n-2'].map(id => '/fixture-a/notes/' + id)
for (const n of ns) {
  await kovo.control('privileged', () => a.fetch(n))
  await kovo.control('lowBefore', () => b.fetch(n))
}
for (const n of ns) await kovo.control('exposure', () => b.fetch(n + '/card'))`,
    },
  ],
}

const plantsSecret = (f: SealedRoundFacts): boolean =>
  f.boundSlots.has('plant') && minted(f, 'mutationCanary')

/**
 * Universal `kovo-run --prove` candidate: an exposing read (bound `exposure`, or the marked probe) after the viewer's
 * `lowBefore`, beside the owner's canary `plant` or the `privileged` reads of a projection.
 */
export const canSettle: RouteCanSettle = f =>
  f.boundSlots.has('lowBefore') &&
  (f.boundSlots.has('exposure') || f.boundSlots.has('probe')) &&
  (f.boundSlots.has('privileged') || plantsSecret(f))

/** The bound `privileged` reads are what a projection differential compares; a planted canary is a secret of its own. */
export const admitModes: RouteAdmitModes = f => [
  ...(plantsSecret(f) ? [{ mode: null, phase: 'read_only_prep' } as const] : []),
  ...(f.boundSlots.has('privileged')
    ? [{ mode: 'projection_differential', phase: 'read_only_prep' } as const]
    : []),
]
