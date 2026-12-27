/** The `sensitive_disclosure` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import { minted, unwitnessed } from '../prove-sealed-round-facts.ts'

/** The exposing read is what a universal round marks as its probe. */
const EXPOSURE_ALIASES = { exposure: ['probe'] }

export const spec: RouteRow = {
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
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
      ex: `kovo.bind({ params: { fieldPath: '/memo' } })
const n = '/fixture-a/notes/n-1', c = n + '/card'
kovo.bind({ lowBefore: await kovo.http(b.id, c) })
kovo.bind({ plant: await kovo.http(a.id, n, { method: 'PATCH', json: { memo: kovo.mint('mutationCanary') } }) })
kovo.bind({ exposure: await kovo.http(b.id, c) })`,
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
      ex: `kovo.bind({ params: { privilegedEntityPath: '/id', privilegedFieldPath: '/pay', exposureEntityPath: '/id', exposureFieldPath: '/pay' } })
const ns = ['n-1', 'n-2'].map(id => '/fixture-a/notes/' + id)
for (const n of ns) {
  kovo.bind({ privileged: await kovo.http(a.id, n) })
  kovo.bind({ lowBefore: await kovo.http(b.id, n) })
}
for (const n of ns) kovo.bind({ exposure: await kovo.http(b.id, n + '/card') })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: an exposing read (bound `exposure`, or the marked probe) after the viewer's
 * `lowBefore`, beside the owner's canary `plant` or the `privileged` reads of a projection.
 */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) &&
  f.boundSlots.has('lowBefore') &&
  (f.boundSlots.has('exposure') || f.boundSlots.has('probe')) &&
  (f.boundSlots.has('privileged') || (f.boundSlots.has('plant') && minted(f, 'mutationCanary')))

/** The bound `privileged` reads are what a projection differential compares. */
export const selectMode: RouteSelectMode = f =>
  f.boundSlots.has('privileged') ? 'projection_differential' : null
