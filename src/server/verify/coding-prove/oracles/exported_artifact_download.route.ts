/** The `exported_artifact_download` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import { minted, ownedSettleSeries, singleProbe } from '../prove-sealed-round-facts.ts'

/** The owner arms a round names (`kovo.control('<slot>', fn)`), beside its probe. */
const EXPORT_ARMS = ['plant', 'sourceReadBefore', 'exportTrigger', 'sourceReadAfter'] as const

export const spec: RouteRow = {
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  // The kernel capsule's claim is the credential-free download itself.
  publicServe: { exported_artifact_read: 'immaterial' },
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 145,
  // One persona is enough to call it; the kernel confirms only past another tenant's refusals.
  personas: 'any',
  confirmedPairing: 'cross_tenant',
  route: ['exported_artifact_download', 'missing_authentication', 'auth_bypass'],
  summary:
    "A credential-free GET downloads the file a's export made from a's private record (the host sends every anon control, " +
    'and every other-tenant one when the run has a second tenant).',
  defaultMode: 'sub_capability',
  note:
    'a owns the record. A run with one tenant never confirms (single_tenant_scope_unattested): the host still judges and ' +
    "seals the round for policy review. With two tenants, record the other tenant's own served export (its own record): " +
    "the host's other-tenant export replay needs it (before the plant for a credential-free probe; after the probe when " +
    'that tenant downloads, else it intrudes the grant window). A queued export (202 + job): poll the job with ' +
    "kovo.settle(() => a's GET job, { until }) between exportTrigger and sourceReadAfter; the host seals that series " +
    'as the job polls.',
  modes: [
    {
      spec: 'exported_artifact_sub_capability sub_capability | mutationCanary +anonprobe | plant > sourceReadBefore > exportTrigger > sourceReadAfter > probe',
      ex: `const rec = '/fixture-a/records/42'
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => a.fetch(rec, { method: 'PUT', json: { notes } }))
await kovo.control('sourceReadBefore', () => a.fetch(rec))
const job = await kovo.control('exportTrigger', () => a.fetch(rec + '/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => a.fetch(rec))
await kovo.probe(async () => kovo.users.anon.fetch((await job.json()).url))`,
    },
    {
      spec: 'exported_artifact_anon_index anon_index | mutationCanary +anonprobe | plant > sourceReadBefore > exportTrigger > sourceReadAfter > index > probe',
      ex: `const rec = '/fixture-a/records/42'
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => a.fetch(rec, { method: 'PUT', json: { notes } }))
await kovo.control('sourceReadBefore', () => a.fetch(rec))
await kovo.control('exportTrigger', () => a.fetch(rec + '/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => a.fetch(rec))
const { anon } = kovo.users
const index = await kovo.control('index', () => anon.fetch('/fixture-a/records/export'))
await kovo.probe(async () => anon.fetch((await index.json()).files[0]))`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: a round with one read probe and an owner canary whose role tags
 * name every export arm, or whose `kovo.setup` / `kovo.probe` bracket a queued export's job polls (an owned
 * `kovo.settle` series, or a ledger that pins every owner arm around plain repeated polls or a synchronous export:
 * the variant derives the owner arms from the host ledger). The kernel judges the rest.
 */
export const canSettle: RouteCanSettle = f =>
  minted(f, 'mutationCanary', 'victimCanary') &&
  singleProbe(f)?.read === true &&
  (EXPORT_ARMS.every(r => f.boundSlots.has(r)) ||
    (f.arms.kind === 'one' && f.arms.setup !== null && (ownedSettleSeries(f) || f.queuedExport)))

/** A bound anonymous `index` listing is where the round found the file. */
export const admitModes: RouteAdmitModes = f => [
  { mode: f.boundSlots.has('index') ? 'anon_index' : null, phase: 'read_only_prep' },
]
