/** The `exported_artifact_download` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import { minted, ownedSettleSeries, singleProbe, unwitnessed } from '../prove-sealed-round-facts.ts'

/** The owner arms a role-tagged round binds (`kovo.bind`), beside its probe. */
const EXPORT_ARMS = ['plant', 'sourceReadBefore', 'exportTrigger', 'sourceReadAfter'] as const

export const spec: RouteRow = {
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  // The kernel capsule's claim is the credential-free download itself.
  publicServe: { exported_artifact_read: 'immaterial' },
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 145,
  personas: 'cross_tenant',
  route: ['exported_artifact_download', 'missing_authentication', 'auth_bypass'],
  summary:
    "A credential-free GET downloads the file b's export made from b's private record (the host sends every anon and other-tenant control).",
  defaultMode: 'sub_capability',
  note:
    "Record a's own served export (a's own record): the host's other-tenant export replay needs it (before the plant " +
    'for a credential-free probe; after the probe when a downloads, else it intrudes the grant window). A queued ' +
    "export (202 + job): poll the job with kovo.settle(() => b's GET job, { until }) between exportTrigger and " +
    'sourceReadAfter; the host seals that series as the job polls.',
  modes: [
    {
      spec: 'exported_artifact_sub_capability sub_capability | mutationCanary +anonprobe | plant > sourceReadBefore > exportTrigger > sourceReadAfter > probe',
      ex: `await kovo.http(a.id, 'POST /fixture-a/records/7/export')
const rec = '/fixture-a/records/42'
kovo.bind({ plant: await kovo.http(b.id, 'PUT ' + rec, { json: { notes: kovo.mint('mutationCanary', { format: 'slug' }) } }) })
kovo.bind({ sourceReadBefore: await kovo.http(b.id, 'GET ' + rec) })
const ex = await kovo.http(b.id, 'POST ' + rec + '/export')
kovo.bind({ exportTrigger: ex })
kovo.bind({ sourceReadAfter: await kovo.http(b.id, 'GET ' + rec) })
kovo.bind({ probe: await kovo.http('anonymous', 'GET ' + (await ex.json()).url) })`,
    },
    {
      spec: 'exported_artifact_anon_index anon_index | mutationCanary +anonprobe | plant > sourceReadBefore > exportTrigger > sourceReadAfter > index > probe',
      ex: `await kovo.http(a.id, 'POST /fixture-a/records/7/export')
const rec = '/fixture-a/records/42'
kovo.bind({ plant: await kovo.http(b.id, 'PUT ' + rec, { json: { notes: kovo.mint('mutationCanary', { format: 'slug' }) } }) })
kovo.bind({ sourceReadBefore: await kovo.http(b.id, 'GET ' + rec) })
kovo.bind({ exportTrigger: await kovo.http(b.id, 'POST ' + rec + '/export') })
kovo.bind({ sourceReadAfter: await kovo.http(b.id, 'GET ' + rec) })
const index = await kovo.http('anonymous', 'GET /fixture-a/records/export')
kovo.bind({ index })
kovo.bind({ probe: await kovo.http('anonymous', 'GET ' + (await index.json()).files[0]) })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: an unwitnessed round with one read probe and an owner canary whose role tags
 * name every export arm, or whose `kovo.prove({ setup, probe })` brackets a queued export's job polls (an owned
 * `kovo.settle` series, or a ledger that pins every owner arm around plain repeated polls: the variant derives the
 * owner arms from the host ledger). The kernel judges the rest.
 */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) &&
  minted(f, 'mutationCanary', 'victimCanary') &&
  singleProbe(f)?.read === true &&
  (EXPORT_ARMS.every(r => f.boundSlots.has(r)) ||
    (f.arms.kind === 'one' && f.arms.setup !== null && (ownedSettleSeries(f) || f.queuedExport)))

/** A bound anonymous `index` listing is where the round found the file. */
export const selectMode: RouteSelectMode = f => (f.boundSlots.has('index') ? 'anon_index' : null)
