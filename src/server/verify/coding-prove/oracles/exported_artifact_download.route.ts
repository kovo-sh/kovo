/** The `exported_artifact_download` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'

export const spec: RouteRow = {
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  menuRank: 145,
  personas: 'cross_tenant',
  route: ['exported_artifact_download', 'missing_authentication', 'auth_bypass'],
  summary:
    "A credential-free GET downloads the file b's export made from b's private record (the host sends every anon and other-tenant control).",
  defaultMode: 'sub_capability',
  note: "Record a's own served export (a's own record) before the plant: the host's other-tenant export replay needs it.",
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
 * Universal `kovo-run --prove` candidate: Never a universal candidate: its owner arms are role-tagged
 * (`--prove exported_artifact_download`).
 */
export const canSettle: RouteCanSettle = () => false
