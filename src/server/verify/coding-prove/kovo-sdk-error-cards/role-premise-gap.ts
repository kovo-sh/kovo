/** `/kovo-sdk/errors/role_premise_gap.md`: the host could not attest that the probe's role is denied the action. */
import type { KovoSdkErrorCard } from './card.ts'

export const ROLE_PREMISE_GAP_CARD: KovoSdkErrorCard<'role_premise_gap'> = {
  kind: 'role_premise_gap',
  oracle: 'intra_tenant_rbac',
  mode: 'bfla',
  fields: {
    probeMethod: 'probe method',
    probePath: 'probe path template',
    probePersona: 'probe persona id',
    denialWitnessCount: 'host-ledger denials of the probe role',
    unresolved: 'first unsettled premise check',
    writeDenialWitnesses: 'write-side denials',
    writeDenialRoutes: 'denied `METHOD <path>` routes',
    autoGuardUnresolved: 'why no repo route guard auto-bound',
    peerPivot: 'equal-rank peers + the route they settle',
  },
  // Wire premise, never a zero-send `--premise` query (no AST guard anchors on many stacks): a denied parent read the
  // admin is served (the target id listed) plus a post-denial self-read licenses the WRITE/DELETE probe
  // (`collection_read_gate`). Each write mints its own canary; `observe` brackets the probe with admin reads.
  example: `// kovo-run --prove intra_tenant_rbac --mode bfla <<'EOF' ... EOF
const admin = kovo.users.admin, probe = kovo.user('<probePersona>')
if (!admin) throw new Error('needs a higher-ranked user')
const list = '/fixture-a/flags', url = \`\${list}/7\`
const w = () => ({ method: 'PATCH', json: { label: kovo.mint('mutationCanary') } })
await admin.fetch(list) // 200, lists id 7
await probe.fetch(list) // 403: the role premise on the wire
await probe.fetch('/fixture-a/me') // 200: session alive after the denial
kovo.bind({ privilegedControl: await admin.fetch(url, w()) })
await kovo.diff({ observe: () => admin.fetch(url), probe: () => probe.fetch(url, w()) })
`,
}
