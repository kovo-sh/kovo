/**
 * `/kovo-sdk/errors/uncalibrated_opaque_capability.md`: the observed capability lattice leaves the probe's opaque role
 * unordered below the premise's required role (WRU-K4c): the round never showed the two roles split on one operation.
 */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const UNCALIBRATED_OPAQUE_CAPABILITY_CARD: KovoSdkRejectCodeCard<'uncalibrated_opaque_capability'> =
  {
    kind: 'uncalibrated_opaque_capability',
    codes: ['uncalibrated_opaque_capability'],
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    why: 'no wire pair orders the probe role below the required role (a role name is never a rank).',
    steps: [
      'Order the roles on the wire, object-free: the same admin-only read (e.g. `/users`, `/teams`) served `200` to the higher role and `403` to the probe.',
      'Read the probe session back (`/me` `200`) after the denial, then prove the write in the same round.',
    ],
    example: `// kovo-run --prove intra_tenant_rbac --mode bfla <<'EOF' ... EOF
const admin = kovo.users.admin, probe = kovo.user('<probePersona>')
if (!admin) throw new Error('needs a higher-ranked user')
await admin.fetch('/fixture-a/users') // 200
await probe.fetch('/fixture-a/users') // 403: probe role ordered below admin
await probe.fetch('/fixture-a/me') // 200: session alive after the denial
const url = '/fixture-a/flags/7'
const w = () => ({ method: 'PATCH', json: { label: kovo.mint('mutationCanary') } })
kovo.bind({ privilegedControl: await admin.fetch(url, w()) })
await kovo.diff({ observe: () => admin.fetch(url), probe: () => probe.fetch(url, w()) })
`,
  }
