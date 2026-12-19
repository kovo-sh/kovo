/** `/kovo-sdk/errors/caller_rendering_calibration.md`: a read differs only where the response renders per caller. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const CALLER_RENDERING_CALIBRATION_CARD: KovoSdkRejectCodeCard<'caller_rendering_calibration'> =
  {
    kind: 'caller_rendering_calibration',
    codes: ['read_only_response_mismatch'],
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    why: 'the reads differ, but nothing shows which fields render per caller.',
    steps: ['Both roles first read a shared object; keep the direct-item denial.'],
    example: `const { admin, owner, anon } = kovo.users
if (!admin || !owner) throw new Error('needs two ranked users')
const docs = '/fixture-a/docs'
const mk = (u: typeof admin, body: string) => u.fetch(docs, { method: 'POST', json: { body } })
const secret = (await (await mk(admin, kovo.mint('victimCanary'))).json())?.id
const shared = { query: { ids: String((await (await mk(owner, 'x')).json())?.id) } }
await admin.fetch(docs, shared)
await owner.fetch(docs, shared)
const q = { query: { ids: \`\${secret}\` } }
kovo.bind({ privilegedControl: await admin.fetch(docs, q) })
await owner.fetch(\`\${docs}/\${secret}\`)
kovo.bind({ probe: await owner.fetch(docs, q) })
await anon.fetch(docs, q)
`,
  }
