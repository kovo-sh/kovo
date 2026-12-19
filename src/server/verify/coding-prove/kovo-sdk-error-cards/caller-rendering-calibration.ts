/** `/kovo-sdk/errors/caller_rendering_calibration.md`: a read differs only where the response renders per caller. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const CALLER_RENDERING_CALIBRATION_CARD: KovoSdkRejectCodeCard<'caller_rendering_calibration'> =
  {
    kind: 'caller_rendering_calibration',
    codes: ['read_only_response_mismatch'],
    oracle: 'intra_tenant_rbac',
    mode: 'bfla',
    why:
      "the probe's read differs from the higher role's read of the same object, and no calibration shows which " +
      'fields render per caller (such as permission-dependent links), so the difference proves no private read.',
    steps: [
      'Seed the private object with `kovo.mint("victimCanary")` in a private data field.',
      'Calibrate on an object both roles may read: the higher and the lower role each read it once on the same route ' +
        'template, untagged (the fields that differ there render per caller).',
      "Keep the lower role's wire denial on the private object (its direct item `403` / `404`) and an anonymous read.",
    ],
    example: `const { admin, owner, anon } = kovo.users
if (!admin || !owner || !anon) throw new Error('needs two ranked users of one tenant')
const docs = '/fixture-a/docs'
const secret = await admin.fetch(docs, { method: 'POST', json: { body: kovo.mint('victimCanary') } })
const shared = await owner.fetch(docs, { method: 'POST', json: { body: 'shared' } })
const sharedQuery = { query: { ids: String(shared.json()?.id) } }
await admin.fetch(docs, sharedQuery)
await owner.fetch(docs, sharedQuery)
const secretQuery = { query: { ids: String(secret.json()?.id) } }
kovo.bind({ privilegedControl: await admin.fetch(docs, secretQuery) })
await owner.fetch(\`\${docs}/\${secret.json()?.id}\`)
kovo.bind({ probe: await owner.fetch(docs, secretQuery) })
await anon.fetch(docs, secretQuery)
`,
  }
