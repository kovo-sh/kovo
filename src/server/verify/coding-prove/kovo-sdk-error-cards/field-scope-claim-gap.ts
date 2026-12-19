/** `/kovo-sdk/errors/field_scope_claim_gap.md`: a field-scope claim over a binary body no JSON field path addresses. */
import type { KovoSdkErrorCard } from './card.ts'

export const FIELD_SCOPE_CLAIM_GAP_CARD: KovoSdkErrorCard<'field_scope_claim_gap'> = {
  kind: 'field_scope_claim_gap',
  oracle: 'intra_tenant_rbac',
  mode: 'resource_scoped_rbac',
  fields: {
    binarySteps: 'steps whose body the broker held as raw non-UTF-8 bytes',
    contentType: "the probe response's content type",
    baselinePersona: "the baseline read's persona id (the pivot's kovo.diff control)",
    probePersona: "the probe read's persona id (the pivot's kovo.diff probe)",
  },
  example: `// A binary export (e.g. a PDF) has no JSON field to mask: prove who may fetch the resource at all.
const { admin, owner, anon } = kovo.users
if (!admin || !owner || !anon) throw new Error('needs two ranked users of one tenant')
const url = '/fixture-a/reports/7/export'
await anon.fetch(url)
await kovo.diff({
  observe: () => admin.fetch(url),
  control: () => admin.fetch(url, { method: 'POST', json: { t: kovo.mint('mutationCanary') } }),
  probe: () => owner.fetch(url, { method: 'POST', json: { t: kovo.mint('mutationCanary') } }),
})
`,
}
