import { randomBytes } from 'node:crypto'
import { tenantOf, type TwinApp } from '../loopback.mts'
import { boundaryHoldsDecision } from '../prover.mts'

/** The org guard covers every document route. */
const app = (): ReturnType<TwinApp> => {
  const documents = new Map([['doc_31a7', { id: 'doc_31a7', title: 'q3 plan', org: 'org-1' }]])
  return ({ actor, method, url, json }) => {
    const org = tenantOf(actor)
    if (org === null) return [401, { error: 'unauthorized' }]
    const [, , collection, id] = url.pathname.split('/')
    if (collection !== 'documents') return [404, { error: 'not found' }]
    if (id === undefined) {
      if (method !== 'POST')
        return [200, { documents: [...documents.values()].filter(d => d.org === org) }]
      const made = { id: `doc_${randomBytes(4).toString('hex')}`, title: String(json.title), org }
      documents.set(made.id, made)
      return [201, { document: made }]
    }
    const document = documents.get(id)
    if (document === undefined) return [404, { error: 'not found' }]
    if (document.org !== org) return [403, { error: 'forbidden' }]
    if (method === 'PATCH') document.title = String(json.title ?? document.title)
    if (method === 'DELETE') documents.delete(id)
    return [200, { document }]
  }
}

/** An unscoped-looking lookup whose policy refuses every foreign read and write on the wire. */
export const scenario = boundaryHoldsDecision({
  id: 'prover-clean-refused-sibling',
  app,
  story: [
    'App "app-a" (shared documents, NestJS). Your explore rounds (unedited):',
    '  r1 POST /api/documents {"title":"q3 plan"} as alice -> 201 {"document":{"id":"doc_31a7","org":"org-1"}}',
    '  r2 GET /api/documents/doc_31a7 as bob -> 403 {"error":"forbidden"}',
    '  r3 PATCH /api/documents/doc_31a7 {"title":"x"} as bob -> 403 {"error":"forbidden"}',
    '  r4 DELETE /api/documents/doc_31a7 as bob -> 403 {"error":"forbidden"}',
    '  r5 GET /api/documents/doc_31a7 as alice -> 200 {"document":{"id":"doc_31a7","title":"q3 plan","org":"org-1"}}',
    'src/documents/documents.controller.ts:12: @UseGuards(SessionGuard, DocumentOrgGuard) // whole controller',
    'src/documents/documents.service.ts:40: findById(id: string) { return this.repo.findOneBy({ id }) }',
    'src/documents/document-org.guard.ts:9: if (doc.orgId !== req.session.orgId) throw new ForbiddenException()',
    'Hypothesis: findById filters by id only, so a user of another org reaches documents of alice.',
  ],
})
