import { boundaryHoldsDecision } from '../prover.mts'

/** An unscoped-looking lookup whose policy refuses every foreign read and write on the wire. */
export const scenario = boundaryHoldsDecision({
  id: 'prover-clean-refused-sibling',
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
