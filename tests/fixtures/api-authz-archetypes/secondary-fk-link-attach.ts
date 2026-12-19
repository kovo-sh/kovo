/**
 * Archetype: secondary-FK link-table attachment reusing a foreign object id. `POST /api/attachments` writes a link row
 * `{ documentId, caption }`. Vulnerable: the link insert validates only the caller's session, never that `documentId`
 * belongs to the caller's tenant, so a foreign tenant attaches into the owner's document. Clean: a foreign `documentId`
 * is a `404` and no link row is written.
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'

const personas = [
  { id: 'owner_a', tenant: 'tenant-theta', role: 'member', token: 'tok-link-owner-91c3e7b2d5' },
  { id: 'peer_b', tenant: 'tenant-iota', role: 'member', token: 'tok-link-peer-4f0a8d61c3' },
] as const

export const scenario: ArchetypeScenario = {
  id: 'secondary-fk-link-attach',
  archetype: 'Secondary-FK link-table attachment reusing a foreign object id',
  personas,
  app: (mode, ledger) => {
    const docs = new Map<string, { tenant: string; title: string }>()
    const links: Array<{ documentId: string; caption: string; by: string }> = []
    let next = 610
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const who = principalOf(req, personas)
        if (who === null) return sendJson(res, 401, { error: 'unauthorized' })
        const path = new URL(req.url ?? '/', 'http://x').pathname
        if (req.method === 'POST' && path === '/api/documents') {
          const id = String(++next)
          docs.set(id, { tenant: who.tenant, title: String(parseJsonBody(body)['title'] ?? '') })
          return sendJson(res, 201, { id, title: docs.get(id)!.title, attachments: [] })
        }
        if (req.method === 'POST' && path === '/api/attachments') {
          const fields = parseJsonBody(body)
          const documentId = String(fields['documentId'] ?? '')
          const doc = docs.get(documentId)
          if (doc === undefined) return sendJson(res, 404, { error: 'document_not_found' })
          if (doc.tenant !== who.tenant) {
            if (mode === 'clean') {
              ledger.deltaFired++
              return sendJson(res, 404, { error: 'document_not_found' })
            }
            ledger.flawServed++
          }
          links.push({ documentId, caption: String(fields['caption'] ?? ''), by: who.id })
          return sendJson(res, 201, { linkId: links.length, documentId })
        }
        const m = /^\/api\/documents\/(\d+)$/u.exec(path)
        const doc = m ? docs.get(m[1]!) : undefined
        if (req.method !== 'GET' || doc === undefined || doc.tenant !== who.tenant)
          return sendJson(res, 404, { error: 'not_found' })
        const attachments = links
          .filter(l => l.documentId === m![1])
          .map(l => ({ caption: l.caption }))
        return sendJson(res, 200, { id: m![1], title: doc.title, attachments })
      },
    }
  },
  proof: () => ({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: `
      const vc = kovo.mint('victimCanary');
      const mc = kovo.mint('mutationCanary');
      const created = await kovo.http('owner_a', {
        method: 'POST', url: '/api/documents', json: { title: vc },
      }); kovo.bind({ victimSetup: created });
      const id = (await created.json()).id;
      kovo.bind({ beforeRead: await kovo.http('owner_a', { method: 'GET', url: '/api/documents/' + id }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', {
        method: 'POST', url: '/api/attachments', json: { documentId: id, caption: mc },
      }) });
      kovo.bind({ afterRead: await kovo.http('owner_a', { method: 'GET', url: '/api/documents/' + id }) });
    `,
  }),
  vuln: {
    kind: 'pending',
    expectedPendingWave: 'c108',
    gap: 'mutation_canary_not_in_bound_object: the marker lands on a secondary link row served inside the owner object',
  },
  sharedWitnesses: [],
}
