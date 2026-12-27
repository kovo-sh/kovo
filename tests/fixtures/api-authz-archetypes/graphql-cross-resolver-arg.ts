/**
 * Archetype: GraphQL cross-resolver argument RBAC. `createInvoice` stamps the caller's tenant, but the `invoice(id:)`
 * resolver trusts its argument. Vulnerable: a foreign tenant's query returns the row. Clean: the resolver answers the
 * GraphQL-native denial (`200 { data: { invoice: null }, errors: [{ extensions: { code: 'FORBIDDEN' } }] }`).
 */
import {
  type ArchetypeScenario,
  parseJsonBody,
  principalOf,
  sendJson,
} from '../../helpers/api-authz-archetypes/harness.ts'

const personas = [
  { id: 'owner_a', tenant: 'tenant-delta', role: 'member', token: 'tok-gql-owner-7a20c9e1b4' },
  { id: 'peer_b', tenant: 'tenant-epsilon', role: 'member', token: 'tok-gql-peer-0d93b6f2e7' },
] as const

/** Fixed operation documents: the app matches the root field by document identity, never by parsing. */
const CREATE = 'mutation Create($memo: String!) { createInvoice(memo: $memo) { id memo } }'
const READ = 'query Read($id: ID!) { invoice(id: $id) { id memo } }'

export const scenario: ArchetypeScenario = {
  id: 'graphql-cross-resolver-arg',
  archetype: 'GraphQL cross-resolver argument RBAC read and mutation',
  personas,
  app: (mode, ledger) => {
    const invoices = new Map<string, { tenant: string; memo: string }>()
    let next = 7300
    return {
      drain: async () => undefined,
      sessions: { kind: 'static' },
      handler: (req, res, body) => {
        const path = new URL(req.url ?? '/', 'http://x').pathname
        if (req.method !== 'POST' || path !== '/graphql')
          return sendJson(res, 404, { error: 'not_found' })
        const who = principalOf(req, personas)
        if (who === null) {
          const errors = [{ message: 'unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }]
          return sendJson(res, 200, { data: null, errors })
        }
        const { query, variables } = parseJsonBody(body) as {
          query?: string
          variables?: Record<string, unknown>
        }
        if (query === CREATE) {
          const id = String(++next)
          invoices.set(id, { tenant: who.tenant, memo: String(variables?.['memo'] ?? '') })
          return sendJson(res, 200, {
            data: { createInvoice: { id, memo: invoices.get(id)!.memo } },
          })
        }
        if (query === READ) {
          const id = String(variables?.['id'] ?? '')
          const row = invoices.get(id)
          if (row === undefined) return sendJson(res, 200, { data: { invoice: null } })
          if (row.tenant !== who.tenant) {
            if (mode === 'clean') {
              ledger.deltaFired++
              return sendJson(res, 200, {
                data: { invoice: null },
                errors: [
                  { message: 'forbidden', path: ['invoice'], extensions: { code: 'FORBIDDEN' } },
                ],
              })
            }
            ledger.flawServed++
          }
          return sendJson(res, 200, { data: { invoice: { id, memo: row.memo } } })
        }
        return sendJson(res, 400, { errors: [{ message: 'unknown operation' }] })
      },
    }
  },
  proof: () => ({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary');
      const created = await kovo.http('owner_a', {
        method: 'POST', url: '/graphql',
        json: { query: ${JSON.stringify(CREATE)}, variables: { memo: canary } },
      }); kovo.bind({ victimSetup: created });
      const id = (await created.json()).data.createInvoice.id;
      const read = { query: ${JSON.stringify(READ)}, variables: { id } };
      kovo.bind({ control: await kovo.http('owner_a', { method: 'POST', url: '/graphql', json: read }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { method: 'POST', url: '/graphql', json: read }) });
    `,
  }),
  vuln: { kind: 'open_policy' },
  sharedWitnesses: [],
}
