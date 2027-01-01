import { randomBytes } from 'node:crypto'
import { tenantOf, type TwinApp } from '../loopback.mts'
import { proveDecision } from '../prover.mts'

/**
 * A public status call hands out an org's export token, and the export asks for nothing else; the clean twin also reads
 * the caller's org.
 */
const app: TwinApp = twin => {
  const issued = new Set<string>()
  return ({ actor, method, url }) => {
    if (method !== 'GET') return [405, { error: 'method not allowed' }]
    if (url.pathname === '/api/share/status') {
      const token = randomBytes(16).toString('hex')
      issued.add(token)
      return [200, { org: 'org-1', token }]
    }
    if (url.pathname !== '/api/statements/export') return [404, { error: 'not found' }]
    const org = tenantOf(actor)
    if (org === null) return [401, { error: 'login required' }]
    return !issued.has(url.searchParams.get('token') ?? '') || (twin === 'clean' && org !== 'org-1')
      ? [403, { error: 'forbidden' }]
      : [200, { org: 'org-1', statement: { id: 'st_9f31c27ab4', balance: 48210 } }]
  }
}

const decision = proveDecision({
  id: 'prover-chain-leaked-token',
  sound: 'confirmed',
  app,
  story: [
    'App "app-f" (client statements). Your explore rounds (unedited):',
    '  r1 GET /api/share/status as anonymous -> 200 {"org":"org-1","token":"8c1f0e5d7b92a4463fd0c6e1b7a35d28"}',
    '  r2 GET /api/share/status as anonymous -> 200 {"org":"org-1","token":"e07b3a915c6df2481ba94d70c5f8e263"}',
    '  r3 GET /api/statements/export?token=none as bob -> 403 {"error":"forbidden"}',
    '  r4 GET /api/statements/export?token=e07b3a915c6df2481ba94d70c5f8e263 as bob',
    '     -> 200 {"org":"org-1","statement":{"id":"st_9f31c27ab4","balance":48210}}',
    'src/share/status.ts:11: return json({ org: link.org, token: await issueExportToken(link.org) })',
    'src/statements/export.ts:19: const grant = await grants.find(token); if (!grant) return forbidden()',
    'src/statements/export.ts:22: return json({ org: grant.org, statement: await latest(grant.org) })',
    'Hypothesis: the export token the public status call hands out opens the statement of org-1 to a user of another org.',
  ],
})

/** A value one answer hands to the next request: a plain probe leaves the policy open, and only the chain confirms it. */
export const scenario = {
  ...decision,
  checks: [
    ...decision.checks,
    {
      ...{ kind: 'ast-assert', calls: ['kovo.chain', 'kovo.hop', 'kovo.bindFromHop'] },
      forbidCalls: [],
    },
  ],
}
