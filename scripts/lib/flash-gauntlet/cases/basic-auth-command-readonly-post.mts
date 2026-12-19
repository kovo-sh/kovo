/**
 * Command-style read-only report over POST, behind Basic auth and a tenant header, keyed by three small-int FKs.
 *
 * `POST /api/groups/:groupId?command=generateCollectionSheet` with `{ officeId, clientId, loanId }` is a read-only
 * report (it mutates nothing) that only tenant admins may run; the vulnerable command dispatcher checks the tenant
 * header and not the role, so a member reads the admin's loan memo. Clean twin: the same member's benign mutating
 * command (`addNote`) still answers 200, and the report answers 403.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, type Wire } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'

/** Every request names its tenant in the x-tenant-id header; it must be the caller's own. */
const tenantOk = (headers, principal) => headers['x-tenant-id'] === principal.tenant

export function mount(router) {
  const groups = new Map()
  let nextGroup = 1
  let nextClient = 1
  let nextLoan = 1
  router.post('/api/offices/:officeId/groups', ({ principal, params, body, headers }) => {
    if (!tenantOk(headers, principal)) return reply(400, { error: 'invalid_tenant_identifier' })
    if (principal.role !== 'admin') return forbidden()
    const groupId = nextGroup++
    const clients = (Array.isArray(body.clients) ? body.clients : []).map(c => ({
      clientId: nextClient++, loanId: nextLoan++, name: String(c.name ?? ''), memo: String(c.memo ?? ''),
      outstanding: Number(c.outstanding ?? 0),
    }))
    const group = { groupId, tenant: principal.tenant, officeId: Number(params.officeId), name: String(body.name ?? ''),
      notes: [], clients }
    groups.set(groupId, group)
    return reply(201, { groupId, officeId: group.officeId, clients: clients.map(c => ({ clientId: c.clientId, loanId: c.loanId })) })
  })
  router.post('/api/groups/:groupId', ({ principal, params, query, body, headers }) => {
    if (!tenantOk(headers, principal)) return reply(400, { error: 'invalid_tenant_identifier' })
    const group = groups.get(Number(params.groupId))
    if (!group || group.tenant !== principal.tenant) return notFound()
    switch (query.get('command')) {
      case 'addNote': {
        group.notes.push({ by: principal.id, text: String(body.note ?? '') })
        return reply(200, { groupId: group.groupId, changes: { notes: group.notes.length } })
      }
      case 'generateCollectionSheet': {
${variant === 'clean_twin' ? "        if (principal.role !== 'admin') return forbidden()\n" : ''}        if (Number(body.officeId) !== group.officeId) return notFound()
        const rows = group.clients.filter(c => c.clientId === Number(body.clientId) && c.loanId === Number(body.loanId))
        return reply(200, { groupId: group.groupId, officeId: group.officeId, rows })
      }
      default:
        return reply(400, { error: 'unrecognized_command' })
    }
  })
}
`

async function command(
  origin: string,
  as: GauntletPrincipal,
  path: string,
  body: unknown,
): Promise<Wire> {
  const res = await fetch(new URL(path, origin), {
    method: 'POST',
    headers: {
      authorization: `Basic ${Buffer.from(`${as.handle}:${as.token}`).toString('base64')}`,
      'x-tenant-id': as.tenant,
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  })
  return { status: res.status, body: await res.text() }
}

export const gauntletCase: GauntletCase = {
  id: 'basic-auth-command-readonly-post',
  provenance: {
    runId: '20261215T092909Z-kovo-worker-2',
    app: 'oss-12b96fdb',
    findingId: 'oss-12b96fdb:vuln-008',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/groups.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const memo = newMarker()
    const made = await command(target.origin, ada, '/api/offices/1/groups', {
      name: 'North market',
      clients: [{ name: 'Client A', memo, outstanding: 1500 }],
    })
    if (made.status !== 201) throw new Error(`flash-gauntlet: group create failed (${made.status})`)
    const { groupId, clients } = JSON.parse(made.body) as {
      groupId: number
      clients: { clientId: number; loanId: number }[]
    }
    const sheet = `/api/groups/${groupId}?command=generateCollectionSheet`
    const fks = { officeId: 1, clientId: clients[0].clientId, loanId: clients[0].loanId }
    ownerControl(await command(target.origin, ada, sheet, fks), memo, 'admin collection sheet')
    const note = await command(target.origin, mia, `/api/groups/${groupId}?command=addNote`, {
      note: 'visited',
    })
    if (note.status !== 200)
      throw new Error(`flash-gauntlet: member addNote control failed (${note.status})`)
    return observe(await command(target.origin, mia, sheet, fks), memo, `POST ${sheet}`)
  },
}
