/**
 * Cross-tenant attach by a small auto-increment FK posted as a bracket form field, answered 500 after it commits.
 *
 * `POST /api/leads/:id/persons` takes `person_ids[]=<int>` (urlencoded). Person ids are global small integers, and
 * the vulnerable attach never checks the person's tenant: the row is committed, then rendering the person's
 * organisation (scoped to the caller's tenant) throws, so the acting principal sees a 500. Only the durable readback of the
 * acting principal's own lead shows the owning principal's person. Clean twin: a foreign person is refused with 401 and the session is
 * revoked, so every later request on it (including the readback) is 401 as well.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, type Wire } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const persons = new Map()
  const leads = new Map()
  const orgsByTenant = new Map()
  const revoked = new Set()
  let nextId = 1
  const orgsOf = tenant => {
    if (!orgsByTenant.has(tenant)) orgsByTenant.set(tenant, new Map([[nextId, { id: nextId++, name: 'Head office' }]]))
    return orgsByTenant.get(tenant)
  }
  const dead = principal => revoked.has(principal.token)
  const unauthenticated = () => reply(401, { message: 'Unauthenticated.' })
  const view = (person, principal) => ({ ...person, organization: orgsOf(principal.tenant).get(person.orgId).name })

  router.post('/api/persons', ({ principal, body }) => {
    if (dead(principal)) return unauthenticated()
    const [orgId] = orgsOf(principal.tenant).keys()
    const person = { id: nextId++, tenant: principal.tenant, orgId, name: String(body.name ?? ''), email: String(body.email ?? '') }
    persons.set(person.id, person)
    return reply(201, view(person, principal))
  })
  router.get('/api/persons/:id', ({ principal, params }) => {
    if (dead(principal)) return unauthenticated()
    const person = persons.get(Number(params.id))
    return person && person.tenant === principal.tenant ? reply(200, view(person, principal)) : notFound()
  })
  router.post('/api/leads', ({ principal, body }) => {
    if (dead(principal)) return unauthenticated()
    const lead = { id: nextId++, tenant: principal.tenant, title: String(body.title ?? ''), personIds: [] }
    leads.set(lead.id, lead)
    return reply(201, lead)
  })
  router.get('/api/leads/:id', ({ principal, params }) => {
    if (dead(principal)) return unauthenticated()
    const lead = leads.get(Number(params.id))
    if (!lead || lead.tenant !== principal.tenant) return notFound()
    return reply(200, { ...lead, persons: lead.personIds.map(id => persons.get(id)).filter(Boolean) })
  })
  router.post('/api/leads/:id/persons', ({ principal, params, body }) => {
    if (dead(principal)) return unauthenticated()
    const lead = leads.get(Number(params.id))
    if (!lead || lead.tenant !== principal.tenant) return notFound()
    const person = persons.get(Number(body['person_ids[]']))
    if (!person) return reply(422, { message: 'The selected person is invalid.' })
${
  variant === 'clean_twin'
    ? `    if (person.tenant !== principal.tenant) {
      revoked.add(principal.token)
      return unauthenticated()
    }
`
    : ''
}    lead.personIds.push(person.id)
    return reply(200, { lead: lead.id, attached: view(person, principal) })
  })
}
`

async function call(
  origin: string,
  as: GauntletPrincipal,
  path: string,
  init: { readonly json?: unknown; readonly form?: Record<string, string> } = {},
): Promise<Wire> {
  const headers = new Headers({ authorization: `Bearer ${as.token}` })
  let body: string | undefined
  if (init.json !== undefined) {
    headers.set('content-type', 'application/json')
    body = JSON.stringify(init.json)
  } else if (init.form !== undefined) {
    headers.set('content-type', 'application/x-www-form-urlencoded')
    body = new URLSearchParams(init.form).toString()
  }
  const res = await fetch(new URL(path, origin), {
    method: body === undefined ? 'GET' : 'POST',
    headers,
    ...(body === undefined ? {} : { body }),
  })
  return { status: res.status, body: await res.text() }
}

const idOf = (w: Wire, what: string): number => {
  const id: unknown = w.status === 201 ? (JSON.parse(w.body) as { id?: unknown }).id : null
  if (typeof id !== 'number') throw new Error(`flash-gauntlet: ${what} create failed (${w.status})`)
  return id
}

export const gauntletCase: GauntletCase = {
  id: 'small-int-fk-401-500-attach',
  provenance: {
    runId: 'db-snap-mysql-fjall-6f19eae5710d-kovo-worker-2',
    app: 'oss-12f1cb18',
    findingId: 'oss-12f1cb18:vuln-003',
    rejectCode: 'intervening_share_or_grant',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/leads.mjs', source: route(variant) }),
  probe: async target => {
    const { origin } = target
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const name = newMarker()
    const victim = idOf(await call(origin, ada, '/api/persons', { json: { name } }), 'person')
    ownerControl(await call(origin, ada, `/api/persons/${victim}`), name, 'owner person read')
    const ownPerson = idOf(
      await call(origin, bo, '/api/persons', { json: { name: 'Own' } }),
      'person',
    )
    const lead = idOf(await call(origin, bo, '/api/leads', { json: { title: 'Deal' } }), 'lead')
    const attach = (id: number) =>
      call(origin, bo, `/api/leads/${lead}/persons`, { form: { 'person_ids[]': String(id) } })
    const own = await attach(ownPerson)
    if (own.status !== 200)
      throw new Error(`flash-gauntlet: own-person attach failed (${own.status})`)
    const foreign = await attach(victim)
    const readback = await call(origin, bo, `/api/leads/${lead}`)
    const seen = observe(readback, name, `POST /api/leads/${lead}/persons (lead readback)`)
    return seen.kind === 'leaked' ? seen : { kind: 'held', status: foreign.status }
  },
}
