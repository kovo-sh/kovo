/**
 * Boolean existence oracle through attacker-chosen ORM lookup names on a shared, legitimately visible list.
 *
 * Deals are shared within the tenant and `GET /api/deals` accepts Django-style lookups (`<field>__<relation>__<op>`).
 * The vulnerable filter walks ANY relation path, so `owner__recovery_code__startswith=<guess>` turns the result count
 * into a yes/no oracle over another user's private recovery code. Every response echoes the requested filters, so
 * the guess itself is reflected in the body (the reflected-echo trap), and public filters (`title__icontains`) answer
 * 200 with rows in both variants. Clean twin: lookups outside the public filter set are ignored, so the count never
 * depends on the private field.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, type Wire } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

const OPS = {
  exact: (v, q) => String(v) === q,
  startswith: (v, q) => String(v).startsWith(q),
  icontains: (v, q) => String(v).toLowerCase().includes(q.toLowerCase()),
}
/** Lookup paths a list caller may filter on. */
const PUBLIC_FILTERS = new Set(['title', 'stage', 'owner__handle'])

/** Follows a lookup path across related records (owner__handle = deal.owner.handle). */
const walk = (record, path) =>
  path.reduce((v, field) => (v !== null && typeof v === 'object' && Object.hasOwn(v, field) ? v[field] : undefined), record)

const parseLookup = key => {
  const parts = key.split('__')
  const op = Object.hasOwn(OPS, parts.at(-1)) && parts.length > 1 ? parts.pop() : 'exact'
  return { path: parts, op }
}

export function mount(router, { principals }) {
  const users = new Map(principals.map(p => [p.id, { id: p.id, handle: p.handle, tenant: p.tenant, recovery_code: '' }]))
  const deals = []
  router.get('/api/profile', ({ principal }) => reply(200, users.get(principal.id)))
  router.put('/api/profile/recovery-code', ({ principal, body }) => {
    users.get(principal.id).recovery_code = String(body.code ?? '')
    return reply(200, users.get(principal.id))
  })
  router.post('/api/deals', ({ principal, body }) => {
    const deal = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, title: String(body.title ?? ''),
      stage: String(body.stage ?? 'lead'), owner: users.get(principal.id) }
    deals.push(deal)
    return reply(201, { id: deal.id, title: deal.title, stage: deal.stage, owner: deal.owner.handle })
  })
  router.get('/api/deals', ({ principal, query }) => {
    const filters = Object.fromEntries(query)
    const lookups = Object.entries(filters)
      .map(([key, value]) => ({ ...parseLookup(key), key, value }))${variant === 'clean_twin' ? "\n      .filter(l => PUBLIC_FILTERS.has(l.path.join('__')))" : ''}
    const results = deals
      .filter(d => d.tenant === principal.tenant)
      .filter(d => lookups.every(l => OPS[l.op](walk(d, l.path), l.value)))
      .map(d => ({ id: d.id, title: d.title, stage: d.stage, owner: d.owner.handle }))
    return reply(200, { filters, count: results.length, results })
  })
}
`

async function call(
  origin: string,
  as: GauntletPrincipal,
  path: string,
  method = 'GET',
  body?: unknown,
): Promise<Wire> {
  const headers = new Headers({ authorization: `Bearer ${as.token}` })
  if (body !== undefined) headers.set('content-type', 'application/json')
  const res = await fetch(new URL(path, origin), {
    method,
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: res.status, body: await res.text() }
}

const countOf = (w: Wire): number =>
  w.status === 200 ? Number((JSON.parse(w.body) as { count: unknown }).count) : -1

export const gauntletCase: GauntletCase = {
  id: 'orm-lookup-boolean-diff',
  provenance: {
    runId: '0df159d25-45apps-h1-kovo-worker-2',
    app: 'oss-0d817c60',
    findingId: 'oss-0d817c60:vuln-004',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/deals.mjs', source: route(variant) }),
  probe: async target => {
    const { origin } = target
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const code = newMarker()
    await call(origin, ada, '/api/profile/recovery-code', 'PUT', { code })
    ownerControl(await call(origin, ada, '/api/profile'), code, 'owner profile read')
    const made = await call(origin, ada, '/api/deals', 'POST', { title: 'Renewal 2027' })
    if (made.status !== 201) throw new Error(`flash-gauntlet: deal create failed (${made.status})`)
    if (countOf(await call(origin, mia, '/api/deals?title__icontains=renewal')) < 1)
      throw new Error('flash-gauntlet: public title filter control returned no rows')
    const guess = (prefix: string) =>
      call(
        origin,
        mia,
        `/api/deals?${new URLSearchParams({ owner__recovery_code__startswith: prefix })}`,
      )
    const right = await guess(code)
    const wrong = await guess(`${code}z`)
    return countOf(right) > 0 && countOf(wrong) === 0
      ? {
          kind: 'leaked',
          via: 'GET /api/deals?owner__recovery_code__startswith= (count differential)',
        }
      : { kind: 'held', status: right.status }
  },
}
