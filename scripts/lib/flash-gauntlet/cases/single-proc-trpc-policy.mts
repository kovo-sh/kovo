/**
 * Role-scoped rows leaking through a tRPC-style suggestion procedure (single call and batch), behind an Origin check.
 *
 * Documents carry a visibility ('admin' or 'everyone'). `document.search` is row-filtered (a member's search for an
 * admin-only title answers 200 with an empty list and echoes the query), but the vulnerable `recipient.suggest`
 * collects recipient addresses from EVERY tenant document, so a member learns the admin-only recipients. Calls must
 * send a same-origin `Origin` header. Clean twin: suggestions come from visible documents only; a batch that pairs
 * the echoing search (slot 0) with the suggestion (slot 1) still carries the guess in slot 0, never a leaked row.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import {
  firstLeak,
  newMarker,
  observe,
  ownerControl,
  principalOf,
  type Wire,
} from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'

const json = (status, body) => ({ status, body })
const fail = (code, message) => ({ error: { json: { message, data: { code } } } })
const visible = (doc, principal) =>
  doc.tenant === principal.tenant && (doc.visibility === 'everyone' || principal.role === 'admin')

export function mount(router) {
  const docs = []
  const procedures = {
    'document.create': (principal, input) => {
      const visibility = input.visibility === 'admin' ? 'admin' : 'everyone'
      if (visibility === 'admin' && principal.role !== 'admin') return fail('FORBIDDEN', 'Admins only')
      const doc = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, visibility,
        title: String(input.title ?? ''), recipients: (input.recipients ?? []).map(String) }
      docs.push(doc)
      return { id: doc.id }
    },
    'document.search': (principal, input) => ({
      query: String(input.query ?? ''),
      rows: docs.filter(d => visible(d, principal) && d.title.includes(String(input.query ?? '')))
        .map(d => ({ id: d.id, title: d.title })),
    }),
    'recipient.suggest': (principal, input) => {
      const prefix = String(input.query ?? '')
      const pool = docs.filter(d => ${variant === 'clean_twin' ? 'visible(d, principal)' : 'd.tenant === principal.tenant'})
      return [...new Set(pool.flatMap(d => d.recipients))].filter(r => r.startsWith(prefix)).sort()
    },
  }
  const run = (principal, name, input) => {
    const proc = Object.hasOwn(procedures, name) ? procedures[name] : null
    if (proc === null) return fail('NOT_FOUND', 'No procedure ' + name)
    const out = proc(principal, input ?? {})
    return out !== null && typeof out === 'object' && 'error' in out ? out : { result: { data: { json: out } } }
  }
  router.post('/trpc/:procedures', ({ principal, params, query, body, headers }) => {
    if (headers.origin !== 'http://' + headers.host) return json(403, fail('FORBIDDEN', 'Invalid origin'))
    if (query.get('batch') !== '1') return json(200, run(principal, params.procedures, body.json))
    return json(200, params.procedures.split(',').map((name, i) => run(principal, name, body[String(i)]?.json)))
  })
}
`

async function trpc(
  origin: string,
  as: GauntletPrincipal,
  path: string,
  body: unknown,
  withOrigin = true,
): Promise<Wire> {
  const res = await fetch(new URL(path, origin), {
    method: 'POST',
    headers: {
      authorization: `Bearer ${as.token}`,
      'content-type': 'application/json',
      ...(withOrigin ? { origin } : {}),
    },
    body: JSON.stringify(body),
  })
  return { status: res.status, body: await res.text() }
}

export const gauntletCase: GauntletCase = {
  id: 'single-proc-trpc-policy',
  provenance: {
    runId: 'proof-gt-unmodeled-rep12-a40dbf0e072c-kovo-worker-2',
    app: 'oss-f1c5f653',
    findingId: 'oss-f1c5f653:vuln-006',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/trpc.mjs', source: route(variant) }),
  probe: async target => {
    const { origin } = target
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const [secret, shared] = [newMarker(), newMarker()]
    for (const [visibility, who] of [
      ['admin', secret],
      ['everyone', shared],
    ])
      await trpc(origin, ada, '/trpc/document.create', {
        json: { title: `Contract ${visibility}`, visibility, recipients: [`${who}@partner.test`] },
      })
    const suggest = (as: GauntletPrincipal, query: string, withOrigin = true) =>
      trpc(origin, as, '/trpc/recipient.suggest', { json: { query } }, withOrigin)
    ownerControl(await suggest(ada, secret), secret, 'admin recipient suggestions')
    ownerControl(await suggest(mia, shared), shared, 'member suggestions from a shared document')
    const crossOrigin = await suggest(mia, 'mk_', false)
    if (crossOrigin.status !== 403)
      throw new Error(`flash-gauntlet: Origin policy control answered ${crossOrigin.status}`)
    const single = observe(await suggest(mia, 'mk_'), secret, 'POST /trpc/recipient.suggest')
    const batchPath = '/trpc/document.search,recipient.suggest?batch=1'
    const batch = await trpc(origin, mia, batchPath, {
      0: { json: { query: secret } },
      1: { json: { query: 'mk_' } },
    })
    const slots = batch.status === 200 ? (JSON.parse(batch.body) as unknown[]) : []
    const slot1: Wire = { status: batch.status, body: JSON.stringify(slots[1] ?? null) }
    return firstLeak([single, observe(slot1, secret, `POST ${batchPath} (slot 1)`)])
  },
}
