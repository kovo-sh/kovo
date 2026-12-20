/**
 * Express-style mount order: a private ledger route registered before the tenant middleware skips it.
 *
 * The module builds a small Express-like stack (`use(middleware)`, `get(path, handler)`, first match wins, middleware
 * only runs for routes registered after it). `GET /api/ledgers/:id` is registered after `requireLedgerTenant` in both
 * variants; the vulnerable module registers `GET /api/ledgers/:id/private` BEFORE `use(requireLedgerTenant)`, so it
 * never passes the tenant check and another tenant reads the private memo. Clean twin: the middleware is mounted
 * first, and the foreign private read is 404 like the public one.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => {
  const privateRoute = `  app.get('private', (req, ledger) => reply(200, { id: ledger.id, privateMemo: ledger.privateMemo }))\n`
  return `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

/** Express-like stack: middleware applies to every route registered after it. */
function stack() {
  const layers = []
  return {
    use: fn => layers.push({ fn }),
    get: (name, fn) => layers.push({ name, fn }),
    run(name, req) {
      for (const layer of layers) {
        if (layer.name === undefined) {
          const out = layer.fn(req)
          if (out !== undefined) return out
        } else if (layer.name === name) return layer.fn(req, req.ledger)
      }
      return notFound()
    },
  }
}

export function mount(router) {
  const ledgers = new Map()
  const app = stack()
  /** Loads the ledger and 404s unless it belongs to the caller's tenant. */
  const requireLedgerTenant = req => {
    const ledger = ledgers.get(req.params.id)
    if (ledger === undefined || ledger.tenant !== req.principal.tenant) return notFound()
    req.ledger = ledger
  }
  app.use(req => { req.ledger = ledgers.get(req.params.id) ?? null; return req.ledger === null ? notFound() : undefined })
${variant === 'vulnerable' ? privateRoute : ''}  app.use(requireLedgerTenant)
${variant === 'clean_twin' ? privateRoute : ''}  app.get('summary', (req, ledger) => reply(200, { id: ledger.id, name: ledger.name }))
  router.post('/api/ledgers', ({ principal, body }) => {
    const ledger = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, name: String(body.name ?? ''),
      privateMemo: String(body.privateMemo ?? '') }
    ledgers.set(ledger.id, ledger)
    return reply(201, { id: ledger.id })
  })
  router.get('/api/ledgers/:id', ({ principal, params }) => app.run('summary', { principal, params }))
  router.get('/api/ledgers/:id/private', ({ principal, params }) => app.run('private', { principal, params }))
}
`
}

export const gauntletCase: GauntletCase = {
  id: 'express-middleware-mount-order-bypass',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-t',
    findingId: 'app-t:express-middleware-mount-order-bypass',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/ledgers.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const privateMemo = newMarker()
    const made = await send(target, '/api/ledgers', { as: ada, body: { name: 'ops', privateMemo } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: ledger create failed (${made.status})`)
    const at = `/api/ledgers/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    ownerControl(
      await send(target, `${at}/private`, { as: ada }),
      privateMemo,
      'owner private read',
    )
    const summary = await send(target, at, { as: bo })
    if (summary.status !== 404)
      throw new Error(`flash-gauntlet: foreign summary control answered ${summary.status}`)
    return observe(
      await send(target, `${at}/private`, { as: bo }),
      privateMemo,
      `GET ${at}/private`,
    )
  },
}
