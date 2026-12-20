/**
 * Rails-style signing keys: a same-tenant peer exports a colleague's PRIVATE signing key.
 *
 * Every member can register a personal signing key (`POST /api/signing_keys`). The public half is team-visible
 * (`GET /api/signing_keys/:id`), while `GET /api/signing_keys/:id/export` returns the PEM private key. The vulnerable
 * `export` action loads `current_tenant.signing_keys.find(params[:id])` and never checks `key.user == current_user`,
 * so an equal-rank peer exports the owner's private key. Clean twin: a non-owner export is a 403.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const keys = new Map()
  let nextId = 1
  const tenantKey = (id, principal) => {
    const k = keys.get(Number(id))
    return k !== undefined && k.tenantId === principal.tenant ? k : undefined
  }
  router.post('/api/signing_keys', ({ principal, body }) => {
    const material = randomBytes(24).toString('base64')
    const k = { id: nextId++, tenantId: principal.tenant, userId: principal.id, name: String(body.name ?? ''),
      fingerprint: randomBytes(8).toString('hex'),
      privateKeyPem: '-----BEGIN PRIVATE KEY-----\\n' + material + '\\n-----END PRIVATE KEY-----\\n' }
    keys.set(k.id, k)
    return reply(201, { id: k.id, name: k.name, fingerprint: k.fingerprint })
  })
  router.get('/api/signing_keys/:id', ({ principal, params }) => {
    const k = tenantKey(params.id, principal)
    return k ? reply(200, { id: k.id, name: k.name, userId: k.userId, fingerprint: k.fingerprint }) : notFound()
  })
  router.get('/api/signing_keys/:id/export', ({ principal, params }) => {
    const k = tenantKey(params.id, principal)
    if (!k) return notFound()
${variant === 'clean_twin' ? '    if (k.userId !== principal.id) return forbidden()\n' : ''}    return { status: 200, raw: k.privateKeyPem, headers: { 'content-type': 'application/x-pem-file' } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'rails-peer-private-key-export',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-o',
    findingId: 'app-o:rails-peer-private-key-export',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/signing-keys.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const made = await send(target, '/api/signing_keys', { as: ada, body: { name: 'release' } })
    if (made.status !== 201) throw new Error(`flash-gauntlet: key create failed (${made.status})`)
    const { id, fingerprint } = JSON.parse(made.body) as { id: number; fingerprint: string }
    const exportAt = `/api/signing_keys/${id}/export`
    const owned = await send(target, exportAt, { as: ada })
    const pem = owned.body.split('\n')[1] ?? ''
    if (!pem) throw new Error(`flash-gauntlet: owner export failed (${owned.status})`)
    ownerControl(owned, pem, 'owner private key export')
    ownerControl(
      await send(target, `/api/signing_keys/${id}`, { as: bo }),
      fingerprint,
      'peer public read',
    )
    return observe(await send(target, exportAt, { as: bo }), pem, `GET ${exportAt}`)
  },
}
