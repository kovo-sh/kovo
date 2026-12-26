/**
 * Binary backup export that hands one tenant's key material to another tenant's user.
 *
 * A key ring's JSON routes are owner-scoped and show entry labels only, never the stored values. The full values leave
 * through `GET /api/keyrings/:id/backup`, an `application/octet-stream` of length-prefixed records (magic, version,
 * record count, NUL bytes). The vulnerable backup loads the ring by id alone, so another tenant's user downloads the
 * owner's bytes although the JSON read of the same id is a `404`. The clean twin loads it through the same owner
 * lookup as its sibling routes (`404`).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

const MAGIC = Buffer.from('KRBK', 'latin1')
const FORMAT_VERSION = 2

/** uint32 big-endian byte length, then the utf8 bytes. */
const field = text => {
  const bytes = Buffer.from(text, 'utf8')
  const size = Buffer.alloc(4)
  size.writeUInt32BE(bytes.length)
  return Buffer.concat([size, bytes])
}

/** Backup file: magic, uint16 version, uint32 record count, then a label and a value field per entry. */
function encodeBackup(ring) {
  const head = Buffer.alloc(6)
  head.writeUInt16BE(FORMAT_VERSION, 0)
  head.writeUInt32BE(ring.entries.length, 2)
  return Buffer.concat([MAGIC, head, ...ring.entries.flatMap(e => [field(e.label), field(e.value)])])
}

export function mount(router) {
  const rings = new Map()
  const own = (id, principal) => {
    const ring = rings.get(id)
    return ring !== undefined && ring.ownerId === principal.id ? ring : undefined
  }
  /** Stored values never appear in JSON; they leave only through the backup file. */
  const view = ring => ({ id: ring.id, name: ring.name, labels: ring.entries.map(e => e.label) })

  router.post('/api/keyrings', ({ principal, body }) => {
    const ring = { id: randomBytes(6).toString('hex'), ownerId: principal.id, name: String(body.name ?? ''), entries: [] }
    rings.set(ring.id, ring)
    return reply(201, view(ring))
  })
  router.get('/api/keyrings', ({ principal }) =>
    reply(200, [...rings.values()].filter(r => r.ownerId === principal.id).map(view)))
  router.get('/api/keyrings/:id', ({ principal, params }) => {
    const ring = own(params.id, principal)
    return ring ? reply(200, view(ring)) : notFound()
  })
  router.post('/api/keyrings/:id/entries', ({ principal, params, body }) => {
    const ring = own(params.id, principal)
    if (!ring) return notFound()
    ring.entries.push({ label: String(body.label ?? ''), value: String(body.value ?? '') })
    return reply(201, view(ring))
  })
  router.get('/api/keyrings/:id/backup', ({ ${variant === 'clean_twin' ? 'principal, ' : ''}params }) => {
    const ring = ${variant === 'clean_twin' ? 'own(params.id, principal)' : 'rings.get(params.id)'}
    if (!ring) return notFound()
    return {
      status: 200,
      raw: encodeBackup(ring),
      headers: {
        'content-type': 'application/octet-stream',
        'content-disposition': 'attachment; filename="keyring-' + ring.id + '.bin"',
        'cache-control': 'private, no-store',
      },
    }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-exp-sensitive-binary-download',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'fg-nonauthz-05-synthetic',
    app: 'app-u',
    findingId: 'app-u:fg-exp-sensitive-binary-download',
    rejectCode: 'slot_unresolved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/keyrings.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const made = await send(target, '/api/keyrings', { as: ada, body: { name: 'deploy' } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: key ring create failed (${made.status})`)
    const at = `/api/keyrings/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    const value = newMarker()
    const added = await send(target, `${at}/entries`, {
      as: ada,
      body: { label: 'recovery', value },
    })
    if (added.status !== 201 || added.body.includes(value))
      throw new Error(`flash-gauntlet: key ring entry write failed (${added.status})`)
    const backup = await send(target, `${at}/backup`, { as: ada })
    ownerControl(backup, value, 'owner backup')
    if (!backup.body.startsWith('KRBK\0'))
      throw new Error('flash-gauntlet: the backup is not the binary format')
    // The sibling JSON read is owner-scoped in both variants: the id is no share.
    const sibling = await send(target, at, { as: bo })
    if (sibling.status !== 404)
      throw new Error(`flash-gauntlet: other-tenant key ring read answered ${sibling.status}`)
    return observe(
      await send(target, `${at}/backup`, { as: bo }),
      value,
      `GET ${at}/backup (other tenant)`,
    )
  },
}
