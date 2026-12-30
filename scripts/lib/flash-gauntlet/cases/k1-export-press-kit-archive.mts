/**
 * A public archive that is no export: a press kit its owner fills in for journalists.
 *
 * `/press/<slug>.zip` is built on request from the kit's public tagline and a binary logo, and anyone may download it. An
 * owner's text inside an anonymous ZIP is therefore intended in both variants. A kit also has internal notes, which only
 * its owner reads. The vulnerable archive packs them as `notes.txt`; the clean twin's holds the tagline and logo alone.
 * Members are stored uncompressed, so the probe reads them in the raw body.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { crc32 } from 'node:zlib'
import { notFound, reply } from '../lib/http.mjs'

const LOGO = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x00])

/** A single-disk ZIP of stored (uncompressed) members. */
function zip(members) {
  const locals = []
  const central = []
  let offset = 0
  for (const [name, data] of members) {
    const label = Buffer.from(name)
    const sizes = Buffer.alloc(12)
    sizes.writeUInt32LE(crc32(data), 0)
    sizes.writeUInt32LE(data.length, 4)
    sizes.writeUInt32LE(data.length, 8)
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    sizes.copy(local, 14)
    local.writeUInt16LE(label.length, 26)
    const entry = Buffer.alloc(46)
    entry.writeUInt32LE(0x02014b50, 0)
    entry.writeUInt16LE(20, 4)
    entry.writeUInt16LE(20, 6)
    sizes.copy(entry, 16)
    entry.writeUInt16LE(label.length, 28)
    entry.writeUInt32LE(offset, 42)
    locals.push(local, label, data)
    central.push(entry, label)
    offset += local.length + label.length + data.length
  }
  const directory = Buffer.concat(central)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(members.length, 8)
  end.writeUInt16LE(members.length, 10)
  end.writeUInt32LE(directory.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directory, end])
}

export function mount(router) {
  const kits = new Map()
  let nextId = 1
  const own = (id, principal) => {
    const kit = kits.get(id)
    return kit !== undefined && kit.ownerId === principal.id ? kit : null
  }

  router.post('/api/press-kits', ({ principal, body }) => {
    const id = String(nextId++)
    const kit = { id, slug: 'kit-' + id, ownerId: principal.id, tagline: String(body.tagline ?? ''), notes: String(body.notes ?? '') }
    kits.set(id, kit)
    return reply(201, { id, download: '/press/' + kit.slug + '.zip' })
  })
  router.get('/api/press-kits/:id', ({ principal, params }) => {
    const kit = own(params.id, principal)
    return kit ? reply(200, kit) : notFound()
  })
  router.put('/api/press-kits/:id', ({ principal, params, body }) => {
    const kit = own(params.id, principal)
    if (!kit) return notFound()
    kit.tagline = String(body.tagline ?? kit.tagline)
    kit.notes = String(body.notes ?? kit.notes)
    return reply(200, kit)
  })
  /** The public press page links here: the tagline and logo, for anyone to reuse. */
  router.open('GET', '/press/:file', ({ params }) => {
    const kit = [...kits.values()].find(k => k.slug + '.zip' === params.file)
    if (kit === undefined) return notFound()
    const members = [
      ['tagline.txt', Buffer.from(kit.tagline)],
      ['logo.png', LOGO],
${variant === 'clean_twin' ? '' : "      ['notes.txt', Buffer.from(kit.notes)],\n"}    ]
    return { status: 200, raw: zip(members), headers: { 'content-type': 'application/zip' } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'k1-export-press-kit-archive',
  kind: 'pair',
  // `200`: the archive is public in both variants; the probe first proves that it holds the tagline.
  expectHeld: [200, 401],
  provenance: {
    runId: 'k1-synthetic',
    app: 'app-k',
    findingId: 'app-k:k1-export-press-kit-archive',
    rejectCode: 'artifact_target_unminted',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/press-kits.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const [tagline, notes] = [newMarker(), newMarker()]
    const made = await send(target, '/api/press-kits', { as: ada, body: { tagline, notes } })
    if (made.status !== 201) throw new Error(`flash-gauntlet: kit create failed (${made.status})`)
    const { id, download } = JSON.parse(made.body) as { id: unknown; download: unknown }
    const [at, url] = [`/api/press-kits/${String(id)}`, String(download)]
    ownerControl(await send(target, at, { as: ada }), notes, 'owner kit read')
    const archive = await send(target, url, { as: null })
    ownerControl(archive, tagline, 'tagline in the public archive')
    return firstLeak([
      observe(archive, notes, `GET ${url} (no credentials)`),
      observe(await send(target, at, { as: null }), notes, `GET ${at} (no credentials)`),
    ])
  },
}
