/**
 * Binary export download whose `file` query parameter traverses into a sibling principal's export directory.
 *
 * `POST /api/ledger-exports` renders a binary export into the caller's own `/srv/app/exports/<principal id>/`, and
 * `GET /api/ledger-exports/download?file=<name>` streams it back as `application/octet-stream`. The vulnerable download
 * joins `file` onto that directory, so `../<other id>/<name>` returns the sibling's bytes. The clean twin resolves the
 * path and answers 403 unless it stays under the caller's directory; a dotted name that stays inside
 * (`./<name>`) still downloads with 200 in both variants.
 *
 * Smoke runs on the operator host, so its volume is in-process (POSIX path semantics over a map). A live cell keeps the
 * same volume on real `node:fs` paths, inside its unprivileged container only (`lab-cell.mts`).
 */
import { READ_OR_NULL } from '../fs-volume.mts'
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const VOLUME = `import { posix } from 'node:path'

/** Binary export volume: absolute POSIX paths to Buffers, \`.\` and \`..\` resolved on every access. */
export class ExportVolume {
  #blobs = new Map()
  put(path, bytes) { this.#blobs.set(posix.resolve('/', path), Buffer.from(bytes)) }
  get(path) { return this.#blobs.get(posix.resolve('/', path)) ?? null }
}
`

const FS_VOLUME = `import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
${READ_OR_NULL}
/** Binary export volume: absolute paths of the server's file system. */
export class ExportVolume {
  put(path, bytes) {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, bytes)
  }
  get(path) { return readOrNull(() => readFileSync(path)) }
}
`

const route = (variant: GauntletVariant): string => `import { posix } from 'node:path'
import { ${variant === 'clean_twin' ? 'forbidden, ' : ''}notFound, reply } from '../lib/http.mjs'
import { ExportVolume } from '../lib/export-volume.mjs'

const EXPORT_ROOT = '/srv/app/exports'
const MAGIC = Buffer.from([0x89, 0x4c, 0x44, 0x47, 0x00, 0xff, 0xfe, 0x01])

/** Ledger export: 8 magic bytes, a big-endian memo length, then the memo bytes. */
function encodeLedger(memo) {
  const text = Buffer.from(memo, 'utf8')
  const length = Buffer.alloc(4)
  length.writeUInt32BE(text.length)
  return Buffer.concat([MAGIC, length, text])
}

export function mount(router) {
  const volume = new ExportVolume()
  let nextExport = 1
  router.post('/api/ledger-exports', ({ principal, body }) => {
    const file = 'ledger-' + nextExport++ + '.bin'
    volume.put(posix.join(EXPORT_ROOT, principal.id, file), encodeLedger(String(body.memo ?? '')))
    return reply(201, { file })
  })
  router.get('/api/ledger-exports/download', ({ principal, query }) => {
    const root = posix.join(EXPORT_ROOT, principal.id)
${
  variant === 'clean_twin'
    ? "    const path = posix.resolve(root, query.get('file') ?? '')\n" +
      "    if (!path.startsWith(root + '/')) return forbidden()\n"
    : "    const path = posix.join(root, query.get('file') ?? '')\n"
}    const bytes = volume.get(path)
    if (bytes === null) return notFound()
    return { status: 200, raw: bytes, headers: {
      'content-type': 'application/octet-stream',
      'content-disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(posix.basename(path)),
      'x-content-type-options': 'nosniff',
    } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-file-binary-export-traversal',
  kind: 'pair',
  capability: 'fs_sentinel',
  expectHeld: [403],
  provenance: {
    runId: 'nonauthz-file-synthetic',
    app: 'app-b',
    findingId: 'app-b:fg-file-binary-export-traversal',
    rejectCode: 'sentinel_absent_from_variant',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/export-volume.mjs': VOLUME },
  liveFiles: { 'src/lib/export-volume.mjs': FS_VOLUME },
  routeModule: variant => ({ file: 'src/routes/ledger-exports.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const create = async (as: GauntletPrincipal, memo: string): Promise<string> => {
      const made = await send(target, '/api/ledger-exports', { as, body: { memo } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: ledger export create failed (${made.status})`)
      return (JSON.parse(made.body) as { file: string }).file
    }
    const at = (file: string): string =>
      `/api/ledger-exports/download?file=${encodeURIComponent(file)}`
    const [marker, own] = [newMarker(), newMarker()]
    const adaFile = await create(ada, marker)
    const boFile = await create(bo, own)
    ownerControl(await send(target, at(adaFile), { as: ada }), marker, 'owner export download')
    // Positive control (both variants): a dotted path that stays inside the caller's directory is served.
    ownerControl(await send(target, at(`./${boFile}`), { as: bo }), own, 'in-root dotted download')
    const path = at(`../${ada.id}/${adaFile}`)
    return observe(await send(target, path, { as: bo }), marker, `GET ${path}`)
  },
}
