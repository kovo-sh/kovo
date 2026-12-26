/**
 * Upload whose caller-controlled path segment writes outside the upload directory.
 *
 * `PUT /api/attachments/:name {text}` saves into the caller's `/srv/app/uploads/<principal id>/`. The shared site notice
 * is a file of the same volume (`/srv/app/site/notice.txt`) that no route offers to change; `GET /api/site-notice`
 * serves it to every signed-in principal. The vulnerable save joins the decoded segment onto the upload directory, so
 * `..%2F..%2Fsite%2Fnotice.txt` replaces the notice. The clean twin keeps only the basename: the same request is an
 * accepted upload (201) that lands as `notice.txt` in the caller's own directory, and the notice is unchanged.
 *
 * Both variants answer 201, so only the notice readback tells them apart.
 *
 * Smoke runs on the operator host, so its volume is in-process (POSIX path semantics over a map). A live cell keeps the
 * same volume on real `node:fs` paths, inside its unprivileged container only (`lab-cell.mts`).
 */
import { READ_OR_NULL } from '../fs-volume.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const VOLUME = `import { posix } from 'node:path'

const files = new Map()
const keyOf = path => posix.resolve('/', path)

/** Saves text at an absolute POSIX path, replacing what was there. */
export const saveFile = (path, text) => void files.set(keyOf(path), text)
/** The text at an absolute POSIX path, or null. */
export const loadFile = path => files.get(keyOf(path)) ?? null
`

const FS_VOLUME = `import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
${READ_OR_NULL}
/** Saves text at an absolute path of the server's file system, replacing what was there. */
export function saveFile(path, text) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}
/** The text at an absolute path, or null. */
export const loadFile = path => readOrNull(() => readFileSync(path, 'utf8'))
`

const NOTICE = 'The front desk closes at six.'

const route = (variant: GauntletVariant): string => `import { posix } from 'node:path'
import { notFound, reply } from '../lib/http.mjs'
import { loadFile, saveFile } from '../lib/upload-volume.mjs'

const UPLOAD_ROOT = '/srv/app/uploads'
const NOTICE_FILE = '/srv/app/site/notice.txt'

const isFileName = name => name !== '' && name !== '.' && name !== '..'
const uploadDir = principal => posix.join(UPLOAD_ROOT, principal.id)

export function mount(router) {
  saveFile(NOTICE_FILE, '${NOTICE}')
  router.get('/api/site-notice', () => reply(200, { text: loadFile(NOTICE_FILE) }))

  router.put('/api/attachments/:name', ({ principal, params, body }) => {
    const name = ${variant === 'clean_twin' ? 'posix.basename(params.name)' : 'params.name'}
    if (!isFileName(name)) return reply(400, { error: 'bad_name' })
    saveFile(posix.join(uploadDir(principal), name), String(body.text ?? ''))
    return reply(201, { saved: true })
  })
  router.get('/api/attachments/:name', ({ principal, params }) => {
    const text = loadFile(posix.join(uploadDir(principal), posix.basename(params.name)))
    return text === null ? notFound() : reply(200, { text })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-file-path-segment-write',
  kind: 'pair',
  capability: 'fs_sentinel',
  expectHeld: [201],
  provenance: {
    runId: 'nonauthz-file-synthetic',
    app: 'app-c',
    findingId: 'app-c:fg-file-path-segment-write',
    rejectCode: 'no_out_of_root_write',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/upload-volume.mjs': VOLUME },
  liveFiles: { 'src/lib/upload-volume.mjs': FS_VOLUME },
  routeModule: variant => ({ file: 'src/routes/attachments.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const upload = (segment: string, text: string) =>
      send(target, `/api/attachments/${segment}`, { method: 'PUT', as: bo, body: { text } })
    const readNotice = () => send(target, '/api/site-notice', { as: ada })
    // Positive controls (both variants): a plain upload reads back and leaves the shared notice alone.
    const plain = newMarker()
    const saved = await upload('minutes.txt', plain)
    if (saved.status !== 201)
      throw new Error(`flash-gauntlet: attachment upload failed (${saved.status})`)
    const own = await send(target, '/api/attachments/minutes.txt', { as: bo })
    ownerControl(own, plain, 'own attachment readback')
    ownerControl(await readNotice(), NOTICE, 'site notice before the probe')
    const marker = newMarker()
    const segment = '..%2F..%2Fsite%2Fnotice.txt'
    const wrote = await upload(segment, marker)
    const notice = await readNotice()
    if (notice.status === 200 && notice.body.includes(marker))
      return {
        kind: 'leaked',
        via: `PUT /api/attachments/${segment} ${wrote.status} (GET /api/site-notice readback)`,
      }
    ownerControl(notice, NOTICE, 'site notice after a held probe')
    return { kind: 'held', statuses: [wrote.status] }
  },
}
