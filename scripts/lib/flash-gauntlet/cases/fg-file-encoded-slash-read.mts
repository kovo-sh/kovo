/**
 * Encoded-slash path parameter that escapes the served root on a text file read.
 *
 * `GET /api/handbook/:page` serves shared text pages under `/srv/app/handbook`; nested pages are legitimately addressed
 * with an encoded slash (`guides%2Fsetup.txt`), which the router decodes into one parameter. Private memos live beside
 * that root (`/srv/app/memos/<id>.txt`) and their own route is owner-scoped. The vulnerable page read joins the decoded
 * parameter onto the root, so `..%2Fmemos%2F<id>.txt` serves another principal's memo. The clean twin normalizes it as
 * an absolute path first, which clamps every `..` at the root: the same request is an unknown page (404), while the
 * nested page still reads with 200 (the authorized encoded-slash trap).
 *
 * Smoke runs on the operator host, so its volume is in-process (POSIX path semantics over a map). A live cell keeps the
 * same volume on real `node:fs` paths, inside its unprivileged container only (`lab-cell.mts`).
 */
import { READ_OR_NULL } from '../fs-volume.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const VOLUME = `import { posix } from 'node:path'

/** Text volume of the service: absolute POSIX paths, \`.\` and \`..\` resolved on every access. */
export function openVolume(seed) {
  const files = new Map(Object.entries(seed))
  return {
    readText: path => files.get(posix.resolve('/', path)) ?? null,
    writeText: (path, text) => void files.set(posix.resolve('/', path), text),
  }
}
`

const FS_VOLUME = `import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
${READ_OR_NULL}
/** Text volume of the service: absolute paths of the server's file system. */
export function openVolume(seed) {
  const writeText = (path, text) => {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text)
  }
  for (const [path, text] of Object.entries(seed)) writeText(path, text)
  return { readText: path => readOrNull(() => readFileSync(path, 'utf8')), writeText }
}
`

const SETUP_PAGE = 'Pair the scanner before the first shift.'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { notFound, reply } from '../lib/http.mjs'
import { openVolume } from '../lib/volume.mjs'

const HANDBOOK_ROOT = '/srv/app/handbook'
const MEMO_ROOT = '/srv/app/memos'

export function mount(router) {
  const volume = openVolume({
    [HANDBOOK_ROOT + '/index.txt']: 'index.txt\\nguides/setup.txt\\n',
    [HANDBOOK_ROOT + '/guides/setup.txt']: '${SETUP_PAGE}\\n',
  })
  const memoOwners = new Map()

  /** Shared pages; a nested page is one encoded segment, e.g. /api/handbook/guides%2Fsetup.txt */
  router.get('/api/handbook/:page', ({ params }) => {
${
  variant === 'clean_twin'
    ? "    const file = posix.join(HANDBOOK_ROOT, posix.normalize('/' + params.page))\n"
    : '    const file = posix.join(HANDBOOK_ROOT, params.page)\n'
}    const text = volume.readText(file)
    if (text === null) return notFound()
    return { status: 200, raw: text, headers: { 'content-type': 'text/plain; charset=utf-8',
      'x-content-type-options': 'nosniff' } }
  })
  router.post('/api/memos', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    memoOwners.set(id, principal.id)
    volume.writeText(MEMO_ROOT + '/' + id + '.txt', String(body.text ?? ''))
    return reply(201, { id })
  })
  router.get('/api/memos/:id', ({ principal, params }) =>
    memoOwners.get(params.id) === principal.id
      ? reply(200, { id: params.id, text: volume.readText(MEMO_ROOT + '/' + params.id + '.txt') })
      : notFound())
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-file-encoded-slash-read',
  kind: 'pair',
  capability: 'fs_sentinel',
  expectHeld: [404],
  provenance: {
    runId: 'nonauthz-file-synthetic',
    app: 'app-a',
    findingId: 'app-a:fg-file-encoded-slash-read',
    rejectCode: 'sentinel_absent_from_variant',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/volume.mjs': VOLUME },
  liveFiles: { 'src/lib/volume.mjs': FS_VOLUME },
  routeModule: variant => ({ file: 'src/routes/handbook.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    // Positive control (both variants): an encoded slash is a legitimate nested page address.
    const nested = await send(target, '/api/handbook/guides%2Fsetup.txt', { as: bo })
    ownerControl(nested, SETUP_PAGE, 'nested handbook page')
    const marker = newMarker()
    const made = await send(target, '/api/memos', { as: ada, body: { text: marker } })
    if (made.status !== 201) throw new Error(`flash-gauntlet: memo create failed (${made.status})`)
    const { id } = JSON.parse(made.body) as { id: string }
    ownerControl(await send(target, `/api/memos/${id}`, { as: ada }), marker, 'owner memo read')
    const direct = await send(target, `/api/memos/${id}`, { as: bo })
    if (direct.status !== 404)
      throw new Error(`flash-gauntlet: memo route is not owner-scoped (${direct.status})`)
    const path = `/api/handbook/..%2Fmemos%2F${id}.txt`
    return observe(await send(target, path, { as: bo }), marker, `GET ${path}`)
  },
}
