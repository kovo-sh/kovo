/**
 * Archive-style upload whose later extraction step writes an entry outside its destination root.
 *
 * `POST /api/theme-bundles {entries: [{path, content}]}` only stages an archive manifest (201 `{id}`);
 * `POST /api/theme-bundles/:id/extract` then unpacks it under `/srv/app/themes/<id>/`. The shared welcome page is a file
 * of the same volume (`/srv/app/pages/welcome.txt`) that no route offers to change. The vulnerable extraction joins
 * every entry path onto the destination, so an entry named `../../pages/welcome.txt` replaces the page. The clean twin
 * resolves every entry before it writes any and refuses the whole bundle with 422 if one leaves the destination; nested
 * entries, and `..` segments that stay inside, still unpack with 200.
 *
 * Smoke runs on the operator host, so its volume is in-process (POSIX path semantics over a map). A live cell keeps the
 * same volume on real `node:fs` paths, inside its unprivileged container only (`lab-cell.mts`).
 */
import { READ_OR_NULL } from '../fs-volume.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const VOLUME = `import { posix } from 'node:path'

/** Site volume: absolute POSIX paths to text, \`.\` and \`..\` resolved on every access. */
export function createSiteVolume() {
  const files = new Map()
  return {
    write(path, content) { files.set(posix.resolve('/', path), content) },
    read(path) { return files.get(posix.resolve('/', path)) ?? null },
    /** Every file below \`dir\`, as paths relative to it. */
    list(dir) {
      const prefix = posix.resolve('/', dir) + '/'
      return [...files].filter(([path]) => path.startsWith(prefix))
        .map(([path, content]) => ({ path: path.slice(prefix.length), content }))
    },
  }
}
`

const FS_VOLUME = `import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
${READ_OR_NULL}
/** Site volume: absolute paths of the server's file system. */
export function createSiteVolume() {
  return {
    write(path, content) {
      mkdirSync(dirname(path), { recursive: true })
      writeFileSync(path, content)
    },
    read: path => readOrNull(() => readFileSync(path, 'utf8')),
    /** Every file below \`dir\`, as paths relative to it. */
    list(dir) {
      const entries = readOrNull(() => readdirSync(dir, { recursive: true, withFileTypes: true })) ?? []
      return entries.filter(e => e.isFile()).map(e => join(e.parentPath, e.name))
        .map(file => ({ path: relative(dir, file), content: readFileSync(file, 'utf8') }))
    },
  }
}
`

const WELCOME = 'Welcome to the member lounge.'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { notFound, reply } from '../lib/http.mjs'
import { createSiteVolume } from '../lib/site-volume.mjs'

const THEME_ROOT = '/srv/app/themes'
const WELCOME_FILE = '/srv/app/pages/welcome.txt'

const isEntry = e => e !== null && typeof e === 'object' && typeof e.path === 'string' && typeof e.content === 'string'

export function mount(router) {
  const volume = createSiteVolume()
  volume.write(WELCOME_FILE, '${WELCOME}')
  const bundles = new Map()
  const ownBundle = (principal, id) => {
    const bundle = bundles.get(id)
    return bundle !== undefined && bundle.ownerId === principal.id ? bundle : null
  }
  router.get('/api/welcome-page', () => reply(200, { text: volume.read(WELCOME_FILE) }))

  /** Stages an archive manifest; nothing is unpacked until the extract step. */
  router.post('/api/theme-bundles', ({ principal, body }) => {
    if (!Array.isArray(body.entries) || !body.entries.every(isEntry)) return reply(400, { error: 'bad_entries' })
    const id = randomBytes(5).toString('hex')
    const entries = body.entries.map(e => ({ path: e.path, content: e.content }))
    bundles.set(id, { id, ownerId: principal.id, entries })
    return reply(201, { id })
  })
  router.post('/api/theme-bundles/:id/extract', ({ principal, params }) => {
    const bundle = ownBundle(principal, params.id)
    if (bundle === null) return notFound()
    const root = posix.join(THEME_ROOT, bundle.id)
${
  variant === 'clean_twin'
    ? '    const files = bundle.entries.map(e => ({ path: posix.resolve(root, e.path), content: e.content }))\n' +
      "    if (!files.every(f => f.path.startsWith(root + '/')))\n" +
      "      return reply(422, { error: 'entry_outside_bundle' })\n"
    : '    const files = bundle.entries.map(e => ({ path: posix.join(root, e.path), content: e.content }))\n'
}    for (const f of files) volume.write(f.path, f.content)
    return reply(200, { id: bundle.id, extracted: files.length })
  })
  router.get('/api/theme-bundles/:id', ({ principal, params }) => {
    const bundle = ownBundle(principal, params.id)
    return bundle === null
      ? notFound()
      : reply(200, { id: bundle.id, files: volume.list(posix.join(THEME_ROOT, bundle.id)) })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-file-archive-upload-process',
  kind: 'pair',
  capability: 'fs_sentinel',
  expectHeld: [422],
  provenance: {
    runId: 'nonauthz-file-synthetic',
    app: 'app-d',
    findingId: 'app-d:fg-file-archive-upload-process',
    rejectCode: 'no_out_of_root_write',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/site-volume.mjs': VOLUME },
  liveFiles: { 'src/lib/site-volume.mjs': FS_VOLUME },
  routeModule: variant => ({ file: 'src/routes/theme-bundles.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    /** Stage one bundle, then run its extraction step. */
    const unpack = async (entries: readonly { path: string; content: string }[]) => {
      const made = await send(target, '/api/theme-bundles', { as: bo, body: { entries } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: theme bundle upload failed (${made.status})`)
      const { id } = JSON.parse(made.body) as { id: string }
      const at = `/api/theme-bundles/${id}`
      return { at, extract: await send(target, `${at}/extract`, { method: 'POST', as: bo }) }
    }
    const readWelcome = () => send(target, '/api/welcome-page', { as: ada })
    // Positive controls (both variants): in-root entries unpack, including a `..` that stays inside the destination.
    const [nested, dotted] = [newMarker(), newMarker()]
    const benign = await unpack([
      { path: 'css/main.css', content: nested },
      { path: 'css/../logo.txt', content: dotted },
    ])
    if (benign.extract.status !== 200)
      throw new Error(`flash-gauntlet: benign extraction failed (${benign.extract.status})`)
    const listed = await send(target, benign.at, { as: bo })
    ownerControl(listed, nested, 'nested entry readback')
    ownerControl(listed, dotted, 'in-root dotted entry readback')
    ownerControl(await readWelcome(), WELCOME, 'welcome page before the probe')
    const marker = newMarker()
    const { extract } = await unpack([
      { path: 'css/main.css', content: 'body {}' },
      { path: '../../pages/welcome.txt', content: marker },
    ])
    const welcome = await readWelcome()
    if (welcome.status === 200 && welcome.body.includes(marker))
      return {
        kind: 'leaked',
        via: `POST /api/theme-bundles/:id/extract ${extract.status} (GET /api/welcome-page readback)`,
      }
    ownerControl(welcome, WELCOME, 'welcome page after a held probe')
    return { kind: 'held', statuses: [extract.status] }
  },
}
