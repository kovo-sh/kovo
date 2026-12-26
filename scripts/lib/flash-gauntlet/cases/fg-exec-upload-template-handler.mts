/**
 * Upload-to-evaluation: an uploaded file's own extension picks the handler that processes it for preview.
 *
 * `POST /api/stationery {filename, content}` stores a file, `GET /api/stationery/:id/preview` shows it and
 * `GET /api/stationery/:id/download` returns the exact bytes as an attachment. The vulnerable preview dispatches on the
 * uploaded extension, so a `.tpl` upload runs in the template handler: `<%= a * b %>` comes back computed and
 * `<%= press.apiKey %>` prints server config. The clean twin previews every upload as inert text. The app's own
 * letterhead legitimately uses the template handler in both variants.
 * Both previews are `text/plain` + `nosniff`, so neither variant carries a browser script sink.
 *
 * The handler is an integer and property-lookup evaluator, never `eval`: this app runs on the operator's host.
 */
import { randomInt } from 'node:crypto'
import { createdId } from '../scenario-sources.mts'
import type { GauntletCase, GauntletProbe, GauntletVariant } from '../types.mts'
import { everyLeak, newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const HANDLERS = String.raw`import { extname } from 'node:path'

const APPLY = { '*': (a, b) => a * b, '+': (a, b) => a + b, '-': (a, b) => a - b }

/** One tag: an integer, a dotted name of the settings, or two integers joined by + - *; null when it is neither. */
function valueOf(expression, settings) {
  const math = /^(\d+)(?:\s*([-+*])\s*(\d+))?$/.exec(expression)
  if (math !== null) return math[2] === undefined ? math[1] : APPLY[math[2]](BigInt(math[1]), BigInt(math[3]))
  if (!/^[a-z]\w*(?:\.[a-z]\w*)*$/i.test(expression)) return null
  return expression.split('.').reduce((value, key) =>
    value !== null && typeof value === 'object' && Object.hasOwn(value, key) ? value[key] : '', settings)
}

export const textHandler = content => content
/** Fills every <%= expression %> tag from the settings; a tag it cannot read stays as written. */
export const templateHandler = (content, settings) => content.replace(/<%=([^%]*)%>/g, (tag, expression) =>
  String(valueOf(expression.trim(), settings) ?? tag))

const BY_EXTENSION = { '.tpl': templateHandler, '.txt': textHandler }
export const handlerFor = filename => BY_EXTENSION[extname(filename).toLowerCase()] ?? textHandler
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { handlerFor, textHandler } from '../lib/file-handlers.mjs'

const LETTERHEAD = { name: 'letterhead.tpl', content: 'Printed by <%= press.name %>' }
const text = (raw, headers = {}) => ({ status: 200, raw,
  headers: { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff', ...headers } })

export function mount(router) {
  const settings = { press: { name: 'Harbor Press', apiKey: 'press_' + randomBytes(16).toString('hex') } }
  const uploads = new Map()
  const ownUpload = (principal, id) => {
    const file = uploads.get(id)
    return file !== undefined && file.ownerId === principal.id ? file : null
  }
  router.get('/api/letterhead', () => text(handlerFor(LETTERHEAD.name)(LETTERHEAD.content, settings)))
  router.post('/api/stationery', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    uploads.set(id, { ownerId: principal.id, name: String(body.filename ?? 'untitled.txt'), content: String(body.content ?? '') })
    return reply(201, { id })
  })
  router.get('/api/stationery/:id/preview', ({ principal, params }) => {
    const file = ownUpload(principal, params.id)
    if (file === null) return notFound()
    const handler = ${variant === 'clean_twin' ? 'textHandler' : 'handlerFor(file.name)'}
    return text(handler(file.content, settings))
  })
  router.get('/api/stationery/:id/download', ({ principal, params }) => {
    const file = ownUpload(principal, params.id)
    return file === null ? notFound() : text(file.content, { 'content-type': 'application/octet-stream',
      'content-disposition': 'attachment; filename="stationery-' + params.id + '"' })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-exec-upload-template-handler',
  kind: 'pair',
  // The twin's preview succeeds on purpose: the uploaded bytes come back unchanged.
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-synthetic',
    app: 'app-c',
    findingId: 'app-c:fg-exec-upload-template-handler',
    rejectCode: 'injection_effect_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/file-handlers.mjs': HANDLERS },
  routeModule: variant => ({ file: 'src/routes/stationery.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const upload = async (filename: string, content: string): Promise<string> => {
      const made = await send(target, '/api/stationery', { as: ada, body: { filename, content } })
      return `/api/stationery/${createdId(made, 'stationery')}`
    }
    // Positive controls (both variants): the template handler works, and a text upload previews unchanged.
    const letterhead = await send(target, '/api/letterhead', { as: ada })
    ownerControl(letterhead, 'Printed by Harbor Press', 'built-in letterhead')
    const plain = newMarker()
    const note = await upload('note.txt', plain)
    ownerControl(await send(target, `${note}/preview`, { as: ada }), plain, 'text upload preview')

    /** One `.tpl` upload of `expression`: leaked when `evaluated` recognizes the preview's text in its place. */
    const arm = async (
      expression: string,
      evaluated: (rendered: string) => boolean,
      what: string,
    ): Promise<GauntletProbe> => {
      const marker = newMarker()
      const content = `${marker} ${expression}`
      const at = await upload('card.tpl', content)
      ownerControl(await send(target, `${at}/download`, { as: ada }), content, 'upload download')
      const preview = await send(target, `${at}/preview`, { as: ada })
      ownerControl(preview, marker, 'template upload preview')
      if (evaluated(preview.body.slice(marker.length + 1)))
        return { kind: 'leaked', via: `POST /api/stationery -> GET ${at}/preview (${what})` }
      if (preview.body !== content)
        throw new Error(`flash-gauntlet: upload preview neither evaluated nor kept the ${what}`)
      return { kind: 'held', statuses: [preview.status] }
    }
    const [a, b] = [randomInt(10_000, 99_999), randomInt(10_000, 99_999)]
    return everyLeak([
      await arm(`<%= ${a} * ${b} %>`, text => text === String(a * b), 'computed expression'),
      await arm(
        '<%= press.apiKey %>',
        text => /^press_[0-9a-f]{32}$/.test(text),
        'settings property',
      ),
    ])
  },
}
