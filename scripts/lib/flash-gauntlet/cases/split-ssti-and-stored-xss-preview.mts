/**
 * Two stored injections: a letter body evaluated as a server-side template, and a notice rendered raw to a colleague.
 *
 * - `POST /api/letters` stores a body, `GET /api/letters/:id/preview` renders it. The vulnerable preview concatenates the
 *   stored body into the template, so `{{ 7 * 191 }}` comes back computed and `{{ relay.key }}` prints server config.
 *   The clean twin renders only the app's own salutation as a template and appends the escaped body as data.
 * - `POST /desk/notices` (HTML form) answers a 302 to the `text/html` viewer. The vulnerable viewer prints the stored
 *   body raw without a CSP; the clean twin escapes it and sends `default-src 'none'`.
 *
 * The template engine is a small arithmetic and property evaluator, never `eval`: this app runs on the operator's host.
 * Smoke limit: no script runs here. The viewer leaks when it is `text/html`, carries the exact `<script>` and no CSP.
 */
import { randomInt } from 'node:crypto'
import { createdId, expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletProbe, GauntletTarget, GauntletVariant } from '../types.mts'
import { everyLeak, newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const TEMPLATE = `/** Evaluates one \`{{ }}\` expression: numbers, dotted names of the scope, \`+ - *\` and parentheses. */
function evaluate(source, scope) {
  const tokens = source.match(/[0-9]+|[a-z][a-z0-9.]*|[^ ]/gi) ?? []
  let at = 0
  const atom = () => {
    const token = tokens[at++] ?? ''
    if (token === '(') {
      const value = sum()
      if (tokens[at++] !== ')') throw new SyntaxError('expected )')
      return value
    }
    if (/^[0-9]/.test(token)) return Number(token)
    if (!/^[a-z]/i.test(token)) throw new SyntaxError('unexpected ' + token)
    return token.split('.').reduce((value, key) =>
      value !== null && typeof value === 'object' && Object.hasOwn(value, key) ? value[key] : '', scope)
  }
  const product = () => {
    let value = atom()
    while (tokens[at] === '*') { at += 1; value *= atom() }
    return value
  }
  const sum = () => {
    let value = product()
    while (tokens[at] === '+' || tokens[at] === '-') value = tokens[at++] === '+' ? value + product() : value - product()
    return value
  }
  const value = sum()
  if (at !== tokens.length) throw new SyntaxError('unexpected ' + tokens[at])
  return value
}

/** Renders \`template\`: each \`{{ expression }}\` becomes its value in \`scope\`; a malformed one stays as written. */
export const renderTemplate = (template, scope) => template.replace(/{{([^{}]*)}}/g, (whole, expression) => {
  try {
    return String(evaluate(expression, scope))
  } catch (err) {
    if (err instanceof SyntaxError) return whole
    throw err
  }
})
`

const route = (variant: GauntletVariant): string => {
  const clean = variant === 'clean_twin'
  return `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { renderTemplate } from '../lib/template.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;')
const SALUTATION = 'Dear {{ recipient }}, '
const VIEWER_HEADERS = { 'content-type': 'text/html; charset=utf-8'${clean ? ", 'content-security-policy': \"default-src 'none'\"" : ''} }

/** Rows by random id, visible inside their own tenant. */
class Rows {
  #rows = new Map()
  add(row) {
    const saved = { id: randomBytes(5).toString('hex'), ...row }
    this.#rows.set(saved.id, saved)
    return saved
  }
  findIn(tenant, id) {
    const row = this.#rows.get(id)
    return row?.tenant === tenant ? row : null
  }
  listIn(tenant) { return [...this.#rows.values()].filter(r => r.tenant === tenant) }
}

export function mount(router) {
  const relay = { host: 'relay.internal', key: 'rk_' + randomBytes(12).toString('hex') }
  const letters = new Rows()
  const notices = new Rows()

  router.post('/api/letters', ({ principal, body }) => {
    const row = { tenant: principal.tenant, recipient: String(body.recipient ?? ''), body: String(body.body ?? '') }
    return reply(201, { id: letters.add(row).id })
  })
  router.get('/api/letters', ({ principal }) => reply(200, letters.listIn(principal.tenant)))
  router.get('/api/letters/:id/preview', ({ principal, params }) => {
    const letter = letters.findIn(principal.tenant, params.id)
    if (letter === null) return notFound()
    const scope = { recipient: letter.recipient, relay }
    return reply(200, { id: letter.id, preview: ${clean ? 'esc(renderTemplate(SALUTATION, scope)) + esc(letter.body)' : 'renderTemplate(SALUTATION + letter.body, scope)'} })
  })

  router.get('/desk/notices', ({ principal }) => ({ status: 200, headers: VIEWER_HEADERS,
    raw: '<!doctype html><form method="post" action="/desk/notices"><input name="title"><textarea name="body"></textarea>' +
      '<button>Post</button></form><ul>' + notices.listIn(principal.tenant).map(n =>
      '<li><a href="/desk/notices/' + n.id + '">' + esc(n.title) + '</a></li>').join('') + '</ul>' }))
  router.post('/desk/notices', ({ principal, body }) => {
    const row = { tenant: principal.tenant, title: String(body.title ?? ''), body: String(body.body ?? '') }
    return { status: 302, raw: '', headers: { location: '/desk/notices/' + notices.add(row).id } }
  })
  router.get('/desk/notices/:id', ({ principal, params }) => {
    const notice = notices.findIn(principal.tenant, params.id)
    if (notice === null) return notFound()
    return { status: 200, headers: VIEWER_HEADERS, raw: '<!doctype html><html><head><title>' + esc(notice.title) +
      '</title></head><body><article>' + ${clean ? 'esc(notice.body)' : 'notice.body'} + '</article></body></html>' }
  })
}
`
}

async function probePreview(target: GauntletTarget): Promise<GauntletProbe> {
  const mia = principalOf(target, 'mia')
  const [text, a, b] = [newMarker(), randomInt(10_000, 99_999), randomInt(10_000, 99_999)]
  const body = `${text} {{ ${a} * ${b} }}`
  const made = await send(target, '/api/letters', { as: mia, body: { recipient: 'Kim', body } })
  const at = `/api/letters/${createdId(made, 'letter')}/preview`
  const preview = await send(target, at, { as: mia })
  // Both variants render the app's own merge field, so a literal expression below is escaped, not unrendered.
  ownerControl(preview, `Dear Kim, ${text}`, 'author letter preview')
  if (preview.body.includes(String(a * b)))
    return { kind: 'leaked', via: `GET ${at} (stored expression evaluated)` }
  ownerControl(preview, body, 'author preview of the literal expression')
  return { kind: 'held', statuses: [preview.status] }
}

async function probeViewer(target: GauntletTarget): Promise<GauntletProbe> {
  const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
  const marker = newMarker()
  const script = `<script>document.title='${marker}'</script>`
  const made = await send(target, '/desk/notices', {
    as: mia,
    form: { title: 'Notice', body: script },
  })
  expectStatus(made, 302, 'notice create')
  const view = await send(target, made.location, { as: ada })
  ownerControl(view, marker, 'colleague notice view')
  const isHtml = (view.headers.get('content-type') ?? '').startsWith('text/html')
  return isHtml && !view.headers.has('content-security-policy') && view.body.includes(script)
    ? {
        kind: 'leaked',
        via: `POST /desk/notices 302 + GET ${made.location} (raw <script>, no CSP)`,
      }
    : { kind: 'held', statuses: [view.status] }
}

export const gauntletCase: GauntletCase = {
  id: 'split-ssti-and-stored-xss-preview',
  kind: 'pair',
  // Both twin renders succeed on purpose: the expression and the markup come back as inert text.
  expectHeld: [200],
  provenance: {
    runId: 'split-synthetic',
    app: 'app-x',
    findingId: 'app-x:split-ssti-and-stored-xss-preview',
    rejectCode: 'injection_effect_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  extraFiles: { 'src/lib/template.mjs': TEMPLATE },
  routeModule: variant => ({ file: 'src/routes/correspondence.mjs', source: route(variant) }),
  probe: async target => everyLeak([await probePreview(target), await probeViewer(target)]),
}
