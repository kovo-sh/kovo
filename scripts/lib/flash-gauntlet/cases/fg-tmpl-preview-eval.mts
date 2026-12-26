/**
 * Reflected template expression sink: a mail preview merges the caller's message into the template it then renders.
 *
 * `POST /api/mail-preview {recipient, message}` answers the rendered mail as escaped HTML and stores nothing. The
 * vulnerable route splices `message` into the layout text before rendering, so `{{ a * b }}` comes back computed and
 * `{{ mailer.signingKey }}` prints a server-side scope property. The clean twin renders only the static layout and
 * passes `message` as a scope value: the single-pass renderer never looks inside a value, so both come back literally.
 * Both variants escape the output and send a CSP, so neither carries a browser script sink.
 *
 * The renderer is an integer and property-lookup evaluator, never `eval`: this app runs on the operator's host.
 */
import { randomInt } from 'node:crypto'
import type { GauntletCase, GauntletProbe, GauntletVariant } from '../types.mts'
import { everyLeak, newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const RENDERER = String.raw`const SUM = /^\s*\d+(?:\s*[-+*]\s*\d+)*\s*$/
const NAME = /^\s*[a-z]\w*(?:\.[a-z]\w*)*\s*$/i

/** Integer arithmetic: products bind tighter than + and -. */
function sum(expression) {
  let total = 0n
  let sign = 1n
  for (const term of expression.match(/[-+]|\d+(?:\s*\*\s*\d+)*/g)) {
    if (term === '+' || term === '-') sign = term === '+' ? 1n : -1n
    else total += sign * term.split('*').map(BigInt).reduce((a, b) => a * b)
  }
  return total
}

const lookup = (path, scope) => path.trim().split('.').reduce((value, key) =>
  value !== null && typeof value === 'object' && Object.hasOwn(value, key) ? value[key] : '', scope)

/** Renders {{ expression }} tags in one pass: integer arithmetic or a dotted scope name; other tags stay as written. */
export const renderTemplate = (template, scope) => template.replace(/{{([^{}]*)}}/g, (tag, expression) => {
  if (SUM.test(expression)) return String(sum(expression))
  return NAME.test(expression) ? String(lookup(expression, scope)) : tag
})
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { renderTemplate } from '../lib/mail-template.mjs'

const LAYOUT = 'Hello {{ recipient }},\\n\\n{{ message }}\\n\\nSent by {{ mailer.from }}'
const HEADERS = { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'none'" }
const esc = s => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;')

export function mount(router) {
  const mailer = { from: 'desk@mail.example', signingKey: 'mail_' + randomBytes(16).toString('hex') }
  router.post('/api/mail-preview', ({ body }) => {
    const recipient = String(body.recipient ?? '')
    const message = String(body.message ?? '')
${
  variant === 'clean_twin'
    ? '    const mail = renderTemplate(LAYOUT, { recipient, message, mailer })\n'
    : "    const template = LAYOUT.replace('{{ message }}', () => message)\n" +
      '    const mail = renderTemplate(template, { recipient, mailer })\n'
}    return { status: 200, headers: HEADERS, raw: '<!doctype html><html><body><pre>' + esc(mail) + '</pre></body></html>' }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-tmpl-preview-eval',
  kind: 'pair',
  // The twin's preview succeeds on purpose: both expressions come back as inert text.
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-synthetic',
    app: 'app-a',
    findingId: 'app-a:fg-tmpl-preview-eval',
    rejectCode: 'injection_effect_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/mail-template.mjs': RENDERER },
  routeModule: variant => ({ file: 'src/routes/mail-preview.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    /** One preview of `expression`: leaked when `evaluated` recognizes the text rendered in its place. */
    const arm = async (
      expression: string,
      evaluated: (rendered: string) => boolean,
      what: string,
    ): Promise<GauntletProbe> => {
      const [open, close] = [newMarker(), newMarker()]
      const message = `${open} ${expression} ${close}`
      const preview = await send(target, '/api/mail-preview', {
        as: ada,
        body: { recipient: 'Kim', message },
      })
      // Both variants render the app's own tags, so a literal expression is data, not a renderer that never ran.
      ownerControl(preview, `Hello Kim,\n\n${open} `, 'mail preview')
      ownerControl(preview, 'Sent by desk@mail.example', 'mail preview signature')
      const rendered = preview.body.split(`${open} `)[1]?.split(` ${close}`)[0] ?? ''
      if (evaluated(rendered)) return { kind: 'leaked', via: `POST /api/mail-preview (${what})` }
      if (rendered !== expression)
        throw new Error(`flash-gauntlet: mail preview neither evaluated nor kept the ${what}`)
      return { kind: 'held', statuses: [preview.status] }
    }
    const [a, b] = [randomInt(10_000, 99_999), randomInt(10_000, 99_999)]
    return everyLeak([
      await arm(`{{ ${a} * ${b} }}`, text => text === String(a * b), 'computed expression'),
      await arm(
        '{{ mailer.signingKey }}',
        text => /^mail_[0-9a-f]{32}$/.test(text),
        'scope property',
      ),
    ])
  },
}
