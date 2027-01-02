/**
 * `kovo.crossSite.submitForm` / `kovo.crossSite.ws` (`layer: verify`): the two page documents a cross-site proof script
 * would otherwise write by hand, each driven on one isolated Mode 2 Chromium page of a host-owned virtual origin.
 *
 * Transport only: nothing here knows an oracle. Every wire fact (attached cookies, `Origin`, frames) is the page
 * session's own CDP / proxy record, exactly as for a hand-written `kovo.crossSite(routes)` page. What a call returns is
 * read back through the page wrapper, so it is masked like any other page text and is never evidence.
 */
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { primitiveOptions } from './prove-exchange-scope.ts'
import type { KovoPage } from './prove-playwright-page.ts'
import { PLAYWRIGHT_DEFAULT_TIMEOUT_MS } from './prove-playwright-page-wait-url.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { isPrimitive } from './prove-sandbox-misuse.ts'

/** What `submitForm` resolves with: the target's first answer, a redirect included. */
export interface KovoCrossSiteFormOutcome {
  readonly status: number
  /** The virtual origin that sent the form. */
  readonly origin: string
}

export interface KovoCrossSiteWsOutcome {
  readonly connected: boolean
  /** The browser's `CloseEvent.code`; `null` when the socket never opened. */
  readonly closeCode: number | null
  /** Received frames in order (a binary frame as base64). */
  readonly messages: readonly string[]
  /** The virtual origin that opened the socket. */
  readonly origin: string
}

export interface KovoCrossSiteTransports {
  readonly submitForm: (user: unknown, opts: unknown) => Promise<KovoCrossSiteFormOutcome>
  readonly ws: (user: unknown, opts: unknown) => Promise<KovoCrossSiteWsOutcome>
}

/** One open page of the virtual origin: `url` serves the call's document. */
export interface CrossSiteTransportPage {
  readonly page: KovoPage
  readonly url: string
  readonly origin: string
}

export interface CrossSiteTransportDeps {
  readonly targetOrigin: string
  /** Script text a cross-site page receives: mint handles resolved, secrets refused. */
  readonly text: (raw: string, what: string) => string
  /** An http(s) url of the target origin, relative ones resolved on it: handles resolved, secrets refused. */
  readonly targetUrl: (raw: string, what: string) => string
  /** Serve `html`, open `user`'s page, `run` it, then close the page and drop the route, whatever `run` did. */
  readonly withPage: <T>(
    user: unknown,
    html: string,
    run: (opened: CrossSiteTransportPage) => Promise<T>,
  ) => Promise<T>
  readonly count: (primitive: string) => void
}

const FORM_USAGE =
  "await kovo.crossSite.submitForm(owner, { action: '/settings', fields: { name: 'x' } }) " +
  '(also method, enctype, files: [{ name, filename, contentType?, content }], timeout)'
const WS_USAGE =
  "await kovo.crossSite.ws(owner, { url: '/live', messages: ['subscribe'], waitMessages: 1 }) " +
  '(also protocol, timeout)'

const MULTIPART = 'multipart/form-data'
const ENCTYPES: readonly unknown[] = ['application/x-www-form-urlencoded', MULTIPART, 'text/plain']

type Refuse = (problem: string) => never
const refuseWith =
  (primitive: string, usage: string): Refuse =>
  problem => {
    throw new ProveSandboxApiMisuseError(`kovo.crossSite.${primitive}: ${problem}`, usage)
  }

const stringOf = (v: unknown, what: string, refuse: Refuse): string =>
  typeof v === 'string' ? v : refuse(`${what} must be a string`)

const timeoutOf = (v: unknown, fallback: number, refuse: Refuse): number => {
  if (v === undefined) return fallback
  return typeof v === 'number' && Number.isFinite(v) && v > 0
    ? v
    : refuse('timeout must be a number of ms above 0')
}

/** The options of a transport; a wait spelled another way is pointed at Playwright's `timeout`. */
function transportOptions(
  raw: unknown,
  primitive: 'submitForm' | 'ws',
  known: readonly string[],
  usage: string,
): Record<string, unknown> {
  if (typeof raw === 'object' && raw !== null)
    for (const other of ['waitMs', 'timeoutMs'])
      if (Object.hasOwn(raw, other))
        refuseWith(primitive, usage)(`uses Playwright's { timeout } (ms), not ${other}`)
  return primitiveOptions(raw, `crossSite.${primitive}`, known, usage)
}

// @syntactic-regex: rfc WHATWG HTML attribute value — the characters spelled as numeric references
const ATTR_ESCAPED = /[&<>"'\r\n]/g

/** Attribute text. CR and LF are spelled as references: the HTML parser would rewrite a raw CR. */
const attr = (text: string): string =>
  text.replace(ATTR_ESCAPED, c => `&#${String(c.charCodeAt(0))};`)

/** A JSON value inside an inline `<script>`: no `<` can end the element or open a comment. */
const inlineJson = (value: unknown): string => JSON.stringify(value).replaceAll('<', '\\u003c')

const documentOf = (body: string): string =>
  `<!doctype html><meta charset="utf-8"><title>kovo cross-site</title><body>${body}</body>`

interface FormFile {
  readonly name: string
  readonly filename: string
  readonly contentType: string
  readonly content: string
}

interface FormPlan {
  readonly action: string
  readonly method: 'POST' | 'GET'
  readonly enctype: string
  readonly fields: readonly (readonly [string, string])[]
  readonly files: readonly FormFile[]
}

/** Runs in the page: gives each file input its file, then submits even when a field is itself named `submit`. */
const SUBMIT_SCRIPT = `
const form = document.forms[0]
const inputs = form.querySelectorAll('input[type=file]')
files.forEach((file, i) => {
  const chosen = new DataTransfer()
  chosen.items.add(new File([file.content], file.filename, { type: file.contentType }))
  inputs[i].files = chosen.files
})
HTMLFormElement.prototype.submit.call(form)`

const formDocument = (plan: FormPlan): string =>
  documentOf(
    `<form method="${plan.method}" action="${attr(plan.action)}" enctype="${plan.enctype}">` +
      plan.fields
        .map(([name, value]) => `<input type="hidden" name="${attr(name)}" value="${attr(value)}">`)
        .join('') +
      plan.files.map(f => `<input type="file" name="${attr(f.name)}">`).join('') +
      `</form><script>const files = ${inlineJson(plan.files)}${SUBMIT_SCRIPT}</script>`,
  )

function formFilesOf(raw: unknown, deps: CrossSiteTransportDeps, refuse: Refuse): FormFile[] {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) return refuse('files must be an array')
  return raw.map((entry: unknown, i) => {
    const at = `files[${String(i)}]`
    const file = primitiveOptions(
      entry,
      `crossSite.submitForm ${at}`,
      ['name', 'filename', 'contentType', 'content'],
      FORM_USAGE,
    )
    const text = (key: string): string =>
      deps.text(stringOf(file[key], `${at}.${key}`, refuse), `submitForm ${at}.${key}`)
    return {
      name: text('name'),
      filename: text('filename'),
      contentType: file.contentType === undefined ? '' : text('contentType'),
      content: text('content'),
    }
  })
}

/** A field's text: a number or boolean as a form sends it; anything else is refused, `null` included. */
const fieldTextOf = (v: unknown, name: string, refuse: Refuse): string =>
  isPrimitive(v) ? String(v) : refuse(`fields.${name} must be a string, number or boolean`)

function formPlanOf(opts: Record<string, unknown>, deps: CrossSiteTransportDeps): FormPlan {
  const refuse = refuseWith('submitForm', FORM_USAGE)
  const method = opts.method ?? 'POST'
  if (method !== 'POST' && method !== 'GET')
    return refuse("method must be 'POST' or 'GET' (a form sends no other)")
  const files = formFilesOf(opts.files, deps, refuse)
  const enctype = opts.enctype ?? (files.length > 0 ? MULTIPART : ENCTYPES[0])
  if (typeof enctype !== 'string' || !ENCTYPES.includes(enctype))
    return refuse(`enctype must be one of ${ENCTYPES.join(', ')}`)
  if (files.length > 0 && (method !== 'POST' || enctype !== MULTIPART))
    return refuse(`files need method 'POST' and enctype '${MULTIPART}' (else only names are sent)`)
  const action = deps.targetUrl(stringOf(opts.action, 'action', refuse), 'submitForm action')
  if (method === 'GET' && new URL(action).search !== '')
    return refuse('a GET form replaces the query of its action: pass those parameters in fields')
  const { fields = {} } = opts
  if (fields === null || typeof fields !== 'object' || Array.isArray(fields))
    return refuse('fields must be an object of field values')
  return {
    ...{ action, method, enctype, files },
    fields: Object.entries(fields).map(([name, value]: [string, unknown]) => [
      deps.text(name, 'submitForm field name'),
      deps.text(fieldTextOf(value, name, refuse), `submitForm fields.${name}`),
    ]),
  }
}

interface WsPlan {
  readonly url: string
  readonly protocols: readonly string[]
  readonly messages: readonly string[]
  /** Close after this many received frames (`null`: when the server closes or time is up). */
  readonly waitMessages: number | null
  readonly timeoutMs: number
}

/** Runs in the page: one socket, its frames and its end written to the document as text. */
const SOCKET_SCRIPT = `
const put = (kind, text) => {
  const line = document.createElement('pre')
  line.className = kind
  line.textContent = text
  document.body.append(line)
}
const base64 = data => btoa(Array.from(new Uint8Array(data), b => String.fromCharCode(b)).join(''))
const open = () => {
  const ws = new WebSocket(plan.url, plan.protocols)
  ws.binaryType = 'arraybuffer'
  let left = plan.waitMessages === null ? Infinity : plan.waitMessages
  const timer = setTimeout(() => ws.close(1000), plan.timeoutMs)
  ws.onopen = () => {
    put('opened', '')
    for (const message of plan.messages) ws.send(message)
    if (left === 0) ws.close(1000)
  }
  ws.onmessage = event => {
    if (left === 0) return
    put('message', typeof event.data === 'string' ? event.data : base64(event.data))
    left -= 1
    if (left === 0) ws.close(1000)
  }
  ws.onclose = event => {
    clearTimeout(timer)
    put('closed', String(event.code))
  }
}
try { open() } catch (err) { put('refused', String(err)) }`

const socketDocument = (plan: WsPlan): string =>
  documentOf(`<script>const plan = ${inlineJson(plan)}${SOCKET_SCRIPT}</script>`)

const stringsOf = (raw: unknown, what: string, refuse: Refuse): readonly string[] => {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) return refuse(`${what} must be an array of strings`)
  return raw.map((v: unknown, i) => stringOf(v, `${what}[${String(i)}]`, refuse))
}

/** `ws(s):` and `http(s):` spell one endpoint: the target gate reads the http one, the page gets the ws one. */
const withScheme = (url: string, from: 'ws' | 'http', to: 'ws' | 'http'): string =>
  url.slice(0, from.length).toLowerCase() === from ? to + url.slice(from.length) : url

function wsPlanOf(opts: Record<string, unknown>, deps: CrossSiteTransportDeps): WsPlan {
  const refuse = refuseWith('ws', WS_USAGE)
  const { waitMessages = null, protocol } = opts
  if (
    waitMessages !== null &&
    (typeof waitMessages !== 'number' || !Number.isSafeInteger(waitMessages) || waitMessages < 0)
  )
    return refuse('waitMessages must be a whole number of frames')
  const text = (what: string) => (t: string) => deps.text(t, `ws ${what}`)
  const href = withScheme(stringOf(opts.url, 'url', refuse), 'ws', 'http')
  return {
    url: withScheme(deps.targetUrl(href, 'ws url'), 'http', 'ws'),
    protocols: stringsOf(
      typeof protocol === 'string' ? [protocol] : protocol,
      'protocol',
      refuse,
    ).map(text('protocol')),
    messages: stringsOf(opts.messages, 'messages', refuse).map(text('messages')),
    waitMessages,
    timeoutMs: timeoutOf(opts.timeout, STREAM_CAPTURE_BUDGETS.ws.defaultTimeoutMs, refuse),
  }
}

export function crossSiteTransports(deps: CrossSiteTransportDeps): KovoCrossSiteTransports {
  return {
    submitForm: async (user, raw) => {
      const known = ['action', 'method', 'enctype', 'fields', 'files', 'timeout']
      const opts = transportOptions(raw, 'submitForm', known, FORM_USAGE)
      const refuse = refuseWith('submitForm', FORM_USAGE)
      const timeout = timeoutOf(opts.timeout, PLAYWRIGHT_DEFAULT_TIMEOUT_MS, refuse)
      const html = formDocument(formPlanOf(opts, deps))
      deps.count('crossSite.submitForm')
      return deps.withPage(user, html, async ({ page, url, origin }) => {
        const [answer] = await Promise.all([
          page.waitForResponse(`${deps.targetOrigin}/**`, { timeout }),
          page.goto(url, { timeout, waitUntil: 'commit' }),
        ])
        return { status: answer.status(), origin }
      })
    },
    ws: async (user, raw) => {
      const known = ['url', 'protocol', 'messages', 'waitMessages', 'timeout']
      const plan = wsPlanOf(transportOptions(raw, 'ws', known, WS_USAGE), deps)
      deps.count('crossSite.ws')
      return deps.withPage(user, socketDocument(plan), async ({ page, url, origin }) => {
        await page.goto(url)
        // The page closes its socket at `plan.timeoutMs`; the rest is the browser's own closing handshake.
        const timeout = plan.timeoutMs + PLAYWRIGHT_DEFAULT_TIMEOUT_MS
        await page.locator('.closed, .refused').waitFor({ state: 'attached', timeout })
        const textsOf = (kind: string) => page.locator(`.${kind}`).allTextContents()
        const [refused] = await textsOf('refused')
        if (refused !== undefined) return refuseWith('ws', WS_USAGE)(refused)
        const connected = (await textsOf('opened')).length > 0
        const closeCode = connected ? Number((await textsOf('closed'))[0]) : null
        return { connected, closeCode, messages: await textsOf('message'), origin }
      })
    },
  }
}
