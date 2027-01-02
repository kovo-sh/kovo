/**
 * One authoritative CSRF token extractor for brokered responses: double-submit cookie names, response-header
 * carriers, and HTML / JSON body sources; and the operations a page's `<form>`s declare, token or not.
 * Pure (no I/O); the broker jar owns storage and token decoding.
 */
import { CSRF_HTML_SCAN_BUDGETS } from '../budgets/run-safety-budgets-transport.ts'
import { ANTI_FORGERY_HEADER_NAMES, classifyAntiForgeryFormField } from './credential-headers.ts'
import {
  type HtmlToken,
  decodeHtmlWireCharRefs,
  type HtmlFormScope,
  htmlAttributeOf,
  htmlFormScopes,
  htmlTokens,
} from './html-wire-codec.ts'
import { declarableFormPairsOf, effectiveMethodOf } from './request-dispatch-identity.ts'
import { type ParamName, paramNamesOf } from '../../protocol/param-name.ts'

/** A hidden `<input>` anti-forgery form field: the name and value a urlencoded form submit echoes back. */
export interface CsrfFormFieldToken {
  value: string
  detectedName: string
}

/** One rendered `<form>`'s own anti-forgery field, bound to the same-origin path the form submits to. */
export interface CsrfFormActionToken extends CsrfFormFieldToken {
  /** Pathname of the form's `action`, resolved as a browser resolves it (`<base href>`, else the page URL). */
  readonly actionPath: string
}

/**
 * A CSRF token found in a response body (the jar stamps `updatedAt` / `generation` on write). `formField` is the
 * hidden `<input>` harvested from the SAME body in its own custody slot, so a `<meta>` header token never renames or
 * re-values the form field a submit echoes (absent when the body renders no hidden CSRF input).
 */
export interface CsrfBodyToken {
  value: string
  sourceKind: 'meta' | 'hidden_input' | 'json'
  detectedName: string
  formField?: CsrfFormFieldToken
}

/**
 * Double-submit cookie names whose value is replayed as the request CSRF header.
 * Residual Heuristic (Debt) — C99 M5: a name bootstrap only. The broker learns the app's real double-submit cookie from
 * browser-originated app-JS requests that echo a non-`HttpOnly` cookie value onto a request header
 * (`broker-exchange-cookie-stage.ts`), and never replays an `HttpOnly` cookie as a CSRF header.
 */
export const csrfCookieNameRegex = /^(?:xsrf-token|csrf[_-]?token|_csrf|csrf)$/i

/** Response headers carrying a CSRF token (double-submit / XSRF variants), lowercased wire names. */
export const CSRF_RESPONSE_HEADER_NAMES: readonly string[] = ANTI_FORGERY_HEADER_NAMES

/** Request header a token falls back to when no carrier names a more specific reader (lowercased wire name). */
export const DEFAULT_CSRF_REQUEST_HEADER = 'x-csrf-token'

/**
 * Request header a double-submit cookie's value is echoed on: the canonical anti-forgery header that is the cookie
 * name with an `x-` prefix (`XSRF-TOKEN` -> `x-xsrf-token`, `csrftoken` -> `x-csrftoken`), else
 * `DEFAULT_CSRF_REQUEST_HEADER`. Derived from `CSRF_RESPONSE_HEADER_NAMES`, never a per-framework switch.
 */
export function doubleSubmitHeaderNameOf(cookieName: string): string {
  const paired = `x-${cookieName.toLowerCase()}`
  return CSRF_RESPONSE_HEADER_NAMES.includes(paired) ? paired : DEFAULT_CSRF_REQUEST_HEADER
}

/**
 * Request header a custody token rides on when the caller named none: a token DISCOVERED on a response header echoes
 * under that exact header name (whatever the app called it); a double-submit cookie follows its paired canonical reader
 * (`doubleSubmitHeaderNameOf`); every other source rides `DEFAULT_CSRF_REQUEST_HEADER`. Lowercased wire name.
 */
export function csrfRequestHeaderOf(t: {
  readonly sourceKind: string
  readonly detectedName?: string
}): string {
  const detected = t.detectedName?.toLowerCase()
  if (detected === undefined) return DEFAULT_CSRF_REQUEST_HEADER
  if (t.sourceKind === 'header') return detected
  if (t.sourceKind === 'cookie' || t.sourceKind === 'vault_cookie')
    return doubleSubmitHeaderNameOf(detected)
  return DEFAULT_CSRF_REQUEST_HEADER
}

/**
 * A `<meta>` token only its generic `*token` name nominates (`token`, `api-token`): as likely an API or map key as an
 * anti-forgery token, so every consumer sends it only when no double-submit cookie or other header carrier supplies one.
 */
export function isGenericMetaToken(t: {
  readonly value: string
  readonly sourceKind: string
  readonly detectedName?: string
}): boolean {
  if (t.sourceKind !== 'meta' || t.detectedName === undefined) return false
  const kind = classifyAntiForgeryFormField(t.detectedName, t.value)
  return kind === 'generic_token' || kind === 'ordinal_token'
}

let csrfHtmlScanTruncationWarned = false

/** Clips the HTML CSRF scan to the registered prefix; the first clip per process emits truncation telemetry. */
function boundedCsrfHtmlScanWindow(body: string): string {
  const { maxScanChars } = CSRF_HTML_SCAN_BUDGETS
  if (body.length <= maxScanChars) return body
  if (!csrfHtmlScanTruncationWarned) {
    csrfHtmlScanTruncationWarned = true
    process.emitWarning(`CSRF HTML scan clipped to ${maxScanChars} of ${body.length} chars`, {
      code: 'KOVO_CSRF_HTML_SCAN_TRUNCATED',
    })
  }
  return body.slice(0, maxScanChars)
}

/** The character-reference-decoded, trimmed value of attribute `name` on `token` (`null` when absent). */
function attributeOf(token: HtmlToken, name: string): string | null {
  const raw = htmlAttributeOf(token, name)
  return raw === undefined ? null : decodeHtmlWireCharRefs(raw).trim()
}

/** Rendered (non-`<template>`) start tags named `name` of the scanned HTML window, in document order. */
const renderedTags = (tokens: readonly HtmlToken[], name: string): HtmlToken[] =>
  tokens.filter(t => t.kind === 'tag' && t.name === name && !t.inTemplate)

/** A harvested anti-forgery tag: its token plus whether the shared classifier read its name as canonical. */
interface AntiForgeryTag {
  readonly field: CsrfFormFieldToken
  readonly canonical: boolean
}

/**
 * First anti-forgery `<meta content>` / `<input value>` in the scanned HTML window, classified by the shared
 * `classifyAntiForgeryFormField` (the same classifier the receipt kernel's token-absence veto reads): the first canonical
 * tag (any input type, any opaque value — a UUID `_csrf` included) wins over every generic carrier. The generic fallback
 * is the first tag whose final name segment is exactly `token` (`token`, `form_token`, `formToken`) with a non-ordinal
 * value; a generic `<input>` must also be `type="hidden"`. Other hidden inputs of the same `<form>` (single-use nonces)
 * ride a real-browser capture replay verbatim, never guessed here by name.
 */
function firstAntiForgeryTag(
  tokens: readonly HtmlToken[],
  tagName: 'meta' | 'input',
): AntiForgeryTag | null {
  let generic: AntiForgeryTag | null = null
  for (const tag of renderedTags(tokens, tagName)) {
    const name = attributeOf(tag, 'name')
    const value = attributeOf(tag, tagName === 'meta' ? 'content' : 'value')
    if (!name || !value) continue
    const kind = classifyAntiForgeryFormField(name, value)
    const field = { value, detectedName: name }
    if (kind === 'canonical') return { field, canonical: true }
    if (kind !== 'generic_token' || generic) continue
    if (tagName === 'meta' || attributeOf(tag, 'type')?.toLowerCase() === 'hidden')
      generic = { field, canonical: false }
  }
  return generic
}

const looksLikeHtml = (mediaType: string, body: string): boolean =>
  mediaType.toLowerCase().includes('html') || /^\s*</.test(body)

/** `href` resolved against `base` (`null` when it is no valid URL). */
const resolvedUrlOf = (href: string, base: URL): URL | null =>
  URL.canParse(href, base) ? new URL(href, base) : null

/** The URL a page's relative references resolve against: the first `<base href>`, else the page's own URL. */
function documentBaseOf(tokens: readonly HtmlToken[], pageUrl: URL): URL {
  const baseHref = renderedTags(tokens, 'base')
    .map(tag => attributeOf(tag, 'href'))
    .find(href => href !== null)
  return (baseHref ? resolvedUrlOf(baseHref, pageUrl) : null) ?? pageUrl
}

/** The attribute each element names its target URL with: where a page's links lead and its forms submit. */
const TARGET_ATTRIBUTES = [
  ['a', 'href'],
  ['area', 'href'],
  ['form', 'action'],
] as const

/** Every URL on the page's own origin that a rendered link or form of an HTML page names, resolved as a browser does. */
export function sameOriginHtmlTargets(
  mediaType: string,
  body: string,
  pageUrl: URL,
): readonly URL[] {
  if (!body || !looksLikeHtml(mediaType, body)) return []
  const tokens = htmlTokens(boundedCsrfHtmlScanWindow(body))
  const base = documentBaseOf(tokens, pageUrl)
  return TARGET_ATTRIBUTES.flatMap(([element, attribute]) =>
    renderedTags(tokens, element).flatMap(tag => {
      const spelled = attributeOf(tag, attribute)
      const target = spelled ? resolvedUrlOf(spelled, base) : null
      return target?.origin === pageUrl.origin ? [target] : []
    }),
  )
}

/** One operation a rendered `<form>` submits to; forms that send different `formPairs` to one path are apart. */
export interface HtmlFormAction {
  /** `GET`, `POST`, or the verb a `POST` form's own `_method` field asks the app to run. */
  readonly method: string
  /** Same-origin pathname, with the query a `POST` keeps (a `GET` submit replaces it with the form's fields). */
  readonly path: string
  /** The names its forms' controls submit, less the method override and the anti-forgery token (never a value). */
  readonly fields: readonly ParamName[]
  /**
   * The literal pairs a submit sends as the page fixed them: its hidden inputs and the button pressed, less the method
   * override, the anti-forgery token, ids and opaque values (`declarableFormPairsOf`). Matched in memory, never shown.
   */
  readonly formPairs: readonly string[]
  /** The page was cut at the scan bound, so its forms may hold fields not listed. */
  readonly unread: boolean
}

/** A rendered `<form>`, the URL it submits to, and every element that belongs to it. */
interface SameOriginForm extends HtmlFormScope {
  readonly target: URL
  /** `contents` less what a `form=` attribute hands to another form, plus what one hands to this form. */
  readonly owned: readonly HtmlToken[]
}

/** The elements of `scope`'s form, by the WHATWG form owner rule: a `form=` id wins over the enclosing form. */
function ownedElementsOf(scope: HtmlFormScope, page: readonly HtmlToken[]): HtmlToken[] {
  const id = attributeOf(scope.form, 'id')
  return [
    ...scope.contents.filter(t => attributeOf(t, 'form') === null),
    ...(id ? page.filter(t => !t.inTemplate && attributeOf(t, 'form') === id) : []),
  ]
}

/**
 * Each rendered `<form>` of an HTML page that submits to the page's own origin, with the URL it submits to, resolved as a
 * browser resolves it (`<base href>`, else the page URL). An absent / empty `action` submits to the page itself.
 */
function sameOriginForms(mediaType: string, body: string, pageUrl: URL): readonly SameOriginForm[] {
  if (!body || !looksLikeHtml(mediaType, body)) return []
  const html = boundedCsrfHtmlScanWindow(body)
  const scopes = htmlFormScopes(html)
  if (scopes.length === 0) return []
  const page = htmlTokens(html)
  const base = documentBaseOf(page, pageUrl)
  return scopes.flatMap(scope => {
    const action = attributeOf(scope.form, 'action')
    const target = action ? resolvedUrlOf(action, base) : pageUrl
    return target?.origin === pageUrl.origin
      ? [{ ...scope, target, owned: ownedElementsOf(scope, page) }]
      : []
  })
}

/** Whether a control holds the anti-forgery token: by its name even while empty (a script fills it before the submit). */
function isAntiForgeryControl(control: HtmlToken, name: string): boolean {
  const kind = classifyAntiForgeryFormField(name, attributeOf(control, 'value') || 'unfilled')
  if (kind !== 'generic_token') return kind === 'canonical'
  // As in the harvest: a visible `invite_token` box is the app's own parameter.
  return control.name === 'input' && attributeOf(control, 'type')?.toLowerCase() === 'hidden'
}

const typeOf = (control: HtmlToken): string | undefined =>
  attributeOf(control, 'type')?.toLowerCase()

/** Whether pressing a control submits its form (WHATWG HTML: a `<button>` does unless its type is `button` or `reset`). */
function isSubmitter(control: HtmlToken): boolean {
  const type = typeOf(control)
  return control.name === 'button'
    ? type !== 'button' && type !== 'reset'
    : control.name === 'input' && type === 'submit'
}

/** The names a form's controls submit, as spelled. */
const submittedNamesOf = (owned: readonly HtmlToken[]): string[] =>
  owned.flatMap(control => {
    const { name: tag } = control
    const isField = tag === 'input' || tag === 'select' || tag === 'textarea'
    if (!isField && !isSubmitter(control)) return []
    const name = attributeOf(control, 'name')
    if (!name || name.toLowerCase() === '_method') return []
    return isAntiForgeryControl(control, name) ? [] : [name]
  })

/** The `formPairs` of each distinct submit of a form: its hidden inputs, with each submit button in turn. */
function submittedPairsOf(owned: readonly HtmlToken[]): string[][] {
  const fixedFieldOf = (control: HtmlToken): [string, string][] => {
    const value = attributeOf(control, 'value')
    return value === null ? [] : submittedNamesOf([control]).map(name => [name, value])
  }
  const hidden = owned
    .filter(control => control.name === 'input' && typeOf(control) === 'hidden')
    .flatMap(fixedFieldOf)
  const pressed = owned.filter(isSubmitter).map(fixedFieldOf)
  const submits = (pressed.length === 0 ? [[]] : pressed).map(button =>
    declarableFormPairsOf([...hidden, ...button]),
  )
  return [...new Map(submits.map(pairs => [pairs.join('&'), pairs])).values()]
}

/**
 * The distinct operations an HTML page's forms declare, in document order, whether or not a form carries an anti-forgery
 * field (none is ever a token: {@link extractFormActionCsrf}). A missing or unknown `method` is `GET` (WHATWG HTML);
 * `method="dialog"` submits nothing. Forms that submit the same `formPairs` to one operation are one action with all their fields.
 */
export function extractHtmlFormActions(
  mediaType: string,
  body: string,
  pageUrl: URL,
): readonly HtmlFormAction[] {
  const unread = body.length > CSRF_HTML_SCAN_BUDGETS.maxScanChars
  const byOperation = new Map<
    string,
    { method: string; path: string; formPairs: string[]; query: string[]; body: string[] }
  >()
  for (const { form, contents, owned, target } of sameOriginForms(mediaType, body, pageUrl)) {
    const spelled = attributeOf(form, 'method')?.toLowerCase()
    if (spelled === 'dialog') continue
    const isPost = spelled === 'post'
    const path = `${target.pathname}${isPost ? target.search : ''}`
    const verb = renderedTags(contents, 'input')
      .filter(tag => attributeOf(tag, 'name')?.toLowerCase() === '_method')
      .map(tag => attributeOf(tag, 'value'))
      .find(value => value !== null)
    const method = effectiveMethodOf({
      method: isPost ? 'POST' : 'GET',
      url: path,
      headers: {},
      body: verb ? `_method=${encodeURIComponent(verb)}` : null,
    })
    for (const formPairs of submittedPairsOf(owned)) {
      const key = `${method} ${path} ${formPairs.join('&')}`
      const action = byOperation.get(key) ?? { method, path, formPairs, query: [], body: [] }
      byOperation.set(key, action)
      action[isPost ? 'body' : 'query'].push(...submittedNamesOf(owned))
    }
  }
  return [...byOperation.values()].map(({ method, path, formPairs, query, body: posted }) => ({
    method,
    path,
    formPairs,
    fields: [...paramNamesOf('query', query), ...paramNamesOf('body', posted)],
    unread,
  }))
}

/**
 * Every rendered `<form>` of an HTML page that carries an anti-forgery field, with the path it submits to: a page's
 * logout form and edit form each keep their own token, and a form served at `/items/new` that posts to `/api/v1/items`
 * binds there. An absent / empty `action` submits to the page itself. A form posting to another origin is left out (a
 * jar token never leaves its origin); of several forms with one action path, the first in document order wins.
 */
export function extractFormActionCsrf(
  mediaType: string,
  body: string,
  pageUrl: URL,
): readonly CsrfFormActionToken[] {
  const byPath = new Map<string, CsrfFormActionToken>()
  for (const { contents, target } of sameOriginForms(mediaType, body, pageUrl)) {
    const field = firstAntiForgeryTag(contents, 'input')?.field
    if (!field || byPath.has(target.pathname)) continue
    byPath.set(target.pathname, { ...field, actionPath: target.pathname })
  }
  return [...byPath.values()]
}

/**
 * First CSRF token in an HTML (`<meta>`, else hidden `<input>`; a canonical name in either beats a generic `*token`) or
 * JSON (top-level / `data.*`) response body; an HTML body's hidden `<input>` also rides separately as `formField`.
 * HTML tags come from the WHATWG `html-wire-codec` tokenizer (exact attribute names, character-reference-decoded
 * values): markup inside comments, RCDATA / RAWTEXT bodies or inert `<template>` content is never a carrier.
 */
export function extractCsrfFromBody(mediaType: string, body: string): CsrfBodyToken | null {
  if (!body) return null
  const lowerMedia = mediaType.toLowerCase()
  if (looksLikeHtml(mediaType, body)) {
    const tokens = htmlTokens(boundedCsrfHtmlScanWindow(body))
    const input = firstAntiForgeryTag(tokens, 'input')
    const formField = input?.field
    const meta = firstAntiForgeryTag(tokens, 'meta')
    // A generic `<meta name="api-token">` never displaces the page's canonical hidden field.
    if (meta && (meta.canonical || !input?.canonical))
      return { ...meta.field, sourceKind: 'meta', ...(formField ? { formField } : {}) }
    if (formField) return { ...formField, sourceKind: 'hidden_input', formField }
  }
  const looksJson = lowerMedia.includes('json') || /^\s*\{/.test(body)
  if (!looksJson) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return null // a non-JSON body carries no JSON anti-forgery key (HTML sniffing above already ran)
  }
  const top = jsonRecordOf(parsed)
  if (!top) return null
  const atTop = canonicalJsonCsrf(top)
  if (atTop !== 'none') return atTop === 'ambiguous' ? null : atTop
  const nested = jsonRecordOf(top.data)
  const atData = nested ? canonicalJsonCsrf(nested) : 'none'
  return atData === 'none' || atData === 'ambiguous' ? null : atData
}

const jsonRecordOf = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

/**
 * C99 M5: the JSON anti-forgery key of one object level, canonicalized by the shared `classifyAntiForgeryFormField`
 * (the form-field classifier, so a JSON `csrfToken` / `authenticity_token` / `_xsrf` reads like its form twin). Bare
 * `_token` is EXCLUDED: in a JSON body it is as often a bearer/API token as a Laravel form token, and a bearer replayed
 * as `X-CSRF-Token` would leak a credential onto a shaping header. Two canonical keys with different values are
 * `ambiguous` (fail closed: no token), never a first-key-wins guess.
 */
function canonicalJsonCsrf(rec: Record<string, unknown>): CsrfBodyToken | 'none' | 'ambiguous' {
  let found: CsrfBodyToken | null = null
  for (const [key, raw] of Object.entries(rec)) {
    if (typeof raw !== 'string' || key.trim() === '_token') continue
    const value = raw.trim()
    if (classifyAntiForgeryFormField(key, value) !== 'canonical') continue
    if (found && found.value !== value) return 'ambiguous'
    found ??= { value, sourceKind: 'json', detectedName: key }
  }
  return found ?? 'none'
}
