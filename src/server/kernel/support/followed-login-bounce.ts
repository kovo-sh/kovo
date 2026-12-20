/**
 * DJ-7 S2e: the wire-proven FOLLOWED login bounce (k2 support leaf, zero URL / path wordlists). An anonymous same-origin
 * `3xx` (the typed status fold's `redirect`) reads as a login bounce only when the sealed fact graph itself proves where it went:
 *
 *   - R (redirect leg): a non-substantive redirect with one attested single-URI `Location` resolving same-origin to a
 *     different pathname (a post / redirect / get back to the same page is no bounce);
 *   - D (principal divergence): a credentialed principal sent the exact same request (method, origin, path and query,
 *     bound to the redirect's decoded operation) and was served `2xx`, and no credentialed request to the same URL
 *     (any method) was redirected to the same target;
 *   - G (followed landing): every credential-free / guest `GET` of the target is a sealed, complete `2xx text/html`
 *     page linking none of the redirect's object ids whose ONLY live form is a standalone single-credential login form
 *     ({@link credentialGate}: one identifier + one current password, posting same-origin, outside any dialog or hidden
 *     subtree, with no other user-editable field on the page). The form is a native `<form>` or a closed, non-nested
 *     custom-element wrapper (a valid custom element name, HTML Standard 4.13.2) declaring `method="post"` and an
 *     explicit same-origin `action` itself, as server-rendered component forms ship before their script upgrades them.
 *
 * The landing's anonymous identity is the caller's (`isAnonLanding`), so this leaf never imports the anon-replay refusal
 * module (no cycle). A `bounce` names its landings (`landingIds`): the refusal credit cites them, and the boundary witness
 * requires each to have been sent after the redirect completed (sealed host order, a FOLLOWED landing). Pure and
 * synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { headerCI, hasMediaType } from '../../core/http/header-read.ts'
import {
  htmlDomTokens,
  type HtmlAttribute,
  type HtmlDomStartTag,
} from '../../core/http/html-dom-codec.ts'
import { decodeHtmlWireCharRefs } from '../../core/http/html-wire-codec.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { htmlElementSpans } from './html-element-spans.ts'
import { isSingleLocationUri } from './redirect-target-grammar.ts'
import { foldStatus } from './typed-outcome.ts'

export type FollowedBounceGap =
  | 'not_redirect'
  | 'location_unattested'
  | 'cross_origin'
  | 'self_target'
  | 'header_integrity'
  | 'no_divergent_principal'
  | 'principal_also_bounced'
  | 'no_anon_landing'
  | 'landing_not_html_200'
  | 'landing_body_unsealed'
  | 'landing_links_object'
  | 'not_credential_gate'

export type FollowedLoginBounce =
  /** `landingIds`: every followed anonymous landing exchange the gate reading rests on (the caller binds their host order). */
  | { readonly kind: 'bounce'; readonly landingIds: readonly string[] }
  | { readonly kind: 'none'; readonly gap: FollowedBounceGap }

const none = (gap: FollowedBounceGap): FollowedLoginBounce => Object.freeze({ kind: 'none', gap })

/** A wire `3xx` under the one typed status fold (never a raw status literal). */
const isRedirectStatus = (status: number | null): boolean => foldStatus(status).kind === 'redirect'

/** The exchange's request URL with its fragment cleared (`null` when it does not parse). */
function requestUrl(x: FactExchange): URL | null {
  const u = URL.parse(x.pathAndQuery, x.origin)
  if (u !== null) u.hash = ''
  return u
}

/** The redirect target of `x` resolved against its request URL, fragment cleared (`null`: unattested or unparseable). */
function redirectTarget(x: FactExchange): URL | null {
  const loc = headerCI(x.responseHeaders, 'location')
  const base = requestUrl(x)
  if (!isSingleLocationUri(loc) || base === null) return null
  const u = URL.parse(loc, base)
  if (u !== null) u.hash = ''
  return u
}

/** The followed login-bounce reading of `f` over `graph` (see module doc). */
export function followedLoginBounce(
  f: FactExchange,
  graph: EvidenceFactGraph,
  isAnonLanding: (g: FactExchange) => boolean,
): FollowedLoginBounce {
  if (!isRedirectStatus(f.status) || f.isSubstantive) return none('not_redirect')
  const repeated = new Set(graph.integrity.repeatedHeaderExchangeIds)
  if (repeated.has(f.exchangeId)) return none('header_integrity')
  const source = requestUrl(f)
  const target = redirectTarget(f)
  if (source === null || target === null) return none('location_unattested')
  if (target.origin !== source.origin) return none('cross_origin')
  if (target.href === source.href || target.pathname === source.pathname) return none('self_target')
  // D1 (credit): a credentialed `2xx` on the exact request, bound to `f`'s decoded operation.
  const divergent = graph.exchanges.some(
    x =>
      x.canonicalActor !== null &&
      isHttp2xx(x.status) &&
      x.method === f.method &&
      x.origin === f.origin &&
      x.pathAndQuery === f.pathAndQuery &&
      bindEvidence([operationRequirement(f, x)]).bound,
  )
  if (!divergent) return none('no_divergent_principal')
  // D2 (veto, so wider than D1): a credentialed request to the same URL under ANY method redirected to the target, or
  // whose redirect target is unreadable, fails closed.
  for (const x of graph.exchanges)
    if (
      x.canonicalActor !== null &&
      isRedirectStatus(x.status) &&
      requestUrl(x)?.href === source.href &&
      (redirectTarget(x)?.href ?? target.href) === target.href
    )
      return none('principal_also_bounced')
  const landings = graph.exchanges.filter(
    g =>
      g.method === 'GET' &&
      g.canonicalActor === null &&
      requestUrl(g)?.href === target.href &&
      isAnonLanding(g),
  )
  if (landings.length === 0) return none('no_anon_landing')
  const linked = new Set(f.objectIds)
  for (const g of landings) {
    // A `2xx` whole representation: a `Content-Range` (`206`) slice may hide the rest of the page.
    if (
      foldStatus(g.status).kind !== 'ok' ||
      !hasMediaType(g.responseHeaders, 'text/html') ||
      headerCI(g.responseHeaders, 'location') !== '' ||
      headerCI(g.responseHeaders, 'content-range') !== '' ||
      repeated.has(g.exchangeId)
    )
      return none('landing_not_html_200')
    const body = sealFactCustodyView([g])?.responsePayload(g)
    if (body?.kind !== 'wire') return none('landing_body_unsealed')
    if (g.objectIds.some(id => linked.has(id))) return none('landing_links_object')
    if (!credentialGate(body.text, target)) return none('not_credential_gate')
  }
  return Object.freeze({
    kind: 'bounce',
    landingIds: Object.freeze(landings.map(g => g.exchangeId)),
  })
}

/** WHATWG tokenizer case folding: ASCII upper alphas only. */
function asciiLower(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    out += c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : s[i]!
  }
  return out
}

const attr = (attrs: readonly HtmlAttribute[], name: string): string | undefined => {
  const raw = attrs.find(a => a.name === name)?.value
  return raw === undefined ? undefined : asciiLower(decodeHtmlWireCharRefs(raw))
}
const has = (attrs: readonly HtmlAttribute[], name: string): boolean =>
  attrs.some(a => a.name === name)
/** An element that hides or detaches its subtree from the page a user sees (attribute presence, never its value). */
const concealing = (name: string, attrs: readonly HtmlAttribute[]): boolean =>
  name === 'dialog' ||
  has(attrs, 'hidden') ||
  has(attrs, 'inert') ||
  has(attrs, 'popover') ||
  has(attrs, 'aria-hidden')
const inertControl = (attrs: readonly HtmlAttribute[]): boolean =>
  has(attrs, 'disabled') || has(attrs, 'hidden') || has(attrs, 'inert')

/** An attribute value split on ASCII whitespace (HTML Standard 2.3.8 "split a string on ASCII whitespace"). */
function asciiTokens(s: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const c of s) {
    if (c === ' ' || c === '\t' || c === '\n' || c === '\f' || c === '\r') {
      if (cur !== '') out.push(cur)
      cur = ''
    } else cur += c
  }
  if (cur !== '') out.push(cur)
  return out
}

type InputRole = 'password' | 'identifier' | 'inert' | 'other'
/** CG4: the WHATWG input type-state keyword's role in a login form (an unlisted type is `other`). */
function inputRole(type: string | undefined): InputRole {
  switch (type) {
    case 'password':
      return 'password'
    case undefined:
    case '':
    case 'text':
    case 'email':
    case 'tel':
      return 'identifier'
    case 'hidden':
    case 'submit':
    case 'button':
    case 'image':
    case 'reset':
    case 'checkbox':
      return 'inert'
    default:
      return 'other'
  }
}

/**
 * A valid custom element name (HTML Standard 4.13.2), ASCII subset: a lowercase ASCII letter first, at least one `-`,
 * not ending in `-`, and only lowercase ASCII letters, digits, `-`, `.` and `_` (any other name fails closed).
 */
export function isCustomElementName(name: string): boolean {
  if (name.length < 3) return false
  const first = name.charCodeAt(0)
  if (first < 97 || first > 122 || name.charCodeAt(name.length - 1) === 45) return false
  let hyphen = false
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i)
    if (c === 45) hyphen = true
    else if (!((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 46 || c === 95)) return false
  }
  return hyphen
}

/** A custom-element form wrapper start tag: declares `method="post"` and an explicit non-empty `action` itself. */
function isCustomFormStart(t: HtmlDomStartTag): boolean {
  if (t.selfClosing || !isCustomElementName(t.name)) return false
  if (attr(t.attributes, 'method') !== 'post') return false
  const actionRaw = t.attributes.find(a => a.name === 'action')?.value
  return actionRaw !== undefined && decodeHtmlWireCharRefs(actionRaw).trim() !== ''
}

interface FormTally {
  /** `form`, or the custom-element wrapper's name. */
  readonly tag: string
  /** A custom-element form wrapper (closed by its own end tag; never the WHATWG form element pointer). */
  readonly custom: boolean
  /** The end tag was seen (a native `<form>` reads closed: the form element pointer needs none). */
  closed: boolean
  readonly start: number
  readonly attrs: readonly HtmlAttribute[]
  passwords: HtmlAttribute[][]
  identifiers: HtmlAttribute[][]
  /** Non-hidden inputs, `<textarea>` and `<select>` that are not a password / identifier role, plus `other` inputs. */
  editable: number
  /** Any non-hidden input, `<textarea>` or `<select>`. */
  visible: number
}

/**
 * CG0–CG7: `html` (the followed landing at `target`) is a standalone single-credential login gate. One tokenizer pass
 * with the WHATWG form element pointer ({@link htmlFormScopes} scoping): a `<form>` start tag while one is open is ignored.
 * A custom-element form wrapper ({@link isCustomFormStart}) scopes by DOM ancestry instead, so it must close, nest no
 * form either way (ambiguous: fail closed), and sit in a balanced span tree holding no same-named element inside it.
 */
function credentialGate(html: string, target: URL): boolean {
  const { tokens, truncated } = htmlDomTokens(html)
  if (truncated) return false
  const forms: FormTally[] = []
  let open: FormTally | null = null
  let passwords = 0,
    stray = 0,
    base = false
  for (const t of tokens) {
    if (t.inTemplate || t.kind === 'text' || t.kind === 'comment') continue
    if (t.kind === 'endTag') {
      if (open !== null && t.name === open.tag) {
        open.closed = true
        open = null
      }
      continue
    }
    if (t.kind === 'startTag' && t.name === 'plaintext') return false
    if (t.kind === 'startTag' && t.repeatedAttribute && (t.name === 'form' || t.name === 'input'))
      return false
    if (has(t.attributes, 'form')) return false
    if (t.name === 'base') base = true
    if (t.kind === 'startTag' && isCustomFormStart(t)) {
      if (t.repeatedAttribute || open !== null) return false
      open = {
        tag: t.name,
        custom: true,
        closed: false,
        start: t.start,
        attrs: t.attributes,
        passwords: [],
        identifiers: [],
        editable: 0,
        visible: 0,
      }
      forms.push(open)
      continue
    }
    if (t.kind === 'startTag' && t.name === 'form') {
      if (open?.custom === true) return false
      if (open === null) {
        open = {
          tag: 'form',
          custom: false,
          closed: true,
          start: t.start,
          attrs: t.attributes,
          passwords: [],
          identifiers: [],
          editable: 0,
          visible: 0,
        }
        forms.push(open)
      }
      continue
    }
    const role: InputRole | 'field' | null =
      t.name === 'input'
        ? inputRole(attr(t.attributes, 'type'))
        : t.name === 'textarea' || t.name === 'select'
          ? 'field'
          : null
    if (role === null) continue
    if (role === 'password') passwords += 1
    const hidden = t.name === 'input' && attr(t.attributes, 'type') === 'hidden'
    if (open === null) {
      if (!hidden) stray += 1
      continue
    }
    if (!hidden) open.visible += 1
    if (role === 'password') open.passwords.push([...t.attributes])
    else if (role === 'identifier') open.identifiers.push([...t.attributes])
    else if (role === 'field' || role === 'other') open.editable += 1
  }
  if (forms.some(x => x.custom && !x.closed)) return false
  if (passwords !== 1 || stray !== 0) return false
  const holders = forms.filter(x => x.passwords.length > 0)
  if (holders.length !== 1) return false
  const form = holders[0]!
  if (forms.some(x => x !== form && x.visible !== 0)) return false
  if (form.identifiers.length !== 1 || form.editable !== 0) return false
  const pw = form.passwords[0]!
  if (asciiTokens(attr(pw, 'autocomplete') ?? '').includes('new-password')) return false
  if (inertControl(pw) || inertControl(form.identifiers[0]!) || inertControl(form.attrs))
    return false
  if (attr(form.attrs, 'method') !== 'post') return false
  const actionRaw = form.attrs.find(a => a.name === 'action')?.value
  const action = actionRaw === undefined ? '' : decodeHtmlWireCharRefs(actionRaw)
  const sameOrigin = !base && URL.parse(action, target)?.origin === target.origin
  if (form.custom ? action.trim() === '' || !sameOrigin : action !== '' && !sameOrigin) return false
  const spans = htmlElementSpans(html)
  if (form.custom) {
    // DOM ancestry is the textual nesting only in a balanced span tree; a same-named element inside the wrapper (or a
    // `/>` one the browser keeps open) could own the end tag the tally closed on.
    const own = spans?.find(s => s.start === form.start)
    if (
      spans === null ||
      own === undefined ||
      spans.some(s => s !== own && s.name === form.tag && own.start <= s.start && s.start < own.end)
    )
      return false
  }
  if (spans === null)
    return !tokens.some(
      t =>
        !t.inTemplate &&
        (t.kind === 'startTag' || t.kind === 'rawText') &&
        concealing(t.name, t.attributes),
    )
  return !spans.some(
    s => s.start <= form.start && form.start < s.end && concealing(s.name, s.attributes),
  )
}
