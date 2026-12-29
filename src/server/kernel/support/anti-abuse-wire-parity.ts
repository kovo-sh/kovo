/**
 * DJ-AFL S1 (R3-05): wire-proven failed-guess parity for `anti_abuse_parity`. A form login answers a wrong password with
 * a `2xx` page (the login form re-rendered), so the status alone never proves a failed guess. Such a burst arm counts
 * as an auth failure only when host-attested wire custody proves it, all of the following, each failing closed:
 *
 * 1. Custody: every burst arm, the valid pre-control (sent before the burst) and the post-control carry broker wire
 *    custody (`AntiAbuseWireParityFacts`), timed in the host window; a truncated `Set-Cookie` plane never reads.
 * 2. One tenant scope, one exclusive interval: every arm acts in the same tenant, the pre-control landed before every
 *    guess was sent, and the host attests no unrecorded exchange in the interval (a reset there never confirms).
 * 3. No ambient carrier: every arm is unbound, sends zero persona credential atoms and only cookies minted in this
 *    round, and no burst arm / post-control rides the pre-control's jar (its freshly minted session).
 * 4. Same pre-auth stage: every arm sends the same non-cookie context headers and CSRF wire binding, carries no
 *    caller-supplied anti-forgery field (a stale token the binder did not attach: `classifyAntiForgeryFormField`, or a
 *    hidden input the login page declares), and every guess rode the post-control's exact jar state (same jar,
 *    same incarnation): each guess reached the stage the control passed (a fresh, unprimed jar never stands in).
 *    The hidden inputs are read off the login form itself, as each guess's answer re-renders it or as a sealed read
 *    before the pre-control rendered it. With neither (a redirect burst whose login page was never read) nothing rules
 *    a stage field out, so the gate fails closed. That form must take every guessed field as a password input: a button,
 *    select, code or decoy text field may be refused before the credential. Only a JSON API login (JSON sent, JSON
 *    answered `2xx`) has no form to read; a guessed field any earlier page read declares hidden still rejects it.
 *    An AJAX form login (any other request type, JSON answered `2xx`) may post where its page form names no route: a
 *    sealed read of a form that submits to its own page and takes every guessed field as a password input stands in. No
 *    route ties that form to the login, so it must also name every other field the guesses send: an unrelated page (a
 *    vault unlock whose password input shares a stage field's name) never vouches for them.
 * 5. Twin controls: pre- and post-control send the same request (anti-forgery fields aside) and answer the same status,
 *    whole redirect target (fragment included) and minted / cleared cookie names (a step-up or pending-MFA answer after
 *    the burst differs).
 * 6. Session carrier: a cookie both controls mint afresh (distinct value HMACs and raw values) and no guess mints,
 *    proven a session carrier by ablation on BOTH controls: a readback carrying the control's minted value on a
 *    non-login, non-public route answers a substantive `ok`, the same request with only that value swapped answers a
 *    typed credential denial, and the byte-identical replay answers `ok` again. The pre-control bracket proves the
 *    route reads the carrier; the post-control bracket (the `tokenReadback`, host-ordered after the post-control)
 *    proves the session the post-burst login minted is live, so a locked endpoint minting a fresh-but-dead session
 *    never confirms. Provenance, never cookie-name spelling.
 *
 * Pure: no I/O, clock or randomness.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type {
  AuthCustodyRoute,
  ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { classifyAntiForgeryFormField } from '../../core/http/credential-headers.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  htmlTokens,
  type HtmlToken,
} from '../../core/http/html-wire-codec.ts'
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { controlFlipsToOk } from './anti-abuse-envelope.ts'
import {
  livenessReplaysReadback,
  negativeControlRefuses,
  type ReadbackBracket,
} from './anti-abuse-readback-control.ts'
import { foldStatus, outcomeIsAuthDenial, outcomeIsOk, type TypedOutcome } from './typed-outcome.ts'

/** One arm's broker wire custody (run-scoped HMACs and names only, never a credential value). */
export interface AntiAbuseArmWireCustody {
  readonly exchangeId: string
  readonly setCookieTransitions: readonly SetCookieTransition[]
  readonly responseSetCookieHeaderTruncated: boolean
  readonly nonCookieContextHeaderDigest: WireBindingHmac
  readonly csrfWireBinding: Readonly<WireCsrfBinding> | null
  readonly jarId: string
  /** The jar incarnation read at send: two hops reading the same one rode the same jar cookie state. */
  readonly incarnationAtSend: number
  readonly hostPersonaBindingKind: 'unbound' | 'bound'
  readonly wireCredentialAtomsCount: number
  /** Every cookie the arm sent has an attested source minted in this proof round (vacuously true with none). */
  readonly sentCookieSourcesInRound: boolean
  readonly actorTenant: string | null
  /** The host timed the arm inside its proof window. */
  readonly timingWindowed: boolean
}
export interface AntiAbuseWireParityFacts {
  /** Keyed by exchange id: every burst arm, the pre-control and the post-control. */
  readonly arms: Readonly<Record<string, AntiAbuseArmWireCustody>>
  /** The host saw no unrecorded exchange between the pre-control landing and the post-control hand-off. */
  readonly intervalExclusive: boolean
}
/** One sealed arm: its id, ref and decoded request fields (query, body, `authorization`). */
export interface WireParityArm {
  readonly id: string
  readonly ref: AttestedExchangeRef
  readonly fields: ReadonlyMap<string, string>
}
/** One sealed `GET` of a page on the target origin, at its absolute URL (a candidate login page render). */
export interface WireParityPageRead {
  readonly id: string
  readonly ref: AttestedExchangeRef
  readonly url: string
}
export interface WireParityGateInput {
  readonly facts: AntiAbuseWireParityFacts
  readonly view: EvidenceView
  /** Host order (sealed completion order and event stamps): `a` landed before `b` was sent. */
  readonly before: (a: string, b: string) => boolean
  readonly custody: ObservedAuthCustodyFacts
  readonly target: AuthCustodyRoute
  readonly burst: readonly WireParityArm[]
  /** `null`: no sealed pre-control bound (C-BIND-1) to the post-control's operation. */
  readonly preControl: WireParityArm | null
  readonly postControl: WireParityArm
  /** Sealed page reads; only those before the pre-control that render the target's login form are read. */
  readonly pageReads: readonly WireParityPageRead[]
  /** The pre-control session readback and its host ablation bracket, host-ordered after the pre-control (`null`: none). */
  readonly readback: ReadbackBracket | null
  /** The post-control session readback (`tokenReadback`) and its bracket, host-ordered after the post-control (`null`: none). */
  readonly postReadback: ReadbackBracket | null
}
export type WireParityGateResult =
  | { readonly ok: true; readonly carrier: string }
  | { readonly ok: false; readonly suffix: string; readonly need: string; readonly reason: string }

/** Burst auth-failure wire class: a 401 / 403 auth denial or a well-formed 422 validation refusal (wire fold only). */
export const isAuthFailureClass = (o: TypedOutcome): boolean =>
  outcomeIsAuthDenial(o) || (o.kind === 'refused' && o.refusal === 'validation' && o.wellFormed)

/** GraphQL over HTTP error envelope. A generic 2xx body supplies no auth-denial status. */
export function isGraphqlFailure(
  contentType: string | null | undefined,
  document: unknown,
): boolean {
  const type = contentType?.split(';', 1)[0]?.trim().toLowerCase()
  if (
    type !== 'application/graphql-response+json' ||
    document === null ||
    typeof document !== 'object'
  )
    return false
  const { data, errors } = document as Record<string, unknown>
  return data == null && Array.isArray(errors) && errors.length > 0
}

const mit = (suffix: string, need: string, reason: string): WireParityGateResult => ({
  ok: false,
  suffix,
  need,
  reason,
})
const SET_COOKIE_SPLIT = /,(?=\s*[^;,=\s]+=)/
const names = (t: readonly SetCookieTransition[], kind: SetCookieTransition['kind']): string[] =>
  [...new Set(t.filter(x => x.kind === kind).map(x => x.name))].sort()
const sameList = (a: readonly string[], b: readonly string[]): boolean =>
  JSON.stringify(a) === JSON.stringify(b)
const csrfShape = (b: Readonly<WireCsrfBinding> | null): string =>
  JSON.stringify(
    b && [b.headerName, b.mirroredCookie, b.bodyFields.map(f => `${f.kind}:${f.name}`).sort()],
  )
const sameRoute = (a: { origin: string; path: string }, b: { origin: string; path: string }) =>
  a.origin === b.origin && a.path === b.path

/** Sealed header values of one plane (`null`: unseen, truncated or lossy). */
function headerValues(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  plane: 'request' | 'response',
  name: string,
): string[] | null {
  const values = view.wireHeaders(ref, plane, name)
  return 'kind' in values ? null : values.map(v => view.read(v))
}
/** The one value `name` carries on a `Cookie` header (`;`-split) or `Set-Cookie` lines (`null`: absent or repeated). */
function cookieValue(lines: readonly string[], name: string, setCookie: boolean): string | null {
  const pairs = lines.flatMap(line =>
    setCookie
      ? line.split(SET_COOKIE_SPLIT).map(c => c.split(';', 1)[0]!.trim())
      : line.split(';').map(c => c.trim()),
  )
  const own = pairs.filter(p => p.slice(0, p.indexOf('=')) === name)
  const value = own.length === 1 ? own[0]!.slice(name.length + 1).trim() : ''
  return value || null
}
/**
 * What one page declares: every live hidden input's name, and where a form taking every guessed field as a password
 * input submits: the `target`, its `own_page` (a script may send it elsewhere), or `none` when no such form exists.
 */
interface PageDeclaration {
  readonly hidden: readonly string[]
  readonly loginForm: 'target' | 'own_page' | 'none'
}
const attrOf = (tag: HtmlToken, name: string): string =>
  decodeHtmlWireCharRefs(htmlAttributeOf(tag, name) ?? '').trim()
const nameOf = (tag: HtmlToken): string => attrOf(tag, 'name').normalize('NFC')
const typeIs = (tag: HtmlToken, type: 'hidden' | 'password'): boolean =>
  tag.name === 'input' && attrOf(tag, 'type').toLowerCase() === type
/**
 * The page at `url` as declared. Hidden inputs are read page-wide (a `form` attribute associates one from outside its
 * form). A login form takes every `varying` field as a password input, the one control HTML itself marks as a
 * credential, and submits to `target` or to its own page's whole URL, query included (WHATWG: no `action` is the page
 * itself); a form that names anything else is no login form of the target. An own-page form also names every `sent`
 * field, the only tie it has to the login request. A cut page declares nothing.
 */
function pageDeclaration(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  url: string,
  target: AuthCustodyRoute,
  varying: readonly string[],
  sent: readonly string[],
): PageDeclaration {
  const text = view.rawBodyText(ref, 'response')
  if ('kind' in text) return { hidden: [], loginForm: 'none' }
  const html = view.read(text)
  const loginActions = htmlFormScopes(html).flatMap(({ form, contents }) => {
    const secrets = new Set(contents.filter(t => typeIs(t, 'password')).map(nameOf))
    const action = attrOf(form, 'action')
    return varying.every(name => secrets.has(name)) && URL.canParse(action, url)
      ? [{ at: new URL(action, url), named: new Set(contents.map(nameOf)) }]
      : []
  })
  const whole = (at: URL): string => at.origin + at.pathname + at.search
  const submitsToTarget = loginActions.some(
    ({ at }) => at.origin + at.pathname === target.origin + target.path,
  )
  const submitsToOwnPage = loginActions.some(
    ({ at, named }) => whole(at) === whole(new URL(url)) && sent.every(name => named.has(name)),
  )
  return {
    hidden: htmlTokens(html)
      .filter(t => !t.inTemplate && typeIs(t, 'hidden'))
      .map(nameOf)
      .filter(Boolean),
    loginForm: submitsToTarget ? 'target' : submitsToOwnPage ? 'own_page' : 'none',
  }
}
/**
 * Every hidden input the login form declares, over the burst's own answers and the page reads before the pre-control.
 * `null`: some guess's answer re-renders no login form and no read rendered it either (a JSON API login has none).
 */
function declaredStageFields(
  input: WireParityGateInput,
  pre: WireParityArm,
): ReadonlySet<string> | null {
  const { view, burst, target } = input
  const sent = [...new Set(burst.flatMap(b => [...b.fields.keys()]))]
  const varying = sent.filter(name => new Set(burst.map(b => b.fields.get(name))).size > 1)
  const declarationOf = (ref: AttestedExchangeRef, url: string) =>
    pageDeclaration(view, ref, url, target, varying, sent)
  const answers = burst.map(b => declarationOf(b.ref, target.origin + target.path))
  const earlier = input.pageReads
    .filter(
      p => input.before(p.id, pre.id) && outcomeIsOk(foldStatus(view.read(view.status(p.ref)))),
    )
    .map(p => declarationOf(p.ref, p.url))
  const jsonBurst = (plane: 'request' | 'response'): boolean =>
    burst.every(b =>
      hasMediaType(
        { 'content-type': headerValues(view, b.ref, plane, 'content-type')?.[0] ?? '' },
        'application/json',
      ),
    )
  // The answer's type too: the request's alone is the caller's choice, and an HTML app may parse a JSON body.
  const jsonAnswers =
    burst.every(b => outcomeIsOk(foldStatus(view.read(view.status(b.ref))))) &&
    jsonBurst('response')
  const jsonApi = jsonAnswers && jsonBurst('request')
  // An AJAX form login: the page's own form must show the guessed fields are its passwords, never the answer alone.
  const ajaxForm = jsonAnswers && !jsonApi
  const reads = earlier.filter(
    page => page.loginForm === 'target' || (ajaxForm && page.loginForm === 'own_page'),
  )
  if (!jsonApi && reads.length === 0 && !answers.every(page => page.loginForm === 'target'))
    return null
  // A script-driven form names no target, so any earlier page declaring a guessed field hidden counts.
  const guessedHidden = earlier.flatMap(page => page.hidden.filter(n => varying.includes(n)))
  return new Set([...[...answers, ...reads].flatMap(page => page.hidden), ...guessedHidden])
}
/** Every sealed request / response plane of the arms (a negative-control stand-in must be unseen on all of them). */
function priorWire(view: EvidenceView, refs: readonly AttestedExchangeRef[]): string[] {
  return refs.flatMap(ref => [
    ...(headerValues(view, ref, 'request', 'cookie') ?? []),
    ...(headerValues(view, ref, 'response', 'set-cookie') ?? []),
    ...(['request', 'response'] as const).flatMap(plane => {
      const text = view.rawBodyText(ref, plane)
      return 'kind' in text ? [] : [view.read(text)]
    }),
  ])
}
/** The readback's other request planes: target, every non-cookie header value and the body. */
function otherPlanes(view: EvidenceView, bracket: ReadbackBracket): string[] {
  const { ref, headerNames, wire } = bracket.readback
  const body = view.rawBodyText(ref, 'request')
  return [
    wire.target,
    ...headerNames
      .filter(n => n !== 'cookie')
      .flatMap(n => headerValues(view, ref, 'request', n) ?? []),
    ...('kind' in body ? [] : [view.read(body)]),
  ]
}

/** Ablation proves `name` (the value `minted` on one control) is a live session carrier the bracket's route reads. */
function carrierAblated(
  input: WireParityGateInput,
  bracket: ReadbackBracket | null,
  name: string,
  minted: string,
  prior: readonly AttestedExchangeRef[],
): boolean {
  const { view, custody } = input
  if (!bracket) return false
  const { readback, negativeControl, livenessReplay } = bracket
  const route = readback.route
  if (
    sameRoute(route, input.target) ||
    [...custody.verifiedLoginTargets, ...custody.publicRoutes].some(r => sameRoute(r, route))
  )
    return false
  const rbCookie = headerValues(view, readback.ref, 'request', 'cookie')
  const ncCookie = headerValues(view, negativeControl.ref, 'request', 'cookie')
  if (rbCookie?.length !== 1 || ncCookie?.length !== 1) return false
  const foreign = cookieValue(ncCookie, name, false)
  if (cookieValue(rbCookie, name, false) !== minted || foreign === null) return false
  return (
    controlFlipsToOk(view, readback.ref) &&
    negativeControlRefuses(
      view,
      bracket,
      { name: 'cookie', header: rbCookie[0]!, token: minted },
      { name: 'cookie', header: ncCookie[0]!, token: foreign },
      otherPlanes(view, bracket),
      priorWire(view, prior),
    ) &&
    livenessReplaysReadback(view, bracket) &&
    controlFlipsToOk(view, livenessReplay.ref)
  )
}

/** Twin controls: same request (anti-forgery fields aside), status, redirect target and cookie transitions. */
function twinControls(
  view: EvidenceView,
  origin: string,
  pre: WireParityArm,
  preFacts: AntiAbuseArmWireCustody,
  post: WireParityArm,
  postFacts: AntiAbuseArmWireCustody,
): boolean {
  const antiForgery = (n: string, v: string | undefined) =>
    v !== undefined && classifyAntiForgeryFormField(n, v) !== null
  const fieldsTwin =
    sameList([...pre.fields.keys()].sort(), [...post.fields.keys()].sort()) &&
    [...pre.fields].every(
      ([n, v]) =>
        v === post.fields.get(n) || (antiForgery(n, v) && antiForgery(n, post.fields.get(n))),
    )
  const location = (arm: WireParityArm): string | null | undefined => {
    const values = headerValues(view, arm.ref, 'response', 'location')
    if (values === null || values.length > 1) return undefined
    const raw = values[0]?.trim()
    if (raw === undefined) return null
    if (!URL.canParse(raw, origin)) return undefined
    return new URL(raw, origin).href // the fragment too: a shell route may name a step-up only there
  }
  const loc = location(pre)
  return (
    fieldsTwin &&
    view.read(view.status(pre.ref)) === view.read(view.status(post.ref)) &&
    loc !== undefined &&
    loc === location(post) &&
    (['minted', 'cleared'] as const).every(kind =>
      sameList(
        names(preFacts.setCookieTransitions, kind),
        names(postFacts.setCookieTransitions, kind),
      ),
    )
  )
}

/** The wire-parity gate for a `2xx` burst; see the module doc for each obligation. */
export function evaluateWireParityGate(input: WireParityGateInput): WireParityGateResult {
  const { facts, view, before, burst, preControl: pre, postControl: post } = input
  const custodyOf = (arm: WireParityArm): AntiAbuseArmWireCustody | null => {
    const c = Object.hasOwn(facts.arms, arm.id) ? facts.arms[arm.id] : undefined
    return c && c.exchangeId === arm.id ? c : null
  }
  const preFacts = pre && custodyOf(pre)
  const postFacts = custodyOf(post)
  const burstFacts = burst.map(custodyOf)
  if (!pre || !preFacts || !postFacts || burstFacts.some(c => c === null))
    return mit('wire_parity_unbound', 'host_wire_parity_custody', 'An arm lacks wire custody.')
  const guesses = burstFacts as AntiAbuseArmWireCustody[]
  const all = [preFacts, postFacts, ...guesses]
  if (!all.every(c => c.timingWindowed))
    return mit('wire_parity_unbound', 'host_wire_parity_custody', 'An arm is unwindowed.')
  const truncated = [pre, post, ...burst].some(
    arm => headerValues(view, arm.ref, 'response', 'set-cookie') === null,
  )
  if (truncated || all.some(c => c.responseSetCookieHeaderTruncated))
    return mit('set_cookie_truncated', 'complete_set_cookie_plane', 'Set-Cookie truncated.')
  if (!all.every(c => c.actorTenant === preFacts.actorTenant))
    return mit('custody_tenant_unbound', 'single_actor_tenant', 'Arms span tenants.')
  if (!facts.intervalExclusive || !burst.every(b => before(pre.id, b.id)))
    return mit(
      'interval_not_exclusive',
      'exclusive_pre_to_post_control_interval',
      'Control interval not exclusive.',
    )
  const ambient = all.some(
    c =>
      c.hostPersonaBindingKind !== 'unbound' ||
      c.wireCredentialAtomsCount !== 0 ||
      !c.sentCookieSourcesInRound,
  )
  if (ambient || [postFacts, ...guesses].some(c => c.jarId === preFacts.jarId))
    return mit(
      'ambient_carrier_on_burst',
      'isolated_unbound_burst_jar',
      'An arm rode an ambient carrier.',
    )
  const hidden = declaredStageFields(input, pre)
  if (hidden === null)
    return mit(
      'preauth_stage_unproven',
      'login_page_read_before_pre_control',
      'No sealed read of the login form shows which fields are hidden stage fields.',
    )
  const callerToken = [pre, post, ...burst].some(arm =>
    [...arm.fields].some(([n, v]) => hidden.has(n) || classifyAntiForgeryFormField(n, v) !== null),
  )
  // Every guess rides the post-control's jar state: one primed arm never vouches for its unprimed siblings.
  const controlJarState = guesses.every(
    c => c.jarId === postFacts.jarId && c.incarnationAtSend === postFacts.incarnationAtSend,
  )
  if (
    callerToken ||
    !controlJarState ||
    !all.every(
      c =>
        c.nonCookieContextHeaderDigest === postFacts.nonCookieContextHeaderDigest &&
        csrfShape(c.csrfWireBinding) === csrfShape(postFacts.csrfWireBinding),
    )
  )
    return mit(
      'preauth_stage_unproven',
      'burst_reaches_control_auth_stage',
      'Guesses may stop before the credential check.',
    )
  if (!twinControls(view, input.target.origin, pre, preFacts, post, postFacts))
    return mit(
      'control_twin_mismatch',
      'pre_post_control_wire_twins',
      'Post-control differs from pre-control.',
    )
  const burstMinted = new Set(guesses.flatMap(c => names(c.setCookieTransitions, 'minted')))
  /** The one value HMAC `name` was minted with (`undefined`: unminted or minted twice). */
  const mintedHmac = (c: AntiAbuseArmWireCustody, name: string) => {
    const own = c.setCookieTransitions.flatMap(t =>
      t.kind === 'minted' && t.name === name ? [t] : [],
    )
    return own.length === 1 ? own[0]!.valueHmac : undefined
  }
  const preSetCookie = headerValues(view, pre.ref, 'response', 'set-cookie') ?? []
  const postSetCookie = headerValues(view, post.ref, 'response', 'set-cookie') ?? []
  const armRefs = [pre, post, ...burst].map(arm => arm.ref)
  const preBracket = input.readback
  // The post-control stand-in must also be unseen on the pre-control bracket (its minted value and its stand-in).
  const postPrior = preBracket
    ? [
        ...armRefs,
        ...[preBracket.readback, preBracket.negativeControl, preBracket.livenessReplay].map(
          a => a.ref,
        ),
      ]
    : armRefs
  const carrier = names(preFacts.setCookieTransitions, 'minted').find(name => {
    const a = mintedHmac(preFacts, name)
    const b = mintedHmac(postFacts, name)
    const mintedPre = cookieValue(preSetCookie, name, true)
    const mintedPost = cookieValue(postSetCookie, name, true)
    return (
      !burstMinted.has(name) &&
      a !== undefined &&
      b !== undefined &&
      a !== b &&
      mintedPre !== null &&
      mintedPost !== null &&
      mintedPost !== mintedPre &&
      carrierAblated(input, preBracket, name, mintedPre, armRefs) &&
      carrierAblated(input, input.postReadback, name, mintedPost, postPrior)
    )
  })
  if (carrier === undefined)
    return mit(
      'carrier_not_session',
      'ablation_proven_session_carrier',
      'No session carrier ablation-proven live on both controls.',
    )
  return { ok: true, carrier }
}
