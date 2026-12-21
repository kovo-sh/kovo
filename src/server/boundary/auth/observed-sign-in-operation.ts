/**
 * Value-flow sign-in observer: which captured exchange signed the persona in, decided ONLY by following the operator's
 * vault secret through the wire — never by login-path tables, field-name wordlists, or CSRF-name lists.
 *
 * `deriveSignInOperation(transcript, vaultSecret)`:
 * 1. a candidate is an exchange whose request body (urlencoded form field or JSON leaf) carries the vault secret by
 *    exact value equality;
 * 2. it signed in only if its own response minted a credential the app later sent (`traceCredentialProvenance`);
 *    the earliest such consumption (causal host order) fixes the `carrier` and the `readbackTemplate`;
 * 3. every other credential-shaped body slot / header of the sign-in request must trace to an earlier response (a
 *    `<form>` input, `Set-Cookie`, response header, or JSON leaf) so a replay can re-read it; else `unrefreshable`.
 *
 * Fail-closed refusals: no candidate signed in (`no_match`), more than one exchange or slot did (`ambiguous`), or a
 * per-load value cannot be re-read (`unrefreshable`). The operation holds the secret-bearing template in memory only;
 * `signInCustodyManifest` persists the sign-in target route, never a value.
 */
import { htmlFormScopes, decodeHtmlWireCharRefs, htmlAttributeOf } from '../../core/http/html-wire-codec.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { AuthCustodyRoute } from '../../core/http/auth-custody-facts.ts'
import type { ObservedCustodyManifest } from '../custody/vault-types.ts'
import {
  credentialShape,
  exchangeCredentialMints,
  traceCredentialProvenance,
  type CapturedExchange,
  type CredentialProvenance,
  type CredentialSink,
  type CredentialSource,
} from './credential-provenance.ts'
import { captureCustodyManifest } from './observed-custody-manifest.ts'

/** One value slot of a request: an urlencoded form field, a JSON leaf (RFC 6901 pointer), or a request header. */
export type RequestSlot =
  | { readonly kind: 'form_field'; readonly name: string }
  | { readonly kind: 'json_pointer'; readonly pointer: string }
  | { readonly kind: 'header'; readonly headerName: string }

/** Where an earlier response handed the browser a value: a credential mint or a `<form>` input it rendered. */
export type SignInValueSource =
  | CredentialSource
  | { readonly kind: 'html_form_input'; readonly inputName: string }

export interface RefreshableRequestSlot {
  readonly fromExchangeIndex: number
  readonly source: SignInValueSource
  readonly sink: RequestSlot
}

export interface ObservedSignInOperation {
  readonly persona: string
  readonly target: AuthCustodyRoute
  readonly template: CapturedExchange
  readonly readbackTemplate: CapturedExchange
  readonly secretSlot: RequestSlot
  readonly refreshables: readonly RefreshableRequestSlot[]
  readonly carrier: CredentialSink
}

export type SignInRefusal = 'no_match' | 'ambiguous' | 'unrefreshable'

export type SignInOperationResult =
  | { readonly kind: 'ok'; readonly op: ObservedSignInOperation }
  | { readonly kind: 'refused'; readonly reason: SignInRefusal }

const escapePointerToken = (token: string): string => token.replaceAll('~', '~0').replaceAll('/', '~1')

function jsonLeafSlots(value: unknown, pointer: string, out: Array<[RequestSlot, string]>): void {
  if (typeof value === 'string') out.push([{ kind: 'json_pointer', pointer }, value])
  else if (Array.isArray(value)) value.forEach((v, i) => jsonLeafSlots(v, `${pointer}/${i}`, out))
  else if (value !== null && typeof value === 'object') {
    for (const [key, v] of Object.entries(value))
      jsonLeafSlots(v, `${pointer}/${escapePointerToken(key)}`, out)
  }
}

/** The request body's string value slots: urlencoded form fields, or the string leaves of a JSON document. */
function bodySlots(exchange: CapturedExchange): Array<[RequestSlot, string]> {
  const body = exchange.requestBody
  if (!body) return []
  if (hasMediaType(exchange.requestHeaders, 'application/x-www-form-urlencoded')) {
    return [...new URLSearchParams(body)].map(([name, value]) => [{ kind: 'form_field', name }, value])
  }
  const trimmed = body.trimStart()
  if (trimmed[0] !== '{' && trimmed[0] !== '[') return []
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return [] // neither form nor JSON: no addressable slot, so no secret can be located (fail closed)
  }
  const out: Array<[RequestSlot, string]> = []
  jsonLeafSlots(parsed, '', out)
  return out
}

/** The response declared `text/html` (first `content-type` value; parameters and case ignored). */
function isHtmlResponse(exchange: CapturedExchange): boolean {
  const entry = Object.entries(exchange.responseHeaders).find(([name]) => name.toLowerCase() === 'content-type')
  const value = typeof entry?.[1] === 'string' ? entry[1] : entry?.[1]?.[0]
  return hasMediaType(value === undefined ? {} : { 'content-type': value }, 'text/html')
}

/** The most recent earlier response that handed the browser `value`, or `null`. */
function earlierSource(
  transcript: readonly CapturedExchange[],
  beforeIndex: number,
  value: string,
): { readonly fromExchangeIndex: number; readonly source: SignInValueSource } | null {
  for (let i = beforeIndex - 1; i >= 0; i--) {
    const exchange = transcript[i]!
    const mint = exchangeCredentialMints(exchange).mints.find(m => m.value === value)
    if (mint) return { fromExchangeIndex: i, source: mint.source }
    if (!exchange.responseBody || !isHtmlResponse(exchange)) continue
    for (const scope of htmlFormScopes(exchange.responseBody)) {
      for (const token of scope.contents) {
        if (token.name !== 'input') continue
        const inputName = htmlAttributeOf(token, 'name')
        const raw = htmlAttributeOf(token, 'value')
        if (inputName && raw !== undefined && decodeHtmlWireCharRefs(raw) === value)
          return { fromExchangeIndex: i, source: { kind: 'html_form_input', inputName } }
      }
    }
  }
  return null
}

function routeOf(exchange: CapturedExchange): AuthCustodyRoute | null {
  if (!URL.canParse(exchange.url)) return null
  const url = new URL(exchange.url)
  const origin = normalizeScopeOrigin(url.origin)
  if (!origin || (url.protocol !== 'http:' && url.protocol !== 'https:')) return null
  return { origin, method: (exchange.method || 'GET').toUpperCase(), path: url.pathname }
}

/** Derive the persona's sign-in operation from one login capture by following `vaultSecret` (see module doc). */
export function deriveSignInOperation(
  transcript: readonly CapturedExchange[],
  vaultSecret: string,
  persona: string,
): SignInOperationResult {
  if (!vaultSecret) return { kind: 'refused', reason: 'no_match' }
  const trace = traceCredentialProvenance(transcript)
  const signIns: Array<{ index: number; slots: RequestSlot[]; carrier: CredentialProvenance }> = []
  transcript.forEach((exchange, index) => {
    const slots = bodySlots(exchange)
      .filter(([, value]) => value === vaultSecret)
      .map(([slot]) => slot)
    if (slots.length === 0) return
    const minted = trace.links
      .filter(link => link.minter.exchangeIndex === index)
      .sort((a, b) => a.consumer.exchangeIndex - b.consumer.exchangeIndex)
    if (minted[0]) signIns.push({ index, slots, carrier: minted[0] })
  })
  if (signIns.length === 0) return { kind: 'refused', reason: 'no_match' }
  const [signIn] = signIns
  if (signIns.length > 1 || !signIn || signIn.slots.length > 1)
    return { kind: 'refused', reason: 'ambiguous' }
  const template = transcript[signIn.index]!
  const target = routeOf(template)
  if (!target) return { kind: 'refused', reason: 'no_match' }
  const refreshables: RefreshableRequestSlot[] = []
  for (const [sink, value] of bodySlots(template)) {
    if (value === vaultSecret || credentialShape(value) === null) continue
    const from = earlierSource(transcript, signIn.index, value)
    if (!from) return { kind: 'refused', reason: 'unrefreshable' }
    refreshables.push({ ...from, sink })
  }
  for (const link of trace.links) {
    if (link.consumer.exchangeIndex !== signIn.index || link.sink.kind === 'cookie') continue
    refreshables.push({
      fromExchangeIndex: link.minter.exchangeIndex,
      source: link.source,
      sink: { kind: 'header', headerName: link.sink.headerName },
    })
  }
  return {
    kind: 'ok',
    op: {
      persona,
      target,
      template,
      readbackTemplate: transcript[signIn.carrier.consumer.exchangeIndex]!,
      secretSlot: signIn.slots[0]!,
      refreshables,
      carrier: signIn.carrier.sink,
    },
  }
}

/**
 * The custody manifest of a host-driven credential login: the capture's traced minters plus the value-flow sign-in
 * target (the exchange that carried the vault secret into a consumed credential). A refused derivation adds nothing.
 */
export function signInCustodyManifest(
  capture: { readonly exchanges: readonly CapturedExchange[]; readonly truncated: boolean },
  vaultSecret: string,
  persona: string,
): { readonly manifest: ObservedCustodyManifest; readonly signIn: SignInOperationResult } {
  const manifest = captureCustodyManifest(capture)
  const signIn = deriveSignInOperation(capture.exchanges, vaultSecret, persona)
  if (signIn.kind !== 'ok') return { manifest, signIn }
  const { origin, method, path } = signIn.op.target
  const known = manifest.refreshTuples.some(
    t => t.origin === origin && t.method === method && t.path === path,
  )
  return {
    manifest: known
      ? manifest
      : { ...manifest, refreshTuples: [...manifest.refreshTuples, { origin, method, path }] },
    signIn,
  }
}
