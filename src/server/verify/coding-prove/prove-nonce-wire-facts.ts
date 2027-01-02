/**
 * Where an armed `browserExecNonce` travelled (`layer: verify`): the request that sent it, the probe document that was
 * served and every other page that showed it, read off the round's sealed exchanges and host renders. Raw facts a
 * `binding_not_invoked` hint words; no verdict reads them. Every secret is redacted from a whole body before an excerpt
 * is cut, and the nonce shows as `<nonce>`.
 */
import {
  nonceHtmlExcerpt,
  nonceValueExcerpt,
  SHOWN_NONCE,
} from '../../core/http/excerpt-redaction.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import type { BrowserCspTelemetry } from '../../core/ports/kovo-scan-runtime.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { redact, redactExactValues, redactSignedUrlQueryParams } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { sealedDocumentLoadOf } from './prove-causal-browser-exec-producer.ts'
import { exchangeCredentialSecrets } from './prove-explore.ts'
import { exploreWirePathOf } from './prove-explore-path.ts'
import { decodedFieldsOf } from './prove-markup-trace.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'

export interface NonceWireFacts {
  /** The last request (or, for a fragment, the page URL) that carried the nonce; `null` = the host recorded none. */
  readonly sent: string | null
  /** The probe page's own document around the nonce; `unread` = its body was not recorded whole. */
  readonly served: string | 'not_in_document' | 'unread'
  /** The probe's rendered page around the nonce; `unread` = the host never read the whole DOM. */
  readonly dom: string | 'not_in_rendered_page' | 'unread'
  /** Every other page that showed the nonce without its own request carrying it, one row per page and viewer. */
  readonly alsoServedOn: readonly {
    readonly sinkPage: string
    readonly viewer: string | null
    readonly context: string
  }[]
}

export interface NonceWireInput {
  readonly probe: BrowserAttestationRecord
  /** The round's sealed exchanges, the document loads of `probe` and `alsoRendered` included. */
  readonly exchanges: readonly RawFactExchangeInput[]
  /** The host's other silent renders of the round: each is a page the probe must not hide. */
  readonly alsoRendered: readonly BrowserAttestationRecord[]
  /** The round's mint scrub. */
  readonly scrub: (text: string) => string
}

/** What the visit's CSP watch says about the nonce (`null` = nothing watched it). */
export function cspFact(csp: BrowserCspTelemetry | undefined): string | null {
  if (csp === undefined) return null
  switch (csp.kind) {
    case 'unarmed':
      return null
    case 'unavailable':
      return `unread (${csp.reason})`
    case 'observed': {
      const unread = csp.unresolved > 0 ? `, ${csp.unresolved} blocked node(s) unread` : ''
      return csp.nonceNodeBlocked > 0
        ? `blocked ${csp.nonceNodeBlocked} node(s) carrying ${SHOWN_NONCE}${unread}`
        : `no blocked node carried ${SHOWN_NONCE} (${csp.issues} violation(s)${unread})`
    }
    default:
      return assertNever(csp, 'BrowserCspTelemetry')
  }
}

const targetOf = (e: RawFactExchangeInput): string => e.pathAndQuery ?? e.route ?? ''

const requestCarries = (e: RawFactExchangeInput, nonce: string): boolean =>
  [targetOf(e), e.requestBody ?? '', ...Object.values(e.requestHeaders ?? {})].some(text =>
    text.includes(nonce),
  )

/** The page `path` names, without its secrets. */
function shownPath(path: string, { probe, scrub }: NonceWireInput): string {
  const shown = path.split(probe.attestationNonce).join(SHOWN_NONCE)
  return exploreWirePathOf(shown, text => redactSignedUrlQueryParams(redact(scrub(text))))
}

/** Only the decoded field(s) that held the nonce are shown: the rest of a request may hold anything. */
function sentOf(
  input: NonceWireInput,
  loaded: RawFactExchangeInput | undefined,
  scrub: (text: string) => string,
): string | null {
  const { probe, exchanges } = input
  const nonce = probe.attestationNonce
  const before = loaded === undefined ? exchanges : exchanges.filter(e => e.seq <= loaded.seq)
  const e = before.findLast(x => requestCarries(x, nonce))
  if (e === undefined) {
    const url = probe.committedUrls.find(u => u.includes(nonce))
    const hash = url === undefined || !URL.canParse(url) ? '' : new URL(url).hash
    const fragment = nonceValueExcerpt(hash, nonce, scrub)
    return fragment === null ? null : `page URL fragment \`${fragment}\``
  }
  const fields = decodedFieldsOf({
    ...(e.origin ? { origin: e.origin } : {}),
    method: e.method,
    path: targetOf(e),
    ...(e.requestHeaders ? { headers: e.requestHeaders } : {}),
    ...(e.requestBody ? { body: e.requestBody } : {}),
  }).flatMap(([field, value]) => {
    const excerpt = nonceValueExcerpt(value, nonce, scrub)
    return excerpt === null ? [] : [`${field}: \`${excerpt}\``]
  })
  const path = shownPath(targetOf(e).split('?')[0]!, input)
  const shown = fields.length > 0 ? fields.join(' | ') : 'outside any decoded field'
  return `${e.method} ${path} ${shown}`
}

function servedOf(
  document: RawFactExchangeInput | undefined,
  nonce: string,
  scrub: (text: string) => string,
): NonceWireFacts['served'] {
  const body = document?.responseBody
  if (document === undefined || body === undefined || body === null) return 'unread'
  const excerpt = nonceHtmlExcerpt(body, nonce, scrub)
  if (excerpt !== null) return excerpt
  return carriesBodyTruncatedMark(document.responseHeaders ?? {}) ? 'unread' : 'not_in_document'
}

function domOf(
  { nonceDom }: BrowserAttestationRecord,
  scrub: (text: string) => string,
): NonceWireFacts['dom'] {
  if (nonceDom === undefined) return 'unread'
  switch (nonceDom.kind) {
    case 'found':
      return scrub(nonceDom.excerpt)
    case 'not_found':
      return 'not_in_rendered_page'
    default:
      return assertNever(nonceDom, 'RuntimeBrowserNonceDom')
  }
}

export function nonceWireFactsOf(input: NonceWireInput): NonceWireFacts {
  const { probe, exchanges, alsoRendered } = input
  const nonce = probe.attestationNonce
  const secrets = exchanges.flatMap(e =>
    exchangeCredentialSecrets({
      requestHeaders: e.requestHeaders ?? {},
      responseHeaders: e.responseHeaders ?? {},
    }),
  )
  const scrub = (text: string): string => redactExactValues(input.scrub(text), secrets)
  const byId = new Map(exchanges.map(e => [e.exchangeId, e]))
  const documentOf = (rec: BrowserAttestationRecord) => byId.get(sealedDocumentLoadOf(rec) ?? '')
  const document = documentOf(probe)

  const rows = new Map<string, NonceWireFacts['alsoServedOn'][number]>()
  const add = (sinkPage: string, viewer: string | null, context: string): void => {
    const row = { sinkPage, viewer, context }
    rows.set(JSON.stringify(row), row)
  }
  const own = shownPath(document === undefined ? '' : targetOf(document), input)
  const elsewhere = (page: string, viewer: string | null): boolean =>
    page !== own || viewer !== probe.persona
  const rendered = new Set([document?.exchangeId])
  for (const rec of alsoRendered) {
    const load = documentOf(rec)
    if (load !== undefined) rendered.add(load.exchangeId)
    const served = servedOf(load, nonce, scrub)
    const wire = served === 'unread' || served === 'not_in_document' ? null : served
    const dom = rec.nonceDom?.kind === 'found' ? scrub(rec.nonceDom.excerpt) : null
    const url = new URL(rec.documentLoad?.finalUrl ?? rec.committedUrls[0])
    const page = shownPath(`${url.pathname}${url.search}`, input)
    if ((wire ?? dom) === null || !elsewhere(page, rec.persona)) continue
    const csp = cspFact(rec.csp)
    add(page, rec.persona, `${wire ?? `rendered ${dom}`}${csp === null ? '' : `; csp ${csp}`}`)
  }
  for (const e of exchanges) {
    if (rendered.has(e.exchangeId) || e.method.toUpperCase() !== 'GET') continue
    if (!hasMediaType(e.responseHeaders ?? {}, 'text/html') || requestCarries(e, nonce)) continue
    const context = nonceHtmlExcerpt(e.responseBody ?? '', nonce, scrub)
    const viewer = e.actorPersona ?? null
    const page = shownPath(targetOf(e), input)
    if (context !== null && elsewhere(page, viewer)) add(page, viewer, context)
  }
  return {
    sent: sentOf(input, document, scrub),
    served: servedOf(document, nonce, scrub),
    dom: domOf(probe, scrub),
    alsoServedOn: [...rows.values()],
  }
}
