/**
 * Host custody shared by every rendered page of a proof round (`layer: verify`): live Playwright pages
 * (`user.newPage()`, `kovo.crossSite`) and the host render sweep.
 *
 *   - {@link scopedBrowserHref} is the one origin gate of a script navigation url. It fails closed BEFORE any page
 *     navigates.
 *   - {@link armedVisitFactsOf} reads the C-8 attestation facts of a page armed with a `kovo.mint('browserExecNonce')`
 *     plaintext off the host attestor's own snapshot: `callback` is set only when the rendered page presented the nonce
 *     through the host binding from a runtime origin the host read itself.
 *   - {@link ProveBrowserCustody} is the round's side: it swaps mint handles for plaintext and opens the write seal.
 */
import type { HostMatcherText, NonceRecipient } from './prove-handle-subst.ts'
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import type {
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserHydration,
  RuntimeBrowserSubresources,
  RuntimeBrowserVisitResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ScopedBrowserRuntime } from '../../boundary/browser/scoped-browser-grant.ts'
import type { LivePageWriteSeal } from './prove-live-page-write-seal.ts'
import { documentHopOf } from '../../boundary/browser/browser-session-hydration.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'
import { assertNoForgedMintHandle, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { htmlTokens } from '../../core/http/html-wire-codec.ts'
import { uncoveredNote } from '../../core/scope/uncovered-origins.ts'

export type ProveBrowserPort = ScopedBrowserRuntime

/**
 * One armed navigation as a rendered page hands it to round custody: the attestation record plus the visit's passive
 * subresource gate facts (`null` when the port reported none), which the `browser_exec` settlement's
 * `binding_not_invoked` diagnostics name.
 */
export type ProveBrowserNavigation = Omit<BrowserAttestationRecord, 'navigationId'> & {
  readonly subresources: RuntimeBrowserSubresources | null
}

/**
 * Round custody of rendered page navigations: mint handles resolve to host plaintext before any lease opens, and
 * every attestation-armed navigation is recorded on the round (`recordBrowserAttestation`) and projected as a
 * `HostBrowserTrace` into the host's evidence binding (`roundBrowserCustody`, `projectBrowserTrace`).
 */
export interface ProveBrowserCustody {
  /** Swap round mint handles in an already origin-checked absolute url (path, query and fragment) `recipient` opens. */
  readonly resolveUrl: (href: string, recipient: NonceRecipient) => string
  /** Swap round mint handles in a value `recipient` receives (fill / selectOption values, a served route). */
  readonly resolveText: (text: string, recipient: NonceRecipient) => string
  /** Swap round mint handles in text a page is only searched with: no page receives it, so nothing is released. */
  readonly resolveMatcher: (text: string) => HostMatcherText
  /** A captured page request, already in plaintext, is about to be sent again as `recipient`. */
  readonly releaseReplay: (planes: readonly string[], recipient: NonceRecipient) => void
  /** Recorded round exchanges so far: only these completed before a navigation that starts now. */
  readonly exchangeCount: () => number
  /** Milliseconds left on the round's one deadline (`ProveRoundClock`); `null` before the round clock arms. */
  readonly remainingRoundMs: () => number | null
  readonly recordNavigation: (nav: ProveBrowserNavigation) => void
  /** The round's live principal-write seal for one page about to open (`openLivePageWriteSeal`). */
  readonly openWriteSeal: () => LivePageWriteSeal
}

function misuse(
  problem: string,
  usage: string,
  reasonCode: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): never {
  throw new ProveSandboxApiMisuseError(problem, usage, reasonCode)
}

function plainDocumentLoad(d: RuntimeBrowserDocumentLoad): RuntimeBrowserDocumentLoad {
  return Object.freeze({
    url: d.url,
    finalUrl: d.finalUrl,
    status: d.status,
    hops: Object.freeze(
      d.hops.map(h =>
        Object.freeze(documentHopOf(h.url, h.status, h.exchangeId, h.withheldPersonaHeaders)),
      ),
    ),
  })
}

/**
 * Elements whose text the HTML fragment serializer emits unescaped (HTML Standard 13.3 "serializing HTML fragments"),
 * so a nonce in their text body is still live markup. `title` / `textarea` (RCDATA) text is escaped and never live.
 * `plaintext` is absent: the shared tokenizer stops at it, so a nonce after it reads as not live (fail closed).
 */
// @syntactic-regex: wire-grammar WHATWG HTML Standard §13.3 serializer raw-text element names
const SERIALIZER_RAW_TEXT_ELEMENTS: ReadonlySet<string> = new Set([
  'script',
  'style',
  'xmp',
  'iframe',
  'noembed',
  'noframes',
  'noscript',
])

/**
 * Host fact over the serialized rendered DOM, read through the shared WHATWG tokenizer: the armed nonce sits in LIVE
 * markup (a tag name, attribute name or attribute value, or a raw-text element's body) rather than an escaped text
 * node, a comment, or inert `<template>` content. A quoted `<` inside an attribute value is never a tag opening.
 */
function nonceInLiveMarkup(domHtml: string, nonce: string): boolean {
  if (!domHtml.includes(nonce)) return false
  const lowerNonce = nonce.toLowerCase()
  for (const token of htmlTokens(domHtml)) {
    if (token.inTemplate) continue
    if (token.name.includes(lowerNonce)) return true
    for (const a of token.attributes)
      if (a.name.includes(lowerNonce) || a.value.includes(nonce)) return true
    if (
      token.kind === 'rawText' &&
      SERIALIZER_RAW_TEXT_ELEMENTS.has(token.name) &&
      token.text.includes(nonce)
    )
      return true
  }
  return false
}

/**
 * Host C-8 facts of one armed visit result (shared by live pages and the render sweep).
 * `hydration` is the visit's own outcome; `null` = a live page, which no isolated visit drove.
 */
export type ArmedVisitFacts = Pick<
  BrowserAttestationRecord,
  | 'binding'
  | 'renderedMarkupCarriesNonce'
  | 'renderedMarkupTruncated'
  | 'nonceDom'
  | 'csp'
  | 'callback'
  | 'callbackCount'
  | 'callbacks'
  | 'documentLoad'
  | 'rejectedAttempts'
  | 'shortAlias'
  | 'priorNonceCalls'
> & { readonly hydration: RuntimeBrowserHydration | null }

/**
 * The attestor facts of a visit armed with `nonce` (plaintext, handles resolved). A port that returned no attestor
 * snapshot attested nothing (zero counters, no tuples). Witness provenance is the first verified callback whose
 * executing-context `runtimeOrigin` the host read from the invoking frame (Seam Edge E7), never the page URL nor a
 * frame-URL-derived origin; none = null.
 */
export function armedVisitFactsOf(
  result: Pick<
    RuntimeBrowserVisitResult,
    | 'c8Attested'
    | 'c8Attestation'
    | 'domHtml'
    | 'domHtmlTruncated'
    | 'documentLoad'
    | 'nonceDom'
    | 'csp'
  > & {
    /** The isolated visit's hydration outcome; `null` = a live page (no isolated visit drove it). */
    readonly hydration: RuntimeBrowserHydration | null
  },
  nonce: string,
  emitCounter: (name: string) => void,
): ArmedVisitFacts {
  const a = result.c8Attestation
  const verified = result.c8Attested && a !== null && a.verified
  const executing = verified ? a.callbacks.find(c => c.runtimeOrigin !== null) : undefined
  const runtimeOrigin = executing?.runtimeOrigin ?? null
  const callback =
    executing !== undefined && runtimeOrigin !== null
      ? {
          frameOrigin: runtimeOrigin,
          attestedAtMs: executing.attestedAtMs,
          frameUrl: executing.frameUrl,
        }
      : null
  if (verified && callback === null)
    emitCounter('coding_prove.browser.callback_runtime_origin_unattested')
  // Every verified callback was bound to its frame by callback-time `executionContextId -> frameId` custody.
  if (verified && a.callbacks.length > 0)
    emitCounter('coding_prove.browser.frame_ancestry_attested')
  return {
    binding: a?.binding ?? {
      kind: 'failed',
      reason: 'never_attached',
      detail: 'the visit returned no attestor snapshot',
    },
    // The armed nonce is plaintext here (handles resolved): the variant input it rides reached live rendered markup.
    renderedMarkupCarriesNonce: nonceInLiveMarkup(result.domHtml, nonce),
    renderedMarkupTruncated: result.domHtmlTruncated,
    ...(result.nonceDom ? { nonceDom: result.nonceDom } : {}),
    ...(result.csp ? { csp: result.csp } : {}),
    callback,
    callbackCount: a?.callbackCount ?? 0,
    // Every verified tuple (not just the first): the kernel judges each executing context's runtime origin.
    callbacks: Object.freeze((a?.callbacks ?? []).map(c => Object.freeze({ ...c }))),
    documentLoad: result.documentLoad ? plainDocumentLoad(result.documentLoad) : null,
    hydration: result.hydration === null ? null : Object.freeze({ ...result.hydration }),
    rejectedAttempts: a?.rejectedAttempts ?? 0,
    shortAlias: a?.shortAlias ?? { status: 'unattached' },
    priorNonceCalls: a?.priorNonceCalls ?? { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }
}

/** The approved navigation scope of one round's browser: relative urls resolve against `base`. */
export interface BrowserUrlScope {
  readonly base: string
  readonly allowed: ReadonlySet<string>
  /** `ProveHostCore.uncoveredOrigins`: only the text of a refusal reads them. */
  readonly uncovered: ReadonlySet<string>
  readonly emitCounter: (name: string, delta?: number) => void
}

/**
 * A script navigation url as an absolute in-scope href (round mint handles NOT yet substituted): a forged handle, an
 * invalid url, embedded credentials or an origin outside the approved scope fail closed BEFORE any page navigates
 * (`browser_origin_denied`). The one origin gate of the live page's `goto` / `route.continue`.
 */
export function scopedBrowserHref(url: unknown, scope: BrowserUrlScope, usage: string): string {
  if (typeof url !== 'string' || url.length === 0) misuse('url must be a non-empty string', usage)
  assertNoForgedMintHandle(url, 'url')
  let abs: URL
  try {
    abs = new URL(url, scope.base)
  } catch {
    return misuse('url is not a valid URL', usage)
  }
  if (abs.username || abs.password || !scope.allowed.has(abs.origin)) {
    scope.emitCounter('coding_prove.browser.origin_denied')
    const note = uncoveredNote(abs.origin, scope.uncovered)
    misuse(`url origin is outside the approved scope${note}`, usage, 'browser_origin_denied')
  }
  return abs.href
}
