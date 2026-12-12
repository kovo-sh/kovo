/**
 * Prove-host `browser_exec` settlement (`layer: verify`) for `xss_stored` / `xss_reflected` / `xss_dom`.
 *
 * The host mints a per-round sink nonce (`mintBrowserExecNonce`: its handle substitutes into `kovo.http` sends like
 * every other mint) that the script plants in its payload and arms a `kovo.browser.visit` / `session` attestation
 * with. Each armed navigation is recorded as a host-attested C-8 snapshot (`recordBrowserAttestation`), and
 * `settleBrowserExecRound` shapes the `role: 'probe'` navigation plus its `role: 'control'` clean twin (same page,
 * no payload, same nonce armed) through the shared `attestedBrowserExecInput` shaper into the UNTOUCHED
 * `dispatchNonAuthzCustody({ family: 'browser_exec' })` kernel oracle and relays its verdict verbatim.
 *
 * Host custody fails closed BEFORE the kernel only when the evidence cannot be shaped at all: no host-minted nonce,
 * a probe armed with a nonce the host never minted (forged), or a clean twin armed with another nonce. Stored XSS
 * names the planting write host-side: the accepted (2xx) non-read exchange whose request carried the minted nonce
 * handle and that completed before the probe navigation started. Every write / navigation context is the actor's real credential
 * session (an authenticated persona's HTTP sends and browser leases share it), so a render under the writer's own
 * credential reaches the kernel's `xss_stored_same_context`. The script's return value is never consulted. The kernel
 * input's `sinkNonce.mintedByHost` is the host mint-ledger attestation (never script-supplied), and its `vulnClass` is
 * host-derived (`kernelVulnClassOf`): a script-supplied class never skips stored writer / viewer separation.
 */
import { randomBytes } from 'node:crypto'
import type {
  ProofScriptInput,
  RuntimeBrowserSubresources,
} from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  attestedBrowserExecInput,
  type CustodyAttestedNavigation,
} from '../inline/non-authz-custody-observations.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser.ts'
import type { BrowserWriterPrivilege } from '../../kernel/oracles/browser-exec.ts'
import { KOVO_SHORT_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser-isolated-visit.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { ProveBrowserCustody, ProveBrowserNavigation } from './prove-browser.ts'
import { replaceHandlesRaw, substituteUrlHandles } from './prove-sandbox-api.ts'
import {
  inferPathTemplate,
  type BrowserAttestationRecord,
  type BrowserExecNonceMintRecord,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import { rejectedSettlement, relayCustodyOutcome } from './prove-terminal-evidence.ts'
import type { BrowserExecSettlementRejectCode } from '../leads/reject-codes/browser.ts'

/** Role tags of the two judged navigations (the documented `kovo.http` role vocabulary). */
const PROBE_TAG = 'probe'
const CLEAN_TWIN_TAG = 'control'

/** The planted payload's executing call: the only thing the host attestor counts as a sink witness. */
const ATTEST_CALL = `${KOVO_EXECUTION_ATTESTATION_BINDING}(<handle>)`

/**
 * The host-minted 2-char alias of the same attestor (same nonce, same kernel floor): an exact 1-element ES6 tagged
 * template, counted only when the visit's post-navigation check finds no page global shadowing the alias.
 */
const SHORT_ATTEST_CALL = `${KOVO_SHORT_EXECUTION_ATTESTATION_BINDING}\`<handle>\``

const SHORT_BINDING_HINT =
  `For a length-limited field, ${SHORT_ATTEST_CALL} (a tagged template whose only text is the handle; no parentheses, ` +
  'no interpolation) calls the same attestor; a page defining its own global of that name voids it, so fall back to ' +
  `${ATTEST_CALL} there.`

const BROWSER_EXEC_HINT =
  `Plant a payload that EXECUTES ${ATTEST_CALL} (the browserExecNonce handle) when the page renders; ` +
  'reflected text never attests. Write it with kovo.http as writer a (stored XSS: viewer b must be a ' +
  'DIFFERENT persona), then kovo.browser.visit the rendering page with ' +
  "attestationNonce = that handle and role 'probe', plus a role 'control' visit (same persona) of the same page " +
  'template that does not carry the payload, armed with the same handle. vulnClass: kovo.bind({ params: { vulnClass } }) or ' +
  'the oracle name (xss_stored | xss_reflected | xss_dom); the host judges the round as xss_stored (writer and viewer ' +
  'must differ) whenever an accepted write carried the handle before the probe or the probe navigation itself did not ' +
  'carry it. ' +
  SHORT_BINDING_HINT

const EXECUTING_PAGE_HINT =
  'The armed session drove several pages (start URL + navigate steps), so the page executing at attestation ' +
  'time is unattributable. Arm a kovo.browser.visit of the rendering page itself, or keep every navigate step of ' +
  `the armed session on that one page. ${BROWSER_EXEC_HINT}`

const REDIRECTED_VISIT_HINT =
  'The armed visit redirected (start URL -> final URL) and the attesting frame named neither page, so the page ' +
  'executing at attestation time is unattributable. Arm a kovo.browser.visit of the final rendering page itself. ' +
  BROWSER_EXEC_HINT

/**
 * Host guidance appended to the kernel's relayed `xss_no_sink_witness` reason: nothing on the probe page called the
 * binding, so either the payload never contained the executing call or the target neutralised it.
 */
const SINK_WITNESS_HINT =
  `The probe page never called ${ATTEST_CALL} (nor its alias ${SHORT_ATTEST_CALL}). If the planted payload did not ` +
  'contain that executing call ' +
  '(armed with the same handle), this round never tested execution: plant it and re-run. If it did, inspect the ' +
  'rendered markup (domSnapshot) for the parse context it landed in, and check the other views that render the field.'

/**
 * `xss_no_sink_witness` on a probe page whose own global shadowed the short alias: the host voided every alias call,
 * so "never called" would be false whenever `voidedCalls > 0` (the payload DID execute). Steer to the long binding.
 */
function shadowedAliasHint(voidedCalls: number): string {
  const ran =
    voidedCalls > 0
      ? `The probe page DID call the alias ${SHORT_ATTEST_CALL} with the armed handle (${voidedCalls} call(s)), but `
      : `The probe page never attested, and `
  return (
    `${ran}the page defines its own global named ${KOVO_SHORT_EXECUTION_ATTESTATION_BINDING}, so the host voided ` +
    `every alias call. Re-plant the payload with ${ATTEST_CALL} (the alias cannot attest on this page) and re-run.`
  )
}

/**
 * Passive subresource gate facts of each recorded navigation (keyed by its frozen round record, so they live and die
 * with the round's `browserAttestations`).
 */
const navigationSubresources = new WeakMap<BrowserAttestationRecord, RuntimeBrowserSubresources>()

/**
 * Raw host facts of the probe page's subresources: the parsed document's size, every origin a subrequest was refused
 * to (a refused `<script src>` / stylesheet never ran, so a widget it initialises never rendered the sink) and the
 * pinned third-party code that did run. Empty when the port reported none.
 */
function subresourceFacts(probe: BrowserAttestationRecord): string {
  const facts = navigationSubresources.get(probe)
  if (facts === undefined) return ''
  const denied = facts.denied.map(d => `${d.origin} x ${d.count}`).join(', ')
  const pinned = facts.pinned.map(p => `${p.href} sha256:${p.sha256}`).join(', ')
  return (
    ` Probe page host facts: probeDocumentBytes=${facts.documentBytes ?? 'none'} ` +
    `subresourceDenied=[${denied}] subresourcePinned=[${pinned}]. Only the exact <script src> / stylesheet ` +
    '<link href> URLs an in-scope document itself references load from a third-party origin (credential-free GET, ' +
    'SRI-checked, SHA-256 pinned across probe and control); every other third-party subrequest is refused.'
  )
}

/** Registered host next step for a relayed kernel reason, judged against the probe's host-recorded alias outcome. */
function kernelReasonHint(reasonCode: string, probe: BrowserAttestationRecord): string | null {
  if (reasonCode !== 'xss_no_sink_witness') return null
  const alias = probe.shortAlias
  const next =
    alias.status === 'collided' ? shadowedAliasHint(alias.voidedCalls) : SINK_WITNESS_HINT
  return `${next}${subresourceFacts(probe)}`
}

/** Mint the round's `browser_exec` sink nonce: 32 base64url chars (192 bits) under a substitution handle. */
export function mintBrowserExecNonce(
  state: RoundState,
  runId: string,
  nowMs: number,
): BrowserExecNonceMintRecord {
  const handle = `__KOVO_MINT_${randomBytes(8).toString('hex')}__`
  const rec: BrowserExecNonceMintRecord = {
    handle,
    runId,
    nonce: randomBytes(24).toString('base64url'),
    mintedAtMs: nowMs,
  }
  state.mints.set(handle, { handle, kind: 'browserExecNonce', plaintext: rec.nonce })
  state.browserExecNonces.push(rec)
  return rec
}

/** Record one attestation-armed browser navigation of the round (host clock + host-resolved URLs only). */
export function recordBrowserAttestation(
  state: RoundState,
  nav: Omit<BrowserAttestationRecord, 'navigationId'>,
): BrowserAttestationRecord {
  const rec: BrowserAttestationRecord = Object.freeze({
    ...nav,
    navigationId: `${state.session}:nav:${state.browserAttestations.length + 1}`,
  })
  state.browserAttestations.push(rec)
  return rec
}

/**
 * The round's `kovo.browser` custody: navigation urls (path, query, fragment), `attestationNonce` and fill values
 * resolve round mint handles to host plaintext, and every armed navigation lands in `state.browserAttestations`.
 */
export function roundBrowserCustody(state: RoundState, targetOrigin: string): ProveBrowserCustody {
  return Object.freeze({
    resolveUrl: (href: string) => {
      const url = new URL(substituteUrlHandles(href, targetOrigin, state.mints))
      // The fragment feeds client-side DOM sinks; the URL setter percent-encodes any unsafe plaintext byte.
      url.hash = replaceHandlesRaw(url.hash, state.mints)
      return url.href
    },
    resolveText: (text: string) => replaceHandlesRaw(text, state.mints),
    exchangeCount: () => state.exchanges.length,
    recordNavigation: ({ subresources, ...nav }: ProveBrowserNavigation) => {
      const rec = recordBrowserAttestation(state, nav)
      if (subresources !== null) navigationSubresources.set(rec, subresources)
    },
  })
}

/** `null` for an unparsable URL: the kernel then rejects the navigation as malformed. */
const originOf = (url: string): string | null => (URL.canParse(url) ? new URL(url).origin : null)
const pathOf = (url: string): string => (URL.canParse(url) ? new URL(url).pathname : url)

/** The page (origin + path template) a URL renders. */
const pageOf = (url: string): { readonly origin: string; readonly pathTemplate: string } => ({
  origin: originOf(url) ?? url,
  pathTemplate: normalizePathTemplate(pathOf(url)),
})

type Page = ReturnType<typeof pageOf>
const samePage = (a: Page, b: Page): boolean =>
  a.origin === b.origin && a.pathTemplate === b.pathTemplate

/**
 * The page that was executing at attestation time. The host attestor stamps the verified callback's clock, frame
 * origin and frame URL but no per-step clock. Every URL the navigation drove rendering ONE page names it. A single
 * `visit` (no driven steps) that a server 3xx or client-side router moved from its start URL to the host-observed
 * final URL names the page of the attesting callback's host-read frame URL when it is one of those two pages, and the
 * final (rendered) page when nothing attested; an attesting frame on neither page names none. A stepped `session`
 * spanning several pages names none (`null`: fail closed, never the start URL).
 */
function executingPageOf(rec: BrowserAttestationRecord): Page | null {
  const pages = rec.navigatedUrls.map(pageOf)
  const first = pages[0]!
  if (pages.every(p => samePage(p, first))) return first
  if (rec.entry === 'session') return null
  const final = pages.at(-1)!
  // No verified callback (a counted one without provenance already failed closed): nothing executed elsewhere.
  if (rec.callback === null) return final
  const frameUrl = rec.callback.frameUrl
  if (!/^https?:/i.test(frameUrl) || !URL.canParse(frameUrl)) return null
  const frame = pageOf(frameUrl)
  return pages.some(p => samePage(p, frame)) ? frame : null
}

/**
 * The receipt's attribution target: the executing page's concrete path (the last URL the navigation drove on that
 * page; the query / fragment a reflected payload rides in is dropped), never an HTTP hop of the round.
 */
function executingPageReceiptOf(rec: BrowserAttestationRecord, page: Page) {
  const url = rec.navigatedUrls.findLast(u => samePage(pageOf(u), page))
  const path = url !== undefined && URL.canParse(url) ? new URL(url).pathname : page.pathTemplate
  return { navigationId: rec.navigationId, origin: page.origin, path }
}

/**
 * Real context identity of a write / navigation: an authenticated actor's credential session (shared by its HTTP
 * sends and its browser leases); a credential-less actor holds only its own single exchange / navigation.
 */
const contextOf = (credential: string | null, own: string): string =>
  credential === null ? own : `credential:${credential}`

/** Any URL the navigation drove (start or `navigate` step) or value it typed in delivering the payload carries it. */
const carriesNonceOf = (rec: BrowserAttestationRecord, mint: BrowserExecNonceMintRecord): boolean =>
  rec.stepsCarryNonce ||
  rec.navigatedUrls.some(u => u.includes(mint.nonce) || u.includes(mint.handle))

const XSS_STORED = 'xss_stored'

/**
 * Host-derived kernel class (bh-proof-9499a8723-18). Stored writer / viewer separation follows from how the payload
 * reached the probe page, never from the script's claim: a host-observed planting write (accepted, handle-carrying,
 * non-read, recorded before the probe started) or a probe that executed the nonce without its own navigation
 * carrying it (the payload came from persisted state) is judged `xss_stored`, so a script-supplied `xss_dom` /
 * `xss_reflected` can never let a writer confirm by rendering its own stored input. Otherwise the claim stands.
 */
function kernelVulnClassOf(claimed: string, planted: boolean, probeCarriesNonce: boolean): string {
  return planted || !probeCarriesNonce ? XSS_STORED : claimed
}

/**
 * Kernel navigation of one recorded attestation; only a verified callback with the armed nonce AND its host-observed
 * source-frame provenance is a witness (the frame origin is never inferred from the page URL).
 */
function attestedNavigationOf(
  rec: BrowserAttestationRecord,
  page: ReturnType<typeof pageOf>,
  mint: BrowserExecNonceMintRecord,
  credentialOf: BrowserExecHost['credentialOf'],
): CustodyAttestedNavigation {
  const cb = rec.callback
  return {
    navigationId: rec.navigationId,
    browserContextId: contextOf(credentialOf(rec.persona), `browser:${rec.navigationId}`),
    persona: rec.persona,
    origin: page.origin,
    pathTemplate: page.pathTemplate,
    startedAtMs: rec.startedAtMs,
    endedAtMs: rec.endedAtMs,
    // A recorded navigation armed the binding by construction (only armed visits are recorded).
    bindingInstalled: true,
    carriesNonce: carriesNonceOf(rec, mint),
    attestation: {
      nonce: rec.attestationNonce,
      bindingName: KOVO_EXECUTION_ATTESTATION_BINDING,
      verified: cb !== null,
      // The host binding's own counters, never synthesised from `verified`.
      callbackCount: rec.callbackCount,
      rejectedAttempts: rec.rejectedAttempts,
      attestedSinks: [],
      sinkTagsOmitted: 0,
      frameOrigin: cb?.frameOrigin ?? null,
      attestedAt: cb?.attestedAtMs ?? null,
      // EVERY verified callback tuple (absent = never recorded: the kernel rejects the executing context).
      ...(rec.callbacks === undefined
        ? {}
        : {
            callbacks: rec.callbacks.map(c => ({
              frameUrl: c.frameUrl,
              runtimeOrigin: c.runtimeOrigin,
              attestedAt: c.attestedAtMs,
            })),
          }),
      shortAlias: rec.shortAlias,
    },
    documentLoad:
      rec.documentLoad == null
        ? null
        : { finalUrl: rec.documentLoad.finalUrl, status: rec.documentLoad.status },
  }
}

/** The navigation holding `tag`; two navigations claiming one slot is ambiguous and fails closed. */
function navigationTagged(
  state: RoundState,
  tag: string,
): BrowserAttestationRecord | null | 'ambiguous' {
  const hits = state.browserAttestations.filter(r => r.roleTag === tag)
  if (hits.length > 1) return 'ambiguous'
  return hits[0] ?? null
}

/** Host facts of a `browser_exec` settlement; `credentialOf` = the persona's host credential identity. */
export interface BrowserExecHost {
  readonly runId: string
  readonly targetOrigin: string
  readonly credentialOf: (persona: string) => string | null
}

/**
 * Host-declared privilege of a planting write's actor: `storedWriterPrivilegeOf` over the configured personas and the
 * write exchange's broker wire-credential record (`anon` only for a wire-attested credential-free write).
 */
export type StoredWriterPrivilegeOf = (writer: string, exchangeId: string) => BrowserWriterPrivilege

/** No writer custody: every writer is `undeclared`, so the kernel rejects stored XSS fail-closed. */
const UNDECLARED_WRITERS: StoredWriterPrivilegeOf = () => 'undeclared'

/** `browser_exec` -> shaped host custody -> the untouched `evaluateBrowserExec` verdict, relayed. */
export function settleBrowserExecRound(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  writerPrivilegeOf: StoredWriterPrivilegeOf = UNDECLARED_WRITERS,
): RoundExecutionResult {
  const fallbackPath = inferPathTemplate(input, state.exchanges)
  // Closed union: a pre-kernel reject code not registered in `reject-codes/browser.ts` is a compile error.
  const reject = (
    code: BrowserExecSettlementRejectCode,
    path = fallbackPath,
    hint = BROWSER_EXEC_HINT,
  ): RoundExecutionResult => rejectedSettlement(path, code, hint)
  const probe = navigationTagged(state, PROBE_TAG)
  const twin = navigationTagged(state, CLEAN_TWIN_TAG)
  if (probe === 'ambiguous' || twin === 'ambiguous') return reject('browser_exec_ambiguous_role')
  if (probe === null) return reject('browser_exec_missing_probe_navigation')
  if (state.browserExecNonces.length === 0) return reject('browser_exec_nonce_not_minted')
  const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
  if (mint === undefined) return reject('browser_exec_nonce_not_host_minted')
  if (twin !== null && twin.attestationNonce !== mint.nonce) {
    return reject('browser_exec_clean_twin_nonce_mismatch')
  }
  // Counted callbacks without the verified callback's frame provenance cannot be placed in a frame: fail closed.
  if (probe.callbackCount > 0 && probe.callback === null) {
    return reject('browser_exec_callback_provenance_missing')
  }
  const probePage = executingPageOf(probe)
  const twinPage = twin === null ? null : executingPageOf(twin)
  const unattributed = (rec: BrowserAttestationRecord) =>
    reject(
      'browser_exec_executing_page_unattributed',
      fallbackPath,
      rec.entry === 'visit' ? REDIRECTED_VISIT_HINT : EXECUTING_PAGE_HINT,
    )
  if (probePage === null) return unattributed(probe)
  if (twin !== null && twinPage === null) return unattributed(twin)

  // Planting writes: host-ordered before the probe started, carried the minted handle, decoded as a non-read
  // operation and accepted (2xx). A refused or read hop stored nothing, so it never names the writer.
  const writes = state.exchanges
    .slice(0, probe.priorExchangeCount)
    .filter(
      e =>
        e.usedHandles.includes(mint.handle) &&
        e.status >= 200 &&
        e.status < 300 &&
        !decodedRequestOf(e).isReadOperation,
    )
  // One planting principal: accepted handle-carrying writes by several actors leave the writer unattributable.
  if (new Set(writes.map(e => `${e.actorPersona}\0${e.credentialFingerprint}`)).size > 1) {
    return reject('browser_exec_write_actor_ambiguous')
  }
  const write = writes.at(-1)
  const claimed = String(effectiveProveArgs(state.bindings)['vulnClass'] ?? input.oracle)
  const vulnClass = kernelVulnClassOf(claimed, write !== undefined, carriesNonceOf(probe, mint))
  const shaped = attestedBrowserExecInput({
    runId: host.runId,
    vulnClass,
    targetOrigin: host.targetOrigin,
    custody: {
      runId: mint.runId,
      sinkNonce: mint.nonce,
      probe: attestedNavigationOf(probe, probePage, mint, host.credentialOf),
      cleanTwin:
        twin === null || twinPage === null
          ? null
          : attestedNavigationOf(twin, twinPage, mint, host.credentialOf),
      // Completed before the probe started: only exchanges recorded before the navigation began are candidates.
      write:
        write === undefined
          ? null
          : {
              exchangeId: write.exchangeId,
              browserContextId: contextOf(write.credentialFingerprint, `http:${write.exchangeId}`),
              persona: write.actorPersona,
              completedAtMs: probe.startedAtMs,
              writerPrivilege: writerPrivilegeOf(write.actorPersona, write.exchangeId),
            },
      // Host-observed (informational to the kernel): the minted nonce sat in the probe's live rendered markup.
      reflectedInMarkup: probe.renderedMarkupCarriesNonce,
    },
  })
  // Host mint-ledger attestation: `mint` is this round's own `state.browserExecNonces` record (a script-made or forged
  // nonce failed closed above), the sole fact under which the kernel admits a compact (>= 72-bit) nonce.
  const kernelInput = { ...shaped, sinkNonce: { ...shaped.sinkNonce, mintedByHost: true } }
  const out = dispatchNonAuthzCustody({ family: 'browser_exec', input: kernelInput })
  // The kernel verdict is relayed verbatim; a registered host next step rides after a rejection's kernel reason.
  const next = out.confirmed ? null : kernelReasonHint(out.reasonCode, probe)
  const hint = next === null ? out.reason : `${out.reason}. ${next}`
  const receipt = {
    vulnClass,
    navigationIds: [probe.navigationId, ...(twin ? [twin.navigationId] : [])],
    executingPage: executingPageReceiptOf(probe, probePage),
    exchangeIds: write ? [write.exchangeId] : [],
  }
  return relayCustodyOutcome(out, kernelInput.probe.pathTemplate, receipt, hint)
}
