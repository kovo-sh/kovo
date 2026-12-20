/**
 * Prove-host `browser_exec` settlement (`layer: verify`) for `xss_stored` / `xss_reflected` / `xss_dom`.
 *
 * The host mints a per-round sink nonce (`mintBrowserExecNonce`: its handle substitutes into `kovo.http` sends like
 * every other mint) that the script plants in its variant input and arms a `kovo.browser.visit` / `session` attestation
 * with. Each armed navigation is recorded as a host-attested C-8 snapshot (`recordBrowserAttestation`), and
 * `settleBrowserExecRound` shapes the `role: 'probe'` navigation plus its `role: 'control'` clean twin (same page,
 * no variant input, same nonce armed) through the shared `attestedBrowserExecInput` shaper into the UNTOUCHED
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
import {
  attestedBrowserExecInput,
  quiesceBreached,
  type CustodyAttestedNavigation,
} from '../inline/non-authz-custody-observations.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser.ts'
import type { BrowserExecInput, BrowserWriterPrivilege } from '../../kernel/oracles/browser-exec.ts'
import type { KisNonAuthzVerdict } from '../replay/kernel-input-snapshot.ts'
import { KOVO_SHORT_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser-isolated-visit.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import type { ProveBrowserCustody, ProveBrowserNavigation } from './prove-browser.ts'
import { projectBrowserTrace } from './prove-browser-composite-bridge.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { assertNever } from '../../run-status.ts'
import { replaceHandlesRaw, substituteUrlHandles } from './prove-sandbox-api.ts'
import {
  inferPathTemplate,
  type BrowserAttestationRecord,
  type BrowserExecNonceMintRecord,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { findHandlePlantingWrites } from './prove-browser-planting-write.ts'
import {
  carriesNonceOf,
  judgedVulnClassOf,
  plantingWriteOf,
  XSS_STORED,
} from './prove-browser-exec-judged-class.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  credentialFingerprintOf,
  nonAuthzKernelTap,
  type ProveHostCore,
} from './prove-host-core.ts'
import { storedWriterPrivilegeOf } from './prove-persona-privilege.ts'
import type { PreProbeHop } from './prove-pre-probe-arms.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import { roundBrowserQuiesceOf } from './prove-round-quiesce.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import {
  capturePrewriteTwins,
  failedManualNavigationUrls,
  scopedRenderSweepPort,
  sweepCrossPrincipalRenders,
  type PrewriteTwinSet,
  type RenderSweepBrowserPort,
  type RenderSweepBudget,
  type RenderSweepCandidate,
  type RenderSweepHost,
  type SweptRender,
} from './prove-browser-render-sweep.ts'
import { rejectedSettlement, relayCustodyOutcome } from './prove-terminal-evidence.ts'
import { liveWitnessNavigationsOf } from './prove-browser-exec-live-witness.ts'
import type { BrowserExecSettlementRejectCode } from '../leads/reject-codes/browser.ts'
import {
  inertControlReject,
  pageOf,
  reflectedInertControlOf,
  samePage,
  storedTwinParityDrift,
  storedTwinParityHint,
  type Page,
} from './prove-browser-exec-twin-controls.ts'

/** Role tags of the two judged navigations (the documented `kovo.http` role vocabulary). */
const PROBE_TAG = 'probe'
const CLEAN_TWIN_TAG = 'control'

/** The planted variant input's executing call: the only thing the host attestor counts as a sink witness. */
const ATTEST_CALL = `${KOVO_EXECUTION_ATTESTATION_BINDING}(<handle>)`

/**
 * The host-minted 2-char alias of the same attestor (same nonce): an exact 1-element ES6 tagged template, counted only
 * when the visit's post-navigation check finds no page global shadowing the alias. Its callbacks reach the kernel on
 * the channel admitting the sink nonce (`isolated_binding` for this full-entropy mint; `witnessChannelOf`).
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
  "attestationNonce = that handle and role 'probe', plus a role 'control' visit (same persona, same URL) rendered " +
  'BEFORE the planting write, armed with the same handle. vulnClass: kovo.bind({ params: { vulnClass } }) or ' +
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
 * binding, so either the variant input never contained the executing call or the target neutralised it.
 */
const SINK_WITNESS_HINT =
  `The probe page never called ${ATTEST_CALL} (nor its alias ${SHORT_ATTEST_CALL}). If the planted payload did not ` +
  'contain that executing call ' +
  '(armed with the same handle), this round never tested execution: plant it and re-run. If it did, inspect the ' +
  "probe visit result's rendered domHtml (domHtmlTruncated when clipped) for the parse context it landed in, and " +
  'check the other views that render the field.'

/**
 * `xss_no_sink_witness` on a probe page whose own global shadowed the short alias: the host voided every alias call,
 * so "never called" would be false whenever `voidedCalls > 0` (the variant input DID execute). Steer to the long binding.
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
  // Best-effort CDP initiator split of the refused requests (parser-inserted markup vs script-inserted loaders).
  const initiators = facts.deniedInitiators
    ? ` subresourceDeniedInitiators=[${facts.deniedInitiators
        .map(d => `${d.origin} parser:${d.parser} script:${d.script} other:${d.other}`)
        .join(', ')}]`
    : ''
  return (
    ` Probe page host facts: probeDocumentBytes=${facts.documentBytes ?? 'none'} ` +
    `subresourceDenied=[${denied}]${initiators} subresourcePinned=[${pinned}]. Only the exact <script src> / stylesheet ` +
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
  const nonce = randomBytes(24).toString('base64url')
  const rec: BrowserExecNonceMintRecord = {
    handle: mintHandle(nonce),
    runId,
    nonce,
    mintedAtMs: nowMs,
  }
  const { handle } = rec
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
 * Where a round's armed navigations project their `HostBrowserTrace`: the host's evidence binding (a bound run fact
 * log, or an explicit `unbound` reason) plus the counter sink naming each projection outcome.
 */
export interface BrowserTraceCustody {
  readonly evidence: ProveEvidenceBinding
  readonly emitCounter: (name: string) => void
}

/**
 * The round's `kovo.browser` custody: navigation urls (path, query, fragment), `attestationNonce` and fill values
 * resolve round mint handles to host plaintext, and every armed navigation lands in `state.browserAttestations` and,
 * under its host-minted `navigationId`, projects its `HostBrowserTrace` into the bound fact log (`traces`).
 */
export function roundBrowserCustody(
  state: RoundState,
  targetOrigin: string,
  traces: BrowserTraceCustody,
): ProveBrowserCustody {
  return Object.freeze({
    resolveUrl: (href: string) => {
      const url = new URL(substituteUrlHandles(href, targetOrigin, state.mints))
      // The fragment feeds client-side DOM sinks; the URL setter percent-encodes any unsafe plaintext byte.
      url.hash = replaceHandlesRaw(url.hash, state.mints)
      return url.href
    },
    resolveText: (text: string) => replaceHandlesRaw(text, state.mints),
    exchangeCount: () => state.exchanges.length,
    remainingRoundMs: () => state.clock.drainTimeoutMs() ?? null,
    recordNavigation: ({ subresources, ...nav }: ProveBrowserNavigation) => {
      const rec = recordBrowserAttestation(state, nav)
      if (subresources !== null) navigationSubresources.set(rec, subresources)
      const projected = projectBrowserTrace(traces.evidence, rec)
      switch (projected.kind) {
        case 'recorded':
          return traces.emitCounter('coding_prove.browser_trace_projected')
        case 'unbound':
          return traces.emitCounter('coding_prove.browser_trace_unbound')
        default:
          return assertNever(projected, 'BrowserTraceProjection')
      }
    },
  })
}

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
 * page; the query / fragment a reflected variant input rides in is dropped), never an HTTP hop of the round.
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

/**
 * Kernel navigation of one recorded attestation; only a verified callback with the armed nonce AND its host-observed
 * source-frame provenance is a witness (the frame origin is never inferred from the page URL).
 */
function attestedNavigationOf(
  rec: BrowserAttestationRecord,
  page: Page,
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
              channel: c.channel,
            })),
          }),
      shortAlias: rec.shortAlias,
      priorNonceCalls: rec.priorNonceCalls,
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

/**
 * Kernel-Input Snapshot tap of every `browser_exec` kernel evaluation (confirmed AND rejected): the exact dispatched
 * input + relayed verdict. The prove host binds the run's KIS port (`ProveKernelSnapshotPort.onNonAuthzEvaluated`).
 */
export type BrowserExecKernelTap = (input: BrowserExecInput, verdict: KisNonAuthzVerdict) => void

/** Unit harnesses that settle a round directly keep no snapshot; the prove host always binds the run's tap. */
const UNTAPPED: BrowserExecKernelTap = () => undefined

/** `browser_exec` -> shaped host custody -> the untouched `evaluateBrowserExec` verdict, relayed. */
export function settleBrowserExecRound(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  writerPrivilegeOf: StoredWriterPrivilegeOf = UNDECLARED_WRITERS,
  onKernelEvaluated: BrowserExecKernelTap = UNTAPPED,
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
  return judgeBrowserExecNavigations(
    state,
    input,
    host,
    { probe, twin },
    writerPrivilegeOf,
    onKernelEvaluated,
  )
}

/**
 * B4 reflected inert-mint gate of a manual probe, BEFORE the kernel: a reflected-class probe (host-derived) is
 * replayed by the host with the nonce swapped for a same-length inert mint; a control that still attests (or cannot
 * run conclusively) fails closed. `null` = the gate passed or does not apply; the judge then rejects its own custody
 * gaps (unminted nonce, unattributed page, ambiguous writer) exactly as without the gate.
 */
async function reflectedInertGate(
  state: RoundState,
  input: ProofScriptInput,
  probe: BrowserAttestationRecord,
  sweep: BrowserExecRenderSweep,
): Promise<RoundExecutionResult | null> {
  const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
  const page = executingPageOf(probe)
  if (mint === undefined || page === null) return null
  const planting = plantingWriteOf(state, probe, mint)
  if (planting.kind === 'ambiguous') return null
  if (judgedVulnClassOf(state, input, probe, mint, planting.write) === XSS_STORED) return null
  const browser = sweep.kind === 'bound' ? sweep : { kind: 'unavailable' as const }
  const failed = inertControlReject(await reflectedInertControlOf(probe, mint.nonce, page, browser))
  if (failed === null) return null
  return rejectedSettlement(inferPathTemplate(input, state.exchanges), failed.code, failed.hint)
}

/** The judged pair of one round: its `probe` navigation and (optional) same-nonce clean twin. */
interface JudgedNavigations {
  readonly probe: BrowserAttestationRecord
  readonly twin: BrowserAttestationRecord | null
}

/** Shape the judged pair into the untouched `browser_exec` kernel and relay its verdict. */
function judgeBrowserExecNavigations(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  { probe, twin }: JudgedNavigations,
  writerPrivilegeOf: StoredWriterPrivilegeOf,
  onKernelEvaluated: BrowserExecKernelTap,
): RoundExecutionResult {
  const fallbackPath = inferPathTemplate(input, state.exchanges)
  const reject = (
    code: BrowserExecSettlementRejectCode,
    path = fallbackPath,
    hint = BROWSER_EXEC_HINT,
  ): RoundExecutionResult => rejectedSettlement(path, code, hint)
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
  const twinNav =
    twin === null || twinPage === null
      ? null
      : attestedNavigationOf(twin, twinPage, mint, host.credentialOf)
  // A concurrent (unsettled) armed nonce fired during the clean twin: its silence is not attributable, fail closed.
  if (twinNav !== null && quiesceBreached(twinNav))
    return reject('browser_exec_twin_quiesce_breach')

  const planting = plantingWriteOf(state, probe, mint)
  if (planting.kind === 'ambiguous') return reject('browser_exec_write_actor_ambiguous')
  const write = planting.write
  const vulnClass = judgedVulnClassOf(state, input, probe, mint, write)
  // B3: a stored clean twin issues the probe's request fingerprint (persona, origin, route template, query keys).
  const drift =
    twin === null || twinPage === null
      ? null
      : storedTwinParityDrift(probe, probePage, twin, twinPage, mint.nonce)
  if (vulnClass === XSS_STORED && drift !== null) {
    return reject('browser_exec_twin_parity_drift', fallbackPath, storedTwinParityHint(drift))
  }
  const shaped = attestedBrowserExecInput({
    runId: host.runId,
    vulnClass,
    targetOrigin: host.targetOrigin,
    custody: {
      runId: mint.runId,
      sinkNonce: mint.nonce,
      probe: attestedNavigationOf(probe, probePage, mint, host.credentialOf),
      cleanTwin: twinNav,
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
  onKernelEvaluated(kernelInput, out)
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

/**
 * The round's cross-principal render-sweep binding (C94 M1): the round's own browser (on its quiesce admission and
 * effective signal) as a guarded sweep port, the round's personas and the round clock; `unavailable` = no browser.
 */
export type BrowserExecRenderSweep =
  | {
      readonly kind: 'bound'
      readonly port: RenderSweepBrowserPort
      readonly personas: readonly string[]
      /** A persona's host credential identity (`credentialFingerprintOf`): principal distinctness rides on it. */
      readonly credentialOf: BrowserExecHost['credentialOf']
      readonly budget: RenderSweepBudget
      readonly emitCounter: (name: string) => void
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export function roundRenderSweepOf(core: ProveHostCore, state: RoundState): BrowserExecRenderSweep {
  const emitCounter = (name: string) => core.onCounter?.(name)
  const browser = core.browser
  switch (browser.kind) {
    case 'unavailable':
      return { kind: 'unavailable', reason: browser.reason }
    case 'bound': {
      const runtime = browser.forRound(roundBrowserQuiesceOf(core, state))
      const signal = effectiveRoundSignal(state.signal)
      return {
        kind: 'bound',
        port: scopedRenderSweepPort(runtime, signal, emitCounter),
        personas: roundPersonasOf(core, state).map(p => p.id),
        credentialOf: persona => credentialFingerprintOf(core, persona),
        budget: { remainingMs: () => state.clock.drainTimeoutMs() ?? null },
        emitCounter,
      }
    }
    default:
      return assertNever(browser, 'ProveBrowserBinding')
  }
}

const sweepHostOf = (
  state: RoundState,
  sweep: Extract<BrowserExecRenderSweep, { kind: 'bound' }>,
  mint: BrowserExecNonceMintRecord,
): RenderSweepHost => ({
  exchanges: state.exchanges,
  personas: sweep.personas,
  credentialOf: sweep.credentialOf,
  port: sweep.port,
  budget: sweep.budget,
  attestationNonce: mint.nonce,
  emitCounter: sweep.emitCounter,
})

/** Pre-write clean twins of a round, under the nonce they were armed with (live and die with the round). */
const prewriteTwinsByRound = new WeakMap<
  RoundState,
  { readonly nonce: string; readonly twins: PrewriteTwinSet }
>()

/** The resolved hop `prepareExchange` is about to send (handles substituted), plus the round handles it carried. */
export type RenderSweepWriteHop = Pick<
  PreProbeHop,
  'persona' | 'method' | 'resolvedUrl' | 'query' | 'resolvedHeaders' | 'resolvedBody'
> & { readonly usedHandles: ReadonlySet<string> }

/**
 * Before the round's first `browserExecNonce`-carrying non-read hop reaches the wire, capture `principal_b`'s clean
 * twins (armed with that nonce) so the settlement sweep can pair its post-write renders. A no-op on explore rounds,
 * read hops, hops carrying no sink nonce, and rounds that already captured.
 */
export async function captureRenderSweepTwinsBeforeWrite(
  state: RoundState,
  hop: RenderSweepWriteHop,
  sweepOf: () => BrowserExecRenderSweep,
): Promise<void> {
  if (state.explore || prewriteTwinsByRound.has(state)) return
  const mint = state.browserExecNonces.find(m => hop.usedHandles.has(m.handle))
  if (mint === undefined) return
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody,
  })
  if (decoded.isReadOperation) return
  const sweep = sweepOf()
  // No browser: no twin to capture (the settlement sweep is unavailable too and settles the manual path).
  if (sweep.kind === 'unavailable') return
  const twins = await capturePrewriteTwins(sweepHostOf(state, sweep, mint), hop.persona)
  if (twins !== null) prewriteTwinsByRound.set(state, { nonce: mint.nonce, twins })
}

type RenderedCandidate = Extract<RenderSweepCandidate, { kind: 'paired' | 'probe_only' }>

/**
 * The swept candidate that becomes the round's probe: an attested (callback-counting) render, paired with its
 * pre-write twin first, else a paired render (the kernel judges its missing sink witness); an unpaired silent render
 * is no probe (the round settles as the missing-probe reject).
 */
function sweptProbeCandidate(
  candidates: readonly RenderSweepCandidate[],
): RenderedCandidate | null {
  const rendered = candidates.filter(
    (c): c is RenderedCandidate => c.kind === 'paired' || c.kind === 'probe_only',
  )
  const attested = (c: RenderedCandidate) => c.probe.attestation.callbackCount > 0
  return (
    rendered.find(c => c.kind === 'paired' && attested(c)) ??
    rendered.find(attested) ??
    rendered.find(c => c.kind === 'paired') ??
    null
  )
}

/** A swept render as a host-attested navigation record (never pushed onto the round's tagged navigations). */
function sweptRecordOf(
  state: RoundState,
  render: SweptRender,
  tag: string,
): BrowserAttestationRecord {
  return Object.freeze({
    ...render.attestation,
    navigationId: `${state.session}:sweep:${tag}`,
    navigatedUrls: render.navigatedUrls,
    entry: 'visit',
    stepsCarryNonce: false,
    persona: render.persona,
    roleTag: tag,
    attestationNonce: render.attestationNonce,
    startedAtMs: render.startedAtMs,
    endedAtMs: render.endedAtMs,
    priorExchangeCount: render.priorExchangeCount,
  })
}

/** Sweep the round's read templates after its planting write; `null` = no write, no sweep, or nothing rendered. */
export async function sweptNavigationsOf(
  state: RoundState,
  sweep: Extract<BrowserExecRenderSweep, { kind: 'bound' }>,
): Promise<JudgedNavigations | null> {
  // The round's last planting write (2xx or PRG) of a minted handle; the sweep binds a PRG write's commit witness.
  const mintOf = new Map<string, (typeof state.browserExecNonces)[number]>()
  for (const m of state.browserExecNonces) {
    for (const w of findHandlePlantingWrites(state.exchanges, state.exchanges.length, m.handle)) {
      if (!mintOf.has(w.exchange.exchangeId)) mintOf.set(w.exchange.exchangeId, m)
    }
  }
  const write = state.exchanges.findLast(e => mintOf.has(e.exchangeId))
  const mint = write === undefined ? undefined : mintOf.get(write.exchangeId)
  if (write === undefined || mint === undefined) return null
  // Recorded on the ledger before settlement began: the write completed no later than now.
  const completedAtMs = Date.now()
  const prewrite = prewriteTwinsByRound.get(state)
  const result = await sweepCrossPrincipalRenders(
    sweepHostOf(state, sweep, mint),
    { exchangeId: write.exchangeId, handle: mint.handle, completedAtMs },
    prewrite !== undefined && prewrite.nonce === mint.nonce ? prewrite.twins : null,
    failedManualNavigationUrls(state.browserAttestations),
  )
  if (result.kind !== 'swept') {
    sweep.emitCounter(`coding_prove.browser_render_sweep.${result.kind}`)
    return null
  }
  const chosen = sweptProbeCandidate(result.candidates)
  if (chosen === null) return null
  sweep.emitCounter('coding_prove.browser_render_sweep.probe_supplied')
  return {
    probe: sweptRecordOf(state, chosen.probe, PROBE_TAG),
    twin: chosen.kind === 'paired' ? sweptRecordOf(state, chosen.twin, CLEAN_TWIN_TAG) : null,
  }
}

/**
 * `browser_exec` settlement with the cross-principal render sweep: a recorded manual `probe` navigation (and any
 * manual slot ambiguity) stays authoritative and settles exactly as {@link settleBrowserExecRound}. With no manual
 * probe, an executing auto-armed `user.newPage()` lease supplies it (`liveWitnessNavigationsOf`); else the host sweeps the round's read templates as `principal_b` after the planting write and supplies the swept
 * render (with its pre-write twin when paired) as the judged probe; nothing swept settles as the missing-probe reject.
 * A manual reflected probe first passes the host's B4 inert-mint control ({@link reflectedInertGate}) on the same
 * round browser; {@link settleBrowserExecRound} alone judges recorded navigations only and runs no browser.
 */
export async function settleBrowserExecRoundWithRenderSweep(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  sweep: BrowserExecRenderSweep,
  writerPrivilegeOf: StoredWriterPrivilegeOf,
  onKernelEvaluated: BrowserExecKernelTap,
): Promise<RoundExecutionResult> {
  const manual = () =>
    settleBrowserExecRound(state, input, host, writerPrivilegeOf, onKernelEvaluated)
  const probe = navigationTagged(state, PROBE_TAG)
  const twinSlot = navigationTagged(state, CLEAN_TWIN_TAG)
  if (probe !== null && probe !== 'ambiguous' && twinSlot !== 'ambiguous') {
    return (await reflectedInertGate(state, input, probe, sweep)) ?? manual()
  }
  if (probe !== null || twinSlot === 'ambiguous') return manual()
  const judge = (pair: JudgedNavigations) =>
    judgeBrowserExecNavigations(state, input, host, pair, writerPrivilegeOf, onKernelEvaluated)
  const emitCounter = (name: string) => sweep.kind === 'bound' && sweep.emitCounter(name)
  const live = await liveWitnessNavigationsOf(state, {
    prewrite: prewriteTwinsByRound.get(state) ?? null,
    credentialOf: host.credentialOf,
    emitCounter,
  })
  if (live.kind === 'tainted') {
    const path = inferPathTemplate(input, state.exchanges)
    return rejectedSettlement(path, 'browser_exec_live_witness_self_tainted', live.hint)
  }
  if (live.kind === 'witnessed') {
    const twin = live.twin === null ? null : sweptRecordOf(state, live.twin, CLEAN_TWIN_TAG)
    return judge({ probe: live.probe, twin })
  }
  if (sweep.kind === 'unavailable') return manual()
  const swept = await sweptNavigationsOf(state, sweep)
  return swept === null ? manual() : judge(swept)
}

/** The prove host's attested browser-execution settlement (no manual probe navigation: the render sweep supplies one). */
export function settleHostBrowserExecRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const credentialOf = (persona: string) => credentialFingerprintOf(core, persona)
  const host = { runId: core.runId, targetOrigin: core.targetOrigin, credentialOf }
  // Stored writer privilege: declared tier, `anon` only when the write's broker wire record carries no credential.
  const wireOf = (id: string) =>
    evidenceFactLog(core.evidence)?.getExchange(id)?.wireCredentialProvenance
  const writerPrivilegeOf = (writer: string, exchangeId: string) =>
    storedWriterPrivilegeOf([...core.personaMap.values()], writer, wireOf(exchangeId) ?? null)
  const tap = nonAuthzKernelTap(core)
  return settleBrowserExecRoundWithRenderSweep(
    state,
    { ...input, oracle: input.oracle.trim().toLowerCase() },
    host,
    roundRenderSweepOf(core, state),
    writerPrivilegeOf,
    (i, v) => tap({ family: 'browser_exec', input: i }, v),
  )
}
