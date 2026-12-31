/**
 * Prove-host `browser_exec` round sealing (`layer: verify`) for `xss_stored` / `xss_reflected` / `xss_dom`: the host
 * preparation half (`preparations/browser-exec.ts`); `projector/builders/browser-exec.ts` settles what it seals.
 *
 * The host mints a per-round sink nonce (`mintBrowserExecNonce`: its handle substitutes into `kovo.http` sends like
 * every other mint) that the script plants in its variant input and arms a `kovo.browser.visit` / `session` attestation
 * with. Each armed navigation is recorded as a host-attested C-8 snapshot (`recordBrowserAttestation`), and
 * `sealBrowserExecRound` arms the `role: 'probe'` navigation plus its `role: 'control'` clean twin (same page,
 * no variant input, same nonce armed) as a causal `browser_exec` request (`prove-causal-browser-exec-producer.ts`) on
 * the round's sealed ledger, which `kernel.evaluateCausalProof` settles.
 *
 * Host custody fails closed BEFORE the kernel only when the evidence cannot be shaped at all: no host-minted nonce,
 * a probe armed with a nonce the host never minted (forged), or a clean twin armed with another nonce. Stored XSS
 * names the planting write host-side: the accepted (2xx) non-read exchange whose request carried the minted nonce
 * handle and that completed before the probe navigation started. The sealed write and document loads carry each
 * actor's broker wire-auth custody, so a render under the writer's own principal reaches the kernel's
 * `frame_is_writer_self_render`. The script's return value is never consulted. The request's `mint.mintedByHost` is the
 * host mint-ledger attestation (never script-supplied), and its class is host-derived (`judgedVulnClassOf`): a
 * script-supplied class never skips stored writer / viewer separation.
 */
import { randomBytes } from 'node:crypto'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  browserExecVulnClassOf,
  buildBrowserExecCausalRequest,
  cleanTwinFiredGapOf,
  hostBrowserExecCausalPort,
  quiesceBreached,
  sealedDocumentLoadOf,
  type BrowserExecCausalPort,
  type CausalAttestedNavigation,
  type SealedBrowserExecRound,
} from './prove-causal-browser-exec-producer.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser.ts'
import type { BrowserWriterPrivilege } from '../../kernel/causal/adapters/browser-exec-parity.ts'
import type { ProveBrowserCustody, ProveBrowserNavigation } from './prove-browser.ts'
import { projectBrowserTrace } from './prove-browser-composite-bridge.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'
import { assertPasswordCanaryOnFork, mintHandle } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { assertNever } from '../../run-status.ts'
import { BINDING_NOT_INVOKED } from '../leads/reject-lattice.ts'
import { extractHandles, replaceHandlesRaw, substituteUrlHandles } from './prove-sandbox-api.ts'
import {
  inferPathTemplate,
  type BrowserAttestationRecord,
  navigatedUrlsOf,
  type BrowserExecNonceMintRecord,
  type RoundState,
  scrubMintedSecretsFromBody,
} from './prove-round-state.ts'
import { recordNonceRelease, type NonceRecipient } from './prove-handle-subst.ts'
import { findHandlePlantingWrites } from './prove-browser-planting-write.ts'
import {
  carriesNonceOf,
  judgedVulnClassOf,
  nonceEgressHint,
  plantingWriteOf,
  storedNonceEgressOf,
  XSS_STORED,
} from './prove-browser-exec-judged-class.ts'
import { storedPrewriteTwinBlockerOf } from './prove-browser-exec-twin-blocker.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { personaPrivilegeLookup, storedWriterPrivilegeOf } from './prove-persona-privilege.ts'
import {
  buildCrossSiteMessageDelivery,
  sealCrossSiteMessageDelivery,
} from './prove-browser-exec-message-delivery.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import { roundBrowserOf } from './prove-round-browser.ts'
import { openLivePageWriteSeal } from './prove-live-page-write-seal.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { phaseRemainingMs } from './prove-settlement-clock.ts'
import {
  capturePrewriteTwins,
  type TwinCaptureKind,
  failedManualNavigationUrls,
  scopedRenderSweepPort,
  sweepCrossPrincipalRenders,
  type PrewriteTwinSet,
  type RenderSweepBrowserPort,
  type RenderSweepBudget,
  type RenderSweepCandidate,
  type RenderSweepHost,
} from './prove-browser-render-sweep.ts'
import { silentCandidateOf, unreadTracedPagesOf } from './prove-run-render-targets.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import {
  type LiveJudged,
  liveWitnessNavigationsOf,
  recordLiveNavigations,
  unarmedPagesHint,
} from './prove-browser-exec-live-witness.ts'
import {
  kernelReasonFacts,
  probeNonceReflectionOf,
  recordNavigationSubresources,
  withUnreadPages,
} from './prove-browser-exec-reason-facts.ts'
import { reflectedInertGate } from './prove-browser-exec-reflected-gate.ts'
import type { BrowserExecSettlementRejectCode } from '../leads/reject-codes/browser.ts'
import {
  CLEAN_TWIN_TAG,
  executingPageOf,
  manualOrPrewriteTwin,
  observedLiveRecordOf,
  pageOf,
  prewriteTwinForProbe,
  prewriteTwinOfControl,
  probeHydrationUnsettledHint,
  samePage,
  sameWireDocument,
  silenceUnobserved,
  storedTwinParityDrift,
  storedTwinParityHint,
  sweptRecordOf,
  twinHydrationUnsettledHint,
  unarmedBrowserExecHint,
  type InertControlReject,
  type Page,
  type RoundPrewriteTwins,
} from './prove-browser-exec-twin-controls.ts'

/** Role tag of the judged navigation, beside `CLEAN_TWIN_TAG` (the documented `kovo.http` role vocabulary). */
const PROBE_TAG = 'probe'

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
  openWriteSeal: ProveBrowserCustody['openWriteSeal'],
): ProveBrowserCustody {
  // A page may send what it holds in any encoding, so a password only a fork may take is judged before the page has it.
  // A page never changes universe, and a round that has not dialed its fork yet may still end up on the live target.
  const admitRelease = (text: string): void =>
    assertPasswordCanaryOnFork(
      state,
      new Set(extractHandles(text, state.mints)),
      activeDialOf(state.fork),
    )
  const released = (
    resolved: string,
    recipient: NonceRecipient,
    via: 'page_url' | 'page_value',
  ): string => {
    const plane = recipient.kind === 'cross_site_page' ? 'cross_site' : via
    recordNonceRelease(state, [resolved], recipient, plane, traces.emitCounter)
    return resolved
  }
  return Object.freeze({
    openWriteSeal,
    resolveUrl: (href: string, recipient: NonceRecipient) => {
      admitRelease(href)
      const url = new URL(substituteUrlHandles(href, targetOrigin, state.mints))
      // The fragment feeds client-side DOM sinks; the URL setter percent-encodes any unsafe plaintext byte.
      url.hash = replaceHandlesRaw(url.hash, state.mints)
      return released(url.href, recipient, 'page_url')
    },
    resolveText: (text: string, recipient: NonceRecipient) => {
      admitRelease(text)
      return released(replaceHandlesRaw(text, state.mints), recipient, 'page_value')
    },
    resolveMatcher: (text: string) => ({ hostMatcher: replaceHandlesRaw(text, state.mints) }),
    releaseReplay: (planes: readonly string[], recipient: NonceRecipient) =>
      void recordNonceRelease(state, planes, recipient, 'page_replay', traces.emitCounter),
    exchangeCount: () => state.exchanges.length,
    remainingRoundMs: () =>
      phaseRemainingMs(state.clock, effectiveRoundSignal(state.signal)) ?? null,
    recordNavigation: ({ subresources, ...nav }: ProveBrowserNavigation) => {
      const rec = recordBrowserAttestation(state, nav)
      if (subresources !== null) recordNavigationSubresources(rec, subresources)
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
 * The receipt's attribution target: the executing page's concrete path (the last URL the navigation drove on that
 * page; the query / fragment a reflected variant input rides in is dropped), never an HTTP hop of the round.
 */
function executingPageReceiptOf(rec: BrowserAttestationRecord, page: Page) {
  const url = navigatedUrlsOf(rec).findLast(u => samePage(pageOf(u), page))
  const path = url !== undefined && URL.canParse(url) ? new URL(url).pathname : page.pathTemplate
  return { navigationId: rec.navigationId, origin: page.origin, path }
}

/**
 * Sink custody of one recorded attestation on its sealed WireTap document load (the last hop's sealed exchange id; an
 * unrecorded load carries none, never fabricated). Only a verified callback with the armed nonce AND its host-observed
 * source-frame provenance is a witness (the frame origin is never inferred from the page URL).
 */
function attestedNavigationOf(
  rec: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
): CausalAttestedNavigation {
  const cb = rec.callback
  return {
    navigationId: rec.navigationId,
    startedAtMs: rec.startedAtMs,
    endedAtMs: rec.endedAtMs,
    bindingInstalled: rec.binding.kind === 'attached',
    carriesNonce: carriesNonceOf(rec, mint),
    committedUrls: rec.committedUrls,
    attestation: {
      binding: rec.binding,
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
    frameLoad: sealedDocumentLoadOf(rec),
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

/**
 * Host facts of a `browser_exec` round: `credentialOf` = the persona's host credential identity, `causal` = the
 * round's sealed ledger (`hostBrowserExecCausalPort` on the prove host), `emitCounter` = the run's counters.
 */
export interface BrowserExecHost {
  readonly credentialOf: (persona: string) => string | null
  readonly causal: BrowserExecCausalPort
  readonly emitCounter: (name: string) => void
}

/**
 * Host-declared privilege of a planting write's actor: `storedWriterPrivilegeOf` over the configured personas and the
 * write exchange's broker wire-credential record (`anon` only for a wire-attested credential-free write).
 */
export type StoredWriterPrivilegeOf = (writer: string, exchangeId: string) => BrowserWriterPrivilege

/** No writer custody: every writer is `undeclared`, so the kernel rejects stored XSS fail-closed. */
const UNDECLARED_WRITERS: StoredWriterPrivilegeOf = () => 'undeclared'

/** The round settled before any kernel call: its host reject code (`hint`: raw host facts, empty when it has none). */
const settledReject = (
  path: string | undefined,
  // Closed union: a pre-kernel reject code not registered in `reject-codes/browser.ts` is a compile error.
  code: BrowserExecSettlementRejectCode,
  hint = '',
): SealedBrowserExecRound => ({ kind: 'settled', result: rejectedSettlement(path, code, hint) })

/** `browser_exec` -> host custody -> the causal `browser_exec` request of the recorded navigations alone. */
export function sealBrowserExecRound(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  writerPrivilegeOf: StoredWriterPrivilegeOf = UNDECLARED_WRITERS,
): SealedBrowserExecRound {
  const reject = (code: BrowserExecSettlementRejectCode) =>
    settledReject(inferPathTemplate(input, state), code)
  const probe = navigationTagged(state, PROBE_TAG)
  const twin = navigationTagged(state, CLEAN_TWIN_TAG)
  if (probe === 'ambiguous' || twin === 'ambiguous') return reject('browser_exec_ambiguous_role')
  if (probe === null) return reject('browser_exec_missing_probe_navigation')
  return sealBrowserExecNavigations(state, input, host, { probe, twin }, writerPrivilegeOf)
}

/** The judged pair of one round: its `probe` navigation and (optional) same-nonce clean twin. */
interface JudgedNavigations {
  readonly probe: BrowserAttestationRecord
  readonly twin: BrowserAttestationRecord | null
  /** The sweep's other silent renders (hint facts only: a page it did not judge is still named). */
  readonly alsoRendered?: readonly BrowserAttestationRecord[]
  /** The sweep's `RenderSweepResult.unread` (absent: no sweep supplied the pair). */
  readonly unread?: readonly string[]
}

/** Arm the judged pair as a causal `browser_exec` request on the round's sealed ledger. */
function sealBrowserExecNavigations(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  { probe, twin, alsoRendered = [] }: JudgedNavigations,
  writerPrivilegeOf: StoredWriterPrivilegeOf,
): SealedBrowserExecRound {
  const fallbackPath = inferPathTemplate(input, state)
  const reject = (code: BrowserExecSettlementRejectCode, path = fallbackPath, hint = '') =>
    settledReject(path, code, hint)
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
  // Never refute (probe) or confirm (clean twin) on a silence the host never observed settle: fail closed.
  if (silenceUnobserved(probe)) {
    const hint = probeHydrationUnsettledHint(probe)
    return reject('browser_exec_probe_hydration_unsettled', fallbackPath, hint)
  }
  const probePage = executingPageOf(probe)
  if (probePage === null || (twin !== null && executingPageOf(twin) === null))
    return reject('browser_exec_executing_page_unattributed')
  const twinNav = twin === null ? null : attestedNavigationOf(twin, mint)
  // A concurrent (unsettled) armed nonce fired during the clean twin: its silence is not attributable, fail closed.
  if (twinNav !== null && quiesceBreached(twinNav))
    return reject('browser_exec_twin_quiesce_breach')

  const planting = plantingWriteOf(state, probe, mint)
  if (planting.kind === 'ambiguous') return reject('browser_exec_write_actor_ambiguous')
  const write = planting.write
  const egress =
    write === undefined ? null : storedNonceEgressOf(state, probe, mint, write, host.credentialOf)
  if (egress?.kind === 'sealed' && egress.releases.length > 0)
    host.emitCounter('coding_prove.browser_exec.egress_sealed')
  if (egress?.kind === 'unsealed') {
    host.emitCounter(`coding_prove.browser_exec.egress_unsealed.${egress.reason}`)
    const hint = nonceEgressHint(egress.reason)
    return reject('browser_exec_write_actor_ambiguous', fallbackPath, hint)
  }
  const vulnClass = judgedVulnClassOf(state, input, probe, mint, write)
  // B3: a stored clean twin issues the probe's request fingerprint (persona, origin, route template, query keys).
  const drift = twin === null ? null : storedTwinParityDrift(probe, twin, mint.nonce)
  if (vulnClass === XSS_STORED && drift !== null) {
    const hint = storedTwinParityHint(drift)
    const result = rejectedSettlement(fallbackPath, 'browser_exec_twin_parity_drift', hint)
    return { kind: 'settled', result: withRejectFacts(result, drift) }
  }
  // Read only to word a reject's hint: a confirming round never computes it.
  const blockerOf = () => storedPrewriteTwinBlockerOf(state, { probe, twin }, write)
  // After the drift reject, which names the script's own mistake: both fail closed.
  if (twin !== null && silenceUnobserved(twin)) {
    const storedWrite = vulnClass === XSS_STORED
    const hint = twinHydrationUnsettledHint(twin, { probe, blocker: blockerOf(), storedWrite })
    return reject('browser_exec_twin_hydration_unsettled', fallbackPath, hint)
  }
  const settled = browserExecVulnClassOf(vulnClass)
  if (settled === null) return reject('browser_exec_unsupported_class')
  const probeNav = attestedNavigationOf(probe, mint)
  // Host mint-ledger attestation: `mint` is this round's own `state.browserExecNonces` record (a script-made or forged
  // nonce failed closed above), the sole fact under which the kernel admits a compact (>= 72-bit) nonce.
  const round = {
    vulnClass: settled,
    nonce: mint.nonce,
    probe: probeNav,
    twin: twinNav,
    write:
      write === undefined
        ? null
        : {
            exchangeId: write.exchangeId,
            writer: writerPrivilegeOf(write.actorPersona, write.exchangeId),
          },
    ledger: host.causal.ledgerOf(state, twin === null ? [probe] : [probe, twin]),
  }
  const arming = buildBrowserExecCausalRequest(round)
  const path = probePage.pathTemplate
  if (arming.kind === 'unarmed') {
    const hint = unarmedBrowserExecHint(arming.reason, settled, { probe, blocker: blockerOf() })
    return reject(`browser_exec_${arming.reason}`, path, hint)
  }
  const receipt = {
    vulnClass,
    navigationIds: [probe.navigationId, ...(twin ? [twin.navigationId] : [])],
    executingPage: executingPageReceiptOf(probe, probePage),
    exchangeIds: write ? [write.exchangeId] : [],
  }
  // The kernel verdict is relayed verbatim; raw host facts ride after a rejection's kernel reason.
  const reasonFacts = (reason: string) =>
    kernelReasonFacts(
      reason,
      probe,
      () => ({
        exchanges: host.causal.ledgerOf(state, [probe, ...alsoRendered]),
        alsoRendered,
        scrub: text => scrubMintedSecretsFromBody(text, state),
      }),
      () => round.ledger.find(r => r.exchangeId === twinNav?.frameLoad),
    )
  const twinFired = cleanTwinFiredGapOf(round)
  const nonceReflection = probeNonceReflectionOf(probe)
  const { request } = arming
  return { kind: 'armed', request, path, receipt, reasonFacts, twinFired, nonceReflection }
}

/**
 * The round's cross-principal render-sweep binding (C94 M1): the round's own browser (on its quiesce admission and
 * effective signal) as a guarded sweep port, the round's personas and the round clock; `unavailable` = no browser.
 */
export type BrowserExecRenderSweep =
  | {
      readonly kind: 'bound'
      readonly port: RenderSweepBrowserPort
      readonly log: RenderSweepHost['log']
      readonly personas: readonly string[]
      /** A persona's host credential identity (`credentialFingerprintOf`): principal distinctness rides on it. */
      readonly credentialOf: BrowserExecHost['credentialOf']
      readonly declaredPrivilegeOf: RenderSweepHost['declaredPrivilegeOf']
      readonly budget: RenderSweepBudget
      /** The round's live-write seal for one page the settlement itself opens (the reflected inert control). */
      readonly openWriteSeal: ProveBrowserCustody['openWriteSeal']
      readonly emitCounter: (name: string) => void
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The round's personas, then the credential-free visitor (last: a signed-in viewer's page is judged first). */
const sweepRosterOf = (personas: readonly string[]): readonly string[] => [
  ...personas.filter(p => canonicalPersonaId(p) !== ANONYMOUS_PERSONA),
  ANONYMOUS_PERSONA,
]

export function roundRenderSweepOf(core: ProveHostCore, state: RoundState): BrowserExecRenderSweep {
  const emitCounter = (name: string) => core.onCounter?.(name)
  const browser = roundBrowserOf(core, state)
  switch (browser.kind) {
    case 'unavailable':
      return { kind: 'unavailable', reason: browser.reason }
    case 'bound': {
      const signal = effectiveRoundSignal(state.signal)
      return {
        kind: 'bound',
        port: scopedRenderSweepPort(browser.port, signal, emitCounter),
        log: evidenceFactLog(core.evidence),
        personas: sweepRosterOf(roundPersonasOf(core, state).map(p => p.id)),
        credentialOf: persona => credentialFingerprintOf(core, persona),
        declaredPrivilegeOf: personaPrivilegeLookup([...core.personaMap.values()]),
        budget: { remainingMs: () => phaseRemainingMs(state.clock, signal) ?? null },
        openWriteSeal: () => openLivePageWriteSeal(core, state),
        emitCounter,
      }
    }
    default:
      return assertNever(browser, 'RoundBrowser')
  }
}

const sweepHostOf = (
  state: RoundState,
  sweep: Extract<BrowserExecRenderSweep, { kind: 'bound' }>,
  mint: BrowserExecNonceMintRecord,
): RenderSweepHost => ({
  ...sweep,
  exchanges: state.exchanges,
  attestationNonce: mint.nonce,
})

/** A round's one pre-write capture: still rendering (`done` never rejects), or its twins. */
type PrewriteCapture =
  | { readonly kind: 'capturing'; readonly done: Promise<void> }
  | { readonly kind: 'captured'; readonly prewrite: RoundPrewriteTwins }

/** Pre-write clean twins of a round, under the nonce they were armed with (live and die with the round). */
const prewriteTwinsByRound = new WeakMap<RoundState, PrewriteCapture>()

const prewriteTwinsOf = (state: RoundState): RoundPrewriteTwins | null => {
  const capture = prewriteTwinsByRound.get(state)
  return capture?.kind === 'captured' ? capture.prewrite : null
}

/** The resolved hop `prepareExchange` is about to send (handles substituted), plus the round handles it carried. */
export type RenderSweepWriteHop = Pick<
  PreProbeHop,
  | 'persona'
  | 'method'
  | 'resolvedUrl'
  | 'query'
  | 'resolvedHeaders'
  | 'resolvedBody'
  | 'usedHandles'
>

/**
 * `budget` as it stands now, spent by elapsed time alone. The round clock stops while another hop of the script is on the
 * wire (`holdForHttpWait`), so on that clock each hung twin page could take the whole budget again before the write leaves.
 */
function wallBoundedBudget(budget: RenderSweepBudget, runtime: HostRuntime): RenderSweepBudget {
  const startedAt = runtime.monotonicNow()
  const startedWithMs = budget.remainingMs()
  return {
    remainingMs: () => {
      const left = budget.remainingMs()
      if (left === null || startedWithMs === null) return null
      return Math.min(left, startedWithMs - (runtime.monotonicNow() - startedAt))
    },
  }
}

/**
 * Before the round's first `browserExecNonce`-carrying non-read hop reaches the wire, capture `principal_b`'s clean
 * twins (armed with that nonce) so the settlement sweep can pair its post-write renders. A no-op on explore rounds,
 * read hops, hops carrying no sink nonce, and rounds that already captured. A planting hop sent while another one's
 * capture still renders waits for it, so no plant of the round reaches the wire under a twin.
 */
export function captureRenderSweepTwinsBeforeWrite(
  state: RoundState,
  hop: RenderSweepWriteHop,
  sweepOf: () => BrowserExecRenderSweep,
): Promise<void> {
  return captureTwinsBeforeWrite(state, hop, sweepOf, 'script_hop')
}

/** {@link captureRenderSweepTwinsBeforeWrite} for a page's own write, held under a `sweepOf` budget of the capture's own. */
export function captureTwinsBeforePausedPageWrite(
  state: RoundState,
  hop: RenderSweepWriteHop,
  sweepOf: () => BrowserExecRenderSweep,
): Promise<void> {
  return captureTwinsBeforeWrite(state, hop, sweepOf, 'paused_page_write')
}

async function captureTwinsBeforeWrite(
  state: RoundState,
  hop: RenderSweepWriteHop,
  sweepOf: () => BrowserExecRenderSweep,
  kind: TwinCaptureKind,
): Promise<void> {
  if (state.explore) return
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
  let held = prewriteTwinsByRound.get(state)
  while (held !== undefined) {
    if (held.kind === 'captured') return
    await held.done
    held = prewriteTwinsByRound.get(state)
  }
  const sweep = sweepOf()
  // No browser: no twin to capture (the settlement sweep is unavailable too and settles the manual path).
  if (sweep.kind === 'unavailable') return
  const settled = Promise.withResolvers<void>()
  prewriteTwinsByRound.set(state, { kind: 'capturing', done: settled.promise })
  let twins: PrewriteTwinSet | null = null
  try {
    const budget = wallBoundedBudget(sweep.budget, state.clock.runtime)
    const host = sweepHostOf(state, { ...sweep, budget }, mint)
    twins = await capturePrewriteTwins(host, hop.persona, decoded.operationKey, kind)
  } finally {
    if (twins === null) prewriteTwinsByRound.delete(state)
    else
      prewriteTwinsByRound.set(state, { kind: 'captured', prewrite: { nonce: mint.nonce, twins } })
    settled.resolve()
  }
}

/**
 * Record the live pages of a round that declared a `kovo.chain()` for its browser pivot (`chainBrowserPivotOf`). Runs once
 * the single-hop settlement ended: that one selects its own live witness, behind the self-taint gate a recorded `probe`
 * navigation would skip.
 */
export async function recordChainNavigations(
  state: RoundState,
  custody: Pick<ProveBrowserCustody, 'recordNavigation'>,
  emitCounter: (name: string) => void,
): Promise<void> {
  if (state.chain.kind !== 'declared') return
  const prewrite = prewriteTwinsOf(state)
  await recordLiveNavigations(state, {
    recordNavigation: custody.recordNavigation,
    settledTwinOf: control => prewriteTwinOfControl(state, control, prewrite),
    emitCounter,
  })
}

type RenderedCandidate = Extract<RenderSweepCandidate, { kind: 'paired' | 'probe_only' }>

/** The round's probe: an attested render (paired with its pre-write twin first), else the most telling paired silent one. */
function sweptProbeCandidate(all: readonly RenderSweepCandidate[]): RenderedCandidate | null {
  const rendered = all.filter(c => c.kind === 'paired' || c.kind === 'probe_only')
  const paired = rendered.filter(c => c.kind === 'paired')
  const attested = (c: RenderedCandidate) => c.probe.attestation.callbackCount > 0
  return paired.find(attested) ?? rendered.find(attested) ?? silentCandidateOf(paired)
}

/** Sweep the run's pages after the round's planting write; `null` = no write, no sweep, or nothing rendered. */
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
  const prewrite = prewriteTwinsOf(state)
  const result = await sweepCrossPrincipalRenders(
    sweepHostOf(state, sweep, mint),
    { exchangeId: write.exchangeId, handle: mint.handle, completedAtMs },
    prewrite !== null && prewrite.nonce === mint.nonce ? prewrite.twins : null,
    failedManualNavigationUrls(state.browserAttestations),
  )
  if (result.kind !== 'swept') {
    sweep.emitCounter(`coding_prove.browser_render_sweep.${result.kind}`)
    return null
  }
  for (const c of result.candidates) {
    if (c.kind === 'not_visited')
      sweep.emitCounter('coding_prove.browser_render_sweep.page_unreached')
    if (c.kind !== 'inconclusive' || c.reason !== 'final_url_mismatch' || c.drift === null) continue
    sweep.emitCounter(`coding_prove.browser_render_sweep.twin_parity_drift.${c.drift.dimension}`)
  }
  const chosen = sweptProbeCandidate(result.candidates)
  if (chosen === null) return null
  sweep.emitCounter('coding_prove.browser_render_sweep.probe_supplied')
  return {
    probe: sweptRecordOf(state, chosen.probe, PROBE_TAG),
    twin: chosen.kind === 'paired' ? sweptRecordOf(state, chosen.twin, CLEAN_TWIN_TAG) : null,
    alsoRendered: result.candidates.flatMap(c =>
      c !== chosen && (c.kind === 'paired' || c.kind === 'probe_only')
        ? [sweptRecordOf(state, c.probe, PROBE_TAG)]
        : [],
    ),
    unread: result.unread,
  }
}

/**
 * `browser_exec` sealing with the cross-principal render sweep: a recorded manual `probe` navigation (and any
 * manual slot ambiguity) stays authoritative and seals as {@link sealBrowserExecRound}, paired with the host's
 * pre-write twin when the script recorded no `control` visit, or only a silent one at parity drift
 * (`manualOrPrewriteTwin`). With no manual probe, an
 * executing auto-armed `user.newPage()` lease supplies it (`liveWitnessNavigationsOf`; one sent to a nonce-carrying URL
 * passes the same inert-mint control as a manual reflected probe, and a silent page of that pair is judged on the host's
 * own settled visit of its URL, `observedLiveRecordOf`); else the host sweeps the
 * round's read templates as `principal_b` after the planting write and supplies the swept render as the judged probe
 * (with its pre-write twin, else the `control` visit); nothing swept settles as the missing-probe reject.
 * A manual reflected probe first passes the host's B4 inert-mint control ({@link reflectedInertGate}) on the same
 * round browser, whose uncalled page is the clean twin of a round that tagged none; {@link sealBrowserExecRound} alone reads recorded navigations only and runs no browser.
 */
export async function sealBrowserExecRoundWithRenderSweep(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  sweep: BrowserExecRenderSweep,
  writerPrivilegeOf: StoredWriterPrivilegeOf,
): Promise<SealedBrowserExecRound> {
  const manual = () => sealBrowserExecRound(state, input, host, writerPrivilegeOf)
  const probe = navigationTagged(state, PROBE_TAG)
  const twinSlot = navigationTagged(state, CLEAN_TWIN_TAG)
  if (probe === 'ambiguous' || twinSlot === 'ambiguous') return manual()
  const seal = (pair: JudgedNavigations) =>
    withUnreadPages(
      sealBrowserExecNavigations(state, input, host, pair, writerPrivilegeOf),
      () => pair.unread ?? unreadTracedPagesOf(state, pair.probe, sweep),
      text => scrubMintedSecretsFromBody(text, state),
    )
  const prewrite = prewriteTwinsOf(state)
  const controlBrowser = sweep.kind === 'bound' ? sweep : { kind: 'unavailable' as const }
  const rejectedGate = ({ code, hint }: InertControlReject) =>
    settledReject(inferPathTemplate(input, state), code, hint)
  if (probe !== null) {
    const gate = await reflectedInertGate(state, input, probe, controlBrowser)
    if (gate.kind === 'failed') return rejectedGate(gate.reject)
    const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
    const prewriteTwin = prewriteTwinForProbe(state, probe, mint, prewrite)
    const twin = manualOrPrewriteTwin(probe, twinSlot, prewriteTwin) ?? gate.inertTwin
    return seal({ probe, twin })
  }
  const emitCounter = (name: string) => sweep.kind === 'bound' && sweep.emitCounter(name)
  let selected = await liveWitnessNavigationsOf(state, {
    prewrite,
    credentialOf: host.credentialOf,
    unplantedClassOf: (p, mint) => judgedVulnClassOf(state, input, p, mint, undefined),
    emitCounter,
  })
  if (selected.kind === 'reflected') {
    const judged = await observedLiveRecordOf(state, selected.probe, PROBE_TAG, controlBrowser)
    if (judged.callbackCount > 0 || selected.executedElsewhere === null) {
      // Only an execution can confirm, so only one needs the inert control; a settled silence is the kernel's to refute.
      const gate =
        judged.callbackCount > 0
          ? await reflectedInertGate(state, input, judged, controlBrowser)
          : null
      if (gate?.kind === 'failed') return rejectedGate(gate.reject)
      const page =
        selected.twin &&
        (await observedLiveRecordOf(state, selected.twin, CLEAN_TWIN_TAG, controlBrowser))
      // A control page that called the binding always holds the slot; a silent one never hides a recorded `control` visit.
      const called = page !== null && (page.callbackCount > 0 || page.rejectedAttempts > 0)
      const tagged = called ? page : manualOrPrewriteTwin(judged, twinSlot, page)
      return seal({ probe: judged, twin: tagged ?? gate?.inertTwin ?? null })
    }
    selected = selected.executedElsewhere
  }
  const live = selected
  if (live.kind === 'tainted') {
    const path = inferPathTemplate(input, state)
    return settledReject(path, 'browser_exec_live_witness_self_tainted', live.hint)
  }
  // The `control` arm's own page of the probe's nonce. One that `calledBinding` always holds the clean-twin slot; a silent
  // one never displaces host evidence nor confirms (`silenceUnobserved`): alone, it names why no clean twin counts.
  const atParity = (judged: BrowserAttestationRecord, c: BrowserAttestationRecord) =>
    storedTwinParityDrift(judged, c, judged.attestationNonce) === null
  const calledBinding = (judged: BrowserAttestationRecord, c: BrowserAttestationRecord) =>
    c.callbackCount > 0 || (c.rejectedAttempts > 0 && atParity(judged, c))
  const controlPageOf = (judged: BrowserAttestationRecord) => {
    const pages = live.controlPages.filter(c => c.attestationNonce === judged.attestationNonce)
    return (
      pages.find(c => calledBinding(judged, c)) ??
      pages.find(c => atParity(judged, c)) ??
      pages[0] ??
      null
    )
  }
  const sealLive = ({ probe: judged, twin: hostTwin }: LiveJudged) => {
    const page = controlPageOf(judged)
    if (page !== null && calledBinding(judged, page)) return seal({ probe: judged, twin: page })
    // The host twin of the probe's own document holds the slot; a same-template stand-in yields to the script's
    // recorded `control` visit (never discarding a fired one), held to every clean-twin gate.
    const ownDocument = hostTwin !== null && sameWireDocument(judged, hostTwin)
    const twin = ownDocument ? hostTwin : manualOrPrewriteTwin(judged, twinSlot, hostTwin)
    return seal({ probe: judged, twin: twin ?? page })
  }
  if (live.kind === 'witnessed') return sealLive(live)
  // Nothing executed on a live page and the sweep rendered nothing: the `probe` arm's own silent page settles
  // the round as never observed settled, never as a refutation.
  // With no page to judge at all, the missing probe names each page the host could not arm, and why.
  const unswept = () =>
    live.silent !== null
      ? sealLive(live.silent)
      : settledReject(
          inferPathTemplate(input, state),
          'browser_exec_missing_probe_navigation',
          unarmedPagesHint(live.unarmed),
        )
  if (sweep.kind === 'unavailable') return unswept()
  const swept = await sweptNavigationsOf(state, sweep)
  if (swept === null) return unswept()
  const page = controlPageOf(swept.probe)
  const fired = page !== null && calledBinding(swept.probe, page)
  const sealed = seal({ ...swept, twin: fired ? page : (swept.twin ?? twinSlot ?? page) })
  if (sealed.kind !== 'armed' || live.unarmed.length === 0) return sealed
  // A sweep that heard nothing never hides the script's own page the host could not arm.
  const reasonFacts = (reason: string): string | null => {
    const facts = sealed.reasonFacts(reason)
    if (reason !== BINDING_NOT_INVOKED) return facts
    return [...(facts === null ? [] : [facts]), unarmedPagesHint(live.unarmed)].join('; ')
  }
  return { ...sealed, reasonFacts }
}

/** The prove host's sealed browser-execution round (no manual probe navigation: the render sweep supplies one). */
export async function sealHostBrowserExecRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<SealedBrowserExecRound> {
  const credentialOf = (persona: string) => credentialFingerprintOf(core, persona)
  const emitCounter = (name: string) => core.onCounter?.(name)
  const host = { credentialOf, causal: hostBrowserExecCausalPort(core), emitCounter }
  // DJ-CBR-1a: an armed Mode-2 page that executed is a cross-origin message delivery, judged before navigations.
  const delivery = await buildCrossSiteMessageDelivery(state, host.causal)
  const message = sealCrossSiteMessageDelivery(delivery, state, input)
  if (message !== null) return message
  // Stored writer privilege: declared tier, `anon` only when the write's broker wire record carries no credential.
  const wireOf = (id: string) =>
    evidenceFactLog(core.evidence)?.getExchange(id)?.wireCredentialProvenance
  const writerPrivilegeOf = (writer: string, exchangeId: string) =>
    storedWriterPrivilegeOf([...core.personaMap.values()], writer, wireOf(exchangeId) ?? null)
  return sealBrowserExecRoundWithRenderSweep(
    state,
    { ...input, oracle: input.oracle.trim().toLowerCase() },
    host,
    roundRenderSweepOf(core, state),
    writerPrivilegeOf,
  )
}
