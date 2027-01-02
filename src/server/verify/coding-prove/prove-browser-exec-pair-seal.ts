/**
 * Sealing one judged pair of a `browser_exec` round (`layer: verify`): its probe and one clean page, shaped into the causal
 * request the untouched kernel settles, or the host reject that keeps it from one. Nothing is sent or counted here: what a
 * pair noted is counted by the round that stands on it (`prove-browser-exec-settlement.ts`).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  browserExecVulnClassOf,
  buildBrowserExecCausalRequest,
  cleanTwinFiredGapOf,
  quiesceBreached,
  sealedDocumentLoadOf,
  type BrowserExecCausalPort,
  type CausalAttestedNavigation,
  type SealedBrowserExecRound,
} from './prove-causal-browser-exec-producer.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser.ts'
import type { BrowserWriterPrivilege } from '../../kernel/causal/adapters/browser-exec-parity.ts'
import type { HeldJudgment } from './projector/judge-buffer.ts'
import {
  inferPathTemplate,
  type BrowserAttestationRecord,
  navigatedUrlsOf,
  type BrowserExecNonceMintRecord,
  type RoundExecutionResult,
  type RoundState,
  scrubMintedSecretsFromBody,
} from './prove-round-state.ts'
import {
  carriesNonceOf,
  judgedVulnClassOf,
  nonceEgressHint,
  plantingWriteOf,
  storedNonceEgressOf,
  XSS_STORED,
} from './prove-browser-exec-judged-class.ts'
import { lacksOnlyUsableTwin } from './prove-browser-exec-sibling-pass.ts'
import { storedPrewriteTwinBlockerOf } from './prove-browser-exec-twin-blocker.ts'
import { withRejectFacts, type RoundRejectFacts } from './prove-reject-facts-types.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { kernelReasonFacts, probeNonceReflectionOf } from './prove-browser-exec-reason-facts.ts'
import type { BrowserExecSettlementRejectCode } from '../leads/reject-codes/browser.ts'
import {
  executingPageOf,
  pageOf,
  probeHydrationUnsettledHint,
  samePage,
  settledSilent,
  silenceUnobserved,
  storedTwinParityDrift,
  storedTwinParityHint,
  twinHydrationUnsettledHint,
  unarmedBrowserExecHint,
  type Page,
} from './prove-browser-exec-twin-controls.ts'
import { twinHydrationUnsettledFactsOf } from './prove-browser-exec-twin-unsettled.ts'
import { unservedDocumentHint, unservedSilentPage } from './prove-browser-exec-unserved-document.ts'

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

/**
 * Host facts of a `browser_exec` round: `credentialOf` = the persona's host credential identity, `causal` = the
 * round's sealed ledger (`hostBrowserExecCausalPort` on the prove host), `emitCounter` = the run's counters.
 */
export interface BrowserExecHost {
  readonly credentialOf: (persona: string) => string | null
  readonly causal: BrowserExecCausalPort
  readonly emitCounter: (name: string) => void
  /** The kernel's evaluation of one sealed pair, its effects held until the round that stands is adopted. */
  readonly hold: (sealed: SealedBrowserExecRound) => HeldJudgment<RoundExecutionResult>
}

/**
 * Host-declared privilege of a planting write's actor: `storedWriterPrivilegeOf` over the configured personas and the
 * write exchange's broker wire-credential record (`anon` only for a wire-attested credential-free write).
 */
export type StoredWriterPrivilegeOf = (writer: string, exchangeId: string) => BrowserWriterPrivilege

/** The round settled before any kernel call: its host reject code (`hint`: raw host facts, empty when it has none). */
export const settledReject = (
  path: string | undefined,
  // Closed union: a pre-kernel reject code not registered in `reject-codes/browser.ts` is a compile error.
  code: BrowserExecSettlementRejectCode,
  hint = '',
  facts: RoundRejectFacts | null = null,
): SealedBrowserExecRound => ({
  kind: 'settled',
  result: withRejectFacts(rejectedSettlement(path, code, hint), facts),
})

/** The judged pair of one round: its `probe` navigation and (optional) same-nonce clean twin. */
export interface JudgedNavigations {
  readonly probe: BrowserAttestationRecord
  readonly twin: BrowserAttestationRecord | null
  /** The sweep's other silent renders (hint facts only: a page it did not judge is still named). */
  readonly alsoRendered?: readonly BrowserAttestationRecord[]
  /** The sweep's `RenderSweepResult.unread` (absent: no sweep supplied the pair). */
  readonly unread?: readonly string[]
}

/** What sealing one pair noted; only the pair a round stands on is counted. */
export interface PairNotes {
  readonly counters: string[]
  /** `lacksOnlyUsableTwin` of the pair. */
  lacksTwin: boolean
}

export const newPairNotes = (): PairNotes => ({ counters: [], lacksTwin: false })

/** Arm the judged pair as a causal `browser_exec` request on the round's sealed ledger. */
export function sealPair(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  { probe, twin, alsoRendered = [] }: JudgedNavigations,
  writerPrivilegeOf: StoredWriterPrivilegeOf,
  notes: PairNotes,
): SealedBrowserExecRound {
  const fallbackPath = inferPathTemplate(input, state)
  const reject = (code: BrowserExecSettlementRejectCode, path = fallbackPath, hint = '') =>
    settledReject(path, code, hint)
  if (state.browserExecNonces.length === 0) return reject('browser_exec_nonce_not_minted')
  const mint = state.browserExecNonces.find(m => m.nonce === probe.attestationNonce)
  if (mint === undefined) return reject('browser_exec_nonce_not_host_minted')
  // Before every clean-twin gate: a page that refused the probe is named as such, whatever its twin showed.
  if (unservedSilentPage(probe)) {
    const hint = unservedDocumentHint(probe)
    return reject('browser_exec_probe_document_unserved', fallbackPath, hint)
  }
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
    notes.counters.push('coding_prove.browser_exec.egress_sealed')
  if (egress?.kind === 'unsealed') {
    notes.counters.push(`coding_prove.browser_exec.egress_unsealed.${egress.reason}`)
    const hint = nonceEgressHint(egress.reason)
    return reject('browser_exec_write_actor_ambiguous', fallbackPath, hint)
  }
  const vulnClass = judgedVulnClassOf(state, input, probe, mint, write)
  const stored = { vulnClass, probe, twin, write, writer: writerPrivilegeOf }
  notes.lacksTwin = lacksOnlyUsableTwin(state, stored)
  // B3: a stored clean twin issues the probe's request fingerprint (persona, origin, route template, query keys). One that
  // is settled and silent on another route alone is sealed as it is: the kernel's `samePageRoute` rejects the pair.
  const drift =
    twin === null || vulnClass !== XSS_STORED
      ? null
      : storedTwinParityDrift(probe, twin, mint.nonce)
  const crossPage = drift?.dimension === 'route_template' && twin !== null && settledSilent(twin)
  if (drift !== null && !crossPage) {
    const hint = storedTwinParityHint(drift)
    return settledReject(fallbackPath, 'browser_exec_twin_parity_drift', hint, drift)
  }
  // Read only to word a reject's hint: a confirming round never computes it.
  const blockerOf = () => storedPrewriteTwinBlockerOf(state, { probe, twin }, write)
  // After the drift reject, which names the script's own mistake: both fail closed.
  if (twin !== null && silenceUnobserved(twin)) {
    const storedWrite = vulnClass === XSS_STORED
    const hint = twinHydrationUnsettledHint(twin, { probe, blocker: blockerOf(), storedWrite })
    const facts = twinHydrationUnsettledFactsOf(twin)
    return settledReject(fallbackPath, 'browser_exec_twin_hydration_unsettled', hint, facts)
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
      drift,
    )
  const twinGap = cleanTwinFiredGapOf(round) ?? drift
  const nonceReflection = probeNonceReflectionOf(probe)
  const { request } = arming
  return { kind: 'armed', request, path, receipt, reasonFacts, twinGap, nonceReflection }
}
