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
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  hostBrowserExecCausalPort,
  sourced,
  sealedDocumentLoadOf,
  type BrowserProbeSource,
  type SealedBrowserExecRound,
  type SourcedBrowserExecRound,
} from './prove-causal-browser-exec-producer.ts'
import type { ProveBrowserCustody, ProveBrowserNavigation } from './prove-browser.ts'
import { projectBrowserTrace } from './prove-browser-composite-bridge.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'
import { assertPasswordCanaryOnFork, mintHandle } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import type { HeldJudgment } from './projector/judge-buffer.ts'
import { assertNever } from '../../run-status.ts'
import { extractHandles, replaceHandlesRaw, substituteUrlHandles } from './prove-sandbox-api.ts'
import {
  inferPathTemplate,
  type BrowserAttestationRecord,
  type BrowserExecNonceMintRecord,
  type RoundExecutionResult,
  type RoundState,
  scrubMintedSecretsFromBody,
} from './prove-round-state.ts'
import { recordNonceRelease, type NonceRecipient } from './prove-handle-subst.ts'
import { noncePlantingHopsOf } from './prove-chain-browser-pivot.ts'
import { findHandlePlantingWrites } from './prove-browser-planting-write.ts'
import {
  carriesNonceOf,
  judgedVulnClassOf,
  plantingWriteOf,
  XSS_STORED,
} from './prove-browser-exec-judged-class.ts'
import {
  demandSiblingReplay,
  harmlessText,
  nextSinkNonceOf,
} from './prove-browser-exec-sibling-pass.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { personaPrivilegeLookup, storedWriterPrivilegeOf } from './prove-persona-privilege.ts'
import {
  buildCrossSiteMessageDelivery,
  sealCrossSiteMessageDelivery,
} from './prove-browser-exec-message-delivery.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import { roundBrowserOf } from './prove-round-browser.ts'
import { openLivePageWriteSeal } from './prove-live-page-write-seal.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { phaseRemainingMs } from './prove-settlement-clock.ts'
import { scopedRenderSweepPort } from './prove-browser-render-sweep-port.ts'
import {
  failedManualNavigationUrls,
  sweepCrossPrincipalRenders,
  type RenderSweepBrowserPort,
  type RenderSweepBudget,
  type RenderSweepHost,
} from './prove-browser-render-sweep.ts'
import { sweptProbeCandidates, unreadTracedPagesOf } from './prove-run-render-targets.ts'
import {
  calledControlPagesOf,
  liveWitnessNavigationsOf,
  recordLiveNavigations,
  unarmedPagesHint,
} from './prove-browser-exec-live-witness.ts'
import { withUnarmedPages, withUnreadPages } from './prove-browser-exec-reason-facts.ts'
import { countSweepCandidates } from './prove-browser-exec-candidate-counters.ts'
import { recordNavigationSubresources } from './prove-browser-sweep-telemetry.ts'
import { prewriteTwinsOf, sweepHostOf } from './prove-browser-exec-prewrite-capture.ts'
import { reflectedInertGate } from './prove-browser-exec-reflected-gate.ts'
import { manualProbeReopens, sealOnSettledVisit } from './prove-browser-exec-settled-visit.ts'
import type { BrowserExecSettlementRejectCode } from '../leads/reject-codes/browser.ts'
import {
  calledBinding,
  cleanPagesOf,
  judgeCleanPages,
  onProbePage,
  type CleanPages,
} from './prove-browser-exec-clean-pages.ts'
import {
  CLEAN_TWIN_TAG,
  observedLiveRecordOf,
  prewriteTwinOfControl,
  silenceUnobserved,
  sweptRecordOf,
  type InertControlReject,
} from './prove-browser-exec-twin-controls.ts'
import { unservedSilentPage } from './prove-browser-exec-unserved-document.ts'
import {
  newPairNotes,
  sealPair,
  settledReject,
  type BrowserExecHost,
  type JudgedNavigations,
  type PairNotes,
  type StoredWriterPrivilegeOf,
} from './prove-browser-exec-pair-seal.ts'

export type { BrowserExecHost, StoredWriterPrivilegeOf } from './prove-browser-exec-pair-seal.ts'
export {
  captureRenderSweepTwinsBeforeWrite,
  captureTwinsBeforePausedPageWrite,
} from './prove-browser-exec-prewrite-capture.ts'

/** Role tag of the judged navigation, beside `CLEAN_TWIN_TAG` (the documented `kovo.http` role vocabulary). */
const PROBE_TAG = 'probe'

/** Mint the round's `browser_exec` sink nonce: 32 base64url chars (192 bits) under a substitution handle. */
export function mintBrowserExecNonce(
  state: RoundState,
  runId: string,
  nowMs: number,
): BrowserExecNonceMintRecord {
  const { nonce, plaintext } = nextSinkNonceOf(state.fork)
  const handle = mintHandle(nonce)
  const rec: BrowserExecNonceMintRecord = { handle, runId, nonce, mintedAtMs: nowMs }
  state.mints.set(handle, { handle, kind: 'browserExecNonce', plaintext })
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
      const sent = harmlessText(state, href)
      const url = new URL(substituteUrlHandles(sent, targetOrigin, state.mints))
      // The fragment feeds client-side DOM sinks; the URL setter percent-encodes any unsafe plaintext byte.
      url.hash = replaceHandlesRaw(url.hash, state.mints)
      return released(url.href, recipient, 'page_url')
    },
    resolveText: (text: string, recipient: NonceRecipient) => {
      admitRelease(text)
      const sent = replaceHandlesRaw(harmlessText(state, text), state.mints)
      return released(sent, recipient, 'page_value')
    },
    resolveMatcher: (text: string) => ({ hostMatcher: replaceHandlesRaw(text, state.mints) }),
    releaseReplay: (planes: readonly string[], recipient: NonceRecipient) =>
      void recordNonceRelease(state, planes, recipient, 'page_replay', traces.emitCounter),
    exchangeCount: () => state.exchanges.length,
    remainingRoundMs: () =>
      phaseRemainingMs(state.clock, effectiveRoundSignal(state.signal)) ?? null,
    recordNavigation: ({ subresources, ...nav }: ProveBrowserNavigation) => {
      const rec = recordNavigationSubresources(recordBrowserAttestation(state, nav), subresources)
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

/** The navigation holding `tag`; two navigations claiming one slot is ambiguous and fails closed. */
function navigationTagged(
  state: RoundState,
  tag: string,
): BrowserAttestationRecord | null | 'ambiguous' {
  const hits = state.browserAttestations.filter(r => r.roleTag === tag)
  if (hits.length > 1) return 'ambiguous'
  return hits[0] ?? null
}

/** No writer custody: every writer is `undeclared`, so the kernel rejects stored XSS fail-closed. */
const UNDECLARED_WRITERS: StoredWriterPrivilegeOf = () => 'undeclared'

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
  const notes = newPairNotes()
  const sealed = sealPair(state, input, host, { probe, twin }, writerPrivilegeOf, notes)
  notes.counters.forEach(host.emitCounter)
  return sealed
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
  const emitCounter = (name: string, delta?: number) => core.onCounter?.(name, delta)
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

/**
 * Record the live pages of a round whose write stored a browser nonce, for its chain's pivot (`chainBrowserPivotOf`). Runs once
 * the single-hop settlement ended: that one selects its own live witness, behind the self-taint gate a recorded `probe`
 * navigation would skip.
 */
export async function recordChainNavigations(
  state: RoundState,
  custody: Pick<ProveBrowserCustody, 'recordNavigation'>,
  emitCounter: (name: string) => void,
): Promise<void> {
  if (noncePlantingHopsOf(state).length === 0) return
  const prewrite = prewriteTwinsOf(state)
  await recordLiveNavigations(state, {
    recordNavigation: custody.recordNavigation,
    settledTwinOf: control => prewriteTwinOfControl(state, control, prewrite),
    emitCounter,
  })
}

/** The sweep's first judged render and its own pre-write twin, and every other render that executed. */
interface SweptNavigations extends JudgedNavigations {
  readonly otherViewers: readonly BrowserAttestationRecord[]
}

/** Sweep the run's pages after the round's planting write; `null` = no write, no sweep, or nothing rendered. */
export async function sweptNavigationsOf(
  state: RoundState,
  sweep: Extract<BrowserExecRenderSweep, { kind: 'bound' }>,
): Promise<SweptNavigations | null> {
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
  countSweepCandidates(result.candidates, sweep.emitCounter)
  const [chosen, ...others] = sweptProbeCandidates(result.candidates)
  if (chosen === undefined) return null
  sweep.emitCounter('coding_prove.browser_render_sweep.probe_supplied')
  return {
    probe: sweptRecordOf(state, chosen.probe, PROBE_TAG),
    twin: chosen.kind === 'paired' ? sweptRecordOf(state, chosen.twin, CLEAN_TWIN_TAG) : null,
    alsoRendered: result.candidates.flatMap(c =>
      c !== chosen && 'probe' in c ? [sweptRecordOf(state, c.probe, PROBE_TAG)] : [],
    ),
    unread: result.unread,
    otherViewers: others.map(c => sweptRecordOf(state, c.probe, PROBE_TAG)),
  }
}

/** The pair a round stands on, and the one evaluation of it: the caller adopts that one, every other was dropped. */
export type JudgedBrowserExecRound = SourcedBrowserExecRound & {
  readonly held: HeldJudgment<RoundExecutionResult>
}

/** One judged pair: its sealed round, the one evaluation of it, and what sealing it noted. */
interface JudgedPair {
  readonly round: SealedBrowserExecRound
  readonly held: HeldJudgment<RoundExecutionResult>
  readonly notes: PairNotes
}

/** One viewer's outcome: the pair that stands for it, and whether it still wants for a harmless sibling. */
interface JudgedViewer extends JudgedPair {
  readonly vetoedByCall: boolean
  readonly lacksTwin: boolean
}

/**
 * `browser_exec` sealing with the cross-principal render sweep. Who is judged: a recorded manual `probe` navigation (and
 * any manual slot ambiguity) stays authoritative; else the executing auto-armed `user.newPage()` leases
 * (`liveWitnessNavigationsOf`), each distinct-principal one a viewer of its own; else the renders of the host's sweep of
 * the round's read templates after the planting write. Nothing swept settles as the missing-probe reject.
 *
 * What each viewer is judged against: every clean page of `cleanPagesOf`, one pair at a time on the kernel, unless one of
 * them vetoes the viewer first (`judgeCleanPages`). The first confirming viewer stands, and only its evaluation is kept.
 *
 * A silence never observed settled is judged on the host's own settled visit of its URL instead (`sealOnSettledVisit`,
 * `observedLiveRecordOf`). A probe whose nonce rode its URL first passes the host's B4 inert-mint control
 * ({@link reflectedInertGate}) on the same round browser, whose uncalled page (or plain replay, on a client-routed page) is
 * the clean page of a round that has none; {@link sealBrowserExecRound} alone reads recorded navigations only and runs no
 * browser.
 */
export async function sealBrowserExecRoundWithRenderSweep(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecHost,
  sweep: BrowserExecRenderSweep,
  writerPrivilegeOf: StoredWriterPrivilegeOf,
): Promise<JudgedBrowserExecRound> {
  const judgedAs = (round: SealedBrowserExecRound, notes = newPairNotes()): JudgedPair => ({
    ...{ round, notes },
    held: host.hold(round),
  })
  /** The round stands on its first confirming viewer, else on the first one's rejection. */
  const standOn = (
    source: BrowserProbeSource,
    viewers: readonly [JudgedViewer, ...JudgedViewer[]],
  ): JudgedBrowserExecRound => {
    const confirmed = viewers.find(v => v.held.value.confirmed)
    const { round, held, notes } = confirmed ?? viewers[0]
    notes.counters.forEach(host.emitCounter)
    const isVetoed = viewers.some(v => v.vetoedByCall)
    if (confirmed === undefined && !isVetoed && viewers.some(v => v.lacksTwin))
      demandSiblingReplay(state)
    return { ...sourced(source, round), held }
  }
  const settledAs = (round: SealedBrowserExecRound): JudgedViewer => ({
    ...judgedAs(round),
    ...{ vetoedByCall: false, lacksTwin: false },
  })
  const probe = navigationTagged(state, PROBE_TAG)
  const twinSlot = navigationTagged(state, CLEAN_TWIN_TAG)
  if (probe === 'ambiguous' || twinSlot === 'ambiguous')
    return standOn('script_page', [
      settledAs(sealBrowserExecRound(state, input, host, writerPrivilegeOf)),
    ])
  /** The page's own facts beside its pair, and the host's stand-in where the round holds no clean page at all. */
  interface ViewerContext extends Omit<JudgedNavigations, 'probe' | 'twin'> {
    readonly unarmed?: string
    readonly hostTwin?: (() => Promise<BrowserAttestationRecord | null>) | undefined
  }
  const judgeViewer = async (
    viewed: BrowserAttestationRecord,
    pages: CleanPages,
    { unarmed = '', hostTwin, ...facts }: ViewerContext = {},
  ): Promise<JudgedViewer> => {
    const { recorded, own, controlPages, siblings, otherRoute } = pages
    const isBare = [recorded, own, controlPages, siblings, otherRoute].every(t => t.length === 0)
    const supplied = isBare ? ((await hostTwin?.()) ?? null) : null
    const judge = (twin: BrowserAttestationRecord | null): JudgedPair => {
      const notes = newPairNotes()
      const pair = { ...facts, probe: viewed, twin }
      const read = withUnreadPages(
        sealPair(state, input, host, pair, writerPrivilegeOf, notes),
        () => facts.unread ?? unreadTracedPagesOf(state, viewed, sweep),
        text => scrubMintedSecretsFromBody(text, state),
      )
      return judgedAs(withUnarmedPages(read, unarmed), notes)
    }
    const { standing, tried, vetoedByCall } = judgeCleanPages(
      viewed,
      supplied === null ? pages : { ...pages, own: [supplied] },
      judge,
      pair => pair.held.value.confirmed,
    )
    const lacksTwin = tried.every(t => t.judged.notes.lacksTwin)
    const outcome = { ...standing.judged, vetoedByCall, lacksTwin }
    return (await visitorViewOf(viewed, standing.twin, outcome)) ?? outcome
  }
  // An execution whose viewer's (or twin's) session was voided names no viewer. A public page shows the stored copy to
  // the credential-free visitor too, so that visitor's own twin and view are judged; no execution there changes nothing.
  const voided = (r: BrowserAttestationRecord) =>
    state.exchanges.some(e => e.sessionOver === true && e.exchangeId === sealedDocumentLoadOf(r))
  const visitorViewOf = async (
    viewed: BrowserAttestationRecord,
    twin: BrowserAttestationRecord | null,
    { round, held, vetoedByCall }: JudgedViewer,
  ): Promise<JudgedViewer | null> => {
    if (held.value.confirmed || vetoedByCall || round.kind !== 'armed') return null
    if (sweep.kind !== 'bound' || viewed.callbackCount === 0 || twin === null) return null
    if (calledBinding(twin) || (!voided(viewed) && !voided(twin))) return null
    const visitor = await sweptNavigationsOf(state, { ...sweep, personas: [ANONYMOUS_PERSONA] })
    if (visitor === null || visitor.probe.callbackCount === 0) return null
    const { probe: view, twin: _paired, otherViewers: _others, ...facts } = visitor
    return judgeViewer(view, pagesOf(view), facts)
  }
  const prewrite = prewriteTwinsOf(state)
  let controlPages: readonly BrowserAttestationRecord[] = []
  /** The host judges `judged` reflected / DOM: no write planted its nonce, and its own navigation carried it. */
  const isUnplanted = (judged: BrowserAttestationRecord): boolean => {
    const mint = state.browserExecNonces.find(m => m.nonce === judged.attestationNonce)
    if (mint === undefined) return false
    const planting = plantingWriteOf(state, judged, mint)
    if (planting.kind === 'ambiguous' || planting.write !== undefined) return false
    return judgedVulnClassOf(state, input, judged, mint, undefined) !== XSS_STORED
  }
  const pagesOf = (judged: BrowserAttestationRecord): CleanPages => {
    const pages = cleanPagesOf(state, judged, { recorded: twinSlot, controlPages, prewrite })
    return isUnplanted(judged) ? { ...pages, atParity: onProbePage(judged) } : pages
  }
  const controlBrowser = sweep.kind === 'bound' ? sweep : { kind: 'unavailable' as const }
  const rejectedGate = ({ code, hint }: InertControlReject) =>
    settledAs(settledReject(inferPathTemplate(input, state), code, hint))
  const emitCounter = (name: string) => void (sweep.kind === 'bound' && sweep.emitCounter(name))
  if (probe !== null) {
    controlPages = await calledControlPagesOf(state, emitCounter)
    const judgeManual = async (judged: BrowserAttestationRecord): Promise<JudgedViewer> => {
      // An unsettled silence or a refused page is rejected whatever a control shows: no inert visit is spent on it.
      const gate =
        silenceUnobserved(judged) || unservedSilentPage(judged)
          ? null
          : await reflectedInertGate(state, input, judged, controlBrowser)
      if (gate?.kind === 'failed') return rejectedGate(gate.reject)
      return judgeViewer(judged, pagesOf(judged), { hostTwin: gate?.hostTwin })
    }
    const judged = manualProbeReopens(state, input, probe)
      ? sealOnSettledVisit(state, probe, PROBE_TAG, controlBrowser, judgeManual)
      : judgeManual(probe)
    return standOn('script_page', [await judged])
  }
  let selected = await liveWitnessNavigationsOf(state, {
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
      if (gate?.kind === 'failed') return standOn('script_page', [rejectedGate(gate.reject)])
      // A silent live page proves nothing, so the host's settled visit of its URL is read instead, once per URL.
      const opened = new Set<string>()
      const controls: BrowserAttestationRecord[] = []
      for (const control of selected.controls) {
        const [url] = control.committedUrls
        if (!calledBinding(control) && opened.has(url)) continue
        opened.add(url)
        controls.push(await observedLiveRecordOf(state, control, CLEAN_TWIN_TAG, controlBrowser))
      }
      const recorded = twinSlot === null ? [] : [twinSlot]
      const none = { own: [], siblings: [], otherRoute: [] }
      const pages = { ...none, recorded, controlPages: controls, atParity: onProbePage(judged) }
      const hostTwin = gate?.hostTwin
      return standOn('script_page', [await judgeViewer(judged, pages, { hostTwin })])
    }
    selected = selected.executedElsewhere
  }
  const live = selected
  if (live.kind === 'tainted') {
    const path = inferPathTemplate(input, state)
    const code = 'browser_exec_live_witness_self_tainted'
    return standOn('script_page', [settledAs(settledReject(path, code, live.hint))])
  }
  controlPages = live.controlPages
  const judgeEach = async (
    source: BrowserProbeSource,
    {
      probe: first,
      otherViewers,
      ...facts
    }: ViewerContext & Pick<SweptNavigations, 'probe' | 'otherViewers'>,
  ): Promise<JudgedBrowserExecRound> => {
    const viewers: [JudgedViewer, ...JudgedViewer[]] = [
      await judgeViewer(first, pagesOf(first), facts),
    ]
    for (const viewed of otherViewers) {
      if (viewers.at(-1)?.held.value.confirmed) break
      viewers.push(await judgeViewer(viewed, pagesOf(viewed), facts))
    }
    return standOn(source, viewers)
  }
  if (live.kind === 'witnessed') {
    const { probe: first, otherViewers } = live
    return judgeEach('script_page', { probe: first, otherViewers })
  }
  // Nothing executed on a live page and the sweep rendered nothing: the `probe` arm's own silent page closed with its
  // script, so the host judges its own settled visit of that URL; a visit that is not conclusive settles the round as
  // never observed settled, never as a refutation. A page the script itself handed the nonce is never opened again.
  // With no page to judge at all, the missing probe names each page the host could not arm, and why.
  const unswept = async (): Promise<JudgedViewer> => {
    if (live.silent === null)
      return settledAs(
        settledReject(
          inferPathTemplate(input, state),
          'browser_exec_missing_probe_navigation',
          unarmedPagesHint(live.unarmed),
        ),
      )
    const { probe: page } = live.silent
    const mint = state.browserExecNonces.find(m => m.nonce === page.attestationNonce)
    const judgeLive = (judged: BrowserAttestationRecord) => judgeViewer(judged, pagesOf(judged))
    if (mint === undefined || carriesNonceOf(page, mint)) return judgeLive(page)
    return sealOnSettledVisit(state, page, PROBE_TAG, controlBrowser, judgeLive)
  }
  if (sweep.kind === 'unavailable')
    return standOn(live.silent === null ? 'none' : 'script_page', [await unswept()])
  const swept = await sweptNavigationsOf(state, sweep)
  if (swept === null) return standOn('host_sweep', [await unswept()])
  const { twin: _paired, ...judged } = swept
  return judgeEach('host_sweep', { ...judged, unarmed: unarmedPagesHint(live.unarmed) })
}

/** The prove host's sealed browser-execution round (no manual probe navigation: the render sweep supplies one). */
export async function sealHostBrowserExecRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  hold: BrowserExecHost['hold'],
): Promise<JudgedBrowserExecRound> {
  const credentialOf = (persona: string) => credentialFingerprintOf(core, persona)
  const emitCounter = (name: string) => core.onCounter?.(name)
  const host = { credentialOf, causal: hostBrowserExecCausalPort(core), emitCounter, hold }
  // DJ-CBR-1a: an armed Mode-2 page that executed is a cross-origin message delivery, judged before navigations.
  const delivery = await buildCrossSiteMessageDelivery(state, host.causal)
  const message = sealCrossSiteMessageDelivery(delivery, state, input)
  if (message !== null) return { ...sourced('none', message), held: hold(message) }
  // Stored writer privilege: declared tier, `anon` only when the broker attests the write carried no credential.
  const writerPrivilegeOf = (writer: string, exchangeId: string) => {
    const fact = evidenceFactLog(core.evidence)?.getExchange(exchangeId) ?? null
    return storedWriterPrivilegeOf([...core.personaMap.values()], writer, fact)
  }
  return sealBrowserExecRoundWithRenderSweep(
    state,
    { ...input, oracle: input.oracle.trim().toLowerCase() },
    host,
    roundRenderSweepOf(core, state),
    writerPrivilegeOf,
  )
}
