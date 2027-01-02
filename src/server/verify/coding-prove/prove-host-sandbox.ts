/**
 * Prove-host round sandbox (`layer: verify`): one round's fresh state, frozen `kovo.*` API, buffered
 * `console`, `node:vm` realm, rejection scope and call gate.
 */
import type { Context } from 'node:vm'
import {
  assertNoPostSyncSerialTwin,
  assertNoSyncCapture,
  captureSyncArm,
  kovoUserApi,
  slotPersonaIdOf,
  type KovoUsersDeps,
  kovoUsersApi,
  readBeforeFirstArm,
  runKovoSync,
} from './prove-actor-surface.ts'
import {
  RUN_SESSION_CALLER,
  type ProofCleanupWarning,
  type ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../../kernel/support/host-mint-oracle.ts'
import { registerRoundRedeemedTokens } from './prove-redeemed-token-custody.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  bindRoundParams,
  bindSlotArms,
  effectiveProveArgs,
  newProveRoundBindings,
  type SlotArm,
} from './prove-explicit-bindings.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  createRoundCallGate,
  effectiveRoundSignal,
  inAfterEachCleanup,
  runAfterEachCleanup,
  scriptCleanupOf,
  type CleanupProgress,
} from './prove-round-lifecycle.ts'
import { roundSettleApi } from './prove-round-settle-api.ts'
import { postVerdictSubRound } from './choreography/spine.ts'
import { armerCounterSinkOf } from './support/prove-armer-helpers.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { ProveRoundClock } from './prove-realm-microtasks.ts'
import { createRoundTimers, type RoundTimers } from './prove-realm-timers.ts'
import { kovoFetchPageBundles } from './prove-page-bundles.ts'
import { roundBrowserOf } from './prove-round-browser.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { buildProveConsole, ProveConsoleBuffer } from './prove-console.ts'
import { roundStateApi, type ExploreRoundIo } from './prove-explore.ts'
import {
  openVmRejectionScope,
  realmCallValue,
  unboxRealmValue,
  type VmRejectionScope,
} from './vm-rejection-scope.ts'
import {
  buildProveSandboxGlobals,
  normalizeProveHttpCall,
  normalizeUserFetchCall,
  ProveSandboxApiMisuseError,
  recordProveNote,
  type ProveHttpRequest,
  type ProveScriptNote,
} from './prove-sandbox-api.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { bindCsrfRequest, type CsrfProofMode } from './prove-csrf-binding.ts'
import { noteMaskedCsrfBinding } from './prove-csrf-binding-note.ts'
import { refuseRedirectResponse } from './prove-fetch-init.ts'
import { urlArgumentOf } from './prove-realm-shim-bridge.ts'
import { frameProveHttpResponse } from './prove-web-response.ts'
import {
  dispatchPersonaOf,
  exploreSendsAs,
  nonceRecipientOf,
  sandboxPersonasOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import { sandboxPersonaViewOf } from './sandbox-persona-view.ts'
import {
  roundExternalSignInsOf,
  roundPersonasOf,
  sendablePersonasOf,
} from './prove-host-persona-sessions.ts'
import { oracleReadsQuiesceWindow } from './prove-quiet-window.ts'
import {
  closeRoundSockets,
  newRoundExecLedgers,
  scrubMintedSecretsFromBody,
  type RoundState,
} from './prove-round-state.ts'
import { roundSettlementIntentOf } from './choreography/control-arm-builders.ts'
import { declaredProofClaimOf } from './prove-cross-site-probe.ts'
import {
  roundPersonaSessions,
  type RoundSessionPlan,
  roundPlanHopAutoReauth,
} from './prove-session-lifecycle-custody.ts'
import {
  roundPersonaProvenanceOf,
  roundSubjectCustodyOf,
  sharedRunPersonasOf,
  temporalSharedSubjectPreWireRefusal,
} from './prove-temporal-subject-custody.ts'

const SHARED_SUBJECT_USAGE =
  'sign up kovo.users.disposable() with anon.loginAs({ label, steps }) as the revoked subject, then ' +
  "kovo.probe(fn, { params: { revocationKind: '<kind>' } })"
import { roundRetryAfterPolicyOf } from './prove-rate-limit-probe.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { runProveWebsocket } from './prove-ws-dispatch.ts'
import { realmMessageHandler } from './prove-ws-interactive.ts'
import { dispatchBurst, type ProveBurstArm } from './prove-burst.ts'
import {
  captureScriptCall,
  proveScriptFilenameOf,
  type ScriptCallCapture,
  stampScriptCall,
} from './unsat-callsite-table.ts'
import { crossSiteHostNow } from '../../boundary/browser/browser-witness-wire-ledger.ts'
import { roundMintApi } from './prove-host-mints.ts'
import { createProveLogsApi, logsOfRound } from './prove-logs.ts'
import { bindDiffPageResponse, inDiffProbePhase, type KovoDiffDeps } from './prove-diff.ts'
import { createKovoPhaseBlocks, divertRaceProbe } from './prove-fork-blocks.ts'
import { settlesSentinelRead } from './prove-fs-sentinel-read-probe.ts'
import { withFsControlHold } from './prove-fs-snapshot-poll.ts'
import { protocolStateDiffAfterControl } from './preparations/protocol-state.ts'
import { armPostProbeReadControl, observesBeforeProbe } from './prove-read-observe.ts'
import { crossSiteDiffResponseView, kovoCrossSiteApi } from './prove-cross-site.ts'
import { roundCrossSitePortOf } from './prove-cross-site-port.ts'
import { enrolCrossSitePageExchanges } from './prove-cross-site-enrol.ts'
import { offerCrossSiteTokensBeforeDispatch } from './prove-cross-site-redeemed-tokens.ts'
import { buildCrossSiteDiffRecord } from './prove-cross-site-record-assembly.ts'
import {
  exchangeHostSpanOf,
  recordCrossSiteDiffInput,
  recordCrossSitePage,
  recordCrossSiteRound,
  recordExchangeHostSpan,
} from './prove-cross-site-round-records.ts'
import { recordScopedExchange, type ChoreographyDeps } from './prove-exchange-scope.ts'
import type { ProveBrowserCustody } from './prove-browser.ts'
import { roundBrowserCustody } from './prove-browser-exec-settlement.ts'
import { roundLiveEntry } from './prove-live-nav-arms.ts'
import { withLiveWitnessEntry } from './prove-browser-exec-live-witness.ts'
import { roundUserPages } from './prove-playwright-page.ts'
import { renderedDomReaderOf } from './prove-rendered-dom.ts'
import { openLivePageWriteSeal } from './prove-live-page-write-seal.ts'
import { readHostPlaneDelivery, type KovoMintHandle } from './prove-chain-plane-capture.ts'
import type { ChainPlane } from './prove-chain-types.ts'
import { autoForkPlanOf, runExploreCustodyOf, runInFork } from './prove-fork-universe.ts'
import { newRoundForkLedger } from './prove-fork-round-ledger.ts'
import { roundSessionPlan } from './prove-round-session-plan.ts'
import { coldRestartRound } from './prove-cold-restart.ts'
import { settlesTemporalSameSurface } from './prove-temporal-revocation-settlement.ts'
import { openRoundAuthHandshake } from './prove-auth-handshake-round.ts'
import { openRoundAuthJars } from './prove-auth-jar-transition.ts'
import { maskForgedSessionSecrets } from './prove-forge-session-ledger.ts'
import { openHostForgedSession, resolveParentOutOfRootReadbacks } from './prove-forge-session.ts'

const EMPTY_STATE_SNAPSHOT: Readonly<Record<string, unknown>> = Object.freeze({})

const AFTER_EACH_USAGE =
  'afterEach(async ({ mutatedUsers }) => { for (const u of mutatedUsers) await owner.fetch(url(u), { method: "DELETE" }) })'

/**
 * The round's view of `core` whose sends key each persona's transport session through the round's one resolver
 * (`state.personaSessionOf`, {@link roundPersonaSessions}), so a host replay (`prepareExchange`) of a persona rides the
 * session its script hops rode and vice versa. The plain jar is released at round end. Under
 * either plan each hop's broker auto re-auth is the one policy `roundPlanHopAutoReauth`, so a session end reaches the
 * kernel as the target's real denial. A temporal revocation round holds the run broker's session-ending shield open
 * for its whole life (`sessionEndingRounds`): every state-changing hop of the run, on any transport, naming a shared
 * persona's attested own principal is refused before the wire; a round with no provisioned subject whose first reader
 * is shared refuses every authenticated write too
 * (`temporalSharedSubjectPreWireRefusal`).
 */
function scopeSessionEndingLogins(
  core: ProveHostCore,
  state: RoundState,
  plan: RoundSessionPlan,
  freshSessions: ReadonlySet<string>,
): ProveHostCore {
  type SendReq = Parameters<ProveHostCore['sendFn']>[1]
  const underReauthPolicy = (persona: string, req: SendReq): SendReq => {
    const hop = { persona, onFork: req.forkDial !== undefined }
    const forkedIds = new Set(state.fork.scopes.map(s => s.exchangeId))
    const coldRestarted = state.fork.coldRestart.kind !== 'none'
    const round = { exchanges: state.exchanges, forkedIds, freshSessions, coldRestarted }
    const reauth = roundPlanHopAutoReauth(plan, hop, round)
    if (reauth.kind === 'broker') return req
    core.onCounter?.(reauth.counter)
    return { ...req, disableAutoReauth: true }
  }
  if (plan.kind === 'round_jar') {
    const sendFn: ProveHostCore['sendFn'] = (persona, req, signal, custody) =>
      core.sendFn(persona, underReauthPolicy(persona, req), signal, custody)
    return { ...core, sendFn }
  }
  // Registered before any other round cleanup, so it runs after all of them (cleanups run in reverse order).
  // Released even when no persona rode it: a late first hop of the round would open its egress judge anew.
  state.deferred.push(() => core.wire.endSession(plan.roundJar))
  if (plan.lifecycle.endingRole === 'revocationEvent') openSessionEndingShield(core, state)
  const boundKind = () => effectiveProveArgs(state.bindings)['revocationKind']
  const sendFn: ProveHostCore['sendFn'] = (persona, req, signal, custody) => {
    const hop = { persona, method: req.method, boundKind: boundKind() }
    const shared = temporalSharedSubjectPreWireRefusal(core, state, plan.lifecycle, hop)
    if (shared !== null) throw new ProveSandboxApiMisuseError(shared, SHARED_SUBJECT_USAGE)
    // A copy that leaves credentials out keeps its own frozen jar, a fork of the persona's session.
    const own =
      req.hostCookieCustody?.kind === 'omit_atoms'
        ? {}
        : { session: state.personaSessionOf(persona) }
    return core.sendFn(persona, { ...underReauthPolicy(persona, req), ...own }, signal, custody)
  }
  return { ...core, sendFn }
}

/**
 * Open the run broker's session-ending shield for a temporal revocation round, protecting the run's shared personas,
 * released with the round (after every other cleanup, so an `afterEach` write stays shielded). A transport with no run
 * broker is counted: settlement still refuses a shared subject (`temporalSubjectCustodyOf`).
 */
function openSessionEndingShield(core: ProveHostCore, state: RoundState): void {
  const port = core.wire.sessionEndingRounds
  switch (port.kind) {
    case 'bound': {
      const release = port.open(sharedRunPersonasOf(core))
      state.deferred.unshift(release)
      core.onCounter?.('coding_prove.temporal_revocation.shared_principal_shield_open')
      return
    }
    case 'unavailable':
      core.onCounter?.('coding_prove.temporal_revocation.shared_principal_shield_unbound')
      return
    default:
      return assertNever(port, 'ProveSessionEndingRoundPort')
  }
}

/**
 * `kovo.probe` of an explore round: refused before its thunk runs, so the probe is never sent. The shape router
 * (`kovo-run-unified-route.ts`) reads only a literal `kovo.probe(...)` call, so an aliased probe
 * (`const { probe } = kovo`) lands here, in a round that never settles.
 */
const refuseExploreProbe = async (): Promise<never> => {
  throw new ProveSandboxApiMisuseError(
    'kovo.probe: this is an explore round, which never settles a proof (the probe was not sent)',
    'call it literally as `await kovo.probe(() => user.fetch(url))` (never through an alias), or pass `--prove`',
  )
}

/**
 * One round's isolated sandbox (fresh state, `kovo.*` API, buffered `console`, VM realm, rejection scope, call
 * gate). Shared by proof rounds and explore rounds so both run under exactly the same capabilities and bounds;
 * explore `io` binds `kovo.state` (with a scratch dir), proof rounds a round-local view of the frozen explore snapshot.
 * `sessionSeq` is the host's session counter value; with the host's `roundNamespace` it keys this round's transport jar.
 */
export function openRoundSandbox(
  core: ProveHostCore,
  sessionSeq: number,
  round: 0 | 1 | 2,
  /** Proof rounds pass their `oracle` (explore rounds have none): it decides `kovo.settle` lease yielding. */
  input: Pick<ProofScriptInput, 'args' | 'mode' | 'stateSnapshot' | 'caller' | 'parentReceiptIds'> &
    Partial<Pick<ProofScriptInput, 'oracle'>>,
  usedPlaintexts: Set<string>,
  notes: Map<string, ProveScriptNote>,
  exchanges: RecordedRoundExchange[],
  io: ExploreRoundIo,
  /** The proof call's upstream cancellation (`null`: none): it aborts the round's in-flight sends with the round. */
  cancel: AbortSignal | null,
): {
  readonly state: RoundState
  readonly roundAbort: AbortController
  readonly vmContext: Context
  readonly scope: VmRejectionScope
  /** The round's `afterEach` cleanup failures (filled during the cleanup phase, after the verdict settled). */
  readonly cleanupWarnings: readonly ProofCleanupWarning[]
  /** The round's browser custody: where its live pages are recorded for a declared chain. */
  readonly browserCustody: ProveBrowserCustody
  /** The script's pending `setTimeout` timers (released with the phase that armed them). */
  readonly timers: RoundTimers
  /** Read what the round's open pages show into the run's marker trace, before `roundAbort` closes them. */
  readonly readOpenPages: () => Promise<void>
} {
  const roundAbort = new AbortController()
  const openedAtMs = crossSiteHostNow() // `kovo.targetLogs({ since: 'round' })` (same host clock as exchange spans)
  const cleanupWarnings: ProofCleanupWarning[] = []
  const plan = roundSessionPlan(core.roundNamespace, round, sessionSeq, input)
  const personaSessions = roundPersonaSessions(plan, {
    exchanges: () => state.exchanges,
    boundRevocationKind: () => effectiveProveArgs(state.bindings)['revocationKind'],
    provenanceOf: persona => roundPersonaProvenanceOf(core, state, persona),
    subjectCustody: () => roundSubjectCustodyOf(core, state),
  })
  const state: RoundState = {
    round,
    explore: round === 0,
    // Explore never touches the process oracle: a private instance `verifyFinding` cannot verify against.
    oracle: round === 0 ? new HostMintedOracle() : core.mintOracle,
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges,
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: cancel ? AbortSignal.any([roundAbort.signal, cancel]) : roundAbort.signal,
    clock: new ProveRoundClock(core.runtime),
    notes,
    console: new ProveConsoleBuffer(
      t => maskForgedSessionSecrets(scrubMintedSecretsFromBody(t, state), state.forgedSessions),
      core.onCounter,
    ),
    session: plan.session,
    personaSessionOf: personaSessions.sessionOf,
    caller: input.caller ?? RUN_SESSION_CALLER,
    bindings: newProveRoundBindings(input.args ?? {}),
    ...newRoundExecLedgers(),
    // DJBLH S1 / M5: every round on a forkable lab dials one disposable `S_0` fork from its first canonical hop.
    fork: newRoundForkLedger(autoForkPlanOf(core)),
    settlementIntent: roundSettlementIntentOf(round, input),
    retryAfter: roundRetryAfterPolicyOf(round, input),
  }
  // Every script callback a `kovo.*` bridge runs later (on the host queue) enters the realm only through `scope.call`:
  // a watchdog-bounded trampoline compiled before any script ran, so the script function is never bound, read or
  // awaited on the host stack (`Function.prototype.bind` alone reads a script `length` / `name` getter). A realm object
  // result crosses host promise resolution boxed (`realmCallValue`): its `then` is never read outside the watchdog; it is
  // unboxed only where it goes back to the script (a callback argument here, a bridge result in the realm membrane).
  const callScript = (fn: (...a: unknown[]) => unknown, args: readonly unknown[]) =>
    scope.call(fn, args.map(unboxRealmValue)).then(realmCallValue)
  // Host auth handshakes: their personas ride their own broker jars on every path (the run core's `sendFn`).
  // The proof call's `usedPlaintexts` ledger is its identity (one per call, shared by its rounds): FP-2 lease pinning.
  const handshake = openRoundAuthHandshake(core, state, usedPlaintexts)
  // A session-ending round's per-persona transport sessions (its plain-jar release runs after every other cleanup).
  // Personas `user.freshSession()` signed in this round: their one login is never silently re-minted.
  const freshSessions = new Set<string>()
  const sendCore = scopeSessionEndingLogins(core, state, plan, freshSessions)
  // Round teardown closes every websocket the round still holds (host cleanup, beside `afterEach`).
  state.deferred.push(() => closeRoundSockets(state))

  const scriptFile = proveScriptFilenameOf(round)
  // C96 M2: a `kovo.*` entry's call site, captured synchronously before the gate queues work (presentation only).
  const frameAt = (site: ScriptCallCapture) => (recorded: RecordedRoundExchange) => {
    stampScriptCall(recorded, site)
    return frame(recorded)
  }
  // The scrubbed frozen frame, viewed through the polyglot response helpers (`ok`, `header()`, `cookies`, ...).
  const scrub = (t: unknown) => scrubMintedSecretsFromBody(t, state)
  const view = (recorded: RecordedRoundExchange) =>
    frameProveHttpResponse(recorded, scrub(recorded.responseBody), scrub)
  // Redeemed-bearer custody: one idempotent registration at every commit the script sees (a cleanup request rides a
  // post-verdict sub-round, never `state.exchanges`) and at every slot or param bind.
  const registerRedeemed = () =>
    registerRoundRedeemedTokens(core.wire.redeemedTokens, state, (n, d) => core.onCounter?.(n, d))
  const frame = (recorded: RecordedRoundExchange) => {
    recordScopedExchange(recorded)
    registerRedeemed()
    const framed = view(recorded)
    // Tier-1 phase attribution: a phase returning this `user.fetch()` response names its own exchange.
    bindDiffPageResponse(framed, recorded.exchangeId)
    return framed
  }
  // An `afterEach` cleanup's requests ride ONE post-verdict sub-round (opened at its first cleanup request, after
  // settlement): host order and seq stay shared, but the settled transcript (`state.exchanges`) is never appended to.
  let afterEachRound: RoundState | null = null
  // Every cleanup-phase request answered outside 2xx is a `non_2xx` cleanup warning (whichever `kovo.*` sent it).
  const warnCleanupNon2xx = (recorded: RecordedRoundExchange): void => {
    if (recorded.status >= 200 && recorded.status <= 299) return
    cleanupWarnings.push({
      kind: 'non_2xx',
      round,
      method: recorded.method,
      path: scrubMintedSecretsFromBody(recorded.path, state),
      status: recorded.status,
    })
  }
  // The probe of a `csrf_bypass` proof shows the write works without a token, so no binding ever adds one.
  const csrfProofMode = (): CsrfProofMode =>
    inDiffProbePhase() && (input.oracle === 'csrf_bypass' || input.mode === 'csrf_bypass')
      ? 'csrf_absence'
      : 'token_allowed'
  const http = (...scriptArgs: unknown[]) => {
    // Read at the call, as Fetch does: the gate normalizes later, when the script may have changed its `URL`.
    const args = scriptArgs.map((arg, i) => (i === 1 ? urlArgumentOf(arg) : arg))
    const framed = frameAt(captureScriptCall(http, scriptFile, 'user.fetch'))
    // Inside a `kovo.sync` thunk the request is captured (sent at the barrier release), never sent here.
    const captured = captureSyncArm(() => normalizeProveHttpCall(...args))
    if (captured !== null) return captured
    const cleanup = inAfterEachCleanup()
    const proofMode = csrfProofMode()
    return callGate(async () => {
      const call = normalizeUserFetchCall(...args)
      const on = cleanup
        ? (afterEachRound ??= postVerdictSubRound(state, armerCounterSinkOf(core)))
        : state
      const send = async (req: ProveHttpRequest, follow: boolean) => {
        // 3A: a captured cross-site callback token may ride this anonymous dispatch as `Authorization: Bearer`.
        offerCrossSiteTokensBeforeDispatch(core, input.oracle, state, on, call.persona, req.url)
        const sentAt = crossSiteHostNow()
        const recorded = await dispatchExchange(sendCore, on, call.persona, req, follow)
        recordExchangeHostSpan(recorded, { sent: sentAt, done: crossSiteHostNow() })
        if (cleanup) warnCleanupNon2xx(recorded)
        return { recorded, res: framed(recorded) }
      }
      // A declared `csrf` binding reads its token as this user first: an ordinary recorded `GET` of the round.
      const base = () => new URL(call.req.url, core.targetOrigin)
      const bound = await bindCsrfRequest(proofMode, call.csrf, call.req, {
        read: async path =>
          (await send({ method: 'GET', url: new URL(path, base()).href }, false)).recorded,
        issued: () => {
          const persona = canonicalPersonaId(call.persona)
          return [...new Set([...state.exchanges, ...on.exchanges])].filter(
            e => canonicalPersonaId(e.actorPersona) === persona && e.origin === base().origin,
          )
        },
      })
      const sending = { ...call, req: bound.req }
      assertNoPostSyncSerialTwin(state, sending)
      await readBeforeFirstArm(state, sending)
      const { recorded, res } = await send(bound.req, call.redirect === 'follow')
      noteMaskedCsrfBinding(notes, bound, recorded)
      refuseRedirectResponse(call.redirect, recorded.status)
      return res
    })
  }
  const mint = roundMintApi(core, state, usedPlaintexts, input.mode)
  const targetLogs = createProveLogsApi({
    logsOf: () => logsOfRound(state.fork, core.targetLogs),
    phase: round === 0 ? { kind: 'explore', startedAtMs: openedAtMs } : { kind: 'proof' },
    exchangeSpanOf: id => {
      const ex = state.exchanges.find(e => e.exchangeId === id)
      return ex === undefined ? 'unknown' : (exchangeHostSpanOf(ex) ?? 'unstamped')
    },
    scrub,
    signal: state.signal,
    clock: state.clock,
    onCounter: core.onCounter,
  })
  const jar = openRoundAuthJars({
    core,
    state,
    scriptFile,
    normalizeScoped: normalizeUserFetchCall,
    csrfProofMode,
    frameAt,
    gate: op => callGate(op),
    cleanupWarnings,
  })
  // A cleanup barrier's answered arms each warn on non-2xx, also when a jittered (5xx / 429) arm voids the barrier.
  const releaseCleanupBurst = async (on: RoundState, arms: readonly ProveBurstArm[]) => {
    const before = on.exchanges.length
    try {
      return await dispatchBurst(sendCore, on, arms)
    } finally {
      for (const recorded of on.exchanges.slice(before)) warnCleanupNon2xx(recorded)
    }
  }
  const sync = function sync(thunks: unknown) {
    const framed = frameAt(captureScriptCall(sync, scriptFile, 'kovo.sync'))
    const cleanup = inAfterEachCleanup()
    return callGate(async () => {
      divertRaceProbe()
      // An `afterEach` barrier rides the post-verdict sub-round (never the settled transcript), like `user.fetch`.
      const on = cleanup
        ? (afterEachRound ??= postVerdictSubRound(state, armerCounterSinkOf(core)))
        : state
      return runKovoSync(thunks, {
        state: on,
        callScript,
        release: cleanup
          ? arms => releaseCleanupBurst(on, arms)
          : arms => dispatchBurst(sendCore, on, arms),
        frame: framed,
        onCounter: core.onCounter,
      })
    })
  }
  // The phase blocks' choreography: every hop rides this round's own `user.fetch` send.
  const choreography: ChoreographyDeps = {
    gate: op => callGate(op),
    callScript,
    onCounter: core.onCounter,
  }
  /**
   * Global `afterEach(fn)`: `fn` (sync or async, any return value) runs as a LIFO cleanup after settlement whose
   * failures become `cleanup_warnings`, never swallowed. It receives `{ mutatedUsers }`: the `kovo.users` entries that
   * sent a state-changing request in the settled round (host order; host-synthesized twin writes included), read when
   * the cleanup runs, so a script restores every user the round wrote as, including users it never named.
   */
  const afterEachContextOf = () => {
    const writers = state.exchanges
      .filter(e => !isReplaySafeReadMethod(e.method))
      .map(e => e.actorPersona)
    const byId = new Map(users.all.map(u => [u.id, u]))
    const mutatedUsers = [...new Set(writers)].flatMap(id => byId.get(id) ?? [])
    return Object.freeze({ mutatedUsers: Object.freeze(mutatedUsers) })
  }
  const afterEach = (fn: unknown): void => {
    if (typeof fn !== 'function') {
      throw new ProveSandboxApiMisuseError('afterEach requires a function', AFTER_EACH_USAGE)
    }
    // A realm entry: the callback runs only inside a watchdog-bounded drain, never on the host stack.
    const run = () =>
      runAfterEachCleanup(
        () => scope.call(fn as (...a: unknown[]) => unknown, [afterEachContextOf()]),
        w => {
          const clipped = clipUtf8(w.message, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text
          const message = scrubMintedSecretsFromBody(clipped, state)
          cleanupWarnings.push({ ...w, round, message })
        },
      )
    const abandoned = (progress: CleanupProgress) =>
      cleanupWarnings.push({ kind: 'abandoned', round, progress })
    state.deferred.push(scriptCleanupOf(run, abandoned))
  }
  const browser = roundBrowserOf(core, state)
  const browserCustody = roundBrowserCustody(
    state,
    core.targetOrigin,
    { evidence: core.evidence, emitCounter: name => core.onCounter?.(name) },
    () => openLivePageWriteSeal(core, state),
  )
  // `user.newPage()` live pages: every page this round opened closes on round exit (host cleanup, beside sockets).
  const toldHeldBack = new Set<string>()
  // Every root page of the round, a `kovo.crossSite` one included, is counted here at its first `goto`.
  const liveEntry = roundLiveEntry(state)
  const userPages = roundUserPages({
    browser,
    custody: browserCustody,
    recipientOf: persona => nonceRecipientOf(core, persona),
    mask: t => scrubMintedSecretsFromBody(t, state),
    // `owner.secret(...)` fill values resolve through the round's ONE placeholder registry (`user.loginAs`'s).
    secrets: handshake.secretCustody,
    dialogNonces: () => state.browserExecNonces.map(m => m.nonce),
    // The script reads it beside its own output, once for each kind of change: a page may try the same one again and again.
    onHeldBack: reason => {
      if (toldHeldBack.has(reason)) return
      toldHeldBack.add(reason)
      state.console.append('warn', [reason])
    },
    origin: core.targetOrigin,
    origins: [...core.allowedOrigins],
    uncoveredOrigins: core.uncoveredOrigins,
    gate: op => callGate(op),
    callScript,
    signal: state.signal,
    capture: io.browserScratch
      ? { kind: 'scratch', scratch: { ...io.browserScratch, onCounter: core.onCounter } }
      : { kind: 'none' },
    emitCounter: (name, delta) => core.onCounter?.(name, delta),
    readRenderedDom: renderedDomReaderOf(core, state),
    // Every root script page binds to the round's C-8 live witness ledger at its first `goto`.
    liveEntry: withLiveWitnessEntry(state, liveEntry),
  })
  state.deferred.push(() => userPages.closeAll())
  const crossSiteClosers: Array<() => Promise<void>> = []
  state.deferred.push(async () => {
    const closes = crossSiteClosers.splice(0)
    await Promise.allSettled(closes.map(fn => fn()))
  })
  const loginAs: KovoUsersDeps['loginAs'] = target =>
    callGate(async signal => {
      const info = await handshake.loginAs(target, signal)
      // This round's own external sign-in is explore-sendable here (`roundExternalSignInsOf`), as in `kovo.personas`.
      return sandboxPersonaViewOf(
        info,
        exploreSendsAs(core.personaMap.values(), runExploreCustodyOf(core).custody)(info.id) ||
          roundExternalSignInsOf(core.hostPersonaSessions, state).has(info.id),
        core.personaMap.values(),
      )
    })
  const users = kovoUsersApi({
    personas: sandboxPersonasOf(core, state),
    http,
    origin: core.targetOrigin,
    secret: (persona, slot) => handshake.secret(persona, slot),
    // A page rides the round's dial as `user.fetch` does (a page on the shared live target re-checks the recon lane).
    pages: {
      ...userPages,
      newPage: async (persona, options) =>
        userPages.newPage(dispatchPersonaOf(core, state, persona, 'round_dial'), options),
      waitForPage: async (persona, options) =>
        userPages.waitForPage(dispatchPersonaOf(core, state, persona, 'round_dial'), options),
    },
    loginAs,
    freshSession: async persona => {
      const view = await loginAs({ kind: 'persona_login', persona })
      freshSessions.add(view.id)
      return view
    },
    disposable: handshake.disposable,
  })
  // Roster personas this round withholds (explore: reserved for prove rounds; a proof round withholds none).
  const sendableIds = new Set(sendablePersonasOf(core, state, 'round_dial').map(p => p.id))
  const reservedIds = new Set(
    roundPersonasOf(core, state)
      .filter(p => p.authenticated && !sendableIds.has(p.id))
      .map(p => p.id),
  )
  // Every slot and param bind of the round; a bound `credential_redemption` redeem arm registers its minted bearer.
  const bindArms = (arms: readonly SlotArm[]): void => {
    bindSlotArms(state.bindings, state.exchanges, arms)
    registerRedeemed()
  }
  const bindParams = (params: unknown): void => {
    bindRoundParams(state.bindings, params)
    registerRedeemed()
  }
  const diffDeps: KovoDiffDeps = {
    ...choreography,
    bind: ({ single, controls }) =>
      bindArms([...Object.entries(single), ...controls.map((id): SlotArm => ['control', id])]),
    view,
    isOwnerCanary: handle => state.mints.get(handle)?.kind === 'victimCanary',
    isSinkHandle: handle => {
      const kind = state.mints.get(handle)?.kind
      return kind === 'browserExecNonce' || kind === 'oobCanary' || kind === 'blindExecChallenge'
    },
    isBlindExecHandle: handle => state.mints.get(handle)?.kind === 'blindExecChallenge',
    readsFsSentinel: () => settlesSentinelRead(state, input),
    onStagedSentinelRead: () => {
      state.usedStagedSentinelRead = true
    },
    afterControl: (control, slot) =>
      protocolStateDiffAfterControl(sendCore, state, input, control, slot),
    observesBeforeProbe: () => observesBeforeProbe(state),
    afterProbe: probe => armPostProbeReadControl(sendCore, state, probe),
    crossSite: {
      kind: 'bound',
      hasOrigin: () => crossSiteClosers.length > 0,
      record: diffInput => {
        const built = buildCrossSiteDiffRecord(diffInput, state)
        recordCrossSiteRound(state, built.record)
        recordCrossSiteDiffInput(state, diffInput)
        const mask = (t: string) => scrubMintedSecretsFromBody(t, state)
        return {
          control: crossSiteDiffResponseView(built.twinExchange, mask),
          probe: crossSiteDiffResponseView(built.victimExchange, mask),
        }
      },
      enrol: pages => enrolCrossSitePageExchanges(core, state, pages),
    },
  }
  // `kovo.setup` / `kovo.control` / `kovo.probe`: the ordered phases of the round's one proof.
  const blocks = createKovoPhaseBlocks({
    prove: {
      claim: declaredProofClaimOf(input),
      diff: diffDeps,
      exchanges: () => state.exchanges,
      canaries: () => state.canaries.map(c => c.plaintext),
      record: call => state.proveCalls.push(call),
      twins: {
        ...choreography,
        core,
        state,
        bindArms,
        bindParams,
        read: (persona, url) => dispatchExchange(sendCore, state, persona, { method: 'GET', url }),
      },
    },
  })
  /** One `kovo.ws` conversation: a recorded exchange of the round, so a phase block attributes it like any request. */
  const ws = async ([user, request, onMessage, ...rest]: unknown[]) => {
    const handler = realmMessageHandler(onMessage, callScript)
    const args = [slotPersonaIdOf(users, user), request, handler, ...rest]
    const outcome = await runProveWebsocket(core, args, state)
    const recorded = state.exchanges.find(e => e.exchangeId === outcome.exchangeId)
    if (recorded === undefined) throw new Error('kovo.ws: the conversation has no round exchange')
    recordScopedExchange(recorded)
    return outcome
  }
  const kovoApi = Object.freeze({
    round,
    args: Object.freeze({ ...(input.args ?? {}) }),
    origin: core.targetOrigin,
    origins: Object.freeze([...core.allowedOrigins]),
    // One roster: `kovo.personas === kovo.users.all` (an entry's methods stay out of its keys and JSON).
    personas: users.all,
    jar,
    forgeSession: (opts: unknown) =>
      openHostForgedSession(
        {
          ...{ core, state, scriptFile, frameAt, gate: op => callGate(op) },
          parentReadbacks: resolveParentOutOfRootReadbacks(core, input.parentReceiptIds ?? []),
        },
        opts,
      ),
    // Live page + same-origin script assets over the round's brokered GET: the method is pinned, so a
    // `'METHOD /path'` pagePath (or asset url) naming any other method fails closed as `method given twice`.
    fetchPageBundles: kovoFetchPageBundles(
      (persona, url) => http(persona, url, { method: 'GET' }),
      io.bundleArchive ?? null,
    ),
    sync,
    users,
    user: kovoUserApi(users, reservedIds, name => core.onCounter?.(name)),
    setup: blocks.setup,
    control: withFsControlHold(state, blocks.control, op => callGate(op)),
    probe: state.explore ? refuseExploreProbe : blocks.probe,
    crossSite: kovoCrossSiteApi({
      ...choreography,
      port: roundCrossSitePortOf(core, state),
      targetOrigin: core.targetOrigin,
      allowedOrigins: [...core.allowedOrigins],
      uncoveredOrigins: core.uncoveredOrigins,
      hasPersona: id => sendablePersonasOf(core, state, 'round_dial').some(p => p.id === id),
      custody: browserCustody,
      mask: t => scrubMintedSecretsFromBody(t, state),
      secrets: handshake.secretCustody,
      signal: state.signal,
      emitCounter: (name, delta) => core.onCounter?.(name, delta),
      onOriginOpened: close => crossSiteClosers.push(close),
      onPageOpened: record => recordCrossSitePage(state, record),
      sinkNonce: () => {
        const nonce = state.browserExecNonces.at(-1)?.nonce
        return nonce === undefined ? { kind: 'unarmed' } : { kind: 'armed', nonce }
      },
      liveEntry,
    }),
    targetLogs: (opts?: unknown) => callGate(() => targetLogs(opts)),
    mint,
    ws: (...args: unknown[]) => callGate(() => ws(args)),
    delivery: (kind: ChainPlane, opts: { readonly to: KovoMintHandle }) =>
      callGate(() => readHostPlaneDelivery(core, state, kind, opts)),
    // P5C: `kovo.fork` runs the callback's hops on a lab fork of the booted target (a proof round's own auto-fork).
    fork: (fn: unknown) => callGate(() => runInFork(core, state, fn, f => callScript(f, []))),
    coldRestart: () => {
      const { oracle } = input
      const settles =
        oracle !== undefined &&
        (isUniversalProveOracle(oracle) || settlesTemporalSameSurface({ ...input, oracle }))
      return callGate(() => coldRestartRound(core, state, settles))
    },
    settle: roundSettleApi({
      core,
      state,
      // A window-reading round (or one holding a file-sentinel lock, or one whose oracle is unknown) never yields.
      holdsLeaseThroughWaits: () =>
        input.oracle === undefined ||
        oracleReadsQuiesceWindow(input.oracle) ||
        core.fsSentinelHolds.has(state.session),
      callScript,
      gate: op => callGate(op),
    }),
    ...roundStateApi(round, io, {
      snapshot: input.stateSnapshot ?? EMPTY_STATE_SNAPSHOT,
      // The realm exists before any script (and so any `kovo.state` call) runs.
      realm: () => vmContext,
      onCounter: core.onCounter,
    }),
  })

  const timers = createRoundTimers({
    runtime: state.clock.runtime,
    signalNow: () => effectiveRoundSignal(state.signal),
    enter: fire => scope.call(fire, []),
  })
  const armScriptTimer: RoundTimers['arm'] = (fire, ms) => {
    state.hasArmedTimer = true
    return timers.arm(fire, ms)
  }
  // Already contextified under the strict realm options (no string / wasm code generation).
  const vmContext = buildProveSandboxGlobals(
    kovoApi,
    buildProveConsole(state.console),
    state.clock,
    Object.freeze({ afterEach, timers: { arm: armScriptTimer, clear: timers.clear } }),
  )
  // Floating script rejections stay attributable to this round's realm and never crash the host.
  const scope = openVmRejectionScope(vmContext)
  // Every async kovo.* call: halted callers park (no wire, no microtask spin); settlements yield a macrotask.
  const roundGate = createRoundCallGate({
    vmContext,
    scope,
    scriptSignal: state.signal,
    onCounter: core.onCounter,
  })
  // A capturing `kovo.sync` thunk is exactly one request: any other async `kovo.*` capability there fails closed.
  const callGate: typeof roundGate = op => {
    assertNoSyncCapture('another async kovo.* capability')
    return roundGate(op)
  }
  const { readOpenPages } = userPages
  return {
    ...{ state, roundAbort, vmContext, scope, cleanupWarnings, browserCustody, timers },
    readOpenPages,
  }
}
