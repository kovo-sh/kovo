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
  kovoUsersApi,
  runKovoSync,
} from './prove-actor-surface.ts'
import {
  RUN_SESSION_CALLER,
  type ProofCleanupWarning,
  type ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../../proof-receipt.ts'
import { registerRoundRedeemedTokens } from './prove-redeemed-token-custody.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  applyProveBindCall,
  effectiveProveArgs,
  newProveRoundBindings,
} from './prove-explicit-bindings.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  createRoundCallGate,
  inAfterEachCleanup,
  runAfterEachCleanup,
  runRoundSettlePoll,
} from './prove-round-lifecycle.ts'
import { postVerdictSubRound } from './auto-armer/engine.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { ProveRoundClock } from './prove-realm-microtasks.ts'
import { kovoFetchPageBundles } from './prove-page-bundles.ts'
import { roundBrowserQuiesceOf } from './prove-round-quiesce.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { buildProveConsole, ProveConsoleBuffer } from './prove-console.ts'
import {
  sandboxScopeMetadataOf,
  roundBrowserApi,
  roundStateApi,
  type ExploreRoundIo,
} from './prove-explore.ts'
import {
  openVmRejectionScope,
  realmCallValue,
  unboxRealmValue,
  type VmRejectionScope,
} from './vm-rejection-scope.ts'
import {
  buildProveSandboxGlobals,
  normalizeProveByteHttpCall,
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
  type ProveScriptNote,
} from './prove-sandbox-api.ts'
import { frameProveHttpResponse } from './prove-web-response.ts'
import {
  dispatchPersonaOf,
  exploreSendableIdsOf,
  releaseRoundQuiesce,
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
import { oracleModeContractsOf } from './prove-oracle-routing.ts'
import { upstreamLoginSessionKey } from '../../broker-session-isolation.ts'
import {
  closeRoundSockets,
  newRoundExecLedgers,
  scrubMintedSecretsFromBody,
  type RoundState,
} from './prove-round-state.ts'
import { roundSettlementIntentOf } from './prove-arm-plan.ts'
import {
  roundPersonaSessions,
  roundSessionLifecycleOf,
  type RoundSessionPlan,
  sessionEndingAutoReauth,
} from './prove-session-lifecycle-custody.ts'
import {
  roundPersonaProvenanceOf,
  roundSubjectCustodyOf,
  sharedRunPersonasOf,
  temporalSharedSubjectPreWireRefusal,
} from './prove-temporal-subject-custody.ts'

const SHARED_SUBJECT_USAGE =
  "kovo.users.disposableUser as the revoked subject, then kovo.bind({ params: { revocationKind: '<kind>' } })"
import { roundRetryAfterPolicyOf } from './prove-rate-limit-probe.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { runProveWebsocket } from './prove-ws-dispatch.ts'
import { dispatchBurst } from './prove-burst.ts'
import {
  captureScriptCall,
  proveScriptFilenameOf,
  type ScriptCallCapture,
  stampScriptCall,
} from './unsat-callsite-table.ts'
import { crossSiteHostNow } from '../../boundary/browser/cross-site-wire-recorder.ts'
import { roundMintApi } from './prove-host-mints.ts'
import { createProveLogsApi } from './prove-logs.ts'
import {
  bindDiffPageResponse,
  kovoDiffApi,
  type DiffCallRecord,
  type KovoDiffDeps,
} from './prove-diff.ts'
import { resolveBindSetup } from './prove-bind-setup.ts'
import { kovoProveApi } from './prove-prove-api.ts'
import {
  kovoProveSlotApi,
  kovoSolveBaselineApi,
  type SlotSolverDeps,
} from './prove-slot-and-baseline-solver.ts'
import { protocolStateDiffAfterControl } from './oracles/protocol-state.settle.ts'
import { crossSiteDiffResponseView, kovoCrossSiteApi } from './prove-cross-site.ts'
import { enrolCrossSitePageExchanges } from './prove-cross-site-enrol.ts'
import { offerCrossSiteTokensBeforeDispatch } from './prove-cross-site-redeemed-tokens.ts'
import {
  buildCrossSiteDiffRecord,
  exchangeHostSpanOf,
  recordCrossSiteClickjackingRound,
  recordCrossSitePage,
  recordCrossSiteRound,
  recordExchangeHostSpan,
} from './prove-cross-site-settlement.ts'
import {
  beginScopedSeries,
  recordScopedExchange,
  runExchangeScope,
  type ChoreographyDeps,
} from './prove-exchange-scope.ts'
import { roundBrowserCustody } from './prove-browser-exec-settlement.ts'
import { roundLiveEntry } from './prove-live-nav-arms.ts'
import { withLiveWitnessEntry } from './prove-browser-exec-live-witness.ts'
import { roundUserPages } from './prove-playwright-page.ts'
import { openPlaywrightRoundRecorder } from './prove-playwright-round-recorder.ts'
import { assertNoStringifiedPathSegment } from './prove-url-literal-segments.ts'
import { appendChainHop, bindChainValueFromHop, declareRoundChain } from './prove-chain-ledger.ts'
import { chainPlaneBindPortsOf } from './prove-chain-plane-capture.ts'
import {
  assertCanonicalUniverse,
  exploreForkStateOf,
  newRoundForkLedger,
  runInFork,
  runRaceFork,
} from './prove-fork-universe.ts'
import { openRoundAuthHandshake } from './prove-auth-handshake-round.ts'
import { openRoundAuthJars } from './prove-auth-jar-transition.ts'

const EMPTY_STATE_SNAPSHOT: Readonly<Record<string, unknown>> = Object.freeze({})

const KOVO_SETTLE_USAGE =
  'await kovo.settle(() => kovo.http(persona, url), { windowMs?: number }) -> { outcome, budgetMs, reads }'
const SETTLE_READ_SCOPE = { seriesRead: true } as const
const AFTER_EACH_USAGE =
  'afterEach(async ({ mutatedUsers }) => { for (const u of mutatedUsers) await owner.fetch(url(u), { method: "DELETE" }) })'

const settleMisuse = (problem: string) =>
  new ProveSandboxApiMisuseError(`kovo.settle: ${problem}`, KOVO_SETTLE_USAGE)

/** `kovo.settle` options: only `windowMs` (finite, non-negative ms); anything else is misuse. */
function settleWindowOf(raw: unknown): number | undefined {
  if (raw === undefined) return undefined
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw settleMisuse('options must be a plain object')
  }
  const unknownKeys = Object.keys(raw).filter(k => k !== 'windowMs')
  if (unknownKeys.length > 0) throw settleMisuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  const windowMs = (raw as { windowMs?: unknown }).windowMs
  if (windowMs === undefined) return undefined
  if (typeof windowMs !== 'number' || !Number.isFinite(windowMs) || windowMs < 0) {
    throw settleMisuse('windowMs must be a finite, non-negative number of milliseconds')
  }
  return windowMs
}

/**
 * `kovo.settle(read, opts?)`: the host re-runs the script's `read` callback (each run must await >= 1 `kovo.http`)
 * every registered poll interval until two consecutive reads' LAST host-recorded responses share a normalized digest
 * (`runRoundSettlePoll`), returning the full series. Inside a role-scoped
 * `kovo.diff` arm every read carries that arm's role.
 */
function roundSettleApi(deps: {
  readonly core: ProveHostCore
  readonly state: RoundState
  /** Whether the round keeps its exclusive origin lease through every settle wait (else it yields it). */
  readonly holdsLeaseThroughWaits: () => boolean
  /** Enter the script's `read` through `VmRejectionScope.call` (a realm drain under the round clock). */
  readonly callScript: (fn: (...a: unknown[]) => unknown) => Promise<unknown>
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
}): (read: unknown, opts?: unknown) => Promise<unknown> {
  const { core, state } = deps
  return (read, opts) => {
    if (typeof read !== 'function') throw settleMisuse('read must be a function')
    const windowMs = settleWindowOf(opts)
    return deps.gate(async () => {
      beginScopedSeries()
      const res = await runRoundSettlePoll({
        clock: state.clock,
        scriptSignal: state.signal,
        windowMs,
        readsOriginQuiesceWindow: deps.holdsLeaseThroughWaits(),
        releaseLease: () => releaseRoundQuiesce(core, state.session),
        read: async () => {
          const run = await runExchangeScope(SETTLE_READ_SCOPE, () =>
            deps.callScript(read as (...a: unknown[]) => unknown),
          )
          const last = run.recorded.at(-1)
          if (last === undefined) throw settleMisuse('each read must await a kovo.http request')
          return { value: run.value, sample: { status: last.status, body: last.responseBody } }
        },
        project: r => r.sample,
        onCounter: core.onCounter,
      })
      const reads = res.reads.map(r =>
        Object.freeze({ atMs: r.atMs, digest: r.digest, value: unboxRealmValue(r.value.value) }),
      )
      return Object.freeze({
        outcome: res.outcome,
        budgetMs: res.budgetMs,
        reads: Object.freeze(reads),
      })
    })
  }
}

function roundSessionPlan(
  round: 0 | 1 | 2,
  sessionSeq: number,
  input: Pick<ProofScriptInput, 'mode'> & Partial<Pick<ProofScriptInput, 'oracle'>>,
): RoundSessionPlan {
  const key = `${round === 0 ? 'explore' : `r${round}`}:${sessionSeq}`
  if (round === 0 || input.oracle === undefined) return { kind: 'round_jar', session: key }
  const lifecycle = roundSessionLifecycleOf(oracleModeContractsOf(input.oracle, input.mode))
  switch (lifecycle.kind) {
    case 'session_preserving':
      return { kind: 'round_jar', session: key }
    case 'session_ending':
      return {
        kind: 'session_ending',
        session: upstreamLoginSessionKey(key),
        roundJar: key,
        lifecycle,
      }
    default:
      return assertNever(lifecycle, 'RoundSessionLifecycle')
  }
}

/**
 * The round's view of `core` whose sends key each persona's transport session through the round's one resolver
 * (`state.personaSessionOf`, {@link roundPersonaSessions}), so a host replay (`prepareExchange`) of a persona rides the
 * session its script hops rode and vice versa. The plain jar is released at round end. Every send after the round's
 * session-end cause arm rides with broker auto re-auth disabled (`sessionEndingAutoReauth`), so the end reaches the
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
  keyed: ReadonlyMap<string, string>,
): ProveHostCore {
  if (plan.kind === 'round_jar') return core
  // Registered before any other round cleanup, so it runs after all of them (cleanups run in reverse order).
  state.deferred.push(() => {
    if ([...keyed.values()].includes(plan.roundJar)) core.wire.endSession(plan.roundJar)
  })
  if (plan.lifecycle.endingRole === 'revocationEvent') openSessionEndingShield(core, state)
  const boundKind = () => effectiveProveArgs(state.bindings)['revocationKind']
  const send: ProveHostCore['sendFn'] = (persona, req, signal, custody) => {
    const hop = { persona, method: req.method, boundKind: boundKind() }
    const shared = temporalSharedSubjectPreWireRefusal(core, state, plan.lifecycle, hop)
    if (shared !== null) throw new ProveSandboxApiMisuseError(shared, SHARED_SUBJECT_USAGE)
    const reauth = sessionEndingAutoReauth(plan.lifecycle, state.exchanges)
    if (reauth.kind === 'disabled') core.onCounter?.(reauth.counter)
    const disable = reauth.kind === 'disabled' ? { disableAutoReauth: true } : {}
    return core.sendFn(
      persona,
      { ...req, ...disable, session: state.personaSessionOf(persona) },
      signal,
      custody,
    )
  }
  const sendFn =
    core.sendFn.byteBodies === true ? Object.assign(send, { byteBodies: true as const }) : send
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
 * One round's isolated sandbox (fresh state, `kovo.*` API, buffered `console`, VM realm, rejection scope, call
 * gate). Shared by proof rounds and explore rounds so both run under exactly the same capabilities and bounds;
 * explore `io` binds `kovo.state` (with a scratch dir), proof rounds a round-local view of the frozen explore snapshot.
 * `sessionSeq` is the host's run-unique session counter value for this round's transport jar key.
 */
export function openRoundSandbox(
  core: ProveHostCore,
  sessionSeq: number,
  round: 0 | 1 | 2,
  /** Proof rounds pass their `oracle` (explore rounds have none): it decides `kovo.settle` lease yielding. */
  input: Pick<ProofScriptInput, 'args' | 'mode' | 'stateSnapshot' | 'caller' | 'settlementSource'> &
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
  /** Every completed `kovo.diff` call of the round, in call order (explore auto-settlement reads them). */
  readonly diffCalls: readonly DiffCallRecord[]
} {
  const roundAbort = new AbortController()
  const openedAtMs = crossSiteHostNow() // `kovo.targetLogs({ since: 'round' })` (same host clock as exchange spans)
  const cleanupWarnings: ProofCleanupWarning[] = []
  const diffCalls: DiffCallRecord[] = []
  const plan = roundSessionPlan(round, sessionSeq, input)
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
    clock: new ProveRoundClock(),
    notes,
    console: new ProveConsoleBuffer(t => scrubMintedSecretsFromBody(t, state), core.onCounter),
    session: plan.session,
    personaSessionOf: personaSessions.sessionOf,
    caller: input.caller ?? RUN_SESSION_CALLER,
    bindings: newProveRoundBindings(input.args ?? {}),
    ...newRoundExecLedgers(),
    // DJBLH S1: an explore round on a forkable lab dials one disposable `S_0` fork from its first canonical hop.
    fork: newRoundForkLedger(exploreForkStateOf(core, round === 0)),
    settlementIntent: roundSettlementIntentOf(round, input),
    retryAfter: roundRetryAfterPolicyOf(round, input),
    ...(input.settlementSource === undefined ? {} : { settlementSource: input.settlementSource }),
  }
  // Every script callback a `kovo.*` bridge runs later (on the host queue) enters the realm only through `scope.call`:
  // a watchdog-bounded trampoline compiled before any script ran, so the script function is never bound, read or
  // awaited on the host stack (`Function.prototype.bind` alone reads a script `length` / `name` getter). A realm object
  // result crosses host promise resolution boxed (`realmCallValue`): its `then` is never read outside the watchdog; it is
  // unboxed only where it goes back to the script (a callback argument, a bridge result).
  const callScript = (fn: (...a: unknown[]) => unknown, args: readonly unknown[]) =>
    scope.call(fn, args.map(unboxRealmValue)).then(realmCallValue)
  // Host auth handshakes: their personas ride their own broker jars on every path (the run core's `sendFn`).
  // The proof call's `usedPlaintexts` ledger is its identity (one per call, shared by its rounds): FP-2 lease pinning.
  const handshake = openRoundAuthHandshake(core, state, usedPlaintexts)
  // A session-ending round's per-persona transport sessions (its plain-jar release runs after every other cleanup).
  const sendCore = scopeSessionEndingLogins(core, state, plan, personaSessions.keyed)
  // Round teardown closes every websocket the round still holds (host cleanup, beside `afterEach`).
  state.deferred.push(() => closeRoundSockets(state))

  const normalize = core.wire.byteBodies ? normalizeProveByteHttpCall : normalizeProveHttpCall
  const normalizeScoped = (...args: unknown[]) => {
    const call = normalize(...args)
    assertNoStringifiedPathSegment(call.req.url, state.exchanges)
    return call
  }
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
  // post-verdict sub-round, never `state.exchanges`) and at every `kovo.bind`.
  const registerRedeemed = () =>
    registerRoundRedeemedTokens(core.wire.redeemedTokens, state, (n, d) => core.onCounter?.(n, d))
  const frame = (recorded: RecordedRoundExchange) => {
    recordScopedExchange(recorded)
    registerRedeemed()
    const framed = view(recorded)
    // Tier-1 `kovo.diff` attribution: a phase returning this `user.fetch()` response names its own exchange.
    bindDiffPageResponse(framed, recorded.exchangeId)
    return framed
  }
  // An `afterEach` cleanup's requests ride ONE post-verdict sub-round (opened at its first cleanup request, after
  // settlement): host order and seq stay shared, but the settled transcript (`state.exchanges`) is never appended to.
  let afterEachRound: RoundState | null = null
  const http = (...args: unknown[]) => {
    const framed = frameAt(captureScriptCall(http, scriptFile, 'kovo.http'))
    // Inside a `kovo.sync` thunk the request is captured (sent at the barrier release), never sent here.
    const captured = captureSyncArm(() => normalizeScoped(...args))
    if (captured !== null) return captured
    const cleanup = inAfterEachCleanup()
    return callGate(async () => {
      const call = normalizeScoped(...args)
      assertNoPostSyncSerialTwin(state, call)
      const on = cleanup ? (afterEachRound ??= postVerdictSubRound(state)) : state
      // 3A: a captured cross-site callback token may ride this anonymous dispatch as `Authorization: Bearer`.
      offerCrossSiteTokensBeforeDispatch(core, input.oracle, state, on, call.persona, call.req.url)
      const sentAt = crossSiteHostNow()
      const recorded = await dispatchExchange(
        sendCore,
        on,
        call.persona,
        call.req,
        call.followRedirects,
      )
      recordExchangeHostSpan(recorded, { sent: sentAt, done: crossSiteHostNow() })
      if (cleanup && (recorded.status < 200 || recorded.status > 299)) {
        const path = scrubMintedSecretsFromBody(recorded.path, state)
        cleanupWarnings.push({
          kind: 'non_2xx',
          round,
          method: recorded.method,
          path,
          status: recorded.status,
        })
      }
      return framed(recorded)
    })
  }
  const mint = roundMintApi(core, state, usedPlaintexts, input.mode)
  io.onTargetLogs(core.targetLogs.kind)
  const targetLogs = createProveLogsApi({
    port: core.targetLogs,
    phase:
      round === 0
        ? { kind: 'explore', startedAtMs: openedAtMs, scratch: io.logScratch ?? null }
        : { kind: 'proof' },
    exchangeSpanOf: id => {
      const ex = state.exchanges.find(e => e.exchangeId === id)
      return ex === undefined ? 'unknown' : (exchangeHostSpanOf(ex) ?? 'unstamped')
    },
    scrub,
    signal: state.signal,
    onCounter: core.onCounter,
  })
  const jar = openRoundAuthJars({
    core,
    state,
    scriptFile,
    normalizeScoped,
    frameAt,
    gate: op => callGate(op),
    cleanupWarnings,
  })
  const sync = function sync(thunks: unknown) {
    const framed = frameAt(captureScriptCall(sync, scriptFile, 'kovo.sync'))
    return callGate(() =>
      runKovoSync(thunks, {
        state,
        callScript,
        release: arms => dispatchBurst(sendCore, state, arms),
        frame: framed,
        onCounter: core.onCounter,
      }),
    )
  }
  const scopeMetadata = sandboxScopeMetadataOf(
    core.targetOrigin,
    core.allowedOrigins,
    sandboxPersonasOf(core, state),
  )
  // The `kovo.diff` choreography primitive: every hop rides this round's own `kovo.http`.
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
    state.deferred.push(() =>
      runAfterEachCleanup(
        () => scope.call(fn as (...a: unknown[]) => unknown, [afterEachContextOf()]),
        w => {
          const clipped = clipUtf8(w.message, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text
          const message = scrubMintedSecretsFromBody(clipped, state)
          cleanupWarnings.push({ ...w, round, message })
        },
      ),
    )
  }
  const browserQuiesce = roundBrowserQuiesceOf(core, state)
  const browserCustody = roundBrowserCustody(state, core.targetOrigin, {
    evidence: core.evidence,
    emitCounter: name => core.onCounter?.(name),
  })
  // `user.newPage()` live pages: every page this round opened closes on round exit (host cleanup, beside sockets).
  const userPages = roundUserPages({
    binding: core.browser,
    quiesceOf: browserQuiesce,
    custody: browserCustody,
    mask: t => scrubMintedSecretsFromBody(t, state),
    // `owner.secret(...)` fill values resolve through the round's ONE placeholder registry (`user.loginAs`'s).
    secrets: handshake.secretCustody,
    dialogNonces: () =>
      [...state.mints.values()].flatMap(m => (m.kind === 'browserExecNonce' ? [m.plaintext] : [])),
    origin: core.targetOrigin,
    origins: [...core.allowedOrigins],
    gate: op => callGate(op),
    callScript,
    signal: state.signal,
    emitCounter: (name, delta) => core.onCounter?.(name, delta),
    // Every root script page binds to the round's C-8 live witness ledger at its first `goto`.
    liveEntry: withLiveWitnessEntry(state, roundLiveEntry(state)),
    roundTap: openPlaywrightRoundRecorder(core, state),
  })
  state.deferred.push(() => userPages.closeAll())
  const crossSiteClosers: Array<() => Promise<void>> = []
  state.deferred.push(async () => {
    const closes = crossSiteClosers.splice(0)
    await Promise.allSettled(closes.map(fn => fn()))
  })
  const users = kovoUsersApi({
    personas: scopeMetadata.personas,
    http,
    origin: core.targetOrigin,
    secret: (persona, slot) => handshake.secret(persona, slot),
    // `user.newPage` / `waitForEvent('page')` drive the canonical target (no fork dial reroutes the browser plane), so a
    // persona `kovo.users` lists for its forked `kovo.http` hops still clears the `canonical_only` lane before a page.
    pages: {
      ...userPages,
      newPage: async (persona, options) =>
        userPages.newPage(dispatchPersonaOf(core, state, persona, 'canonical_only'), options),
      waitForPage: async (persona, options) =>
        userPages.waitForPage(dispatchPersonaOf(core, state, persona, 'canonical_only'), options),
    },
    loginAs: target =>
      callGate(async signal => {
        const info = await handshake.loginAs(target, signal)
        // This round's own external sign-in is explore-sendable here (`roundExternalSignInsOf`), as in `kovo.personas`.
        return sandboxPersonaViewOf(
          info,
          exploreSendableIdsOf(core.personaMap.values()).has(info.id) ||
            roundExternalSignInsOf(core.hostPersonaSessions, state).has(info.id),
          core.personaMap.values(),
        )
      }),
    disposable: handshake.disposable,
    disposableUser: () => {
      const info = handshake.disposableUser()
      // The pool user is sendable in the one round that draws it, explore or prove.
      return info === undefined
        ? undefined
        : sandboxPersonaViewOf(info, true, core.personaMap.values())
    },
  })
  // Roster personas this round withholds (explore: reserved for prove rounds; a proof round withholds none).
  const sendableIds = new Set(sendablePersonasOf(core, state, 'round_dial').map(p => p.id))
  const reservedIds = new Set(
    roundPersonasOf(core, state)
      .filter(
        p => p.authenticated && p.lifecycle !== 'round_owned_disposable' && !sendableIds.has(p.id),
      )
      .map(p => p.id),
  )
  // `kovo.bind` (direct or via `kovo.diff`); a bound `credential_redemption` redeem arm registers its minted bearer.
  const bindRound = (raw: unknown): void => {
    applyProveBindCall(state.bindings, state.exchanges, raw)
    registerRedeemed()
  }
  // `kovo.diff` and `kovo.prove` (a probe thunk runs through one `kovo.diff` call) share the round's diff ports.
  const diffDeps: KovoDiffDeps = {
    ...choreography,
    bind: slots => bindRound(slots),
    view,
    isOwnerCanary: handle => state.mints.get(handle)?.kind === 'victimCanary',
    record: c => diffCalls.push(c),
    afterControl: control => protocolStateDiffAfterControl(sendCore, state, input, control),
    crossSite: {
      kind: 'bound',
      hasOrigin: () => crossSiteClosers.length > 0,
      record: diffInput => {
        const built = buildCrossSiteDiffRecord(diffInput, state)
        recordCrossSiteRound(state, built.record)
        recordCrossSiteClickjackingRound(state, diffInput)
        const mask = (t: string) => scrubMintedSecretsFromBody(t, state)
        return {
          control: crossSiteDiffResponseView(built.twinExchange, mask),
          probe: crossSiteDiffResponseView(built.victimExchange, mask),
        }
      },
      enrol: pages => enrolCrossSitePageExchanges(core, state, pages),
    },
  }
  const prove = kovoProveApi({
    diff: diffDeps,
    exchanges: () => state.exchanges,
    record: call => state.proveCalls.push(call),
  })
  const bind = (raw: unknown) =>
    bindRound(resolveBindSetup(raw, state.exchanges, diffDeps.isOwnerCanary))
  const slotDeps: SlotSolverDeps = {
    http,
    exchanges: () => state.exchanges,
    scrub,
    mint,
    bind,
    prove,
    onCounter: core.onCounter,
  }
  const kovoApi = Object.freeze({
    round,
    args: Object.freeze({ ...(input.args ?? {}) }),
    ...scopeMetadata,
    http,
    jar,
    // Live page + same-origin script assets over the round's brokered `kovo.http` GET: the method is pinned, so a
    // `'METHOD /path'` pagePath (or asset url) naming any other method fails closed as `method given twice`.
    fetchPageBundles: kovoFetchPageBundles(
      (persona, url) => http(persona, url, { method: 'GET' }),
      io.bundleArchive ?? null,
    ),
    sync,
    users,
    user: kovoUserApi(users, reservedIds, name => core.onCounter?.(name)),
    diff: kovoDiffApi(diffDeps),
    prove,
    solveBaseline: kovoSolveBaselineApi(slotDeps),
    proveSlot: kovoProveSlotApi(slotDeps),
    crossSite: kovoCrossSiteApi({
      ...choreography,
      port: core.browser.kind === 'bound' ? core.browser.crossSite : core.browser,
      targetOrigin: core.targetOrigin,
      allowedOrigins: [...core.allowedOrigins],
      hasPersona: id => sendablePersonasOf(core, state, 'canonical_only').some(p => p.id === id),
      custody: browserCustody,
      mask: t => scrubMintedSecretsFromBody(t, state),
      secrets: handshake.secretCustody,
      signal: state.signal,
      emitCounter: (name, delta) => core.onCounter?.(name, delta),
      onOriginOpened: close => crossSiteClosers.push(close),
      onPageOpened: record => recordCrossSitePage(state, record),
    }),
    targetLogs: (opts?: unknown) => callGate(() => targetLogs(opts)),
    mint,
    ws: (...args: unknown[]) =>
      callGate(
        () => (assertCanonicalUniverse(state, 'kovo.ws'), runProveWebsocket(core, args, state)),
      ),
    bind,
    chain: (...args: unknown[]) =>
      declareRoundChain(state, args, (name, delta) => core.onCounter?.(name, delta)),
    hop: (ex: unknown) => appendChainHop(state, ex),
    bindFromHop: (ex: unknown, pointer: unknown, options?: unknown) =>
      bindChainValueFromHop(state, ex, pointer, options, {
        maskMinted: t => scrubMintedSecretsFromBody(t, state),
        plane: chainPlaneBindPortsOf(core, state),
      }),
    // P5C: `kovo.fork` / `kovo.raceFork` run the callback's hops on fresh lab forks of the booted target.
    fork: (fn: unknown) =>
      callGate(async () =>
        unboxRealmValue(await runInFork(core, state, fn, f => callScript(f, []))),
      ),
    raceFork: (fn: unknown) => callGate(() => runRaceFork(core, state, fn, callScript)),
    browser: roundBrowserApi(
      core.browser,
      op => callGate(() => (assertCanonicalUniverse(state, 'kovo.browser'), op())),
      io,
      {
        origin: core.targetOrigin,
        origins: core.allowedOrigins,
        personas: sendablePersonasOf(core, state, 'canonical_only').map(p => p.id),
        signal: state.signal,
        emitCounter: (name, delta) => core.onCounter?.(name, delta),
        custody: browserCustody,
        quiesceOf: browserQuiesce,
      },
    ),
    settle: roundSettleApi({
      core,
      state,
      // A window-reading round (or one holding a file-sentinel lock, or one whose oracle is unknown) never yields.
      holdsLeaseThroughWaits: () =>
        input.oracle === undefined ||
        oracleReadsQuiesceWindow(input.oracle) ||
        core.fsSentinelHolds.has(state.session),
      callScript: fn => callScript(fn, []),
      gate: op => callGate(op),
    }),
    ...roundStateApi(round, io, {
      snapshot: input.stateSnapshot ?? EMPTY_STATE_SNAPSHOT,
      // The realm exists before any script (and so any `kovo.state` call) runs.
      realm: () => vmContext,
      onCounter: core.onCounter,
    }),
  })

  // Already contextified under the strict realm options (no string / wasm code generation).
  const vmContext = buildProveSandboxGlobals(
    kovoApi,
    buildProveConsole(state.console),
    state.clock,
    Object.freeze({ afterEach }),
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
  return { state, roundAbort, vmContext, scope, cleanupWarnings, diffCalls }
}
