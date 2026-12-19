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
import {
  applyProveBindCall,
  effectiveProveArgs,
  newProveRoundBindings,
} from './prove-explicit-bindings.ts'
import { isRevocationKind, type RevocationKind } from '../../kernel/oracles/temporal-revocation.ts'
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
import { recordFreshSeedBirth } from './prove-fresh-object-reanchor.ts'
import {
  openVmRejectionScope,
  realmCallValue,
  unboxRealmValue,
  type VmRejectionScope,
} from './vm-rejection-scope.ts'
import { withExplicitMatrixLedger } from './prove-auto-matrix.ts'
import { kovoMatrixRoundApi, plantedMatrixRoundDeps, runMatrixSpec } from './prove-matrix.ts'
import { matrixCallCounter } from './prove-matrix-cell-address.ts'
import {
  buildProveSandboxGlobals,
  normalizeProveByteHttpCall,
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
  replaceHandlesRaw,
  type ProveScriptNote,
} from './prove-sandbox-api.ts'
import { frameProveHttpResponse } from './prove-response-helpers.ts'
import {
  dispatchPersonaOf,
  releaseRoundQuiesce,
  sandboxPersonasOf,
  sandboxPersonaViews,
  type ProveHostCore,
} from './prove-host-core.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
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
import { roundMintApi } from './prove-host-mints.ts'
import { kovoDiffApi, type DiffCallRecord } from './prove-diff.ts'
import { kovoCrossSiteApi } from './prove-cross-site.ts'
import { recordCrossSiteRound } from './prove-cross-site-settlement.ts'
import {
  beginScopedSeries,
  recordScopedExchange,
  runExchangeScope,
  scopedExchangeRole,
  type ChoreographyDeps,
} from './prove-bracket.ts'
import { kovoPrincipalsApi, kovoSeedApi } from './prove-role-builder.ts'
import { roundBrowserCustody } from './prove-browser-exec-settlement.ts'
import { roundLiveEntry } from './prove-live-nav-arms.ts'
import { withLiveWitnessEntry } from './prove-browser-exec-live-witness.ts'
import { roundUserPages } from './prove-playwright-page.ts'
import { openPlaywrightRoundRecorder } from './prove-playwright-round-recorder.ts'
import { assertNoStringifiedPathSegment } from './prove-url-literal-segments.ts'
import { appendChainHop, bindChainValueFromHop, declareRoundChain } from './prove-chain-ledger.ts'
import { openRoundAuthHandshake } from './prove-auth-handshake-round.ts'

const EMPTY_STATE_SNAPSHOT: Readonly<Record<string, unknown>> = Object.freeze({})

const KOVO_SETTLE_USAGE =
  'await kovo.settle(() => kovo.http(persona, url), { windowMs?: number }) -> { outcome, budgetMs, reads }'
const SETTLE_READ_SCOPE = { role: null, seriesRead: true } as const
const AFTER_EACH_USAGE = 'afterEach(async () => { await owner.fetch(url, { method: "DELETE" }) })'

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

/**
 * The round's transport session plan. Every round gets its own cookie/CSRF jar riding the persona's existing session
 * (no target login per `kovo-run`); only a proof round whose oracle contract records a `revocationEvent` arm, ending a
 * session as its evidence, keys its round `session` as an upstream login (`upstreamLoginSessionKey`) so the shared
 * session survives it. That round also keeps its plain `roundJar` key: a persona the revocation never logs out rides
 * it instead of minting a login of its own ({@link scopeRevocationLogins}).
 */
type RoundSessionPlan =
  | { readonly kind: 'round_jar'; readonly session: string }
  | { readonly kind: 'revocation'; readonly session: string; readonly roundJar: string }

function roundSessionPlan(
  round: 0 | 1 | 2,
  sessionSeq: number,
  input: Pick<ProofScriptInput, 'mode'> & Partial<Pick<ProofScriptInput, 'oracle'>>,
): RoundSessionPlan {
  const key = `${round === 0 ? 'explore' : `r${round}`}:${sessionSeq}`
  if (round === 0 || input.oracle === undefined) return { kind: 'round_jar', session: key }
  const revokes = oracleModeContractsOf(input.oracle, input.mode).some(
    m => m.requiredRoles.includes('revocationEvent') || m.optionalRoles.includes('revocationEvent'),
  )
  return revokes
    ? { kind: 'revocation', session: upstreamLoginSessionKey(key), roundJar: key }
    : { kind: 'round_jar', session: key }
}

/**
 * Whether a revocation of `kind` ends the subject's OWN upstream login: `logout` / `token_revoke` / `password_reset`
 * are issued by the subject on its own session; `account_disable` / `grant_revoke` / `share_revoke` are issued by
 * another principal (the revoker, whose session is untouched) against the subject's account or grant, never its
 * login token.
 */
function revocationEndsOwnLogin(kind: RevocationKind): boolean {
  switch (kind) {
    case 'logout':
    case 'token_revoke':
    case 'password_reset':
      return true
    case 'account_disable':
    case 'grant_revoke':
    case 'share_revoke':
      return false
    default:
      return assertNever(kind, 'RevocationKind')
  }
}

/**
 * The round's view of `core` whose sends key each persona's transport session once, on its first hop (so all of one
 * persona's hops share a single credential binding): a revocation round's persona mints its own upstream login unless
 * the bound `revocationKind` (`--args` + `kovo.bind` so far) never ends a login, in which case it rides the plain
 * round jar (no target login: a 429-limited login endpoint is never burned on a revoker). An unbound / unknown kind
 * keeps the isolated login (fail safe: the shared session never carries a revocation). Every send path that bypasses
 * this view keeps `state.session` (the isolated key). The plain jar is released at round end.
 */
function scopeRevocationLogins(
  core: ProveHostCore,
  state: RoundState,
  plan: RoundSessionPlan,
): ProveHostCore {
  if (plan.kind === 'round_jar') return core
  const personaSessions = new Map<string, string>()
  // Registered before any other round cleanup, so it runs after all of them (cleanups run in reverse order).
  state.deferred.push(() => {
    if ([...personaSessions.values()].includes(plan.roundJar)) core.wire.endSession(plan.roundJar)
  })
  const sessionOf = (persona: string): string => {
    const known = personaSessions.get(persona)
    if (known !== undefined) return known
    const raw = effectiveProveArgs(state.bindings)['revocationKind']
    const kind = typeof raw === 'string' ? raw.trim() : raw
    const jar = isRevocationKind(kind) && !revocationEndsOwnLogin(kind)
    const session = jar ? plan.roundJar : plan.session
    personaSessions.set(persona, session)
    return session
  }
  const send: ProveHostCore['sendFn'] = (persona, req, signal, custody) =>
    core.sendFn(persona, { ...req, session: sessionOf(persona) }, signal, custody)
  const sendFn =
    core.sendFn.byteBodies === true ? Object.assign(send, { byteBodies: true as const }) : send
  return { ...core, sendFn }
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
  input: Pick<ProofScriptInput, 'args' | 'mode' | 'stateSnapshot' | 'matrixCell' | 'caller'> &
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
  const cleanupWarnings: ProofCleanupWarning[] = []
  const diffCalls: DiffCallRecord[] = []
  const plan = roundSessionPlan(round, sessionSeq, input)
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
    caller: input.caller ?? RUN_SESSION_CALLER,
    bindings: newProveRoundBindings(input.args ?? {}),
    ...newRoundExecLedgers(),
    settlementIntent: roundSettlementIntentOf(round, input),
    retryAfter: roundRetryAfterPolicyOf(round, input),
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
  // A revocation round's per-persona transport sessions (its plain-jar release runs after every other cleanup).
  const sendCore = scopeRevocationLogins(core, state, plan)
  // Round teardown closes every websocket the round still holds (host cleanup, beside `afterEach`).
  state.deferred.push(() => closeRoundSockets(state))

  const normalize = core.wire.byteBodies ? normalizeProveByteHttpCall : normalizeProveHttpCall
  // Inside a `kovo.diff` arm / `kovo.settle` read: the forced role tag wins; the scopes record it.
  const normalizeScoped = (...args: unknown[]) => {
    const call = normalize(...args)
    assertNoStringifiedPathSegment(call.req.url, state.exchanges)
    const role = scopedExchangeRole()
    return role !== null ? { ...call, req: { ...call.req, role } } : call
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
  const frame = (recorded: RecordedRoundExchange) => {
    recordScopedExchange(recorded)
    return view(recorded)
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
      const recorded = await dispatchExchange(
        sendCore,
        on,
        call.persona,
        call.req,
        call.followRedirects,
      )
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
  // Each spec-form `kovo.matrix` call's order in the round: later calls' row ids carry `#<k>` (round-unique `--cell`).
  const nextMatrixCall = matrixCallCounter()
  const adoptPorts = {
    maskMinted: (t: string) => scrubMintedSecretsFromBody(t, state),
    resolveHandles: (t: string) => replaceHandlesRaw(t, state.mints),
    onCounter: (name: string, delta: number) => core.onCounter?.(name, delta),
  }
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
  // C96 M4 choreography primitives: every hop rides this round's own `kovo.http` / `kovo.mint`.
  const choreography: ChoreographyDeps = {
    gate: op => callGate(op),
    callScript,
    mintCanary: kind => String(mint(kind)),
    http,
    onCounter: core.onCounter,
  }
  const plaintextOf = (handle: string) => {
    const minted = state.mints.get(handle)
    if (minted === undefined) throw new Error(`kovo: ${handle} is not a round mint`)
    return minted.plaintext
  }
  /**
   * Global `afterEach(fn)`: `fn` (sync or async, any return value) runs as a LIFO cleanup after settlement whose
   * failures become `cleanup_warnings`, never swallowed.
   */
  const afterEach = (fn: unknown): void => {
    if (typeof fn !== 'function') {
      throw new ProveSandboxApiMisuseError('afterEach requires a function', AFTER_EACH_USAGE)
    }
    // A realm entry: the callback runs only inside a watchdog-bounded drain, never on the host stack.
    state.deferred.push(() =>
      runAfterEachCleanup(
        () => scope.call(fn as (...a: unknown[]) => unknown, []),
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
  const users = kovoUsersApi({
    personas: scopeMetadata.personas,
    http,
    secret: (persona, slot) => handshake.secret(persona, slot),
    pages: userPages,
    loginAs: target =>
      callGate(async signal => {
        const [view] = sandboxPersonaViews([await handshake.loginAs(target, signal)])
        return view!
      }),
    disposable: handshake.disposable,
  })
  const kovoApi = Object.freeze({
    round,
    args: Object.freeze({ ...(input.args ?? {}) }),
    ...scopeMetadata,
    http,
    // Live page + same-origin script assets over the round's brokered `kovo.http` GET: the method is pinned, so a
    // `'METHOD /path'` pagePath (or asset url) naming any other method fails closed as `method given twice`.
    fetchPageBundles: kovoFetchPageBundles(
      (persona, url) => http(persona, url, { method: 'GET' }),
      io.bundleArchive ?? null,
    ),
    sync,
    users,
    user: kovoUserApi(users),
    principals: kovoPrincipalsApi(scopeMetadata.personas, choreography),
    seed: kovoSeedApi({
      ...choreography,
      plaintextOf,
      dispatchPersona: persona => dispatchPersonaOf(core, state, persona),
      roundExchanges: () => state.exchanges,
      recordBirth: birth => recordFreshSeedBirth(state, birth, core.onCounter),
    }),
    diff: kovoDiffApi({
      ...choreography,
      bind: slots => applyProveBindCall(state.bindings, state.exchanges, slots),
      view,
      isOwnerCanary: handle => state.mints.get(handle)?.kind === 'victimCanary',
      record: c => diffCalls.push(c),
    }),
    crossSite: kovoCrossSiteApi({
      ...choreography,
      port: core.browser.kind === 'bound' ? core.browser.crossSite : core.browser,
      resolveHandles: t => replaceHandlesRaw(t, state.mints),
      targetOrigin: core.targetOrigin,
      signal: state.signal,
      record: entry => recordCrossSiteRound(state, entry),
    }),
    mint,
    ws: (...args: unknown[]) => callGate(() => runProveWebsocket(core, args, state)),
    bind: (raw: unknown) => applyProveBindCall(state.bindings, state.exchanges, raw),
    chain: (...args: unknown[]) =>
      declareRoundChain(state, args, (name, delta) => core.onCounter?.(name, delta)),
    hop: (ex: unknown) => appendChainHop(state, ex),
    bindFromHop: (ex: unknown, pointer: unknown, options?: unknown) =>
      bindChainValueFromHop(state, ex, pointer, options, {
        maskMinted: t => scrubMintedSecretsFromBody(t, state),
      }),
    browser: roundBrowserApi(core.browser, op => callGate(op), io, {
      origin: core.targetOrigin,
      origins: core.allowedOrigins,
      personas: roundPersonasOf(core, state).map(p => p.id),
      signal: state.signal,
      emitCounter: (name, delta) => core.onCounter?.(name, delta),
      custody: browserCustody,
      quiesceOf: browserQuiesce,
    }),
    matrix: kovoMatrixRoundApi(
      // Every spec form rides the round's own `kovo.http` normalizer + dispatch, `kovo.mint` and host value adoption.
      // Its endpoints are ledgered so the host's settlement auto-matrix never re-sweeps them.
      spec =>
        callGate(() =>
          withExplicitMatrixLedger(state, () =>
            runMatrixSpec(
              plantedMatrixRoundDeps(sendCore, state, {
                armOf: normalizeScoped,
                mint,
                adoptPorts,
                matrixCell: input.matrixCell ?? null,
                callOrdinal: nextMatrixCall(),
              }),
              spec,
            ),
          ),
        ),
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
