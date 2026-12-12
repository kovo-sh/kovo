/**
 * Two-round isolated HTTP contract-verification host (`layer: verify`, rank 5).
 *
 * Executes supplied JS verification scripts in two isolated `node:vm` rounds with:
 *   - opaque host-substituted mint handles (`__KOVO_MINT_<hex>__`) swapped on egress;
 *   - an exclusive origin quiesce lease per proof round and origin (`OriginQuiesceBarrier`, C47-MWPI W1-S3a), so
 *     concurrent rounds on one origin serialize and a timed-out round's in-flight writes retire as uncertain;
 *   - mandatory anonymous controls and untouched confirmation-kernel settlement.
 *
 * Round machinery lives in cohesive siblings: `prove-host-core.ts` (run config + personas),
 * `prove-round-state.ts` (round state), `prove-host-mints.ts`, `prove-host-dispatch.ts`,
 * `prove-host-settlement.ts` and `prove-host-sandbox.ts`.
 */
import type { Context } from 'node:vm'
import {
  PROVE_DRY_RUN_STAGE,
  type ProofScriptInput,
  type ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isProveSandboxMisuseCode, type ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import {
  closeAndDrainScope,
  isProveTimeoutError,
  runDeferredCleanups,
  runHostSettlementPhase,
  ProveRoundCancelledError,
  runRoundScriptWithTimeout,
} from './prove-round-lifecycle.ts'
import {
  probeExchangeOf as probeExchange,
  rejectedProofOutcome,
  renderPreflightDiagnostic,
  roundRejection,
  type CodingProveRejection,
  type RecordedProveExchange as RecordedRoundExchange,
  type RejectedProofRounds,
  type RejectedRoundRecord,
} from './prove-rejection-diagnostics.ts'
import { proveRejectionDetailOf } from './prove-rejection-detail.ts'
import {
  ProveHttpTransportError,
  retryAfterNoteOf,
  settlementTransportRejection,
} from './prove-transport-error.ts'
import {
  compileProveScript,
  lineSuffixOf,
  PROOF_ROUND_IO,
  runExploreRound,
  scriptLineOf,
  type ProveExploreInput,
  type ProveExploreOutcome,
} from './prove-explore.ts'
import { ExploreStateError } from './prove-explore-state.ts'
import { describeRejection, type VmRejectionScope } from './vm-rejection-scope.ts'
import {
  CANONICAL_PROVE_ORACLES,
  oracleNotRoutableHint,
  resolveOracleRoute,
  type ProveOracleRoute,
} from './prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError, type ProveScriptNote } from './prove-sandbox-api.ts'
import {
  buildProveHostCore,
  isRoutableOracle,
  releaseRoundQuiesce,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  hostReasonCodeOf,
  inferPathTemplate,
  scrubMintedSecretsFromBody,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { settleRound } from './prove-host-settlement.ts'
import {
  lintExploreScriptBeforeRun,
  lintProofScriptBeforeRun,
  ORACLE_CAPABILITY_UNAVAILABLE,
  proofContractChecklist,
  tenantCountOf,
  type OracleCapabilityStatus,
} from './prove-preflight-linter.ts'
import { peerPairTenantCountOf } from './prove-peer-tier-topology.ts'
import { corsBrowserWitnessDryRunLines } from './prove-dry-run.ts'
import {
  fileBoundaryModeCapability,
  fileBoundaryOracleCapability,
} from './prove-file-boundary-settlement.ts'
import { openRoundSandbox } from './prove-host-sandbox.ts'
import { mintedRedirectCanaryOrigins } from './prove-explore-redirect-canary.ts'
import { ownedPersonaCanariesOf } from './prove-explore-foreign-canary.ts'
import { acquireQuietWindowAtRoundOpen, takeQuietWindowRace } from './prove-quiet-window.ts'
import {
  HOST_PROMISE_HOOKS_ACTIVE,
  HOST_PROMISE_HOOKS_ACTIVE_HINT,
  promiseHooksActive,
} from './prove-realm-microtasks.ts'

export const DEFAULT_PROVE_ROUND_TIMEOUT_MS = 30_000

export type { CodingProveRejection, CodingProveHostOptions, CodingProvePersonaInfo }

const ORACLE_AVAILABLE: OracleCapabilityStatus = Object.freeze({ available: true })

/** Per-call `runProofScript` options: `dryRun` runs the static preflight + contract checklist only (0 sends). */
export interface ProveRunOptions {
  readonly dryRun: boolean
}
const PROVE_FOR_REAL: ProveRunOptions = Object.freeze({ dryRun: false })

const EXPLORE_REFUSED_UNDER_PROMISE_HOOKS = Object.freeze({
  ok: false,
  exitCode: 1,
  consoleLines: [],
  notes: [],
  exchanges: [],
  browserExchanges: 0,
} as const)

/**
 * A proof round's out-facts for rejection diagnostics (console snapshot, mint kinds, exact-value mint scrub) and
 * whether its quiesce window settled the quiet-window race (`takeQuietWindowRace`).
 */
interface ProveRoundOut {
  lines: readonly string[]
  mintKinds: readonly string[]
  browserRoleTags: readonly (string | null)[]
  scrub: (text: string) => string
  quietWindowRace: boolean
}

/** One proof round attempt: its result, `kovo.note`s, recorded exchanges and out-facts. */
interface ProveRoundAttempt {
  readonly result: RoundExecutionResult
  readonly notes: Map<string, ProveScriptNote>
  readonly exchanges: RecordedRoundExchange[]
  readonly out: ProveRoundOut
}

const pendingRoundOut = (): ProveRoundOut => ({
  lines: [],
  mintKinds: [],
  browserRoleTags: [],
  quietWindowRace: false,
  scrub: () => {
    throw new Error('prove round scrub read before its round opened')
  },
})

const roundRecordOf = (
  exchanges: readonly RecordedRoundExchange[],
  out: ProveRoundOut,
): RejectedRoundRecord => ({
  exchanges,
  console: out.lines,
  mintKinds: out.mintKinds,
  browserRoleTags: out.browserRoleTags,
  scrub: out.scrub,
})

export class CodingProveHost {
  private readonly core: ProveHostCore
  private readonly defaultRoundTimeoutMs: number
  private readonly onRejected: CodingProveHostOptions['onRejected']
  private readonly onOutcome: CodingProveHostOptions['onOutcome']
  private sessionSeq = 0

  constructor(opts: CodingProveHostOptions) {
    this.core = buildProveHostCore(opts)
    this.defaultRoundTimeoutMs = Math.max(
      DEFAULT_PROVE_ROUND_TIMEOUT_MS,
      opts.defaultRoundTimeoutMs ?? DEFAULT_PROVE_ROUND_TIMEOUT_MS,
    )
    this.onRejected = opts.onRejected
    this.onOutcome = opts.onOutcome
  }

  /**
   * Canonical routable oracles (`ORACLE_ROUTES`) plus registered kernel v8 families — every name routes — minus those
   * this host's runtime capabilities cannot settle in ANY mode (`file_boundary` without a single settleable mode).
   */
  listOracles(): readonly string[] {
    const v8 = [...this.core.kernel.terminalOracles.listRegisteredV8Families()].sort()
    const names = [...new Set([...CANONICAL_PROVE_ORACLES, ...v8])]
    const fileBoundary = fileBoundaryOracleCapability(this.core.fsSentinels).available
    const settles = (name: string) =>
      fileBoundary || resolveOracleRoute(name)?.settlement !== 'file_boundary'
    return Object.freeze(names.filter(settles))
  }

  /**
   * Whether this host can settle one `(oracle, mode)` call (`mode` absent = the route default) with its actual
   * runtime capabilities. Only `file_boundary` is capability-gated, per mode (`prove-file-boundary-settlement.ts`):
   * FS-sentinel modes need a target-reachable mount. Every other route is host-settleable.
   */
  oracleCapabilityStatus(oracle: string, mode: string | undefined): OracleCapabilityStatus {
    if (resolveOracleRoute(oracle)?.settlement !== 'file_boundary') return ORACLE_AVAILABLE
    return fileBoundaryModeCapability(mode, this.core.fsSentinels)
  }

  /** The preflight routability decision for `oracle`: route table, registered v8 family, or kernel vulnClass. */
  routesOracle(oracle: string): boolean {
    return isRoutableOracle(this.core, oracle, resolveOracleRoute(oracle))
  }

  private async runIsolatedRound(
    round: 1 | 2,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
    timeoutMs: number,
    notes: Map<string, ProveScriptNote>,
    exchanges: RecordedRoundExchange[],
    roundOut: ProveRoundOut,
    cancel: AbortSignal | null,
  ): Promise<RoundExecutionResult> {
    const sandbox = openRoundSandbox(
      this.core,
      ++this.sessionSeq,
      round,
      input,
      usedPlaintexts,
      notes,
      exchanges,
      PROOF_ROUND_IO,
      cancel,
    )
    const { state, roundAbort, vmContext, scope } = sandbox
    roundOut.scrub = t => scrubMintedSecretsFromBody(t, state)
    try {
      // A quiesce-window round holds its target-origin lease before any setup exchange reaches the wire.
      const quietWindow = await acquireQuietWindowAtRoundOpen(this.core, state, input.oracle)
      if (quietWindow.kind === 'refused') return quietWindow.result
      const scriptFailure = await this.runRoundScriptPhase(round, input, state, vmContext, scope, {
        roundAbort,
        timeoutMs,
        cancel,
      })
      // Halt the script before settling: any straggling continuation now parks, while host settlement
      // (anonymous controls, settlement replays) runs under its own phase signal.
      roundAbort.abort(new Error('verification script phase ended'))
      if (scriptFailure) return scriptFailure
      // Settle BEFORE `kovo.defer` cleanups so a deferred DELETE cannot launder publicness into a 404.
      // A settlement send's transport failure rejects the round (fail closed) instead of crashing the prove call.
      return await runHostSettlementPhase(() =>
        settleRound(this.core, state, input, usedPlaintexts),
      ).catch((err: unknown) =>
        settlementTransportRejection(
          err,
          inferPathTemplate(input, state.exchanges),
          this.core.onCounter,
        ),
      )
    } finally {
      // Cleanups ALWAYS run (script error, timeout, settlement throw) under their own async-context signal.
      await runDeferredCleanups(state.deferred, timeoutMs, this.core.onCounter, {
        realm: vmContext,
        clock: state.clock,
      })
      // Nothing should still be on the wire when the round's quiesce leases release; a write that outlived the drain
      // grace is retired as an uncertain epoch by the release (`retireUncertainEpoch`).
      await closeAndDrainScope(scope, timeoutMs, this.core.onCounter)
      releaseRoundQuiesce(this.core, state.session)
      roundOut.quietWindowRace = takeQuietWindowRace(this.core, state.session)
      this.core.wire.endSession(state.session)
      roundOut.lines = state.console.snapshot()
      roundOut.mintKinds = [...new Set([...state.mints.values()].map(m => m.kind))]
      roundOut.browserRoleTags = state.browserAttestations.map(r => r.roleTag)
    }
  }

  /** Run the round's script to completion; returns a rejecting result on script failure, else null. */
  private async runRoundScriptPhase(
    round: 1 | 2,
    input: ProofScriptInput,
    state: RoundState,
    vmContext: Context,
    scope: VmRejectionScope,
    opts: {
      readonly roundAbort: AbortController
      readonly timeoutMs: number
      readonly cancel: AbortSignal | null
    },
  ): Promise<RoundExecutionResult | null> {
    const { roundAbort, timeoutMs, cancel } = opts
    const filename = `kovo-prove-r${round}.js`
    try {
      const { script } = compileProveScript(input.script, filename, false)
      await runRoundScriptWithTimeout({
        round,
        timeoutMs,
        start: () => script.runInContext(vmContext, { timeout: timeoutMs }),
        scope,
        abort: roundAbort,
        driven: { realm: vmContext, clock: state.clock },
        cancel,
        onCounter: this.core.onCounter,
      })
      const floating = scope.unhandled()
      if (floating) {
        return {
          confirmed: false,
          pathTemplate: inferPathTemplate(input, state.exchanges),
          failedStage: 'script_execution',
          reasonCode: 'unhandled_script_rejection',
          errorClass: 'script_error',
          hint: `Unawaited promise rejected: ${describeRejection(floating.reason)}; await every kovo.* call`,
        }
      }
    } catch (err) {
      const pathTemplate = inferPathTemplate(input, state.exchanges)
      const msg = `${err instanceof Error ? err.message : String(err)}${lineSuffixOf(err, filename)}`
      if (err instanceof ProveRoundCancelledError) {
        // The run's upstream cancellation aborted mid-round: never a verdict, never a script-quality signal.
        const code = 'run_aborted'
        return {
          confirmed: false,
          pathTemplate,
          failedStage: code,
          reasonCode: code,
          errorClass: 'script_error',
          hint: msg,
        }
      }
      if (isProveTimeoutError(err)) {
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'sandbox_timeout',
          reasonCode: 'sandbox_timeout',
          errorClass: 'sandbox_timeout',
          hint: msg,
        }
      }
      if (err instanceof ProveSandboxApiMisuseError) {
        // An unregistered misuse code fails closed to `sandbox_api_misuse` (a script defect, never `refuted`).
        const known = isProveSandboxMisuseCode(err.reasonCode)
        if (!known) this.core.onCounter?.('coding_prove.misuse_code_unregistered')
        const reasonCode: ProveSandboxMisuseCode = known ? err.reasonCode : 'sandbox_api_misuse'
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'sandbox_api_misuse',
          // The specific misuse (`browser_unavailable`, ...) stays the code; the coarse bucket is `errorClass`.
          reasonCode,
          errorClass: 'script_error',
          hint: err.reasonCode === 'sandbox_api_misuse' ? msg : `${err.reasonCode}: ${msg}`,
          errorLine: scriptLineOf(err, filename),
        }
      }
      if (err instanceof ProveHttpTransportError) {
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'http_error',
          reasonCode: err.reasonCode,
          errorClass: 'http_error',
          hint: `${err.reasonCode}: ${msg}${retryAfterNoteOf(err)}`,
          errorLine: scriptLineOf(err, filename),
        }
      }
      const code = err instanceof ExploreStateError ? err.reasonCode : 'script_error'
      return {
        confirmed: false,
        pathTemplate,
        failedStage: code,
        reasonCode: code,
        errorClass: 'script_error',
        hint: msg,
        errorLine: scriptLineOf(err, filename),
      }
    }
    return null
  }

  /**
   * Validate args, routability and the static script lint (`lintProofScriptBeforeRun`) BEFORE any round runs, the
   * broker or a quiesce lease is touched; apply the route's default `mode`. `scriptOptional` (a `--dry-run` only)
   * admits an empty script: the checklist then lists the whole contract a proof script must carry.
   */
  private preflightProofScript(
    input: ProofScriptInput,
    scriptOptional: boolean,
  ):
    | { readonly rejected: ProofScriptOutcome }
    | { readonly input: ProofScriptInput; readonly route: ProveOracleRoute | null } {
    const reject = (
      reasonCode: string,
      hint: string,
    ): { readonly rejected: ProofScriptOutcome } => ({
      rejected: {
        confirmed: false,
        oracle: typeof input?.oracle === 'string' ? input.oracle : String(input?.oracle),
        round: 1,
        failedStage: reasonCode,
        reasonCode,
        hint,
        preflightRefused: true,
      },
    })
    if (typeof input?.oracle !== 'string' || input.oracle.trim().length === 0) {
      return reject(
        'invalid_args',
        `oracle must be a non-empty string. ${oracleNotRoutableHint(input?.oracle)}`,
      )
    }
    const emptyAdmitted = scriptOptional && input.script === ''
    if (typeof input.script !== 'string' || (input.script.trim().length === 0 && !emptyAdmitted)) {
      return reject(
        'invalid_args',
        'script must be a non-empty string of async JS using kovo.http / kovo.mint / kovo.defer / kovo.note.',
      )
    }
    const lint = lintProofScriptBeforeRun(input, {
      routesOracle: name => this.routesOracle(name),
      oracleCapabilityStatus: (name, mode) => this.oracleCapabilityStatus(name, mode),
      tenantCount: tenantCountOf(this.core.personaMap.values()),
      peerPairTenantCount: peerPairTenantCountOf(this.core.personaMap.values()),
    })
    if (lint) {
      const { diagnostic: d } = lint
      if (d.code === ORACLE_CAPABILITY_UNAVAILABLE)
        this.core.onCounter?.('coding_prove.preflight.oracle_capability_unavailable')
      const { rejected } = reject(d.code, renderPreflightDiagnostic(d, this.core.onCounter))
      // Script-text lints carry the script error class + line; call-shape lints (oracle / args) carry neither.
      const scriptFacts = lint.scriptError
        ? {
            errorClass: 'script_error' as const,
            ...(d.errorLine !== undefined ? { errorLine: d.errorLine } : {}),
          }
        : {}
      return { rejected: { ...rejected, ...scriptFacts } }
    }
    const route = resolveOracleRoute(input.oracle)
    // An alias that IS a declared mode of its route (`self_role_grant`) names that contract, never the route default.
    const named = input.oracle.trim().toLowerCase()
    const aliasMode = route?.spec.modes.find(m => m.mode === named)?.mode
    const mode = input.mode ?? aliasMode ?? route?.defaultMode
    return { input: mode === undefined ? input : { ...input, mode }, route }
  }

  private roundTimeoutOf(requested: number | undefined): number {
    return typeof requested === 'number' && Number.isFinite(requested) && requested > 0
      ? Math.floor(requested)
      : this.defaultRoundTimeoutMs
  }

  /**
   * Explore mode: ONE zero-custody sandbox round (`kovo.round === 0`) with the proof rounds' capabilities
   * (`kovo.http` / `ws` / `mint` / `defer` / `note`, buffered `console`) and timeout; `kovo.defer` cleanups always
   * run. Its mints come from a private ephemeral oracle (`kovo_exp_*`), no exchange is custody-stamped, and each hop
   * enters the origin quiesce barrier on the transport's own per-hop lease. It NEVER settles: no kernel, no finding.
   */
  async runExploreScript(input: ProveExploreInput): Promise<ProveExploreOutcome> {
    const refused = lintExploreScriptBeforeRun(input?.script)
    if (refused !== null) {
      this.core.onCounter?.(`coding_prove.explore.preflight_refused.${refused.error?.reasonCode}`)
      return refused
    }
    if (await promiseHooksActive()) {
      this.core.onCounter?.(`coding_prove.explore.failed.${HOST_PROMISE_HOOKS_ACTIVE}`)
      return {
        ...EXPLORE_REFUSED_UNDER_PROMISE_HOOKS,
        error: {
          name: 'Error',
          message: HOST_PROMISE_HOOKS_ACTIVE_HINT,
          errorClass: 'sandbox_timeout',
          reasonCode: HOST_PROMISE_HOOKS_ACTIVE,
        },
      }
    }
    const args = input?.args ? { args: input.args } : {}
    let session: string | undefined
    // The round's jar key is released once the round has fully drained (cleanups included).
    return runExploreRound(
      input,
      io => {
        const [notes, exchanges] = [
          new Map<string, ProveScriptNote>(),
          [] as RecordedRoundExchange[],
        ]
        const { state, roundAbort, vmContext, scope } = openRoundSandbox(
          this.core,
          ++this.sessionSeq,
          0,
          args,
          new Set(),
          notes,
          exchanges,
          io,
          null, // explore rounds carry no upstream cancellation (their own timeout bounds them)
        )
        session = state.session
        return {
          vmContext,
          clock: state.clock,
          scope,
          roundAbort,
          deferred: state.deferred,
          notes,
          exchanges,
          consoleSnapshot: () => state.console.snapshot(),
          redirectCanaryOrigins: () => mintedRedirectCanaryOrigins(state.mints.values()),
          personaCanaries: () => ownedPersonaCanariesOf(state.canaries),
          scrub: t => scrubMintedSecretsFromBody(t, state),
        }
      },
      {
        timeoutMs: this.roundTimeoutOf(input?.timeoutMs),
        onCounter: this.core.onCounter,
        reasonCodeOf: hostReasonCodeOf,
        errorClassOf: err =>
          err instanceof ProveHttpTransportError ? 'http_error' : 'script_error',
      },
    ).finally(() => session !== undefined && this.core.wire.endSession(session))
  }

  /**
   * Execute a verification script in two strictly isolated rounds.
   * Confirmed ONLY when BOTH Round 1 and Round 2 independently confirm via the confirmation kernel.
   * `{ dryRun: true }` stops after the static preflight and returns the oracle contract checklist instead.
   */
  async runProofScript(
    rawInput: ProofScriptInput,
    opts: ProveRunOptions = PROVE_FOR_REAL,
  ): Promise<ProofScriptOutcome> {
    if (opts.dryRun) return this.dryRunProofScript(rawInput)
    const { outcome, probeExchangeId } = await this.runProofScriptDecisive(rawInput)
    this.onOutcome?.(outcome, probeExchangeId)
    return outcome
  }

  /**
   * Dry run: the same preflight a real call runs, then the `ORACLE_SPEC_REGISTRY` contract checklist of the
   * (oracle, mode) call. No round, sandbox, mint, broker session, quiesce lease or request; never a verdict
   * (always `confirmed: false`, never tapped to `onOutcome`).
   */
  private dryRunProofScript(rawInput: ProofScriptInput): ProofScriptOutcome {
    this.core.onCounter?.('coding_prove.dry_run')
    const preflight = this.preflightProofScript(rawInput, true)
    if ('rejected' in preflight) return preflight.rejected
    const { input } = preflight
    const checklist = proofContractChecklist(input)
    const capabilities = corsBrowserWitnessDryRunLines(this.core.browser, input)
    const reasonCode = checklist.ready ? 'dry_run_ready' : 'dry_run_contract_gaps'
    const lead =
      input.script === ''
        ? 'dry run (no script): call shape passed; the contract below is what a proof script must carry'
        : 'dry run: preflight passed; no round ran, no request sent'
    return {
      confirmed: false,
      oracle: input.oracle,
      round: 1,
      failedStage: PROVE_DRY_RUN_STAGE,
      reasonCode,
      hint: [lead, ...checklist.lines, ...capabilities].join('\n'),
      ...(checklist.expectedRoles ? { expectedRoles: checklist.expectedRoles } : {}),
    }
  }

  /** The verdict + decisive probe exchange WITHOUT the `onOutcome` tap (a re-settling caller taps its final verdict). */
  async runProofScriptDecisive(
    rawInput: ProofScriptInput,
    /** The caller's upstream run cancellation; `null`: the round timeout is the only bound. */
    cancel: AbortSignal | null = null,
  ): Promise<{ readonly outcome: ProofScriptOutcome; readonly probeExchangeId: string | null }> {
    const decisive: { probe: string | null } = { probe: null }
    const outcome = await this.settleProofScript(rawInput, decisive, cancel)
    return { outcome, probeExchangeId: decisive.probe }
  }

  /**
   * One proof round; a round whose quiesce window settled `foreign_mutations_in_window` (a sibling worker's mutation
   * racing the lease boundary, never the script's own) is replayed ONCE in a freshly acquired quiet window, and that
   * replay's kernel verdict is the round's. An upstream-cancelled run never replays.
   */
  private async runRoundInQuietWindow(
    round: 1 | 2,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
    timeoutMs: number,
    cancel: AbortSignal | null,
  ): Promise<ProveRoundAttempt> {
    const attempt = async (): Promise<ProveRoundAttempt> => {
      const notes = new Map<string, ProveScriptNote>()
      const [exchanges, out] = [[] as RecordedRoundExchange[], pendingRoundOut()]
      const result = await this.runIsolatedRound(
        round,
        input,
        usedPlaintexts,
        timeoutMs,
        notes,
        exchanges,
        out,
        cancel,
      )
      return { result, notes, exchanges, out }
    }
    const first = await attempt()
    if (first.result.confirmed || !first.out.quietWindowRace || cancel?.aborted) return first
    this.core.onCounter?.('coding_prove.quiesce.quiet_window_replay')
    const replay = await attempt()
    const verdict = replay.result.confirmed ? 'confirmed' : 'rejected'
    this.core.onCounter?.(`coding_prove.quiesce.quiet_window_replay.${verdict}`)
    return replay
  }

  private async settleProofScript(
    rawInput: ProofScriptInput,
    decisive: { probe: string | null },
    cancel: AbortSignal | null,
  ): Promise<ProofScriptOutcome> {
    this.core.onCounter?.('coding_prove.calls')
    const preflight = this.preflightProofScript(rawInput, false)
    if ('rejected' in preflight) {
      this.core.onCounter?.(`coding_prove.rejected.${preflight.rejected.reasonCode}`)
      return preflight.rejected
    }
    const { input } = preflight
    // The V8 round watchdog can abort the whole process under promise hooks: refuse before any realm opens.
    if (await promiseHooksActive()) {
      this.core.onCounter?.(`coding_prove.rejected.${HOST_PROMISE_HOOKS_ACTIVE}`)
      return {
        confirmed: false,
        oracle: input.oracle,
        round: 1,
        failedStage: HOST_PROMISE_HOOKS_ACTIVE,
        reasonCode: HOST_PROMISE_HOOKS_ACTIVE,
        errorClass: 'sandbox_timeout',
        hint: HOST_PROMISE_HOOKS_ACTIVE_HINT,
        preflightRefused: true,
      }
    }
    const timeoutMs = this.roundTimeoutOf(input.timeoutMs)
    const usedPlaintexts = new Set<string>()
    const rejected = (
      r: RoundExecutionResult,
      notes: Map<string, ProveScriptNote>,
      rounds: RejectedProofRounds,
    ) => {
      const { exchanges } = rounds.round === 2 ? rounds.round2 : rounds.round1
      this.core.onCounter?.(`coding_prove.rejected.${r.reasonCode}`)
      decisive.probe = probeExchange(exchanges)?.exchangeId ?? null
      this.onRejected?.(roundRejection(input, rounds.round, r, exchanges))
      return rejectedProofOutcome({
        ...rounds,
        input,
        result: r,
        notes,
        onCounter: this.core.onCounter,
        detail: proveRejectionDetailOf({
          result: r,
          exchanges,
          guardAnchors: this.core.guardAnchors,
          evidence: this.core.evidence,
        }),
      })
    }
    const attempt1 = await this.runRoundInQuietWindow(1, input, usedPlaintexts, timeoutMs, cancel)
    const { result: r1, exchanges: ex1 } = attempt1
    const round1 = roundRecordOf(ex1, attempt1.out)
    if (!r1.confirmed) return rejected(r1, attempt1.notes, { round: 1, round1 })

    const attempt2 = await this.runRoundInQuietWindow(2, input, usedPlaintexts, timeoutMs, cancel)
    const { result: r2, exchanges: ex2 } = attempt2
    if (!r2.confirmed) {
      const round2 = roundRecordOf(ex2, attempt2.out)
      return rejected(r2, attempt2.notes, { round: 2, round1, round2 })
    }

    this.core.onCounter?.('coding_prove.confirmed')
    decisive.probe = probeExchange(ex2)?.exchangeId ?? null
    const resolvedPath = r2.pathTemplate ?? r1.pathTemplate
    const receiptExchangeIds = [r1.receipt, r2.receipt].flatMap(r => {
      const ids = r?.['exchangeIds']
      return Array.isArray(ids) ? ids.filter((x): x is string => typeof x === 'string') : []
    })
    return {
      confirmed: r1.confirmed && r2.confirmed,
      oracle: input.oracle,
      round: 2,
      ...(resolvedPath !== undefined ? { pathTemplate: resolvedPath } : {}),
      reasonCode: r2.reasonCode,
      // Same id scheme as the adapter's exchange-evidence `prove` receipts: `<runId>:<exchangeIds>`.
      receiptId: `${this.core.runId}:${[...new Set(receiptExchangeIds)].join('+')}`,
      receipt: {
        round1: r1.receipt ?? null,
        round2: r2.receipt ?? null,
      },
    }
  }
}

export function createCodingProveHost(opts: CodingProveHostOptions): CodingProveHost {
  return new CodingProveHost(opts)
}
